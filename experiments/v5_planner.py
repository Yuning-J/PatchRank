"""Cost-bucket planning on small disconnected inventory blocks."""
from collections import defaultdict
from functools import lru_cache
from heapq import nsmallest
from itertools import pairwise
from math import exp, fsum, inf, log, prod

from vulrg.paths import yen

import networkx as nx

from vulrg.optimizer import (BEAM_WIDTH, CANDIDATE_CAP, EXHAUSTIVE_INVENTORY, TAIL_BEAM_BUDGET,
                              _cost, _patches, clearing_prefixes, ordered_extend)
from vulrg.priors import likelihood
from vulrg.scenario import EXT


def ordered(order, budgets):
    plans = []
    selected = ()
    for budget in budgets:
        selected = ordered_extend(order, budget, selected)
        plans.append(selected)
    return plans


def reachability(model, patched=(), prior=None):
    """Recompute prior-weighted shortest-path influence with distinct terminal and transit weights."""
    prior_name = prior or getattr(getattr(model, "config", None), "prior", "Pure-EPSS")
    g = model.network_graph.copy()
    for pair, link in model.links.items():
        v = model.scenario.vulnerabilities
        signal = max((likelihood(v[k], prior_name) for k in model.edge_instances[pair] if k not in patched), default=0.)
        access = link.access * link.mitigation
        end = -log(max(1e-6, access * max(signal, model.edge_floor(link))))
        g.edges[pair].update(end=end, weight=-log(max(1e-6, access)) if pair in model.forwarding_weights else end)
    forward = nx.single_source_dijkstra_path_length(g, EXT)
    influence = dict.fromkeys(model.scenario.assets, 0.)
    reverse = g.reverse(copy=False)
    for target in model.targets:
        distances = nx.single_source_dijkstra_path_length(
            reverse, target, weight=lambda u, v, d: d["end" if u == target else "weight"])
        for a, distance in distances.items():
            if a == EXT or a not in forward:
                continue
            cost = (min((forward.get(u, inf) + d["end"] for u, d in g.pred[a].items()), default=inf)
                    if a == target else distance + forward[a])
            influence[a] += model.criticality[target] * exp(-cost)
    return influence


def reachability_schedule(model, actions, budgets, initial=(), prior=None):
    """Refresh influence only in the communication block changed by the previous action."""
    prior_name = prior or getattr(getattr(model, "config", None), "prior", "Pure-EPSS")
    graph = model.network_graph.copy()
    graph.remove_node(EXT)
    blocks = list(nx.weakly_connected_components(graph))
    owner = {a: i for i, block in enumerate(blocks) for a in block}
    vs = model.scenario.vulnerabilities
    scores = {a: fsum(likelihood(vs[k], prior_name) for k in a.instances) / a.cost for a in actions}
    assets = {a: vs[next(iter(a.instances))].asset for a in actions}
    edges = [[] for _ in blocks]
    for pair in model.links:
        edges[owner[pair[1]]].append(pair)
    selected = list(initial)
    spent = _cost(initial)
    patched = set(_patches(initial))
    active = set(actions) - set(initial)
    influence = {}

    def refresh(i):
        g = nx.DiGraph()
        g.add_nodes_from((EXT, *sorted(blocks[i])))
        g.add_edges_from(edges[i])
        from types import SimpleNamespace
        sub = SimpleNamespace(network_graph=g, edge_floor=model.edge_floor, links={e: model.links[e] for e in edges[i]},
                              edge_instances=model.edge_instances, forwarding_weights=model.forwarding_weights,
                              targets=[t for t in model.targets if t in blocks[i]],
                              criticality=model.criticality,
                              scenario=SimpleNamespace(assets=blocks[i], vulnerabilities=vs))
        influence.update(reachability(sub, patched, prior=prior_name))

    for i in range(len(blocks)):
        refresh(i)
    result = []
    for ceiling in budgets:
        while spent < ceiling:
            best = min((a for a in active if spent + a.cost <= ceiling),
                       key=lambda a: (-scores[a] * influence[assets[a]], a.id), default=None)
            if best is None:
                break
            active.remove(best)
            selected.append(best)
            spent += best.cost
            patched.update(best.instances)
            if any(model.instance_edges.get(k) for k in best.instances):
                refresh(owner[assets[best]])
        result.append(tuple(selected))
    return result


def _possible_routes(model, target):
    """Bound long paths in inventories joined by spurious links.

    All edge distances increase monotonically. The kth fully patched path
    gives an upper bound on the kth distance for every intermediate set.
    The initial shortest suffix gives a lower bound on any completion.
    """
    graph = model.target_graphs[target]
    if len(graph) <= 16:
        return tuple(nx.all_simple_paths(nx.DiGraph(graph), EXT, target))
    upper = {}
    for e in model.target_edges[target]:
        link = model.links[e]
        weight = -log(model.edge_probability(link, model.edge_floor(link)))
        upper[e] = weight if e[1] == target else model.transit_weight(e, weight)
    worst = yen(graph, upper, EXT, target, model.config.k)
    if len(worst) < model.config.k:
        return tuple(path for path, _ in worst)
    limit = fsum(upper[e] for e in pairwise(worst[-1][0])) + 1e-10
    lower = model.route_weights(target, model.initial.weights, transit_weights=model.initial.transit_weights)
    suffix = nx.single_source_dijkstra_path_length(
        nx.DiGraph(graph).reverse(copy=False), target, weight=lambda v, u, d: lower[u, v])

    def visit(path, cost):
        u = path[-1]
        if u == target:
            yield path
        for v in graph[u]:
            step = cost + lower[u, v]
            if v not in path and step + suffix[v] <= limit:
                yield from visit(path + (v,), step)

    return tuple(visit((EXT,), 0.))


def _target(model, target, choices, routes):
    """Small benchmarks admit exhaustive path lists. Retain the same top k as Yen."""
    paths = []
    mask = 0
    for path in routes:
        constant, variable = 1., []
        for e in pairwise(path):
            if e[1] != target and e in model.forwarding_weights:
                constant *= exp(-model.forwarding_weights[e])
            elif e in choices:
                variable.append(choices[e])
                for bit, _ in choices[e]:
                    mask |= bit
            else:
                constant *= exp(-model.initial.weights[e])
        paths.append((constant, variable))
    k = model.config.k
    scale = model.phi * model.criticality[target]
    base = model.initial.exposure[target]

    @lru_cache(4096)
    def exposure(bits):
        if not bits:
            return 0.
        values = []
        for value, edges in paths:
            for edge in edges:
                for bit, prob in edge:
                    if not bit & bits:
                        value *= prob
                        break
            values.append(value)
        values.sort(reverse=True)
        return scale * (base - (1 - prod(1 - x for x in values[:k])))
    return mask, exposure


class Planner:
    """Cache local changes per action and relevant subset, with independent pair and beam switches."""
    def __init__(self, model, actions):
        self.actions = tuple(sorted(actions, key=lambda a: a.id))
        self.bits = {a: 1 << i for i, a in enumerate(self.actions)}
        self.costs = [a.cost for a in self.actions]
        self.mix = model.config.network_mix
        self.tie = [fsum(model.risks[k].el for k in a.instances) / a.cost
                    for a in self.actions]
        owner = {k: b for a, b in self.bits.items() for k in a.instances}
        choices = {}
        self.pairs = {}
        self.cap = model.config.edge_bundle_cap
        self.terms = defaultdict(list)
        self.direct = {}
        for edge, keys in model.edge_instances.items():
            link = model.links[edge]
            active = [(owner.get(k, 0), model.exploit_values[k]) for k in keys
                      if model.exploit_values[k] > model.edge_floor(link)]
            values = [(bit, model.edge_probability(link, strength)) for bit, strength in active]
            if values:
                choices[edge] = values + [(0, model.edge_probability(link, model.edge_floor(link)))]
            if len(values) >= 2:
                self.pairs[edge] = active
        self.support = defaultdict(list)
        routes = {}
        for t in model.targets:
            if not model.target_edges[t]:
                continue
            routes[t] = _possible_routes(model, t)
            mask, evaluate = _target(model, t, choices, routes[t])
            for edge in {e for path in routes[t] for e in pairwise(path)}:
                if edge not in self.pairs or (edge[1] != t and edge in model.forwarding_weights):
                    continue
                self.support[edge].append((t, mask))
            for bit in bits_of(mask):
                self.terms[bit].append((mask, evaluate))
        self.active = {}
        for edge in self.pairs:
            # A route ending at the exposed asset usually suffices to certify a pair.
            targets = [t for t, _ in self.support[edge]]
            if not targets:
                continue
            if edge[1] in targets and len(model.incoming[edge[1]]) == 1:
                self.active[edge] = None
            else:
                self.active[edge] = self._certificate(model, edge, targets, owner, routes)
        for a, b in self.bits.items():
            self.direct[b] = fsum(model.criticality[model.scenario.vulnerabilities[k].asset] *
                                  (model.risks[k].direct + model.risks[k].indirect) for k in a.instances)
        self.nonlinear = model.config.local_aggregation == "noisy_or"
        self.local = defaultdict(list)
        if self.nonlinear:
            for h, keys in model.instances_by_host.items():
                mask = 0
                for key in keys:
                    mask |= owner.get(key, 0)
                def host(bits, h=h, keys=keys):
                    return fsum(model.host_risk(h, {k for k in keys if owner.get(k, 0) & bits}))
                term = mask, lru_cache(256)(host)
                for b in bits_of(mask):
                    self.local[b].append(term)
        self.lookup = {}
        self.ids = {b: (i,) for i, b in enumerate(self.bits.values())}

    @staticmethod
    def _certificate(model, edge, targets, owner, possible):
        paths = []
        mask = 0
        for t in targets:
            routes = []
            for p in possible[t]:
                links = []
                for e in pairwise(p):
                    if e[1] != t and e in model.forwarding_weights:
                        links.append([(0, model.forwarding_weights[e])])
                        continue
                    link = model.links[e]
                    options = []
                    for k in model.edge_instances[e]:
                        if model.exploit_values[k] > model.edge_floor(link):
                            mask |= owner.get(k, 0)
                            options.append((owner.get(k, 0), -log(model.edge_probability(link, model.exploit_values[k]))))
                    links.append(options + [(0, -log(model.edge_probability(link, model.edge_floor(link))))])
                routes.append((tuple(p), links, edge in set(pairwise(p))))
            if not any(hit for _, _, hit in routes):
                continue
            if len(routes) <= model.config.k:
                return None
            paths.append(routes)

        @lru_cache(512)
        def active(bits):
            for routes in paths:
                ranked = [(sum(next(w for b, w in e if not bits & b) for e in edges), path, hit)
                          for path, edges, hit in routes]
                if any(hit for _, _, hit in sorted(ranked)[:model.config.k]):
                    return True
            return False
        return mask, active

    def _step(self, step):
        indices = self.ids[step]
        price = sum(self.costs[i] for i in indices)
        terms = list(dict.fromkeys(term for b in bits_of(step) for term in self.terms[b]))
        local = list(dict.fromkeys(term for b in bits_of(step) for term in self.local[b]))
        direct = fsum(self.direct[b] for b in bits_of(step))
        mask = 0
        for m, _ in terms + local:
            mask |= m

        @lru_cache(1024)
        def gain(state):
            net = fsum(fn((state | step) & m) - fn(state & m) for m, fn in terms)
            loc = fsum(fn(state & m) - fn((state | step) & m) for m, fn in local) if local else direct
            return loc, max(0., net)
        self.lookup[step] = mask, gain, price, indices
        return self.lookup[step]

    def gain(self, state, step, mix):
        mask, fn, _, _ = self.lookup.get(step) or self._step(step)
        loc, net = fn(state & mask)
        return (1 - mix) * loc + mix * net

    def candidates(self, state, room, pair, mix, pool, attack=False):
        steps = [b for b in pool if not b & state]
        if pair:
            seen = set()
            for edge, check in self.active.items():
                active = [(bit if bit in pool else None, strength)
                          for bit, strength in self.pairs[edge] if not bit & state]
                for owners in clearing_prefixes(active, self.cap):
                    step = sum(owners)  # distinct powers of two
                    if step in seen or (check and not check[1](state & check[0])):
                        continue
                    self.ids[step] = tuple(b.bit_length()-1 for b in bits_of(step))
                    seen.add(step)
                    steps.append(step)
        out = []
        for step in steps:
            mask, fn, price, ids = self.lookup.get(step) or self._step(step)
            if price <= room:
                loc, net = fn(state & mask)
                total = (1 - mix) * loc + mix * net
                tie = -sum(self.tie[i] * self.costs[i] for i in ids) / price if attack and not total else 0.
                out.append((-total / price, tie, ids, price, step, total))
        return out

    def run(self, budgets, pair=True, beam=True, mix=None, initial=(), attack=False,
            tail_budget=TAIL_BEAM_BUDGET, room_threshold=30):
        mix = self.mix if mix is None else mix
        selected = list(initial)
        state = sum(self.bits[a] for a in selected)
        spent = _cost(selected)
        plans = []
        for budget in budgets:
            room = budget - spent
            pool = {b for b in self.bits.values() if not b & state}
            if room > 0 and pool:
                if room >= sum(self.costs[b.bit_length()-1] for b in pool):
                    chosen = tuple(sorted(b.bit_length()-1 for b in pool))
                else:
                    chosen = self._extend(state, pool, room, pair, beam, mix, attack,
                                          tail_budget=tail_budget, room_threshold=room_threshold)
                for i in chosen:
                    state |= 1 << i
                    selected.append(self.actions[i])
                    spent += self.costs[i]
            plans.append(tuple(selected))
        return plans

    def _extend(self, state, pool, room, pair, beam, mix, attack,
                tail_budget=TAIL_BEAM_BUDGET, room_threshold=30):
        first = self.candidates(state, room, pair, mix, pool, attack)
        if not first:
            return ()

        def greedy(cap):
            current = state
            gain, ids, spent = 0., (), 0
            while spent < cap:
                rows = first if not ids else self.candidates(current, cap-spent, pair, mix, pool, attack)
                best = min((row for row in rows if row[3] <= cap-spent), default=None)
                if best is None:
                    break
                _, _, add, price, step, benefit = best
                gain += benefit
                current |= step
                ids += add
                spent += price
            return gain, spent, ids, current

        greedy_plan = greedy(room)
        if not beam:
            return greedy_plan[2]
        best = min(first, key=lambda x: (-x[5], x[3], x[2]))
        plans = [greedy_plan, (best[5], best[3], best[2], state | best[4])]
        prefix = greedy(room - tail_budget) if (
            room > tail_budget and (len(pool) > EXHAUSTIVE_INVENTORY or room > room_threshold)
        ) else (0., 0, (), state)
        gain, spent, ids, start = prefix
        tail = {b for b in pool if not b & start}
        if spent and len(tail) > EXHAUSTIVE_INVENTORY:
            rows = self.candidates(start, room-spent, pair, mix, tail)
            singles = [x for x in rows if len(x[2]) == 1]
            tail = {x[4] for x in shortlist(singles, 36)}
            for x in rows:
                if len(x[2]) >= 2:
                    tail.update(bits_of(x[4]))
        buckets = defaultdict(dict)
        buckets[spent][start] = prefix
        for cost in range(spent, room + 1):
            nodes = buckets.pop(cost, {})
            for node in nsmallest(BEAM_WIDTH, nodes.values(), key=preference):
                plans.append(node)
                value, _, chosen, current = node
                if cost == room:
                    continue
                rows = self.candidates(current, room-cost, pair, mix, tail)
                if len(tail) > EXHAUSTIVE_INVENTORY and len(rows) > CANDIDATE_CAP:
                    rows = shortlist(rows, CANDIDATE_CAP)
                for _, _, add, price, step, benefit in rows:
                    new = current | step
                    bucket = buckets[cost+price]
                    if new not in bucket:
                        bucket[new] = value + benefit, cost+price, chosen+add, new
        return min(plans, key=preference)[2]


def preference(plan):
    return -round(plan[0], 14), plan[1], tuple(sorted(plan[2])), plan[2]


def shortlist(rows, count):
    return dict.fromkeys(nsmallest(count//2, rows) +
                         nsmallest(count//2, rows, key=lambda x: (-x[5], x[2])))


def bits_of(mask):
    while mask:
        bit = mask & -mask
        yield bit
        mask ^= bit
