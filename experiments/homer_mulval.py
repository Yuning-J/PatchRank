"""Independent edge path unions and downstream service interruption metrics."""
from collections import defaultdict
from functools import lru_cache
from itertools import combinations, pairwise
from math import fsum, prod

import networkx as nx
import numpy as np

from vulrg.model import availability_impact
from vulrg.scenario import EXT, can_gain_foothold, can_remotely_disrupt, group


@lru_cache(maxsize=256)
def _compile(paths, width):
    """Fold a little-endian path table into shared Shannon subexpressions."""
    if width > 15:
        return None, ()
    states = np.arange(1 << width, dtype=np.uint16)
    truth = np.zeros(len(states), dtype=np.bool_)
    for path in paths:
        mask = sum(1 << i for i in path)
        truth |= states & mask == mask
    truth.flags.writeable = False
    level = truth.astype(int)
    operations = []
    for bit in range(width):
        codes, inverse = np.unique(level.reshape(-1, 2), axis=0, return_inverse=True)
        ids = []
        for lo, hi in codes.tolist():
            if lo == hi:
                ids.append(lo)
            else:
                ids.append(2 + len(operations))
                operations.append((bit, lo, hi))
        level = np.take(ids, inverse.ravel())
    return truth, tuple(operations)


class _Union:
    def __init__(self, paths, seed, *, strict_exact=False):
        edges = tuple(dict.fromkeys(e for p in paths for e in p))
        if strict_exact and len(edges) > 15:
            raise ValueError(f"Exact path-union width {len(edges)} exceeds 15")
        index = {e: i for i, e in enumerate(edges)}
        self.edges = edges
        self.paths = tuple(tuple(index[e] for e in p) for p in paths)
        self.truth, self.ops = _compile(self.paths, len(edges))
        if self.truth is None:
            self.draws = np.random.default_rng(seed).random((len(edges), 8192))
        self.value = lru_cache(512)(self._value)

    def _value(self, q):
        if self.truth is None:
            live = np.packbits(self.draws < np.asarray(q)[:, None], axis=1)
            success = np.zeros(1024, dtype=np.uint8)
            for path in self.paths:
                success |= np.bitwise_and.reduce(live[list(path)], axis=0)
            return int.from_bytes(success).bit_count() / 8192
        if not self.ops:
            return 0.
        values = [0., 1.]
        for bit, low, high in self.ops:
            values.append(values[low] + q[bit] * (values[high] - values[low]))
        return values[-1]


class HomerEvaluator:
    def __init__(self, scenario, *, atomic_mode="epss", respect_forwarding=True,
                 failover_failure_prob=0., common_cause_prob=0., strict_exact=False, transfer_rates=None):
        self.transfer_rates = transfer_rates
        if not all(0 <= p <= 1 for p in (failover_failure_prob, common_cause_prob)):
            raise ValueError("Invalid replica fault probability")
        self.pool_fault = 1 - (1 - failover_failure_prob) * (1 - common_cause_prob)
        if atomic_mode not in ("epss", "cvss_expl", "pure_cvss"):
            raise ValueError("Invalid atomic mode")
        self.scenario = scenario
        self.atomic = {k: (v.epss or 0.) if atomic_mode == "epss" else
                       v.cvss / 10. if atomic_mode == "pure_cvss" else
                       min(1., (v.exploitability if v.exploitability is not None else 1.5) / 3.9)
                       for k, v in scenario.vulnerabilities.items()}
        self.critical = tuple(a.id for a in scenario.assets.values() if a.biz_level >= 5)
        by_asset = group(scenario.vulnerabilities.values(), lambda v: v.asset)
        self.edges = scenario.links
        self.access = tuple(e.access * e.mitigation for e in self.edges)
        self.forward = tuple(respect_forwarding and e.forwarding for e in self.edges)
        self.exposed = [tuple(v.id for v in by_asset.get(e.target, ())
                              if can_gain_foothold(v) and e.exposes(v)) for e in self.edges]
        self.affected = group(((k, i) for i, keys in enumerate(self.exposed) for k in keys), lambda x: x[0])
        self.base = tuple(self.edge_prob(i, ()) for i in range(len(self.edges)))
        graph = nx.DiGraph()
        graph.add_nodes_from((EXT, *scenario.assets))
        index = {(e.source, e.target): i for i, e in enumerate(self.edges)}
        graph.add_edges_from(index)
        self.routes = {}
        self.terminals = {}
        for j, target in enumerate(scenario.assets):
            subgraph = graph.subgraph(nx.ancestors(graph, target) | {target, EXT})
            paths = [tuple(index[e] for e in pairwise(p))
                     for p in nx.all_simple_paths(subgraph, EXT, target)]
            union = self.routes[target] = _Union(paths, 7919 + j, strict_exact=strict_exact)
            self.terminals[target] = tuple(i if not self.forward[i] or self.edges[i].target == target
                                           else i + len(self.edges) for i in union.edges)
        graph.remove_node(EXT)
        self.blocks = []
        for block in nx.weakly_connected_components(graph):
            routes = [(t, self.routes[t].value, self.terminals[t]) for t in sorted(block)]
            keys = frozenset(k for t, _, indices in routes for i in indices
                             if i < len(self.edges) for k in self.exposed[i])
            self.blocks.append((keys, self._block(routes)))
        self._probabilities = lru_cache(128)(self._probabilities)

    def _block(self, routes):
        @lru_cache(512)
        def evaluate(local):
            q = self.weights(local)
            return {t: value(tuple(map(q.__getitem__, indices))) for t, value, indices in routes}
        return evaluate

    def edge_prob(self, i, patched):
        survival = prod(1 - self.atomic[k] for k in self.exposed[i] if k not in patched)
        return self.access[i] * (1 - (1 - self.edges[i].baseline) * survival)

    def weights(self, patched):
        q = list(self.base)
        for i in {i for k in patched for _, i in self.affected.get(k, ())}:
            q[i] = self.edge_prob(i, patched)
        return q + list(self.access)

    def _probabilities(self, patches):
        values = {}
        for keys, evaluate in self.blocks:
            values.update(evaluate(keys & patches))
        return values

    def compromise_probs(self, patched=()):
        return self._probabilities(frozenset(patched)).copy()

    def critical_compromise(self, patched=()):
        values = self._probabilities(frozenset(patched))
        return fsum(values[a] for a in self.critical) / max(1, len(self.critical))

    def business_loss(self, patched=()):
        return float(self.evaluate_many([patched])[0, 1])

    def evaluate_many(self, portfolios):
        """Evaluate columns of independent patch sets with shared path and dependency structure."""
        s = self.scenario
        n = len(portfolios)
        keys = list(s.vulnerabilities)
        index = {k: i for i, k in enumerate(keys)}
        remaining = np.ones((len(keys), n))
        for j, patch in enumerate(portfolios):
            remaining[list(map(index.__getitem__, patch)), j] = 0
        p = remaining * np.array([self.atomic[k] for k in keys])[:, None]
        ones = np.ones(n)
        q = [self.access[i] * (1 - (1 - e.baseline) *
             prod((1 - p[index[k]] for k in self.exposed[i]), start=ones))
             for i, e in enumerate(self.edges)] + list(self.access)

        def fold(t, transit):
            union = self.routes[t]
            if union.truth is None:
                return np.array([union.value(tuple(self.access[i] if transit and self.forward[i]
                                 else q[j][r] if j < len(self.edges) else q[j]
                                 for i, j in zip(union.edges, self.terminals[t]))) for r in range(n)])
            values = [0., 1.]
            for bit, lo, hi in union.ops:
                i = union.edges[bit]
                prob = self.access[i] if transit and self.forward[i] else q[self.terminals[t][bit]]
                values.append(values[lo] + prob * (values[hi] - values[lo]))
            return values[-1] if union.ops else 0.

        comp = {a: fold(a, False) for a in s.assets}
        transit = {EXT: 1., **comp}
        for i, e in enumerate(self.edges):
            if self.forward[i]:
                transit[e.target] = fold(e.target, True)
        safe = dict.fromkeys(s.components, ones)
        remote = dict.fromkeys(s.components, ones)
        incoming = group(enumerate(self.edges), lambda x: x[1].target)
        for i, v in enumerate(s.vulnerabilities.values()):
            c = v.component
            if availability_impact(v):
                safe[c] = safe[c] * (1 - p[i] * min(1., v.impact / 6))
            if can_remotely_disrupt(v) and not can_gain_foothold(v):
                for j, e in incoming.get(v.asset, ()):
                    if e.exposes(v):
                        remote[c] = remote[c] * (1 - transit[e.source] * self.access[j] * p[i])
        initial = {c: (1 - comp[obj.asset] * (1 - safe[c])) * remote[c]
                   for c, obj in s.components.items()}
        survival = initial
        for _ in range(3):
            following = initial.copy()
            groups = {}
            for i, d in enumerate(s.dependencies):
                tau = d.tau if self.transfer_rates is None else self.transfer_rates[i]
                fail = tau * d.mitigation * (1 - survival[d.prerequisite])
                c = d.dependent
                if d.redundancy_group is None:
                    following[c] = following[c] * (1 - fail)
                else:
                    key = c, d.redundancy_group
                    all_failed, none_failed = groups.get(key, (1., 1.))
                    groups[key] = all_failed * fail, none_failed * (1 - fail)
            for (c, _), (all_failed, none_failed) in groups.items():
                # Conditional on a fault any failed provider interrupts the pool.
                fail = (1 - self.pool_fault) * all_failed + self.pool_fault * (1 - none_failed)
                following[c] = following[c] * (1 - fail)
            survival = following
        online = dict.fromkeys(s.assets, ones)
        for c, obj in s.components.items():
            online[obj.asset] = online[obj.asset] * survival[c]
        loss = sum(s.assets[a].biz_level * (1 - online[a]) for a in s.assets)
        critical = sum((comp[a] for a in self.critical), start=np.zeros(n)) / max(1, len(self.critical))
        return np.column_stack((critical, loss))


def homer_hardening_schedules(scenario, actions, budgets, *, atomic_mode="epss", prefix=(), strict_exact=False):
    """Greedy critical endpoint reduction using network information alone."""
    evaluator = HomerEvaluator(scenario, atomic_mode=atomic_mode, strict_exact=strict_exact)
    owner = {k: a for a in actions for k in a.instances}
    pairs = {tuple(sorted((owner[x], owner[y]), key=lambda a: a.id))
             for keys in evaluator.exposed for x, y in combinations(keys, 2)
             if x in owner and y in owner and owner[x] != owner[y]}
    candidates = [(a,) for a in actions] + sorted(pairs, key=lambda p: tuple(a.id for a in p))
    affected = defaultdict(set)
    for t in evaluator.critical:
        for i in evaluator.terminals[t]:
            affected[i].add(t)
    records = []
    for step in candidates:
        keys = frozenset().union(*(a.instances for a in step))
        edges = {i for k in keys for _, i in evaluator.affected.get(k, ()) if i in affected}
        targets = sorted(set().union(*(affected[i] for i in edges)))
        cost = sum(a.cost for a in step)
        tie = fsum(evaluator.atomic[k] for k in keys) / cost
        records.append((step, keys, edges, targets, cost, tie))
    selected, patches, result = [], set(), []
    spent = 0
    q = evaluator.weights(())
    current = evaluator.compromise_probs()
    gain = {}
    required = set(prefix)
    for budget in budgets:
        while spent < budget:
            best = None
            for step, keys, edges, targets, cost, tie in records:
                if cost > budget - spent or keys & patches or (required and not required.issuperset(step)):
                    continue
                if step not in gain:
                    changed = patches | keys
                    alt = q.copy()
                    for i in edges:
                        alt[i] = evaluator.edge_prob(i, changed)
                    delta = fsum(current[t] - evaluator.routes[t].value(
                        tuple(map(alt.__getitem__, evaluator.terminals[t]))) for t in targets)
                    gain[step] = max(0., delta) / cost
                score = (-gain[step], -tie if not gain[step] else 0., tuple(a.id for a in step))
                if best is None or score < best[0]:
                    best = score, step, keys, targets, cost
            if best is None:
                break
            _, step, keys, targets, cost = best
            selected.extend(step)
            required.difference_update(step)
            patches.update(keys)
            spent += cost
            q = evaluator.weights(patches)
            for t in targets:
                current[t] = evaluator.routes[t].value(tuple(map(q.__getitem__, evaluator.terminals[t])))
            if targets:
                dirty = set(targets)
                for other, _, _, related, _, _ in records:
                    if not dirty.isdisjoint(related):
                        gain.pop(other, None)
        result.append(tuple(selected))
    return result
