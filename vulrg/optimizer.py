"""Budgeted patch actions and exact local counterfactual evaluation."""
from dataclasses import dataclass
import heapq
from functools import lru_cache
from itertools import combinations, islice, pairwise
import math

import networkx as nx
import numpy as np

from .model import Reduction, RiskState
from .paths import noisy_or, yen
from .scenario import EXT, group

BEAM_WIDTH = 6
CANDIDATE_CAP = 14
EXHAUSTIVE_INVENTORY = 60
TAIL_BEAM_BUDGET = 12


@dataclass(frozen=True)
class Action:
    id: str
    instances: frozenset[str]
    cost: int = 1
    downtime_hours: float = 0.0


@dataclass(frozen=True)
class PatchEffect:
    """What applying a patch set changes: only the entries that differ from the current state."""
    new: frozenset[str]
    exploits: dict
    weights: dict
    transit_weights: dict
    paths: dict
    exposure: dict


@dataclass(frozen=True)
class BeamState:
    """A partial portfolio extension, its system-index reduction and the state it reaches."""
    gain: float
    actions: tuple[Action, ...]
    state: RiskState


def actions_for(scenario, mode="instance"):
    if mode == "instance":
        return tuple(Action(v.id, frozenset((v.id,))) for v in scenario.vulnerabilities.values())
    if mode != "bundle":
        raise ValueError(f"Unknown action mode: {mode}")
    groups = group(scenario.vulnerabilities.values(), lambda v: v.component)
    return tuple(Action(c.id, frozenset(v.id for v in groups[c.id]), c.cost, c.downtime_hours)
                 for c in scenario.components.values() if c.id in groups)


def _patches(actions):
    return frozenset().union(*(action.instances for action in actions))


def _cost(actions):
    return sum(action.cost for action in actions)


def _ids(actions):
    return tuple(action.id for action in actions)


class IncrementalEvaluator:
    """Exact marginal reductions that recompute only the targets a patch can reach.

    Patching only raises link weights, and a raise outside a target's current top-k paths
    cannot change their order statistics. ``use_certificate`` limits recomputation to the
    targets that certificate leaves open; without it every target is recomputed.
    ``use_memo`` reuses routes already enumerated for the same weight vector.
    Both switches change cost only, never the result.
    """
    def __init__(self, model, state=None, use_certificate=True, use_memo=True):
        self.model = model
        self.state = model.initial if state is None else state
        self.use_certificate = use_certificate
        self.use_memo = use_memo
        self._index_paths()

    def fork(self, state):
        """An evaluator with the same switches positioned at another state."""
        return IncrementalEvaluator(self.model, state, self.use_certificate, self.use_memo)

    def _index_paths(self):
        """Index each top-k route edge by the targets it serves, split by its role on the route."""
        self.terminal_edge_targets = {}
        self.transit_edge_targets = {}
        for target, paths in self.state.paths.items():
            for path, _ in paths:
                for edge in pairwise(path):
                    index = (self.terminal_edge_targets if edge[1] == target
                             else self.transit_edge_targets)
                    index.setdefault(edge, set()).add(target)
        self._refresh_active_exploit_edges()

    def _refresh_active_exploit_edges(self):
        if self.use_certificate:
            self.active_exploit_edges = set(self.terminal_edge_targets) | (
                self.transit_edge_targets.keys() - self.model.forwarding_weights.keys())
        else:
            self.active_exploit_edges = set(self.model.links)

    def _update_indexed_paths(self, old_paths_by_target, new_paths_by_target):
        """Incrementally update route-edge indexes for ONLY the targets whose top-k routes changed."""
        if not new_paths_by_target:
            return
        for target, new_paths in new_paths_by_target.items():
            for path, _ in old_paths_by_target[target]:
                for edge in pairwise(path):
                    index = (self.terminal_edge_targets if edge[1] == target
                             else self.transit_edge_targets)
                    holders = index.get(edge)
                    if holders is not None:
                        holders.discard(target)
                        if not holders:
                            del index[edge]
            for path, _ in new_paths:
                for edge in pairwise(path):
                    index = (self.terminal_edge_targets if edge[1] == target
                             else self.transit_edge_targets)
                    index.setdefault(edge, set()).add(target)
        self._refresh_active_exploit_edges()

    def carries_exploit(self, edge):
        """Whether edge lies on a current top-k route whose weight follows its asset's exploits."""
        return edge in self.terminal_edge_targets or (
            edge in self.transit_edge_targets and edge not in self.model.forwarding_weights)

    def _affected_targets(self, weights, transit_weights):
        if not self.use_certificate:
            return set(self.model.targets) if weights else set()
        affected = set()
        for edge in weights:
            affected.update(self.terminal_edge_targets.get(edge, ()))
        for edge in transit_weights:
            affected.update(self.transit_edge_targets.get(edge, ()))
        return affected

    def _routes(self, target, weights, transit_weights):
        model, state = self.model, self.state
        if self.use_memo:
            return model.path_scores(target, state.weights, weights,
                                     state.transit_weights, transit_weights)
        local = model.route_weights(target, state.weights, weights,
                                    state.transit_weights, transit_weights)
        return yen(model.target_graphs[target], local, EXT, target, model.config.k)

    def _changes(self, patches):
        model, state = self.model, self.state
        new = frozenset(patches) - state.patched
        model.validate_patches(new)
        candidate_edges = sorted({edge for key in new for edge in model.instance_edges.get(key, ())})
        exploits, weights, transit_weights, paths, exposure = {}, {}, {}, {}, {}
        patched = state.patched | new
        for pair in candidate_edges:
            link = model.links[pair]
            updated = model.edge_strength(link, model.edge_exploit(pair, patched))
            if updated == state.exploits[pair]:
                continue
            exploits[pair] = updated
            weight = -math.log(model.edge_probability(link, updated))
            if weight == state.weights[pair]:
                continue
            weights[pair] = weight
            transit = model.transit_weight(pair, weight)
            if transit != state.transit_weights[pair]:
                transit_weights[pair] = transit
        for target in sorted(self._affected_targets(weights, transit_weights)):
            paths[target] = self._routes(target, weights, transit_weights)
            exposure[target] = noisy_or(paths[target])
        return PatchEffect(new, exploits, weights, transit_weights, paths, exposure)

    def marginal(self, patches):
        model, state = self.model, self.state
        vulns = model.scenario.vulnerabilities
        new = frozenset(patches) - state.patched
        model.validate_patches(new)
        crit = model.criticality
        mix = model.config.network_mix
        direct = math.fsum(crit[vulns[key].asset] * model.risks[key].direct for key in new)
        indirect = math.fsum(crit[vulns[key].asset] * model.risks[key].indirect for key in new)
        if model.config.local_aggregation == "noisy_or":
            patched = state.patched | new
            changes = [(state.hosts[h], model.host_risk(h, patched)) for h in {model.host_of[k] for k in new}]
            direct, indirect = (math.fsum(a[i] - b[i] for a, b in changes) for i in (0, 1))
        if self.use_certificate and not any(
                edge in self.active_exploit_edges for key in new
                for edge in model.instance_edges.get(key, ())):
            return Reduction((1 - mix) * direct, (1 - mix) * indirect, 0.0)
        effect = self._changes(new)
        network = math.fsum(crit[target] * (state.exposure[target] - value)
                            for target, value in effect.exposure.items())
        return Reduction((1 - mix) * direct, (1 - mix) * indirect, mix * model.phi * network)

    def preview(self, patches):
        model, state = self.model, self.state
        effect = self._changes(patches)
        patched = state.patched | effect.new
        hosts = {host: model.host_risk(host, patched) for host in {model.host_of[v] for v in effect.new}}
        return model._state(patched, state.hosts | hosts, state.exploits | effect.exploits,
                            state.weights | effect.weights, state.paths | effect.paths,
                            state.exposure | effect.exposure,
                            state.transit_weights | effect.transit_weights)

    def apply(self, patches):
        effect = self._changes(patches)
        old_paths = self.state.paths
        patched = self.state.patched | effect.new
        hosts = {host: self.model.host_risk(host, patched)
                 for host in {self.model.host_of[v] for v in effect.new}}
        self.state = self.model._state(
            patched, self.state.hosts | hosts, self.state.exploits | effect.exploits,
            self.state.weights | effect.weights, self.state.paths | effect.paths,
            self.state.exposure | effect.exposure,
            self.state.transit_weights | effect.transit_weights)
        self._update_indexed_paths(old_paths, effect.paths)
        return self.state


def static_order(model, actions):
    evaluator = IncrementalEvaluator(model)
    scores = {a.id: evaluator.marginal(a.instances).total / a.cost for a in actions}
    return tuple(sorted(actions, key=lambda a: (-scores[a.id], a.id)))


def clearing_prefixes(active, cap):
    """Yield distinct owners at strict drops in descending above-floor strengths."""
    owners = set()
    emitted = 1
    for i, (owner, strength) in enumerate(active, 1):
        if owner is None or (cap is not None and i > cap):
            break
        owners.add(owner)
        if len(owners) > emitted and (i == len(active) or active[i][1] < strength):
            emitted = len(owners)
            yield frozenset(owners)


def _bundles_for_edge(evaluator, edge, by_instance, room=math.inf):
    if not evaluator.carries_exploit(edge):
        return
    model = evaluator.model
    floor = model.edge_floor(edge)
    active = [(by_instance.get(k), model.exploit_values[k]) for k in model.edge_instances[edge]
              if k not in evaluator.state.patched and model.exploit_values[k] > floor]
    for owners in clearing_prefixes(active, model.config.edge_bundle_cap):
        if _cost(owners) > room:
            break
        yield tuple(sorted(owners, key=lambda a: a.id))


def _edge_bundles(evaluator, actions, room=math.inf):
    by_instance = {key: action for action in actions for key in action.instances}
    seen = set()
    for edge in sorted(evaluator.active_exploit_edges):
        for bundle in _bundles_for_edge(evaluator, edge, by_instance, room):
            if bundle not in seen:
                seen.add(bundle)
                yield bundle


def _step_candidates(evaluator, actions, room, synergy):
    """Single actions, and synergy bundles when enabled, that fit in the remaining budget."""
    feasible = [action for action in actions if action.cost <= room]
    candidates = []
    for action in feasible:
        candidates.append((action,))
    if synergy:
        candidates.extend(_edge_bundles(evaluator, feasible, room))
    return candidates


def _naive_ratio_extend(evaluator, remaining, available_budget, synergy):
    """Reference step-by-step scan for overlapping custom actions or certificate-off checks."""
    open_actions = {action.id: action for action in remaining}
    added = []
    while available_budget > 0:
        candidates = _step_candidates(evaluator, open_actions.values(), available_budget, synergy)
        if not candidates:
            break
        choices = []
        for candidate in candidates:
            patches = _patches(candidate)
            cost = _cost(candidate)
            ratio = evaluator.marginal(patches).total / cost
            choices.append((-ratio, _ids(candidate), candidate, patches, cost))
        _, _, best, patches, cost = min(choices)
        evaluator.apply(patches)
        added.extend(best)
        available_budget -= cost
        for action in best:
            del open_actions[action.id]
    return tuple(added)


def _ratio_extend(evaluator, remaining, available_budget, synergy):
    """Repeatedly take the step with the largest reduction per unit cost; advances evaluator.

    When actions cover disjoint instance sets and the route certificate is active, a step
    only changes marginal reductions on assets in the touched target subgraphs, so a priority
    queue avoids rescanning unaffected components on large networks while staying exact.
    """
    if not remaining or available_budget <= 0:
        return ()
    total_instances = sum(len(a.instances) for a in remaining)
    by_instance = {key: action for action in remaining for key in action.instances}
    if (not evaluator.use_certificate or len(by_instance) != total_instances
            or evaluator.model.config.local_aggregation != "sum"):
        return _naive_ratio_extend(evaluator, remaining, available_budget, synergy)

    model = evaluator.model
    open_actions = {action.id: action for action in remaining}
    actions_by_edge = {}
    for key, action in by_instance.items():
        for edge in model.instance_edges.get(key, ()):
            actions_by_edge.setdefault(edge, set()).add(action)
    version = {}
    heap = []
    active_bundles = {}

    def push(candidate):
        cost = _cost(candidate)
        if cost > available_budget:
            return
        ids = _ids(candidate)
        ver = version.get(ids, 0) + 1
        version[ids] = ver
        ratio = evaluator.marginal(_patches(candidate)).total / cost
        heapq.heappush(heap, (-ratio, ids, ver, candidate, cost))

    def refresh_bundles(edges):
        # A bundle can retain support on an unchanged link.
        changed = set()
        for edge in edges:
            changed.update(active_bundles.pop(edge, ()))
            current = set(_bundles_for_edge(evaluator, edge, by_instance, available_budget))
            if current:
                active_bundles[edge] = current
                changed.update(current)
        supported = set().union(*active_bundles.values())
        for pair in changed:
            if pair in supported:
                push(pair)
            else:
                ids = _ids(pair)
                version[ids] = version.get(ids, 0) + 1

    for action in remaining:
        push((action,))
    if synergy:
        refresh_bundles(evaluator.active_exploit_edges)

    added = []
    while available_budget > 0 and heap:
        _, ids, ver, best, cost = heapq.heappop(heap)
        if version.get(ids) != ver or cost > available_budget or any(a.id not in open_actions for a in best):
            continue
        patches = _patches(best)
        effect = evaluator._changes(patches)
        for action in best:
            del open_actions[action.id]
            for key in action.instances:
                by_instance.pop(key, None)
        old_paths = evaluator.state.paths
        patched = evaluator.state.patched | effect.new
        hosts = {host: model.host_risk(host, patched) for host in {model.host_of[v] for v in effect.new}}
        evaluator.state = model._state(
            patched, evaluator.state.hosts | hosts, evaluator.state.exploits | effect.exploits,
            evaluator.state.weights | effect.weights, evaluator.state.paths | effect.paths,
            evaluator.state.exposure | effect.exposure,
            evaluator.state.transit_weights | effect.transit_weights)
        evaluator._update_indexed_paths(old_paths, effect.paths)
        added.extend(best)
        available_budget -= cost
        if available_budget <= 0:
            break

        # Even an off-route change can change the replacement path for a
        # subsequent patch. Include every ancestor edge of affected targets.
        dirty_edges = {edge for key in effect.new for edge in model.instance_edges.get(key, ())}
        dirty_targets = {target for edge in effect.weights
                         for target in model.ancestral_targets.get(edge, ())
                         if target == edge[1] or edge in effect.transit_weights}
        for target in dirty_targets:
            dirty_edges.update(model.target_edges[target])
        dirty = {a for edge in dirty_edges for a in actions_by_edge.get(edge, ())
                 if a.id in open_actions}
        for action in dirty:
            push((action,))
        if synergy:
            # A custom action may also participate in a pair on another edge.
            dirty_edges.update(edge for a in dirty for key in a.instances
                               for edge in model.instance_edges.get(key, ()))
            refresh_bundles(dirty_edges)
    return tuple(added)


def _shortlist(evaluator, candidates, candidate_cap):
    """The strongest candidates by reduction per cost joined with the strongest by raw reduction."""
    by_ratio, by_total = [], []
    for position, candidate in enumerate(candidates):
        total = evaluator.marginal(_patches(candidate)).total
        ids = _ids(candidate)
        by_ratio.append((-total / _cost(candidate), ids, position))
        by_total.append((-total, ids, position))
    half = candidate_cap // 2
    kept_positions = []
    for ranking in (sorted(by_ratio)[:half], sorted(by_total)[:half]):
        for _, _, position in ranking:
            if position not in kept_positions:
                kept_positions.append(position)
    shortlisted = []
    for position in kept_positions:
        shortlisted.append(candidates[position])
    return shortlisted


def _strongest(states, width):
    """The width states with the largest gain; equal gains resolve by cost, then sorted action IDs."""
    ranked = []
    for position, beam_state in enumerate(states):
        ids = _ids(beam_state.actions)
        ranked.append((-round(beam_state.gain, 14), _cost(beam_state.actions),
                       tuple(sorted(ids)), ids, position))
    strongest = []
    for *_, position in sorted(ranked)[:width]:
        strongest.append(states[position])
    return strongest


def _bucketed_beam_extend(evaluator, remaining, available_budget, beam_width=BEAM_WIDTH,
                          candidate_cap=CANDIDATE_CAP, synergy=True):
    """Best extension found by a beam search that keeps the strongest states at every cost.

    Bucket c holds extensions spending exactly c, so a cheap high-ratio action never crowds
    out a costlier combination that fills the budget better. Inventories of at most
    EXHAUSTIVE_INVENTORY actions expand every feasible step; larger ones expand a shortlist.
    """
    model, origin = evaluator.model, evaluator.state
    buckets = {0: {frozenset(): BeamState(0.0, (), origin)}}
    retained = []
    for spent in range(available_budget):
        for beam_state in _strongest(list(buckets.pop(spent, {}).values()), beam_width):
            retained.append(beam_state)
            branch = evaluator.fork(beam_state.state)
            chosen_ids = set(_ids(beam_state.actions))
            open_actions = [action for action in remaining if action.id not in chosen_ids]
            candidates = _step_candidates(branch, open_actions, available_budget - spent, synergy)
            if len(remaining) > EXHAUSTIVE_INVENTORY and len(candidates) > candidate_cap:
                candidates = _shortlist(branch, candidates, candidate_cap)
            for candidate in candidates:
                actions = beam_state.actions + candidate
                signature = frozenset(_ids(actions))
                bucket = buckets.setdefault(spent + _cost(candidate), {})
                if signature not in bucket:
                    state = branch.preview(_patches(candidate))
                    bucket[signature] = BeamState(model.reduction(origin, state).total, actions, state)
    retained.extend(buckets.get(available_budget, {}).values())
    return _strongest(retained, 1)[0].actions


def _best_step(evaluator, remaining, available_budget, synergy):
    """The single action or synergy bundle with the largest reduction that fits the budget."""
    best = None
    for candidate in _step_candidates(evaluator, remaining, available_budget, synergy):
        record = (-evaluator.marginal(_patches(candidate)).total, _cost(candidate),
                  _ids(candidate), candidate)
        if best is None or record[:3] < best[:3]:
            best = record
    return () if best is None else best[3]


def sequential_extend(evaluator, actions, budget, used=(), synergy=True, guard=True,
                      tail_budget=TAIL_BEAM_BUDGET, room_threshold=30):
    """Extend a portfolio within a cumulative integer budget; advances evaluator.

    A cheap action can block a costlier one. Even with unit costs and bundles disabled,
    non-submodular network exposure can reward cutting several routes together.
    With ``guard=True``, the ratio-greedy rollout always competes with the best single
    step and a cost-bucketed beam search. Ties at 14 decimal places favor lower cost,
    then sorted action IDs. ``tail_budget`` and ``room_threshold`` are denominated in
    the action list's integer cost units.
    """
    selected = tuple(used)
    available_budget = budget - _cost(selected)
    remaining = [action for action in actions if not action.instances <= evaluator.state.patched]
    if available_budget <= 0 or not remaining:
        return selected
    if _cost(remaining) <= available_budget:
        # Monotonicity makes the entire remaining set optimal at this ceiling.
        evaluator.apply(_patches(remaining))
        return selected + tuple(sorted(remaining, key=lambda action: action.id))
    extensions = [_ratio_extend(evaluator.fork(evaluator.state), remaining, available_budget, synergy)]
    if guard:
        extensions.append(_best_step(evaluator, remaining, available_budget, synergy))
        if ((len(remaining) <= EXHAUSTIVE_INVENTORY and available_budget <= room_threshold)
                or available_budget <= tail_budget):
            extensions.append(_bucketed_beam_extend(evaluator, remaining, available_budget, synergy=synergy))
        else:
            prefix_fork = evaluator.fork(evaluator.state)
            prefix = _ratio_extend(prefix_fork, remaining, available_budget - tail_budget, synergy)
            chosen = set(_ids(prefix))
            tail_open = [action for action in remaining if action.id not in chosen]
            tail_room = available_budget - _cost(prefix)
            if tail_room > 0 and tail_open:
                if prefix and len(tail_open) > EXHAUSTIVE_INVENTORY:
                    pool_singles = _shortlist(prefix_fork, [(a,) for a in tail_open if a.cost <= tail_room], 36)
                    pool_ids = {a.id for step in pool_singles for a in step}
                    if synergy:
                        for bundle in _edge_bundles(prefix_fork, tail_open, tail_room):
                            pool_ids.update(a.id for a in bundle)
                    tail_open = [a for a in tail_open if a.id in pool_ids]
                if tail_open:
                    tail = _bucketed_beam_extend(prefix_fork, tail_open, tail_room, synergy=synergy)
                    extensions.append(prefix + tail)
    ranked = []
    for extension in extensions:
        gain = evaluator.marginal(_patches(extension)).total
        ranked.append((-round(gain, 14), _cost(extension),
                       tuple(sorted(_ids(extension))), _ids(extension), extension))
    winner = min(ranked)[-1]
    evaluator.apply(_patches(winner))
    return selected + winner


def independent_portfolios(model, actions, budgets, synergy=True, guard=True):
    """One portfolio per budget, each built from the unpatched inventory."""
    portfolios = []
    for budget in budgets:
        portfolios.append(sequential_extend(IncrementalEvaluator(model), actions, budget,
                                            synergy=synergy, guard=guard))
    return portfolios


def ordered_extend(order, budget, used=()):
    selected = list(used)
    used_ids = {action.id for action in selected}
    remaining = budget - sum(action.cost for action in used)
    for action in order:
        if action.id not in used_ids and action.cost <= remaining:
            selected.append(action)
            remaining -= action.cost
    return tuple(selected)


_TOL = 1e-12


def _offer(table, cost, gain, mask):
    """Best at exactly this cost. Larger masks prefer earlier action IDs.

    Costs are positive, so two distinct equal-cost portfolios cannot be
    prefixes of each other in sorted ID order.
    """
    old = table.get(cost)
    if (old is None or gain > old[0] + _TOL or
            (abs(gain - old[0]) <= _TOL and mask > old[1])):
        table[cost] = gain, mask


def _convolve(left, right, cap):
    combined = {}
    for c, (gain, mask) in left.items():
        for d, (extra, other) in right.items():
            if c + d <= cap:
                _offer(combined, c + d, gain + extra, mask | other)
    return combined


def _threshold_states(orders, items, cap):
    """Partition subsets by the first surviving alternative on every active link.

    For each edge, the cleared prefix is mandatory and its next action is
    forbidden. All other actions are optional. Sharing these decisions between
    edges also handles bundles covering several components or pods.
    """
    def visit(i, required, forbidden, cost, gain):
        if i == len(orders):
            yield required, forbidden, cost, gain
            return
        for bit in orders[i]:
            if required & bit:
                continue
            yield from visit(i + 1, required, forbidden | bit, cost, gain)
            if forbidden & bit:
                return
            price, value = items[bit]
            cost += price
            if cost > cap:
                return
            gain += value
            required |= bit
        yield from visit(i + 1, required, forbidden, cost, gain)

    return visit(0, 0, 0, 0, 0.)


def _network_drops(model, targets, alternatives, masks):
    """Evaluate a batch of residual vectors. On small pods all simple paths
    fit in memory, so select the k shortest per column. Fall back to the
    model's Yen implementation for targets with many simple paths.
    """
    weights = {}
    for edge, choices in alternatives.items():
        link = model.links[edge]
        def weight(x):
            return -math.log(model.edge_probability(link, x))

        values = np.full(len(masks), weight(model.edge_floor(link)))
        for bit, value in reversed(choices):
            if bit:
                values[(masks & bit) == 0] = weight(value)
            else:
                values.fill(weight(value))
        weights[edge] = values

    drops = np.zeros(len(masks))
    for target in targets:
        local = {e: model.forwarding_weights[e] if e[1] != target and e in model.forwarding_weights
                 else weights.get(e, model.initial.weights[e]) for e in model.target_edges[target]}
        if not any(isinstance(w, np.ndarray) for w in local.values()):
            continue
        paths = list(islice(nx.all_simple_paths(nx.DiGraph(model.target_graphs[target]), EXT, target), 65))
        if len(paths) > 64:
            columns = [np.broadcast_to(w, len(masks)) for w in local.values()]
            exposure = np.array([noisy_or(model._cached_paths(target, vector))
                                 for vector in zip(*columns)])
        else:
            distances = np.empty((len(paths), len(masks)))
            for i, path in enumerate(paths):
                distances[i] = sum(local[e] for e in pairwise(path))
            k = min(model.config.k, len(paths))
            distances.partition(k - 1, axis=0)
            with np.errstate(divide="ignore"):
                exposure = -np.expm1(np.log1p(-np.exp(-distances[:k])).sum(axis=0))
        drops += model.criticality[target] * (model.initial.exposure[target] - exposure)
    return drops * (model.config.network_mix * model.phi)


def _host_choices(model, actions, items, cap):
    """For nonlinear rollup, condition host-local cost tables on network decisions."""
    graph = nx.Graph()
    graph.add_nodes_from(items)
    hosts = {}
    for i, a in enumerate(actions):
        hosts[1 << i] = {model.host_of[k] for k in a.instances}
        graph.add_edges_from((1 << i, h) for h in hosts[1 << i])
    blocks = [sum(b for b in block if isinstance(b, int)) for block in nx.connected_components(graph)]

    @lru_cache(4096)
    def table(block, required, forbidden):
        affected = {h for b in items if b & block for h in hosts[b]}
        options = [b for b in items if b & block and not b & (required | forbidden)]
        result = {}
        for size in range(len(options) + 1):
            for extra in combinations(options, size):
                mask = required | sum(extra)
                cost = sum(price for b, (price, _) in items.items() if mask & b)
                if cost <= cap:
                    patches = _patches(a for i, a in enumerate(actions) if mask & (1 << i))
                    gain = math.fsum(sum(model.initial.hosts[h]) - sum(model.host_risk(h, patches))
                                     for h in affected)
                    _offer(result, cost, (1 - model.config.network_mix) * gain, mask)
        return result

    def choices(required, forbidden):
        result = {0: (0., 0)}
        for block in blocks:
            result = _convolve(result, table(block, required & block, forbidden & block), cap)
        return result

    return choices


def _pod_inputs(model, targets, actions):
    mix = model.config.network_mix
    vulns = model.scenario.vulnerabilities
    items, owner = {}, {}
    for i, action in enumerate(actions):
        bit = 1 << i
        items[bit] = action.cost, (1 - mix) * math.fsum(
            model.criticality[vulns[v].asset] * (model.risks[v].direct + model.risks[v].indirect)
            for v in action.instances)
        for v in action.instances:
            owner[v] = bit

    edges = {e for t in targets for e in model.target_edges[t]
             if mix and (e[1] == t or e not in model.forwarding_weights)}
    alternatives, orders = {}, {}
    critical = 0
    for e in sorted(edges):
        choices = {}
        for v in model.edge_instances[e]:
            value = model.exploit_values[v]
            if value <= model.edge_floor(e):
                break
            bit = owner.get(v, 0)
            choices.setdefault(bit, value)
            if not bit:  # An unpatchable alternative sets a permanent floor.
                break
            critical |= bit
        order = tuple(b for b in choices if b)
        if order:
            orders[order] = None
            alternatives[e] = tuple(choices.items())

    return items, alternatives, tuple(orders), critical


def _pod_table(model, targets, actions, cap):
    items, alternatives, orders, critical = _pod_inputs(model, targets, actions)

    def add_item(table, bit):
        cost, gain = items[bit]
        updated = table.copy()
        for spent, (value, selected) in table.items():
            if spent + cost <= cap:
                _offer(updated, spent + cost, value + gain, selected | bit)
        return updated

    if model.config.local_aggregation == "noisy_or":
        choices = _host_choices(model, actions, items, cap)
        result = {}
        states = _threshold_states(tuple(orders), items, cap)
        while batch := list(islice(states, 16384)):
            masks = np.array([s[0] for s in batch], dtype=np.uint64 if len(items) <= 64 else object)
            drops = _network_drops(model, targets, alternatives, masks)
            for (required, forbidden, _, _), drop in zip(batch, drops, strict=True):
                for price, (value, mask) in choices(required, forbidden).items():
                    _offer(result, price, value + float(drop), mask)
        return result

    free = {0: (0., 0)}
    for bit in items:
        if not bit & critical:
            free = add_item(free, bit)
    if not critical:
        return free

    @lru_cache(maxsize=4096)
    def optional(mask):
        if not mask:
            return {0: (0., 0)}
        bit = mask & -mask
        return add_item(optional(mask ^ bit), bit)

    best = {}
    states = _threshold_states(tuple(orders), items, cap)
    while batch := list(islice(states, 16384)):
        masks = np.array([s[0] for s in batch], dtype=np.uint64 if len(items) <= 64 else object)
        drops = _network_drops(model, targets, alternatives, masks).tolist()
        for (required, forbidden, cost, gain), drop in zip(batch, drops, strict=True):
            for price, (value, extra) in optional(critical & ~(required | forbidden)).items():
                if cost + price <= cap:
                    _offer(best, cost + price, gain + drop + value, required | extra)
    optional.cache_clear()
    return _convolve(best, free, cap)


def _oracle_blocks(model, actions, cap):
    graph = model.network_graph.copy()
    graph.remove_node(EXT)
    if model.config.local_aggregation == "noisy_or":
        for assets in model.assets_by_host.values():
            graph.add_edges_from(pairwise(a.id for a in assets))
    owners, seen = {}, set()
    for action in actions:
        if type(action.cost) is not int or action.cost <= 0:
            raise ValueError("Expected positive integer costs")
        model.validate_patches(action.instances)
        if seen.intersection(action.instances) or action.id in owners:
            raise ValueError("Expected disjoint actions with unique IDs")
        seen.update(action.instances)
        assets = sorted({model.scenario.vulnerabilities[v].asset for v in action.instances})
        if assets:
            graph.add_edges_from(pairwise(assets))
        owners[action.id] = assets[0] if assets else next(iter(graph))
    for pod in nx.weakly_connected_components(graph):
        indices = [i for i, a in enumerate(actions) if owners[a.id] in pod and a.cost <= cap]
        if not indices:
            continue
        local = [actions[i] for i in indices]
        targets = tuple(t for t in model.targets if t in pod)
        yield indices, local, targets


def oracle_state_stats(model, actions, max_budget=None) -> dict:
    """Count emitted threshold leaves and populated block cost cells, including cost zero.

    A block with no active threshold uses one empty state. Cost reachability
    needs only a bitset, without scoring paths or constructing optima.
    """
    actions = tuple(sorted(actions, key=lambda a: a.id, reverse=True))
    cap = _cost(actions) if max_budget is None else min(max_budget, _cost(actions))
    if type(cap) is not int or cap < 0:
        raise ValueError("Expected a nonnegative integer budget")
    blocks = targets_max = actions_max = states = entries = 0
    for _, local, targets in _oracle_blocks(model, actions, cap):
        blocks += 1
        targets_max = max(targets_max, len(targets))
        actions_max = max(actions_max, len(local))
        items, _, orders, _ = _pod_inputs(model, targets, local)
        states += sum(1 for _ in _threshold_states(orders, items, cap))
        reachable = 1
        for a in local:
            reachable |= reachable << a.cost
        entries += (reachable & ((1 << (cap + 1)) - 1)).bit_count()
    return dict(num_blocks=blocks, max_block_targets=targets_max,
                max_block_actions=actions_max, enumerated_threshold_states=states,
                dp_table_entries=entries)


def exact_oracle_portfolios(model, actions, budgets):
    """Exact independent optima for disjoint positive-integer-cost actions.

    Removing EXT separates network terms. Cross-pod dependencies only affect
    frozen local coefficients. Merge pods linked by custom indivisible actions
    before convolving the attainable exact-cost tables.
    """
    ceilings = sorted(set(budgets))
    if any(b < 0 for b in ceilings):
        raise ValueError("Budgets must be nonnegative")
    if not ceilings:
        return {}
    actions = tuple(sorted(actions, key=lambda a: a.id, reverse=True))
    cap = min(ceilings[-1], _cost(actions))
    table = {0: (0., 0)}
    for indices, local, targets in _oracle_blocks(model, actions, cap):
        values = _pod_table(model, targets, local, cap)
        lifted = {c: (gain, sum(1 << i for j, i in enumerate(indices) if mask & (1 << j)))
                  for c, (gain, mask) in values.items()}
        table = _convolve(table, lifted, cap)
    result = {}
    for budget in ceilings:
        peak = max(gain for c, (gain, _) in table.items() if c <= budget)
        spent = min(c for c, (gain, _) in table.items() if c <= budget and gain >= peak - _TOL)
        mask = table[spent][1]
        result[budget] = tuple(a for i, a in reversed(list(enumerate(actions))) if mask & (1 << i))
    return result


def oracle_portfolios(model, actions, budgets, limit=16):
    """Exact system-index optimum on small inventories, independent at each budget."""
    if len(actions) > limit:
        raise ValueError(f"Exact enumeration limited to {limit} actions")
    ceilings = tuple(sorted(set(budgets)))
    if not ceilings:
        return {}
    actions = sorted(actions, key=lambda a: a.id)
    best = {budget: (0.0, 0, (), ()) for budget in ceilings}
    evaluator = IncrementalEvaluator(model)
    for length in range(1, len(actions) + 1):
        for subset in combinations(actions, length):
            cost = _cost(subset)
            if cost > ceilings[-1]:
                continue
            gain = evaluator.marginal(_patches(subset)).total
            ids = _ids(subset)
            for budget in ceilings:
                old, spent, keys, _ = best[budget]
                if cost <= budget and (gain > old + _TOL or
                        (abs(gain - old) <= _TOL and (cost, ids) < (spent, keys))):
                    best[budget] = gain, cost, ids, subset
    return {budget: record[3] for budget, record in best.items()}


def nested_oracle_portfolios(model, actions, budgets, limit=16):
    """Exact nested chain S_0 <= S_1 <= ... maximizing the summed reduction over the budgets.

    ``budgets`` is nonnegative and nondecreasing, and S_j costs at most budgets[j]. Subsets are
    bitmasks over ``actions``. For each budget, ``inside[subset]`` is the best chain ending
    anywhere within that subset, so the next budget extends it in one lookup. Equal sums
    resolve to the lower-cost, then numerically smaller, subset. Returns one tuple of actions
    per budget.
    """
    if len(actions) > limit:
        raise ValueError(f"Exact enumeration limited to {limit} actions")
    if list(budgets) != sorted(budgets) or any(budget < 0 for budget in budgets):
        raise ValueError("Budgets must be nonnegative and nondecreasing")
    evaluator = IncrementalEvaluator(model)
    subset_count = 1 << len(actions)
    costs = [0] * subset_count
    patch_sets = [frozenset()] * subset_count
    gains = [0.0] * subset_count
    for subset in range(1, subset_count):
        lowest = subset & -subset
        action = actions[lowest.bit_length() - 1]
        costs[subset] = costs[subset ^ lowest] + action.cost
        patch_sets[subset] = patch_sets[subset ^ lowest] | action.instances
        if budgets and costs[subset] <= budgets[-1]:
            gains[subset] = evaluator.marginal(patch_sets[subset]).total
    # Each entry is (negated summed reduction, cost, subset) of a chain's last subset.
    inside = [(0.0, 0, 0)] * subset_count
    inside_by_budget = []
    for budget in budgets:
        extended = [None] * subset_count
        for subset in range(subset_count):
            if costs[subset] <= budget:
                extended[subset] = (inside[subset][0] - gains[subset], costs[subset], subset)
        inside = extended
        for subset in range(1, subset_count):
            best = inside[subset]
            members = subset
            while members:
                lowest = members & -members
                smaller = inside[subset ^ lowest]
                if best is None or smaller < best:
                    best = smaller
                members ^= lowest
            inside[subset] = best
        inside_by_budget.append(inside)
    portfolios = []
    subset = subset_count - 1
    for inside in reversed(inside_by_budget):
        subset = inside[subset][2]
        portfolio = []
        for position, action in enumerate(actions):
            if subset >> position & 1:
                portfolio.append(action)
        portfolios.append(tuple(portfolio))
    portfolios.reverse()
    return portfolios


def largest_edge_synergy(model, actions):
    evaluator = IncrementalEvaluator(model)
    best = None
    for bundle in _edge_bundles(evaluator, actions):
        joint = evaluator.marginal(frozenset().union(*(a.instances for a in bundle)))
        singles = math.fsum(evaluator.marginal(a.instances).total for a in bundle)
        record = dict(actions=[a.id for a in bundle], joint=joint.total, sum_of_singles=singles,
                      excess=joint.total - singles)
        if best is None or record["excess"] > best["excess"]:
            best = record
    return best
