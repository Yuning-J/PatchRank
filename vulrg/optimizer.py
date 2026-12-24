"""Budgeted patch actions and exact local counterfactual evaluation."""
from dataclasses import dataclass
import heapq
from itertools import combinations, pairwise
import math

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
        self._refresh_active_exploit_assets()

    def _refresh_active_exploit_assets(self):
        if self.use_certificate:
            self.active_exploit_assets = {
                edge[1] for edge in self.terminal_edge_targets
            } | {
                edge[1] for edge in self.transit_edge_targets
                if edge not in self.model.forwarding_weights
            }
        else:
            self.active_exploit_assets = set(self.model.scenario.assets)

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
        self._refresh_active_exploit_assets()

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
        affected_assets = {model.scenario.vulnerabilities[v].asset for v in new if v in model.exploit_values}
        exploits, weights, transit_weights, paths, exposure = {}, {}, {}, {}, {}
        patched = state.patched | new
        for asset in sorted(affected_assets):
            available = model.asset_exploit(asset, patched)
            for pair in model.incoming.get(asset, ()):
                link = model.links[pair]
                updated = model.edge_strength(link, available)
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
        if self.use_certificate:
            new = [key for key in patches if key not in state.patched]
            for key in new:
                if key not in vulns:
                    model.validate_patches(frozenset(patches))
            if not any(key in model.exploit_values and vulns[key].asset in self.active_exploit_assets
                       for key in new):
                keys = sorted(set(new))
                crit = model.criticality
                mix = model.config.network_mix
                direct = math.fsum(crit[vulns[key].asset] * model.risks[key].direct for key in keys)
                indirect = math.fsum(crit[vulns[key].asset] * model.risks[key].indirect for key in keys)
                return Reduction((1 - mix) * direct, (1 - mix) * indirect, 0.0)
        effect = self._changes(patches)
        keys = sorted(effect.new)
        crit = model.criticality
        mix = model.config.network_mix
        direct = math.fsum(crit[vulns[key].asset] * model.risks[key].direct for key in keys)
        indirect = math.fsum(crit[vulns[key].asset] * model.risks[key].indirect for key in keys)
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


def _bundle_for_asset(evaluator, asset, by_instance):
    """Return the joint action tuple clearing the top exploit tie/pair on asset, if any."""
    model = evaluator.model
    keys = model.network_instances.get(asset, ())
    if len(keys) < 2:
        return None
    relevant = [edge for edge in model.incoming.get(asset, ()) if evaluator.carries_exploit(edge)]
    if not relevant:
        return None
    active = sorted((key for key in keys if key not in evaluator.state.patched),
                    key=lambda key: (-model.exploit_values[key], key))
    if len(active) < 2 or model.exploit_values[active[1]] <= min(
            model.links[edge].baseline for edge in relevant):
        return None
    second_value = model.exploit_values[active[1]]
    portfolio = [key for key in active if model.exploit_values[key] >= second_value]
    if any(key not in by_instance for key in portfolio):
        return None
    pair = tuple(sorted({by_instance[key] for key in portfolio}, key=lambda action: action.id))
    return pair if len(pair) >= 2 else None


def _edge_bundles(evaluator, actions):
    """Group actions clearing the two largest eligible target exploit alternatives."""
    by_instance = {key: action for action in actions for key in action.instances}
    seen = set()
    for asset in evaluator.model.network_instances:
        pair = _bundle_for_asset(evaluator, asset, by_instance)
        if pair is not None and pair not in seen:
            seen.add(pair)
            yield pair


def _step_candidates(evaluator, actions, room, synergy):
    """Single actions, and synergy bundles when enabled, that fit in the remaining budget."""
    feasible = [action for action in actions if action.cost <= room]
    candidates = []
    for action in feasible:
        candidates.append((action,))
    if synergy:
        for bundle in _edge_bundles(evaluator, feasible):
            if _cost(bundle) <= room:
                candidates.append(bundle)
    return candidates


def _target_exploit_assets(model, paths_for_target, target):
    assets = set()
    for path, _ in paths_for_target:
        for edge in pairwise(path):
            if edge[1] == target or edge not in model.forwarding_weights:
                assets.add(edge[1])
    return assets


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
    if not evaluator.use_certificate or len(by_instance) != total_instances:
        return _naive_ratio_extend(evaluator, remaining, available_budget, synergy)

    model = evaluator.model
    vulns = model.scenario.vulnerabilities
    open_actions = {action.id: action for action in remaining}
    actions_on_asset = {}
    for action in remaining:
        for key in action.instances:
            if key in model.exploit_values:
                actions_on_asset.setdefault(vulns[key].asset, set()).add(action)
    target_route_assets = {
        target: _target_exploit_assets(model, evaluator.state.paths[target], target)
        for target in model.targets
    }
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

    def refresh_bundle(asset):
        previous = active_bundles.pop(asset, None)
        if previous is not None:
            old_ids = _ids(previous)
            version[old_ids] = version.get(old_ids, 0) + 1
        pair = _bundle_for_asset(evaluator, asset, by_instance)
        if pair is not None and all(a.id in open_actions and a.cost <= available_budget for a in pair):
            if _cost(pair) <= available_budget:
                active_bundles[asset] = pair
                push(pair)

    for action in remaining:
        push((action,))
    if synergy:
        for asset in sorted(evaluator.active_exploit_assets):
            if asset in model.network_instances:
                refresh_bundle(asset)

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

        dirty_assets = {vulns[v].asset for v in effect.new}
        changed_edges = set(effect.weights) | set(effect.transit_weights)
        dirty_targets = set()
        for edge in changed_edges:
            dirty_targets.update(model.ancestral_targets.get(edge, ()))
        for target in dirty_targets:
            old_assets = target_route_assets[target]
            if target in effect.paths:
                new_assets = _target_exploit_assets(model, effect.paths[target], target)
                target_route_assets[target] = new_assets
            else:
                new_assets = old_assets
            dirty_assets.update(old_assets)
            dirty_assets.update(new_assets)

        dirty_singles = set()
        for asset in dirty_assets:
            for action in actions_on_asset.get(asset, ()):
                if action.id in open_actions:
                    dirty_singles.add(action)
        for action in sorted(dirty_singles, key=lambda a: a.id):
            push((action,))
        if synergy:
            for asset in sorted(dirty_assets):
                if asset in model.network_instances:
                    refresh_bundle(asset)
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
        ranked.append((-beam_state.gain, _cost(beam_state.actions),
                       tuple(sorted(_ids(beam_state.actions))), position))
    strongest = []
    for _, _, _, position in sorted(ranked)[:width]:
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


def sequential_extend(evaluator, actions, budget, used=(), synergy=True, guard=True):
    """Extend a portfolio within a cumulative integer budget; advances evaluator.

    The ratio-greedy extension strands budget whenever a cheap action blocks a costlier,
    more valuable one. With ``guard`` it competes against a cost-bucketed beam search and the
    best single step, and the extension with the largest reduction wins (then lower cost,
    then action IDs). Unit-cost inventories without synergy bundles have no such trap and
    keep the ratio-greedy extension.
    """
    selected = tuple(used)
    available_budget = budget - _cost(selected)
    remaining = [action for action in actions if not action.instances <= evaluator.state.patched]
    if available_budget <= 0 or not remaining:
        return selected
    extensions = [_ratio_extend(evaluator.fork(evaluator.state), remaining, available_budget, synergy)]
    has_non_unit_cost = any(action.cost != 1 for action in remaining)
    if guard and (synergy or has_non_unit_cost):
        extensions.append(_best_step(evaluator, remaining, available_budget, synergy))
        if len(remaining) <= EXHAUSTIVE_INVENTORY or available_budget <= TAIL_BEAM_BUDGET:
            extensions.append(_bucketed_beam_extend(evaluator, remaining, available_budget, synergy=synergy))
        else:
            prefix_fork = evaluator.fork(evaluator.state)
            prefix = _ratio_extend(prefix_fork, remaining, available_budget - TAIL_BEAM_BUDGET, synergy)
            chosen = set(_ids(prefix))
            tail_open = [action for action in remaining if action.id not in chosen]
            tail_room = available_budget - _cost(prefix)
            if tail_room > 0 and tail_open:
                if len(tail_open) > EXHAUSTIVE_INVENTORY:
                    pool_singles = _shortlist(prefix_fork, [(a,) for a in tail_open if a.cost <= tail_room], 36)
                    pool_ids = {a.id for step in pool_singles for a in step}
                    for bundle in _edge_bundles(prefix_fork, tail_open):
                        if _cost(bundle) <= tail_room:
                            pool_ids.update(a.id for a in bundle)
                    tail_open = [a for a in tail_open if a.id in pool_ids]
                if tail_open:
                    tail = _bucketed_beam_extend(prefix_fork, tail_open, tail_room, synergy=synergy)
                    extensions.append(prefix + tail)
    ranked = []
    for extension in extensions:
        ranked.append((-evaluator.marginal(_patches(extension)).total, _cost(extension),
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


def oracle_portfolios(model, actions, budgets, limit=16):
    """Exact system-index optimum on small inventories, independent at each budget."""
    if len(actions) > limit:
        raise ValueError(f"Exact enumeration limited to {limit} actions")
    ceilings = tuple(sorted(set(budgets)))
    best = {budget: (0.0, (), ()) for budget in ceilings}
    evaluator = IncrementalEvaluator(model)
    for length in range(1, len(actions) + 1):
        for subset in combinations(actions, length):
            cost = sum(action.cost for action in subset)
            if cost > ceilings[-1]:
                continue
            keys = frozenset().union(*(action.instances for action in subset))
            record = (-evaluator.marginal(keys).total, tuple(a.id for a in subset), subset)
            for budget in ceilings:
                if cost <= budget and record[:2] < best[budget][:2]:
                    best[budget] = record
    return {budget: record[2] for budget, record in best.items()}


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
