"""E8. Out-of-sample topology, outcome sensitivity and incomplete provider records."""
from dataclasses import replace

import numpy as np

from data.scenarios.synthetic_generator import generate
from experiments.architecture import (CALIBRATED, DEPTH_SETTINGS, DIRECT_1HOP, FULL, HOP1_CENT,
                                      HOP2_UNIF, MULTIHOP_UNIF, NO_DEP, ORACLE, SETTINGS, TOPOLOGY,
                                      _matched_scenario)
from experiments.evaluation import _curve, _portfolios, _scalar_rows, budgets_for, matched_model
from experiments.simulation import Simulator
from experiments.statistics import BOOTSTRAP_SEED, FRACTIONS, TrialBootstrap, paired_difference
from vulrg import Config, actions_for, exact_oracle_portfolios, horizon_decomposition, load_named_scenario
from vulrg.optimizer import IncrementalEvaluator, sequential_extend
from vulrg.scenario import scenario_from_dict

PRIORS = ("Pure-EPSS", "VulRG-EL")
BOUTIQUE_SEED = 202608
DESIGNS = {
    "shared_spof": "linear_epss_slow_decay",
    "shared_transitive": "linear_epss_slow_decay",
    "shared_two_brokers": "kev_heavy_fast_decay",
    "shared_redundant": "imperfect_failover_ccf",
}
REGIMES = {
    "baseline": {},
    "linear_epss_slow_decay": dict(susceptibility_mode="linear_epss", hop_decay=.92),
    "kev_heavy_fast_decay": dict(susceptibility_mode="kev_heavy", hop_decay=.80),
    "imperfect_failover_ccf": dict(failover_failure_prob=.15, common_cause_prob=.10),
}
PAIRS = {(FULL, NO_DEP): "full_minus_no_dep", (FULL, DIRECT_1HOP): "full_minus_direct_1hop"}
CORRELATED = "Full-VulRG (provider omitted)"
RANDOM = "Full-VulRG (random omission)"


def _plan(scenario, prior, policy, actions, budgets):
    setting = DEPTH_SETTINGS[policy] if policy == HOP2_UNIF else SETTINGS[policy]
    model = matched_model(scenario, prior, setting)
    if policy == ORACLE:
        by_budget = exact_oracle_portfolios(model, actions, budgets)
        return [by_budget[b] for b in budgets]
    return _portfolios(TOPOLOGY if policy == TOPOLOGY else "VulRG-Seq", model, actions, budgets)


def _boutique(trials, draws):
    scenario = load_named_scenario("Boutique")
    simulator = Simulator(scenario, BOUTIQUE_SEED, trials)
    bootstrap = TrialBootstrap(trials, draws, BOOTSTRAP_SEED + BOUTIQUE_SEED)
    pairs = PAIRS | {(HOP2_UNIF, DIRECT_1HOP): "h2_minus_h1",
                     (MULTIHOP_UNIF, HOP2_UNIF): "h3_minus_h2",
                     (FULL, ORACLE): "full_minus_oracle"}
    for prior in PRIORS:
        config = Config(prior=prior, uniform_centrality=True)
        h1, h2 = (horizon_decomposition(scenario, short_hops=h, config=config) for h in (1, 2))
        policies = [NO_DEP, DIRECT_1HOP, HOP2_UNIF, MULTIHOP_UNIF, HOP1_CENT, FULL, ORACLE]
        if prior == "Pure-EPSS":
            policies.append(TOPOLOGY)
        for mode in ("instance", "bundle"):
            actions = actions_for(scenario, mode)
            budgets = budgets_for(actions)
            info = dict(experiment="cloud_boutique", scenario="Boutique", mode=mode, prior=prior,
                        systems=1, trial_seed=BOUTIQUE_SEED, delta_total_1_to_3=h1["delta_total"],
                        delta_total_2_to_3=h2["delta_total"], max_downstream_hops=h1["max_downstream_hops"])
            curves = {}
            for policy in policies:
                plan = _plan(scenario, prior, policy, actions, budgets)
                curve = curves[policy] = _curve(simulator, plan, bootstrap)
                for i, row in enumerate(_scalar_rows([curve], draws, "aurc", info)):
                    residuals = {f"res{pct}": float(curve["normalized"][j, i])
                                 for j, pct in enumerate((10, 20, 40), 1)}
                    yield dict(row, policy=policy, statistic="aurc", aurc=row["mean"], **residuals)
            for (left, right), name in pairs.items():
                diff = paired_difference(curves[left], curves[right], "aurc")
                labels = dict(info, policy=left, comparator=right, statistic=name)
                yield from _scalar_rows([diff], draws, "aurc", labels)


def _checkpoint_rows(scenario, simulator, bootstrap, draws, prior, mode):
    actions = actions_for(scenario, mode)
    total = sum(a.cost for a in actions)
    f7 = np.asarray(FRACTIONS, dtype=float)
    f11 = np.linspace(0., 1., 11)
    fall = np.arange(total + 1, dtype=float) / total
    b7, b11 = budgets_for(actions, f7), budgets_for(actions, f11)
    ball = tuple(range(total + 1))
    idx7 = (0, 1, 2, 4, 6, 8, 10)

    def curves(policy):
        p7 = _plan(scenario, prior, policy, actions, b7)
        p11 = _plan(scenario, prior, policy, actions, b11)
        rolling = _plan(scenario, prior, policy, actions, ball)
        independent = [
            sequential_extend(IncrementalEvaluator(matched_model(scenario, prior, SETTINGS[policy])), actions, b)
            for b in ball]
        return {
            "nested_7_quad_7": _curve(simulator, p7, bootstrap, f7),
            # Subsample the same schedule to change only the integration grid.
            "nested_11_quad_7": _curve(simulator, [p11[i] for i in idx7], bootstrap, f7),
            "nested_11_quad_11": _curve(simulator, p11, bootstrap, f11),
            "nested_all_quad_all": _curve(simulator, rolling, bootstrap, fall),
            "independent_all_quad_all": _curve(simulator, independent, bootstrap, fall),
        }

    full, nodep = curves(FULL), curves(NO_DEP)
    for protocol, left in full.items():
        right = nodep[protocol]
        info = dict(experiment="boutique_checkpoint_sensitivity", scenario="Boutique", prior=prior,
                    mode=mode, protocol=protocol, policy=FULL, comparator=NO_DEP, statistic="full_minus_no_dep",
                    systems=1, trial_seed=BOUTIQUE_SEED, total_cost=total, checkpoints=len(left["normalized"]))
        diff = paired_difference(left, right, "aurc")
        for i, row in enumerate(_scalar_rows([diff], draws, "aurc", info)):
            if protocol == "nested_11_quad_11":
                row.update(full_res30=float(left["normalized"][3, i]), nodep_res30=float(right["normalized"][3, i]))
            elif protocol == "nested_all_quad_all":
                gaps = np.abs(left["normalized"][:, i] - right["normalized"][:, i])
                changed = np.flatnonzero(gaps > 1e-12)
                row.update(differing_budgets=len(changed), first_diff_budget=int(changed[0]) if len(changed) else None)
            yield row
        if protocol == "independent_all_quad_all":
            oracle = _curve(simulator, _plan(scenario, prior, ORACLE, actions, ball), bootstrap, fall)
            labels = dict(info, comparator=ORACLE, statistic="ind_minus_oracle")
            yield from _scalar_rows([paired_difference(left, oracle, "aurc")], draws, "aurc", labels)


def evaluate_checkpoint_sensitivity(trials=5000, draws=1000, *, quick=False):
    """Separate planning checkpoints, integration density and commitment on Boutique."""
    if quick:
        trials, draws = 512, 200
    scenario = load_named_scenario("Boutique")
    simulator = Simulator(scenario, BOUTIQUE_SEED, trials)
    bootstrap = TrialBootstrap(trials, draws, BOOTSTRAP_SEED + BOUTIQUE_SEED)
    return [row for prior in PRIORS for mode in ("instance", "bundle")
            for row in _checkpoint_rows(scenario, simulator, bootstrap, draws, prior, mode)]


def _omissions(scenario, base, seed):
    """Only the added edges cross pods. Sample the control from all records without replacement."""
    local = set(base.dependencies)
    edges = scenario.dependencies
    blind = {i for i, dep in enumerate(edges)
             if dep not in local and dep.prerequisite == "a0006.service"}
    if not blind:
        raise ValueError("Shared provider has no cross-pod consumers")
    random = set(np.random.default_rng(seed + 773).choice(len(edges), len(blind), replace=False))
    for policy, removed in ((CORRELATED, blind), (RANDOM, random)):
        yield policy, replace(scenario, dependencies=tuple(e for i, e in enumerate(edges) if i not in removed))


def _synthetic(seed, trials, draws):
    base = scenario_from_dict(generate(120, seed))
    actions = actions_for(base, "instance")
    budgets = budgets_for(actions)
    trial_seed = 50231 + seed
    bootstrap = TrialBootstrap(trials, draws, BOOTSTRAP_SEED + trial_seed)
    independent = {p: _plan(base, p, NO_DEP, actions, budgets) for p in PRIORS}
    for design, alternative in DESIGNS.items():
        truth = _matched_scenario(base, seed, design, 8)
        regimes = ["baseline", alternative]
        if design == "shared_transitive":
            regimes.append("kev_heavy_fast_decay")
        simulators = {r: Simulator(truth, trial_seed, trials, **REGIMES[r]) for r in regimes}
        for prior in PRIORS:
            # One set of schedules across all outcome regimes, paired within each seed.
            plans = {NO_DEP: independent[prior]}
            pairs = PAIRS.copy()
            if design == "shared_redundant":
                pairs[CALIBRATED, NO_DEP] = "calibrated_minus_no_dep"
            for policy in (FULL, DIRECT_1HOP, CALIBRATED):
                if policy != CALIBRATED or design == "shared_redundant":
                    plans[policy] = _plan(truth, prior, policy, actions, budgets)
            for regime, simulator in simulators.items():
                curves = {p: _curve(simulator, plan, bootstrap) for p, plan in plans.items()}
                for (left, right), name in pairs.items():
                    key = ("outcome_misspecification", design, prior, regime, left, right, name, 0)
                    yield key, paired_difference(curves[left], curves[right], "aurc")
                if regime != "baseline" or design not in (
                        "shared_spof", "shared_transitive"):
                    continue
                for policy, observed in _omissions(truth, base, seed):
                    removed = len(truth.dependencies) - len(observed.dependencies)
                    plan = _plan(observed, prior, FULL, actions, budgets)
                    curves[policy] = _curve(simulator, plan, bootstrap)
                for left, right, name in ((CORRELATED, FULL, "correlated_minus_full"),
                                          (RANDOM, FULL, "random_minus_full"),
                                          (CORRELATED, RANDOM, "correlated_minus_random")):
                    key = ("correlated_provider_omission", design, prior, regime, left, right, name, removed)
                    yield key, paired_difference(curves[left], curves[right], "aurc")


def evaluate(trials=5000, seeds=20, draws=1000, *, quick=False):
    """Return paired AURC estimates and percentile intervals for both endpoints."""
    if quick:
        trials, seeds, draws = 512, 2, 200
    rows = list(_boutique(trials, draws))
    grouped = {}
    for seed in range(13100, 13100 + seeds):
        for key, record in _synthetic(seed, trials, draws):
            grouped.setdefault(key, []).append(record)
    for (block, design, prior, regime, left, right, name, removed), records in grouped.items():
        info = dict(experiment=block, architecture=design, shared_fanout=8, mode="instance",
                    prior=prior, regime=regime, policy=left, comparator=right, statistic=name,
                    systems=len(records), removed_arcs=removed)
        rows.extend(_scalar_rows(records, draws, "aurc", info))
    return rows
