"""E7. Matched planners on segmented networks with varying service dependencies."""
from dataclasses import replace

from data.scenarios.synthetic_generator import generate
from experiments.evaluation import (_curve, _portfolios, _scalar_rows, budgets_for, matched_model)
from experiments.simulation import Simulator
from experiments.statistics import BOOTSTRAP_SEED, TrialBootstrap, paired_difference
from vulrg import Config, actions_for
from vulrg.scenario import scenario_from_dict

FANOUTS = (0, 1, 2, 4, 8, 11)
FULL = "Full-VulRG"
NO_DEP = "Network+BizCrit (No-DepGraph)"
ATTACK = "Attack-Only (lambda=1, No-DepGraph)"
ILLATION = "EPSS-ILLATION"
CALIBRATED = "Full-VulRG (r_D=0.25)"
SWEEP = (FULL, NO_DEP, ATTACK, ILLATION)
BASE = Config(no_dependency=True, cascade_mode="none", uniform_centrality=True)
SETTINGS = {
    "Prior-Only": None,
    "BizCrit-Only": replace(BASE, network_mix=0.),
    "Network-Only": replace(BASE, network_mix=1., uniform_business=True),
    NO_DEP: BASE,
    ATTACK: replace(BASE, network_mix=1.),
    "Network+BizCrit+DepCentrality": replace(BASE, uniform_centrality=False),
    FULL: Config(),
    ILLATION: Config(prior="Pure-EPSS"),
    CALIBRATED: Config(redundancy_factor=.25),
}


def evaluate(seed, mode, prior, trials, draws):
    """Reuse dependency-independent schedules, with common trials across architectures."""
    trial_seed = 50231 + seed
    bootstrap = TrialBootstrap(trials, draws, BOOTSTRAP_SEED + trial_seed)
    plans, curves = {}, {}
    base = scenario_from_dict(generate(120, seed))
    actions = actions_for(base, mode)
    budgets = budgets_for(actions)
    common = set(base.dependencies)
    cases = [("isolated", 0), ("shared_redundant", 8)]
    cases.extend(("shared_spof", f) for f in FANOUTS if f)
    for architecture, fanout in cases:
        scenario = base
        if fanout:
            scenario = scenario_from_dict(generate(120, seed, architecture=architecture,
                                                   shared_fanout=fanout))
            if replace(scenario, dependencies=base.dependencies) != base:
                raise ValueError(f"Inventory or links changed for {architecture}, fan-out {fanout}")
            # Draw the unchanged edges first. Appended dependencies must not
            # shift random trials for the original intra-pod service edges.
            scenario = replace(scenario, dependencies=base.dependencies + tuple(
                dep for dep in scenario.dependencies if dep not in common))
        simulator = Simulator(scenario, trial_seed, trials)
        policies = SETTINGS if fanout in (0, 8) else SWEEP
        for policy in policies:
            if policy == CALIBRATED and architecture != "shared_redundant":
                continue
            setting = SETTINGS[policy]
            independent = setting is None or (setting.no_dependency and setting.uniform_centrality)
            if policy not in plans:
                fitted = matched_model(scenario, "Pure-EPSS" if policy == ILLATION else prior, setting)
                planner = ILLATION if policy == ILLATION else "VulRG-Seq"
                portfolios = _portfolios(planner, fitted, actions, budgets)
                if independent:
                    plans[policy] = portfolios
            else:
                portfolios = plans[policy]
            curve = _curve(simulator, portfolios, bootstrap)
            curves[architecture, fanout, policy] = {k: curve[k] for k in ("aurc", "aurc_draws")}
    return mode, prior, curves


def aggregate(records, draws):
    """Pair within seed before the shared trial and seed cluster bootstrap."""
    groups = {}
    for mode, prior, curves in records:
        groups.setdefault((mode, prior), []).append(curves)
    architectures, sweep = [], []
    for (mode, prior), systems in groups.items():
        for (architecture, fanout, policy) in systems[0]:
            data = [system[architecture, fanout, policy] for system in systems]
            info = dict(mode=mode, prior=prior, architecture=architecture, shared_fanout=fanout,
                        policy=policy, systems=len(systems), statistic="aurc")
            if fanout in (0, 8):
                architectures.extend(_scalar_rows(data, draws, "aurc", info))
            if architecture == "shared_redundant" or policy not in SWEEP:
                continue
            info["architecture"] = "shared_spof"
            sweep.extend(_scalar_rows(data, draws, "aurc", info))
            if policy == FULL:
                contrasts = [paired_difference(system[architecture, fanout, FULL],
                                               system[architecture, fanout, NO_DEP], "aurc")
                             for system in systems]
                info.update(statistic="full_minus_no_dep", comparator=NO_DEP)
                sweep.extend(_scalar_rows(contrasts, draws, "aurc", info))
    return {"e7_architecture": architectures, "e7_fanout": sweep}
