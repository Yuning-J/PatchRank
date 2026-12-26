"""E7. Matched planners on segmented networks with varying service dependencies."""
from dataclasses import replace

from data.scenarios.synthetic_generator import generate
from experiments.evaluation import (_curve, _portfolios, _scalar_rows, budgets_for, matched_model)
from experiments.simulation import Simulator
from experiments.statistics import BOOTSTRAP_SEED, TrialBootstrap, paired_difference
from vulrg import Config, actions_for, exact_oracle_portfolios
from vulrg.scenario import scenario_from_dict

FANOUTS = (0, 1, 2, 4, 8, 11)
FULL = "Full-VulRG"
NO_DEP = "Network+BizCrit (No-DepGraph)"
ATTACK = "Attack-Only (lambda=1, No-DepGraph)"
ILLATION = "EPSS-ILLATION"
CALIBRATED = "Full-VulRG (r_D=0.25)"
DIRECT_1HOP = "Direct-Consumer (1-Hop)"
HOP1_CENT = "One-Hop+DepCentrality"
MULTIHOP_UNIF = "Multi-Hop (Uniform-Cent)"
ORACLE = "Oracle-Index"
SWEEP = (FULL, DIRECT_1HOP, NO_DEP, ATTACK, ILLATION)
CONTRASTS = {
    (FULL, NO_DEP): "full_minus_no_dep",
    (FULL, DIRECT_1HOP): "full_minus_direct_1hop",
    (FULL, ORACLE): "full_minus_oracle",
    (FULL, HOP1_CENT): "full_minus_hop1_cent",
    (MULTIHOP_UNIF, DIRECT_1HOP): "multihop_unif_minus_direct_1hop",
    (FULL, MULTIHOP_UNIF): "full_minus_multihop_unif",
}
BASE = Config(no_dependency=True, cascade_mode="none", uniform_centrality=True)
SETTINGS = {
    "Prior-Only": None,
    "BizCrit-Only": replace(BASE, network_mix=0.),
    "Network-Only": replace(BASE, network_mix=1., uniform_business=True),
    NO_DEP: BASE,
    ATTACK: replace(BASE, network_mix=1.),
    "Network+BizCrit+DepCentrality": replace(BASE, uniform_centrality=False),
    DIRECT_1HOP: replace(BASE, no_dependency=False, cascade_mode="cross_host",
                         max_cascade_hops=1, uniform_centrality=True),
    HOP1_CENT: Config(max_cascade_hops=1, uniform_centrality=False),
    MULTIHOP_UNIF: Config(max_cascade_hops=3, uniform_centrality=True),
    FULL: Config(),
    ORACLE: Config(),
    ILLATION: Config(prior="Pure-EPSS"),
    CALIBRATED: Config(redundancy_factor=.25),
}


def _dos_inventory(base):
    """Construct the only inventory permitted for the availability-only control."""
    findings = base.vulnerabilities.copy()
    for component in ("a0006.service", "a0016.service", "a0026.service", "a0036.service"):
        original = findings.pop(f"{component}:SYN-provider-RCE", None)
        new_id = f"{component}:SYN-provider-DoS-C"
        if (original is None or original.component != component or original.cve != "SYN-provider-RCE"
                or new_id in findings):
            raise ValueError(f"Unexpected provider inventory on {component}")
        findings[new_id] = replace(original, id=new_id, cve="SYN-provider-DoS-C", foothold=False,
                                   cvss=7.5, impact=3.6,
                                   cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
    return replace(base, vulnerabilities=findings)


def _validate_inventory(base, scenario, architecture, fanout):
    expected = _dos_inventory(base) if architecture == "shared_spof_dos" else base
    if replace(scenario, dependencies=base.dependencies) != expected:
        raise ValueError(f"Inventory or links changed for {architecture}, fan-out {fanout}")


def evaluate(seed, mode, prior, trials, draws):
    """Reuse dependency-independent schedules, with common trials across architectures."""
    trial_seed = 50231 + seed
    bootstrap = TrialBootstrap(trials, draws, BOOTSTRAP_SEED + trial_seed)
    plans, curves = {}, {}
    base = scenario_from_dict(generate(120, seed))
    common = set(base.dependencies)
    cases = [("isolated", 0), ("shared_transitive", 8), ("shared_redundant", 8),
             ("shared_spof_dos", 8)]
    cases.extend(("shared_spof", f) for f in FANOUTS if f)
    for architecture, fanout in cases:
        dos_only = architecture == "shared_spof_dos"
        scenario = base
        if fanout:
            scenario = scenario_from_dict(generate(120, seed, architecture=architecture,
                                                   shared_fanout=fanout))
            _validate_inventory(base, scenario, architecture, fanout)
            # Draw the unchanged edges first. Appended dependencies must not
            # shift random trials for the original intra-pod service edges.
            scenario = replace(scenario, dependencies=base.dependencies + tuple(
                dep for dep in scenario.dependencies if dep not in common))
        actions = actions_for(scenario, mode)
        budgets = budgets_for(actions)
        simulator = Simulator(scenario, trial_seed, trials)
        models = {}
        policies = SETTINGS if fanout in (0, 8) else SWEEP
        for policy in policies:
            if policy == CALIBRATED and architecture != "shared_redundant":
                continue
            setting = SETTINGS[policy]
            independent = setting is None or (setting.no_dependency and setting.uniform_centrality)
            if independent and not dos_only and policy in plans:
                portfolios = plans[policy]
            else:
                model_prior = "Pure-EPSS" if policy == ILLATION else prior
                key = (model_prior, setting)
                if key not in models:
                    models[key] = matched_model(scenario, model_prior, setting)
                fitted = models[key]
                if policy == ORACLE:
                    by_budget = exact_oracle_portfolios(fitted, actions, budgets)
                    portfolios = [by_budget[b] for b in budgets]
                else:
                    planner = ILLATION if policy == ILLATION else "VulRG-Seq"
                    portfolios = _portfolios(planner, fitted, actions, budgets)
                if independent and not dos_only:
                    plans[policy] = portfolios
            curve = _curve(simulator, portfolios, bootstrap)
            curves[architecture, fanout, policy] = {k: curve[k] for k in ("aurc", "aurc_draws")}
    return mode, prior, curves


def aggregate(records, draws):
    """Pair within seed before the shared trial and seed cluster bootstrap."""
    groups = {}
    for mode, prior, curves in records:
        groups.setdefault((mode, prior), []).append(curves)
    architectures, sweep, contrasts = [], [], []
    for (mode, prior), systems in groups.items():
        for (architecture, fanout, policy) in systems[0]:
            data = [system[architecture, fanout, policy] for system in systems]
            info = dict(mode=mode, prior=prior, architecture=architecture, shared_fanout=fanout,
                        policy=policy, systems=len(systems), statistic="aurc")
            main = fanout in (0, 8)
            in_sweep = architecture in ("isolated", "shared_spof") and policy in SWEEP
            values = _scalar_rows(data, draws, "aurc", info)
            if main:
                architectures.extend(values)
            if in_sweep:
                sweep.extend(row | {"architecture": "shared_spof"} for row in values)
            for (left, comparator), statistic in CONTRASTS.items():
                if policy != left or (not main and comparator != NO_DEP):
                    continue
                paired = [paired_difference(s[architecture, fanout, left],
                                            s[architecture, fanout, comparator], "aurc") for s in systems]
                labels = info | dict(statistic=statistic, comparator=comparator)
                differences = _scalar_rows(paired, draws, "aurc", labels)
                if main:
                    contrasts.extend(differences)
                if in_sweep and comparator == NO_DEP:
                    sweep.extend(row | {"architecture": "shared_spof"} for row in differences)
    return {"e7_architecture": architectures, "e7_fanout": sweep, "e7_contrasts": contrasts}
