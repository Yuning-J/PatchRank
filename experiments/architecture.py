"""E7. Matched planners on segmented networks with varying service dependencies."""
from dataclasses import replace

import numpy as np

from data.scenarios.synthetic_generator import generate
from experiments.evaluation import (_curve, _portfolios, _scalar_rows, budgets_for, matched_model)
from experiments.simulation import Simulator
from experiments.statistics import (BOOTSTRAP_SEED, FRACTIONS, METRICS, TrialBootstrap,
                                    cluster_draws, cluster_mean, interval, paired_difference)
from vulrg import Config, actions_for, exact_oracle_portfolios
from vulrg.scenario import scenario_from_dict

FANOUTS = (0, 1, 2, 4, 8, 11)
FULL = "Full-VulRG"
NO_DEP = "Network+BizCrit (No-DepGraph)"
ATTACK = "Attack-Only (lambda=1, No-DepGraph)"
TOPOLOGY = "EPSS-Topology"
CALIBRATED = "Full-VulRG (r_D=0.25)"
DIRECT_1HOP = "Direct-Consumer (1-Hop)"
HOP1_CENT = "One-Hop+DepCentrality"
HOP2_UNIF = "Two-Hop (Uniform-Cent)"
MULTIHOP_UNIF = "Multi-Hop (Uniform-Cent)"
ORACLE = "Oracle-Index"
SWEEP = (FULL, DIRECT_1HOP, NO_DEP, ATTACK, TOPOLOGY)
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
    TOPOLOGY: Config(prior="Pure-EPSS"),
    CALIBRATED: Config(redundancy_factor=.25),
}

DEPTH_DESIGNS = ("shared_transitive", "shared_two_brokers")
DEPTH_SETTINGS = {
    DIRECT_1HOP: SETTINGS[DIRECT_1HOP],
    HOP2_UNIF: Config(max_cascade_hops=2, uniform_centrality=True),
    MULTIHOP_UNIF: SETTINGS[MULTIHOP_UNIF],
    FULL: SETTINGS[FULL],
    NO_DEP: BASE,
}
DEPTH_PAIRS = {
    (HOP2_UNIF, DIRECT_1HOP): "h2_minus_h1",
    (MULTIHOP_UNIF, HOP2_UNIF): "h3_minus_h2",
    (MULTIHOP_UNIF, DIRECT_1HOP): "h3_minus_h1",
    (FULL, DIRECT_1HOP): "full_minus_direct_1hop",
    (FULL, NO_DEP): "full_minus_no_dep",
}
BUDGET_PAIRS = {
    HOP2_UNIF: "budget_diff_h2_minus_1hop",
    MULTIHOP_UNIF: "budget_diff_h3_minus_1hop",
    FULL: "budget_diff_full_minus_1hop",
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
        consistent = original.cvss_vector == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
        findings[new_id] = replace(
            original,
            id=new_id,
            cve="SYN-provider-DoS-C",
            foothold=False,
            cvss=5.9 if consistent else 7.5,
            impact=3.6,
            cvss_vector=("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H" if consistent
                         else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
        )
    return replace(base, vulnerabilities=findings)


def _leaf_inventory(base):
    """Construct the only inventory permitted for non-transit leaf-provider controls."""
    providers = {"a0006", "a0016", "a0026", "a0036"}
    links = {}
    for edge in base.links:
        if edge.source in providers:
            if edge.target.endswith("3"):
                continue
            if edge.target.endswith("7"):
                edge = replace(edge, source=edge.source[:-1] + "5")
        links[edge.source, edge.target] = edge
    return replace(base, links=tuple(links[key] for key in sorted(links)))


def _validate_inventory(base, scenario, architecture, fanout):
    expected = (_dos_inventory(base) if architecture.endswith("_dos")
                else _leaf_inventory(base) if architecture.endswith("_leaf")
                else base)
    if replace(scenario, dependencies=base.dependencies) != expected:
        raise ValueError(f"Inventory or links changed for {architecture}, fan-out {fanout}")


def _matched_scenario(base, seed, architecture, fanout, *, legacy_cvss=False, untied_relays=False):
    if not fanout:
        return base
    scenario = scenario_from_dict(
        generate(120, seed, architecture=architecture, shared_fanout=fanout,
                 legacy_cvss=legacy_cvss, untied_relays=untied_relays)
    )
    _validate_inventory(base, scenario, architecture, fanout)
    # Keep the same intra-pod draws before sampling any added dependencies.
    common = set(base.dependencies)
    added = tuple(dep for dep in scenario.dependencies if dep not in common)
    return replace(scenario, dependencies=base.dependencies + added)


def evaluate_depth_and_budget(seed, prior, trials, draws):
    """Pair instance schedules across depths on the same inventory and trial draws."""
    trial_seed = 50231 + seed
    bootstrap = TrialBootstrap(trials, draws, BOOTSTRAP_SEED + trial_seed)
    base = scenario_from_dict(generate(120, seed))
    actions = actions_for(base, "instance")
    budgets = budgets_for(actions)
    curves = {}
    no_dep_plan = None
    for design in DEPTH_DESIGNS:
        scenario = _matched_scenario(base, seed, design, 8)
        simulator = Simulator(scenario, trial_seed, trials)
        settings = DEPTH_SETTINGS
        if design == "shared_transitive":
            # The second decomposition order needs graph centrality at one hop.
            settings = settings | {HOP1_CENT: SETTINGS[HOP1_CENT]}
        for policy, setting in settings.items():
            if policy == NO_DEP and no_dep_plan is not None:
                plan = no_dep_plan
            else:
                model = matched_model(scenario, prior, setting)
                plan = _portfolios("VulRG-Seq", model, actions, budgets)
                if policy == NO_DEP:
                    no_dep_plan = plan
            curve = _curve(simulator, plan, bootstrap)
            curves[design, policy] = {key: curve[key] for key in
                                      ("aurc", "aurc_draws", "normalized", "normalized_draws")}
    return prior, curves


def evaluate(seed, mode, prior, trials, draws):
    """Reuse dependency-independent schedules, with common trials across architectures."""
    trial_seed = 50231 + seed
    bootstrap = TrialBootstrap(trials, draws, BOOTSTRAP_SEED + trial_seed)
    plans, curves = {}, {}
    base = scenario_from_dict(generate(120, seed))
    cases = [("isolated", 0), ("shared_transitive", 8), ("shared_redundant", 8),
             ("shared_spof_dos", 8)]
    cases.extend(("shared_spof", f) for f in FANOUTS if f)
    for architecture, fanout in cases:
        special = architecture.endswith(("_dos", "_leaf"))
        scenario = _matched_scenario(base, seed, architecture, fanout)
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
            if independent and not special and policy in plans:
                portfolios = plans[policy]
            else:
                model_prior = "Pure-EPSS" if policy == TOPOLOGY else prior
                key = (model_prior, setting)
                if key not in models:
                    models[key] = matched_model(scenario, model_prior, setting)
                fitted = models[key]
                if policy == ORACLE:
                    by_budget = exact_oracle_portfolios(fitted, actions, budgets)
                    portfolios = [by_budget[b] for b in budgets]
                else:
                    planner = TOPOLOGY if policy == TOPOLOGY else "VulRG-Seq"
                    portfolios = _portfolios(planner, fitted, actions, budgets)
                if independent and not special:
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


def _depth_shares(means, info):
    """Compute the loss share on each paired cluster draw, before taking quantiles."""
    loss = METRICS.index("business_loss")
    # The point estimate precedes the aligned trial and seed bootstrap draws.
    values = {policy: np.r_[point[loss], boot[loss]] for policy, (point, boot) in means.items()}
    depth = ((values[MULTIHOP_UNIF] - values[DIRECT_1HOP]) + (values[FULL] - values[HOP1_CENT])) / 2
    for comparator, label in ((DIRECT_1HOP, "1hop"), (NO_DEP, "nodep")):
        total = values[FULL] - values[comparator]
        share = np.divide(depth, total, out=np.full_like(depth, np.nan), where=total != 0)
        yield dict(**info, policy=FULL, comparator=comparator, endpoint="business_loss",
                   statistic="shapley_depth_share_vs_" + label, **interval(share[0], share[1:]))


def aggregate_depth_and_budget(records, draws):
    """Use the same trial and seed resamples for all policies, contrasts and budgets."""
    groups = {}
    for prior, curves in records:
        groups.setdefault(prior, []).append(curves)
    rows = []
    for prior, systems in groups.items():
        clusters = cluster_draws(draws, len(systems))
        for design in DEPTH_DESIGNS:
            info = dict(mode="instance", prior=prior, architecture=design, shared_fanout=8,
                        systems=len(systems))
            means = {}
            for policy in DEPTH_SETTINGS:
                data = [s[design, policy] for s in systems]
                point, boot = cluster_mean(data, "aurc", draws, clusters)
                means[policy] = point, boot
                for i, endpoint in enumerate(METRICS):
                    rows.append(dict(**info, policy=policy, statistic="aurc", endpoint=endpoint,
                                     **interval(point[i], boot[i])))
            for (left, right), statistic in DEPTH_PAIRS.items():
                data = [paired_difference(s[design, left], s[design, right], "aurc") for s in systems]
                point, boot = cluster_mean(data, "aurc", draws, clusters)
                for i, endpoint in enumerate(METRICS):
                    rows.append(dict(**info, policy=left, comparator=right, statistic=statistic,
                                     endpoint=endpoint, **interval(point[i], boot[i])))
            for left, statistic in BUDGET_PAIRS.items():
                data = [paired_difference(s[design, left], s[design, DIRECT_1HOP], "normalized")
                        for s in systems]
                point, boot = cluster_mean(data, "normalized", draws, clusters)
                for bi, fraction in enumerate(FRACTIONS):
                    for i, endpoint in enumerate(METRICS):
                        rows.append(dict(**info, policy=left, comparator=DIRECT_1HOP, statistic=statistic,
                                         endpoint=endpoint, budget_fraction=float(fraction),
                                         **interval(point[bi, i], boot[bi, i])))
            if design == "shared_transitive":
                central = [s[design, HOP1_CENT] for s in systems]
                means[HOP1_CENT] = cluster_mean(central, "aurc", draws, clusters)
                rows.extend(_depth_shares(means, info))
    return rows
