"""E1–E3 paired policy, prior, ablation and sensitivity experiments."""
from dataclasses import replace
from inspect import signature
from itertools import combinations
import math

import numpy as np
from scipy.stats import kendalltau, spearmanr

from data.scenarios.synthetic_generator import generate
from experiments.policies import POLICIES, SEQ_PRIORS, order_for
from experiments.simulation import Simulator
from experiments.statistics import (BOOTSTRAP_SEED, FRACTIONS, METRICS, TrialBootstrap, cluster_draws,
                                    cluster_mean, curve_record, interval, paired_difference)
from vulrg import Config, RiskModel, load_scenario, optimizer
from vulrg.optimizer import (IncrementalEvaluator, actions_for, largest_edge_synergy,
                             exact_oracle_portfolios, ordered_extend, sequential_extend)
from vulrg.priors import PRIORS
from vulrg.scenario import scenario_from_dict


def _make_config(**kwargs):
    supported = signature(Config).parameters
    if "cascade_mode" not in supported:
        kwargs = {k: v for k, v in kwargs.items() if k in supported}
    return Config(**kwargs)


HAS_GUARD = "guard" in signature(sequential_extend).parameters
ABLATIONS = {
    "Prior-Only": None,
    "No-Network-Graph": _make_config(network_mix=0),
    "True-No-Dependency-Graph": _make_config(no_dependency=True, cascade_mode="none",
                                               uniform_centrality=True),
    "Threshold-055": _make_config(criticality_threshold=.55),
    "CVSS-CI-Foothold": _make_config(foothold_mode="cvss_ci"),
    "Legacy-AV-Foothold": _make_config(foothold_mode="legacy_av"),
    "No-Dependency-Graph": _make_config(no_dependency=True, cascade_mode="none"),
    "Uniform-Centrality": _make_config(uniform_centrality=True),
    "Uniform-BizCrit": _make_config(uniform_business=True),
    "No-Mitigation": _make_config(no_mitigation=True),
    "Same-Host-Cascade": _make_config(cascade_mode="same_host"),
    "Legacy-PL-Cascade": _make_config(cascade_mode="legacy_pl"),
    "Full-VulRG": _make_config(),
}
CASES = (
    ("ES", "es_enterprise.json", None), ("OpenPLC", "s1_openplc.json", None),
    ("NP-1", "s2_network_np.json", "NP-1"), ("NP-1a", "s2_network_np.json", "NP-1a"),
    ("NP-1b", "s2_network_np.json", "NP-1b"), ("NP-2", "s2_network_np.json", "NP-2"),
    ("SCADA", "s3_ics_scada.json", None),
)


def sensitivity_settings(random_count):
    base = _make_config()
    for name, values in (
        ("network_mix", (.1, .3, .5, .7, .9)), ("scope_bonus", (0., .15, .25, .4, .6)),
        ("k", (1, 2, 3, 5, 10)), ("criticality_weights", (.2, .35, .5, .65, .8)),
        ("propagation_weights", (.1, .3, .5, .7, .9)),
    ):
        for value in values:
            configured = (value, 1 - value) if name.endswith("_weights") else value
            yield name, value, replace(base, **{name: configured})
    for index, name in enumerate(("alpha", "beta", "gamma")):
        for weight in (.1, base.el_weights[index], .6):
            weights = tuple(weight if i == index else original * (1 - weight) / (1 - base.el_weights[index])
                            for i, original in enumerate(base.el_weights))
            yield name, weight, replace(base, el_weights=weights)
    rng = np.random.default_rng(20311)
    for index in range(random_count):
        yield "joint_random", index, replace(base, el_weights=tuple(rng.dirichlet((6, 8, 6))),
            propagation_weights=tuple(rng.dirichlet((8, 8))), criticality_weights=tuple(rng.dirichlet((8, 8))),
            network_mix=float(rng.uniform(.1, .9)), scope_bonus=float(rng.uniform(0, .6)),
            k=int(rng.choice((1, 2, 3, 5, 10))))


def budgets_for(actions, fractions=FRACTIONS):
    total = sum(a.cost for a in actions)
    return tuple(math.floor(total * fraction + 1e-9) for fraction in fractions)


def _patches(actions):
    return frozenset().union(*(action.instances for action in actions))


def _spending(name, system, mode, policy, budgets, portfolios):
    previous = set()
    for fraction, budget, portfolio in zip(FRACTIONS, budgets, portfolios, strict=True):
        ids = {action.id for action in portfolio}
        yield dict(scenario=name, system=system, mode=mode, policy=policy,
                   budget_fraction=float(fraction), budget=budget, spent=sum(a.cost for a in portfolio),
                   downtime_hours=math.fsum(a.downtime_hours for a in portfolio),
                   selected_count=len(portfolio), patched_instances=len(_patches(portfolio)),
                   actions_added=sorted(ids - previous), actions_removed=sorted(previous - ids))
        previous = ids


def _portfolios(policy, model, actions, budgets, order=None):
    selected = ()
    portfolios = []
    if policy == "VulRG-Ind":
        if hasattr(optimizer, "independent_portfolios"):
            return _by_budget(optimizer.independent_portfolios(model, actions, budgets), budgets)
        return [sequential_extend(IncrementalEvaluator(model), actions, b) for b in budgets]
    if policy in SEQ_PRIORS or policy == "VulRG-Seq-Unguarded":
        options = {"guard": policy != "VulRG-Seq-Unguarded"} if HAS_GUARD else {}
        evaluator = IncrementalEvaluator(model)
        for budget in budgets:
            selected = sequential_extend(evaluator, actions, budget, selected, **options)
            portfolios.append(selected)
    else:
        if order is None:
            order = order_for(model, actions, policy)
        for budget in budgets:
            selected = ordered_extend(order, budget, selected)
            portfolios.append(selected)
    return portfolios


def _by_budget(portfolios, budgets):
    return [portfolios[b] for b in budgets] if isinstance(portfolios, dict) else list(portfolios)


def _simulation_oracle(actions, budgets, planning):
    best = {budget: ((math.inf, math.inf, ()), ()) for budget in budgets}
    for length in range(len(actions) + 1):
        for subset in combinations(actions, length):
            cost = sum(a.cost for a in subset)
            if cost > budgets[-1]:
                continue
            critical, loss = np.mean(planning.outcome(_patches(subset)), axis=1, dtype=float)
            score = loss, critical, tuple(a.id for a in subset)
            for budget in best:
                if cost <= budget and score < best[budget][0]:
                    best[budget] = score, subset
    return [best[budget][1] for budget in budgets]


def _curve(simulator, portfolios, bootstrap, fractions=FRACTIONS):
    return curve_record([simulator.outcome(_patches(actions)) for actions in portfolios], bootstrap, fractions)


MATCHED_PRIORS = ("VulRG-EL", "Pure-EPSS")


class PriorOnlyModel(RiskModel):
    """An additive prior objective with the same budget guard and sequential optimizer."""

    def _instance_risks(self):
        return {key: replace(risk, direct=risk.el / self.criticality[self.scenario.vulnerabilities[key].asset],
                             indirect=0., downstream=())
                for key, risk in super()._instance_risks().items()}


def matched_model(scenario, prior, setting):
    if setting is None:
        return PriorOnlyModel(replace(scenario, links=(), dependencies=()),
                              Config(prior=prior, network_mix=0., uniform_centrality=True,
                                     uniform_business=True, no_dependency=True))
    return RiskModel(scenario, replace(setting, prior=prior))


def _unsegmented(scenario):
    return replace(scenario, links=tuple(replace(link, exposed_components=()) for link in scenario.links))


def _alignment(name, mode, model, actions, simulator):
    """Rank all subsets, sharing evaluation trials and excluding planning draws."""
    models = (model, RiskModel(model.scenario, replace(model.config, criticality_threshold=.55)))
    evaluators = [IncrementalEvaluator(m) for m in models]
    baseline = simulator.outcome(frozenset()).mean(axis=1, dtype=float)
    gains, drops = [], []
    for size in range(len(actions) + 1):
        for subset in combinations(actions, size):
            patches = _patches(subset)
            gains.append([ev.marginal(patches).total for ev in evaluators])
            drops.append(baseline - simulator.outcome(patches).mean(axis=1, dtype=float))
    for fitted, scores in zip(models, np.asarray(gains).T, strict=True):
        for endpoint, outcomes in zip(METRICS, np.asarray(drops).T, strict=True):
            rho = (float(spearmanr(scores, outcomes).statistic)
                   if np.ptp(scores) and np.ptp(outcomes) else None)
            yield dict(scenario=name, system=model.scenario.id, mode=mode, endpoint=endpoint,
                       subsets=len(gains), criticality_threshold=fitted.config.criticality_threshold,
                       spearman_rho=rho)


def worker(scenarios, name, file, variant, synthetic_seed, trials, draws, random_count, sensitivity):
    scenario = (scenario_from_dict(generate(120, synthetic_seed))
                if synthetic_seed is not None else load_scenario(scenarios / file, variant))
    seed = 50231 + (synthetic_seed or 0)
    simulator = Simulator(scenario, seed, trials)
    bootstrap = TrialBootstrap(trials, draws, BOOTSTRAP_SEED + seed)
    config = _make_config()
    model = RiskModel(scenario, config)
    fitted_priors = {prior: model if prior == config.prior else RiskModel(scenario, _make_config(prior=prior))
                     for prior in PRIORS}
    result = dict(name=name, system=scenario.id, seed=synthetic_seed, trial_seed=seed, e1={}, e2={}, e3={},
                  spent=[], synergy=[], sensitivity={}, schedule_compare={}, alignment=[])
    for mode in ("instance", "bundle"):
        actions = actions_for(scenario, mode)
        budgets = budgets_for(actions)
        curves = {}
        schedules = {}
        for policy in POLICIES:
            fitted = fitted_priors[SEQ_PRIORS.get(policy, config.prior)]
            portfolios = _portfolios(policy, fitted, actions, budgets)
            if policy == "VulRG-Seq":
                schedules[policy] = portfolios
            curves[policy] = _curve(simulator, portfolios, bootstrap)
            result["spent"].extend(_spending(name, scenario.id, mode, policy, budgets, portfolios))
        schedules["VulRG-Seq-Unguarded"] = (_portfolios("VulRG-Seq-Unguarded", model, actions, budgets)
                                             if HAS_GUARD else schedules["VulRG-Seq"])
        schedules["VulRG-Ind"] = _portfolios("VulRG-Ind", model, actions, budgets)
        if synthetic_seed is None:
            no_fwd_model = RiskModel(scenario, _make_config(respect_forwarding=False))
            legacy_v1_model = RiskModel(_unsegmented(scenario), _make_config(
                respect_forwarding=False, cascade_mode="legacy_pl", criticality_threshold=.55,
                foothold_mode="legacy_av"))
            schedules["VulRG-Seq-NoForwarding"] = _portfolios("VulRG-Seq", no_fwd_model, actions, budgets)
            schedules["VulRG-Seq-LegacyV1"] = _portfolios(
                "VulRG-Seq-Unguarded" if HAS_GUARD else "VulRG-Seq", legacy_v1_model, actions, budgets)
        oracle_risk = exact_oracle_portfolios(model, actions, budgets)
        schedules["Oracle-Index"] = _by_budget(oracle_risk, budgets)
        curves["Oracle-Index"] = _curve(simulator, schedules["Oracle-Index"], bootstrap)
        result["spent"].extend(_spending(name, scenario.id, mode, "Oracle-Index", budgets,
                                         schedules["Oracle-Index"]))
        if len(actions) <= 13:
            planning = Simulator(scenario, seed + 100000, trials)
            oracle = _simulation_oracle(actions, budgets, planning)
            curves["Oracle-Opt"] = _curve(simulator, oracle, bootstrap)
            schedules["Nested-Oracle-Index"] = optimizer.nested_oracle_portfolios(model, actions, budgets)
            result["alignment"].extend(_alignment(name, mode, model, actions, simulator))
            primary = IncrementalEvaluator(model)
            result["spent"].extend(_spending(name, scenario.id, mode, "Oracle-Opt", budgets, oracle))
            for budget, simulation_best in zip(budgets, oracle, strict=True):
                result["synergy"].append(dict(scenario=name, system=scenario.id, mode=mode,
                    kind="oracle", budget=budget,
                    index_optimal=primary.marginal(_patches(oracle_risk[budget])).total,
                    index_of_simulation_oracle=primary.marginal(_patches(simulation_best)).total))
        comparison = {}
        evaluator = IncrementalEvaluator(model)
        for policy, plans in schedules.items():
            if policy not in curves:
                result["spent"].extend(_spending(name, scenario.id, mode, policy, budgets, plans))
            curve = curves[policy] if policy in curves else _curve(simulator, plans, bootstrap)
            reductions = [evaluator.marginal(_patches(plan)).total for plan in plans]
            comparison[policy] = dict(curve=curve, budgets=budgets, reductions=reductions)
        for plan in comparison.values():
            plan["optimality_gap"] = [optimum - actual for optimum, actual in zip(
                comparison["Oracle-Index"]["reductions"], plan["reductions"], strict=True)]
        result["schedule_compare"][mode] = comparison
        edge_bundle = largest_edge_synergy(model, actions)
        if edge_bundle:
            result["synergy"].append(dict(scenario=name, system=scenario.id, mode=mode,
                                          kind="edge_bundle", **edge_bundle))
        result["e1"][mode] = curves

    actions = actions_for(scenario)
    budgets = budgets_for(actions)
    config_curves = {config: result["e1"]["instance"]["VulRG-Static"]}
    orders = {config: order_for(model, actions, "VulRG-Static")}

    def evaluated(setting, fitted=None):
        if setting not in config_curves:
            fitted = RiskModel(scenario, setting) if fitted is None else fitted
            order = order_for(fitted, actions, "VulRG-Static")
            orders[setting] = order
            config_curves[setting] = _curve(simulator, _portfolios(
                "VulRG-Static", fitted, actions, budgets, order), bootstrap)
        return config_curves[setting]

    seq_by_prior = {prior: result["e1"]["instance"][policy] for policy, prior in SEQ_PRIORS.items()}
    for prior, fitted in fitted_priors.items():
        static = evaluated(fitted.config, fitted)
        graph = seq_by_prior.get(prior)
        if graph is None:
            graph = _curve(simulator, _portfolios("VulRG-Seq", fitted, actions, budgets), bootstrap)
        raw = _curve(simulator, _portfolios("Prior-Only", fitted, actions, budgets), bootstrap)
        result["e2"][prior] = dict(prior=raw, static_graph=static, graph=graph)
    for prior in MATCHED_PRIORS:
        for label, setting in ABLATIONS.items():
            if label == "Full-VulRG":
                curve = seq_by_prior[prior]
            else:
                inventory = _unsegmented(scenario) if label == "Legacy-AV-Foothold" else scenario
                fitted = matched_model(inventory, prior, setting)
                curve = _curve(simulator, _portfolios("VulRG-Seq", fitted, actions, budgets), bootstrap)
            result["e3"][prior, label] = curve
    if sensitivity:
        baseline_order = {action.id: index for index, action in enumerate(orders[config])}
        top = min(10, len(actions))
        for parameter, value, setting in sensitivity_settings(random_count):
            curve = evaluated(setting)
            order = [action.id for action in orders[setting]]
            baseline_ranks = [baseline_order[key] for key in order]
            tau = float(kendalltau(baseline_ranks, np.arange(len(actions))).statistic)
            overlap = sum(rank < top for rank in baseline_ranks[:top]) / top
            result["sensitivity"][(parameter, value)] = dict(config=setting, kendall=tau, overlap=overlap,
                curve=curve, delta=paired_difference(curve, config_curves[config], "aurc"))
    return result


def _scalar_rows(records, draws, statistic, info):
    clusters = cluster_draws(draws, len(records))
    point, boot = cluster_mean(records, statistic, draws, clusters)
    return [dict(**info, endpoint=metric, **interval(point[i], boot[i]))
            for i, metric in enumerate(METRICS)]


def aggregate(records, draws):
    e1_curves, e1_summary, e1_pairs, e2, e3, sensitivity = [], [], [], [], [], []
    schedules, schedule_compare = [], []
    groups = {}
    for record in records:
        groups.setdefault(record["name"], []).append(record)
    for name, systems in groups.items():
        clusters = cluster_draws(draws, len(systems))
        for mode in ("instance", "bundle"):
            for policy in systems[0]["e1"][mode]:
                data = [system["e1"][mode][policy] for system in systems]
                info = dict(scenario=name, mode=mode, policy=policy, systems=len(systems))
                for statistic in ("raw", "normalized"):
                    point, boot = cluster_mean(data, statistic, draws, clusters)
                    for b, fraction in enumerate(FRACTIONS):
                        for i, metric in enumerate(METRICS):
                            e1_curves.append(dict(**info, scale=statistic, budget_fraction=float(fraction),
                                                  endpoint=metric, **interval(point[b, i], boot[b, i])))
                for statistic in ("aurc", "reduction20"):
                    e1_summary.extend(_scalar_rows(data, draws, statistic, info | {"statistic": statistic}))
                    baseline = [system["e1"][mode]["VulRG-Seq"] for system in systems]
                    if policy != "VulRG-Seq":
                        difference = [paired_difference(a, b, statistic)
                                      for a, b in zip(baseline, data, strict=True)]
                        e1_pairs.extend(_scalar_rows(difference, draws, statistic,
                                                     info | {"statistic": "seq_minus_" + statistic}))
            for policy in systems[0]["schedule_compare"][mode]:
                plans = [system["schedule_compare"][mode][policy] for system in systems]
                info = dict(scenario=name, mode=mode, policy=policy, systems=len(systems),
                            guard_supported=HAS_GUARD,
                            nested_oracle_supported=hasattr(optimizer, "nested_oracle_portfolios"))
                for statistic in ("aurc", "reduction20"):
                    schedules.extend(_scalar_rows([p["curve"] for p in plans], draws, statistic,
                                                  info | {"statistic": statistic}))
                for system, plan in zip(systems, plans, strict=True):
                    for i, fraction in enumerate(FRACTIONS):
                        schedule_compare.append(dict(
                            **info, system=system["system"], budget_fraction=float(fraction),
                            budget=plan["budgets"][i], index_reduction=plan["reductions"][i],
                            oracle_index_reduction=system["schedule_compare"][mode]["Oracle-Index"]["reductions"][i],
                            optimality_gap=plan["optimality_gap"][i]))
        for prior in PRIORS:
            pairings = [s["e2"][prior] for s in systems]
            info = dict(scenario=name, prior=prior, systems=len(systems))
            for model in ("prior", "graph", "gain", "static_graph", "static_gain"):
                variant = model.replace("gain", "graph")
                values = [paired_difference(pair["prior"], pair[variant], "aurc")
                          if model.endswith("gain") else pair[variant] for pair in pairings]
                e2.extend(_scalar_rows(values, draws, "aurc", info | {"variant": model}))
        for prior in MATCHED_PRIORS:
            for label, setting in ABLATIONS.items():
                data = [s["e3"][prior, label] for s in systems]
                pairs = [paired_difference(s["e3"][prior, label], s["e3"][prior, "Full-VulRG"], "aurc")
                         for s in systems]
                info = dict(scenario=name, ablation=label, systems=len(systems), prior=prior,
                            optimizer="VulRG-Seq", mode="instance",
                            cascade_mode=setting.effective_cascade_mode if setting else "none")
                e3.extend(_scalar_rows(data, draws, "aurc", info | {"statistic": "aurc"}))
                e3.extend(_scalar_rows(pairs, draws, "aurc", info | {"statistic": "delta_vs_full"}))

    groups["Pooled"] = records
    for name, systems in groups.items():
        chosen = [s for s in systems if s["sensitivity"]]
        if not chosen:
            continue
        clusters = cluster_draws(draws, len(chosen))
        for (parameter, value), sample in chosen[0]["sensitivity"].items():
            rows = [system["sensitivity"][parameter, value] for system in chosen]
            row = dict(scenario=name, parameter=parameter, value=value, systems=len(rows),
                       el_weights=sample["config"].el_weights,
                       propagation_weights=sample["config"].propagation_weights,
                       criticality_weights=sample["config"].criticality_weights,
                       network_mix=sample["config"].network_mix, scope_bonus=sample["config"].scope_bonus,
                       k=sample["config"].k)
            for statistic in ("kendall", "overlap"):
                vals = np.array([system[statistic] for system in rows])
                interval_ = interval(vals.mean(), vals[clusters].mean(axis=-1))
                row.update({statistic + "_" + key: item for key, item in interval_.items()})
            for statistic in ("curve", "delta"):
                point, boot = cluster_mean([r[statistic] for r in rows], "aurc", draws, clusters)
                for i, metric in enumerate(METRICS):
                    row.update({statistic + "_" + metric + "_" + key: item for key, item in
                                interval(point[i], boot[i]).items()})
            sensitivity.append(row)
    seed_endpoints = []
    for record in records:
        for mode, policies in record["e1"].items():
            for policy, case in policies.items():
                for index, endpoint in enumerate(METRICS):
                    row = dict(scenario=record["name"], system=record["system"], seed=record["seed"],
                               mode=mode, policy=policy, endpoint=endpoint,
                               observed_means=case["raw"][:, index].tolist())
                    for key in ("aurc", "reduction20"):
                        value = case[key][index]
                        row[key] = float(value) if np.isfinite(value) else None
                    seed_endpoints.append(row)
    return dict(e1_curves=e1_curves, e1_summary=e1_summary, e1_paired=e1_pairs, e2_priors=e2,
                e1_schedules=schedules, e1_schedule_compare=schedule_compare,
                e3_ablation=e3, e3_sensitivity=sensitivity,
                e1_seed_endpoints=seed_endpoints,
                e1_alignment=[row for record in records for row in record["alignment"]],
                e1_budgets=[row for record in records for row in record["spent"]],
                e1_synergy=[row for record in records for row in record["synergy"]])


def sweep_summary(systems, dimensions, draws):
    """Paired AURC intervals, with trial and synthetic-seed resampling."""
    rows = []
    for key in systems[0]:
        curves = [system[key] for system in systems]
        info = dict(zip(dimensions, key, strict=True))
        for row in _scalar_rows(curves, draws, "aurc", info):
            rows.append(dict(**info, endpoint=row["endpoint"], statistic="aurc",
                             systems=len(systems), mean=row["mean"],
                             low=row["lower_95"], high=row["upper_95"]))
    return rows
