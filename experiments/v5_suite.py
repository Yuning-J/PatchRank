"""Run the versioned v5.2 empirical evaluation, with optional recovery from local checkpoints."""
import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from copy import copy
from dataclasses import asdict, replace
from functools import lru_cache
from itertools import combinations, islice
import json
import math
import multiprocessing as mp
from pathlib import Path
from random import Random
import sys
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

import numpy as np
from scipy.stats import kendalltau, rankdata, spearmanr

from data.scenarios.synthetic_generator import generate
from experiments.evaluation import budgets_for, sensitivity_settings
from experiments.homer_mulval import HomerEvaluator, homer_hardening_schedules
from experiments.policies import order_for
from experiments.simulation import Simulator
from experiments import v5_scaling
from experiments.v5_outcomes import (RealizedOutcomeSimulator, cohorts, packed_means, realized_inventory,
                                      stress_inventory, with_isolates)
from experiments.v5_planner import Planner, ordered, reachability_schedule
from experiments.v5_statistics import TRAP
from experiments.v5_config import ENTERPRISE, MAIN_CONFIG, PROTOCOL
from vulrg import IncrementalEvaluator, RiskModel, actions_for, exact_oracle_portfolios, load_named_scenario
from vulrg.optimizer import _cost, _patches
from vulrg.scenario import scenario_from_dict

GRID = PROTOCOL["budget_protocol"]["planning_grid_fractions"]
MODELS = PROTOCOL["outcome_models"]
M1 = MODELS["M1_realized_kev"]
DIAG = PROTOCOL["diagnostics"]
DEFAULTS = PROTOCOL["locked_default_model"]
CONFIG = MAIN_CONFIG
LEGACY = replace(CONFIG, phi_mode="global", uniform_centrality=False, criticality_weights=(.5, .5))
SEEDS = range(13100, 13100 + M1["systems_per_cohort"])
MAIN = DEFAULTS["planner"]
SMALL = {"NP-1", "NP-1a", "NP-1b", "NP-2", "SCADA", "OpenPLC"}
OUTPUT = ROOT / "results"
CACHE = v5_scaling.CACHE / PROTOCOL["version"]


def knapsack(actions, budgets, vs):
    table = {0: (0., ())}
    for a in sorted(actions, key=lambda a: a.id):
        epss = math.fsum(vs[k].epss or 0. for k in a.instances)
        for c in sorted(table, reverse=True):
            price = a.cost + c
            if price <= max(budgets):
                score, choices = table[c]
                if score + epss > table.get(price, (-1.,))[0]:
                    table[price] = score + epss, choices + (a,)
    return [table[max((c for c in table if c <= b), key=lambda c: (table[c][0], -c))][1] for b in budgets]


def index_plans(model, actions, budgets, prefix):
    if prefix:
        forced = _patches(prefix)
        adjusted = copy(model)
        adjusted.initial = model.full(forced)
        adjusted.edge_instances = {e: tuple(k for k in keys if k not in forced)
                                   for e, keys in model.edge_instances.items()}
        model = adjusted
    exact = exact_oracle_portfolios(model, actions, budgets)
    return [exact[b] for b in budgets]


def baselines(model, actions, budgets, planner, mode, prefix=()):
    """An identical ordered KEV prefix precedes every policy, including the independent optima."""
    tail = tuple(a for a in actions if a not in prefix)
    fixed = ordered(prefix, budgets)
    price = _cost(prefix)
    room = [max(0, b-price) for b in budgets]
    schedules = {}
    for name in PROTOCOL["comparators"]["static_reference"]:
        policy = name.removesuffix("-Static").replace("EPSS-Reachability", "EPSS-Topology")
        if name == "VulRG-Static":
            policy = name
        ranking = order_for(model, actions, policy)
        schedules[name] = ordered([a for a in ranking if a not in prefix], room)
    schedules["Oracle-Index"] = index_plans(model, tail, room, prefix)
    if mode == "bundle":
        schedules["EPSS-Knapsack"] = knapsack(tail, room, model.scenario.vulnerabilities)
    if prefix:
        for name, rows in schedules.items():
            schedules[name] = [p + r for p, r in zip(fixed, rows)]
    for name, settings in ((MAIN, {}), ("AttackGraph-Only-Seq", dict(mix=1., attack=True, beam=False)),
                           ("DepGraph-Only-Seq", dict(mix=0., pair=False, beam=False))):
        schedules[name] = planner.run(budgets, initial=prefix, **settings)
    schedules["EPSS-Reachability-Seq"] = reachability_schedule(model, actions, budgets, prefix)
    homer = homer_hardening_schedules(model.scenario, tail, room, strict_exact=True) if not prefix else None
    if prefix:
        # Condition only the exposed findings, preserving the same topology.
        patched = _patches(prefix)
        scenario = replace(model.scenario, vulnerabilities={k: v for k, v in model.scenario.vulnerabilities.items()
                                                           if k not in patched})
        homer = [p + r for p, r in zip(fixed, homer_hardening_schedules(scenario, tail, room, strict_exact=True))]
        for name in (MAIN, "AttackGraph-Only-Seq", "DepGraph-Only-Seq", "EPSS-Reachability-Seq"):
            schedules[name] = [p if b < price else row for p, b, row in zip(fixed, budgets, schedules[name])]
    schedules["Homer-Hardening-Seq"] = homer
    return schedules


def factorial(planner, budgets, static, full):
    rows = {}
    for f in PROTOCOL["planner_factorial_R3"]:
        pair, beam = f["synergy"], f["guard"]
        arm = copy(planner)
        arm.cap = f.get("edge_bundle_cap")
        rows[f["name"]] = (static if not f["sequential"] else full if pair and beam and arm.cap is None
                           else arm.run(budgets, pair=pair, beam=beam))
    return rows


def exact_outcome(actions, budgets, evaluate):
    subsets = [p for i in range(len(actions)+1) for p in combinations(actions, i)]
    values = evaluate(list(map(_patches, subsets)))
    ranked = sorted(zip(values, subsets), key=lambda r: (r[0][1], r[0][0], tuple(a.id for a in r[1])))
    return [next(p for _, p in ranked if _cost(p) <= b) for b in budgets]


def fixed_portfolios(actions, cost, count, seed):
    """Uniform subsets conditional on integer expenditure via suffix completion counts."""
    rng = Random(seed)
    if all(a.cost == 1 for a in actions):
        return [rng.sample(actions, cost) for _ in range(count)]
    counts = [[1] + [0] * cost]
    for a in actions:
        old = counts[-1]
        counts.append([n + (old[i-a.cost] if i >= a.cost else 0) for i, n in enumerate(old)])
    if not counts[-1][cost]:
        raise ValueError("Unattainable fixed cost")
    result = []
    for _ in range(count):
        remaining = cost
        draw = rng.randrange(counts[-1][cost])
        subset = []
        for i in reversed(range(len(actions))):
            skip = counts[i][remaining]
            if draw >= skip:
                subset.append(actions[i])
                remaining -= actions[i].cost
                draw -= skip
            if not remaining:
                break
        result.append(subset)
    return result


def partial_rank(x, y, cost):
    if not np.ptp(x) or not np.ptp(y):
        return None
    if not np.ptp(cost):
        return float(spearmanr(x, y).statistic)
    z = np.column_stack((np.ones(len(cost)), rankdata(cost)))
    ranks = rankdata(np.column_stack((x, y)), axis=0)
    residual = ranks - z @ np.linalg.lstsq(z, ranks, rcond=None)[0]
    if np.min(residual.std(axis=0)) < 1e-10:
        return None
    return float(np.corrcoef(residual.T)[0, 1])


def alignment(planner, actions, budgets, metrics, seed, count=DIAG["R5_fixed_cost_random_portfolios"]):
    result = []
    for index in (2, 4):
        portfolios = fixed_portfolios(actions, budgets[index], count, seed + 100 * index)
        costs = list(map(_cost, portfolios))
        if set(costs) != {budgets[index]}:
            raise ArithmeticError("Incorrect expenditure")
        patches = list(map(_patches, portfolios))
        reduction = []
        for subset in portfolios:
            mask = 0
            value = 0.
            for a in subset:
                bit = planner.bits[a]
                value += planner.gain(mask, bit, planner.mix)
                mask |= bit
            reduction.append(value)
        for name, evaluate in metrics.items():
            raw = evaluate([frozenset()] + patches)
            for j, endpoint in enumerate(PROTOCOL["endpoints"]):
                rho = partial_rank(reduction, raw[0, j]-raw[1:, j], costs)
                result.append(dict(model=name, fraction=GRID[index], endpoint=endpoint,
                                   cost=budgets[index], count=len(costs), rho=rho))
    return result


def measures(scenario, seed):
    metrics = {}
    for mode in MODELS["M2_homer_path_union"]["atomic_probability_modes"]:
        key = "M2_cvss" if mode == "cvss_expl" else "M2_epss"
        metrics[key] = HomerEvaluator(scenario, atomic_mode=mode, strict_exact=True).evaluate_many
    sim = Simulator(scenario, seed + 50231, trials=MODELS["M3_sim_ref"]["trials"])
    mean = lru_cache(4096)(packed_means(sim))
    metrics["M3"] = lambda portfolios: np.array(list(map(mean, portfolios)))
    return metrics


def curves(schedules, budgets, evaluate):
    unique = {}
    for plans in schedules.values():
        for b, plan in zip(budgets, plans, strict=True):
            if _cost(plan) > b or len(plan) != len(set(plan)):
                raise ArithmeticError("Invalid portfolio")
            unique.setdefault(_patches(plan), len(unique))
    scores = evaluate(list(unique))
    return {name: scores[[unique[_patches(p)] for p in plans]].tolist() for name, plans in schedules.items()}


def static(planner, actions, budgets, mix=None):
    if mix is None:
        mix = planner.mix
    ranking = sorted(actions, key=lambda a: (-planner.gain(0, planner.bits[a], mix) / a.cost, a.id))
    return ordered(ranking, budgets)


def network_diagnostic(model, actions, budgets, plans):
    # Use the same tie ordering as the reported static comparator.
    evaluator = IncrementalEvaluator(model)
    scores = {a: evaluator.marginal(a.instances) for a in actions}
    fixed = ordered(sorted(actions, key=lambda a: (-scores[a].total / a.cost, a.id)), budgets)
    exposed = {k for keys in model.edge_instances.values() for k in keys}
    above = {k for e, keys in model.edge_instances.items() for k in keys
             if model.exploit_values[k] > model.edge_floor(e)}
    floors = [model.edge_floor(e) for e in model.links]
    return dict(fh=len(exposed), above=len(above), network=model.initial.network,
                epss=[model.scenario.vulnerabilities[k].epss for k in sorted(exposed)],
                floor_range=[min(floors), max(floors)], actions=len(actions),
                positive=sum(value.network > 0 for value in scores.values()),
                jaccard=[len(set(fixed[i]) & set(plans[i])) / len(set(fixed[i]) | set(plans[i]))
                         for i in (2, 4)])


def floor_sweep(model, planner, actions, budgets, plans):
    diagnostics = []
    for floor in DIAG["planner_edge_floors"]:
        if floor is None:
            fitted, arm, key = model, planner, MAIN
        else:
            fitted = RiskModel(model.scenario, replace(CONFIG, planner_edge_floor=floor))
            arm = Planner(fitted, actions)
            key = f"floor={floor}"
            plans[key] = arm.run(budgets)
        diagnostics.append(dict(policy=key, floor=floor, **network_diagnostic(
            fitted, actions, budgets, plans[key])))
    return diagnostics


def realized_curves(sim, plans, budgets):
    """Exact leave-one-realization-out contrasts, including all copies of each CVE."""
    mean = packed_means(sim)
    masks = {}

    def evaluate(sets):
        masks.update({p: i for i, p in enumerate(sets)})
        return np.array([mean(p) for p in sets])

    values = curves(plans, budgets, evaluate)
    indices = [[masks[_patches(p)] for p in schedule] for schedule in plans.values()]
    influence = {}
    for cve in sorted(k for k, v in sim.realized.items() if v):
        alt = np.array([mean(p, cve) for p in masks])
        delta = np.array(list(values.values())) - alt[indices]
        influence[cve] = np.concatenate((delta[:, [0, 1, 2, 4]],
                                         TRAP(delta, GRID, axis=1)[:, None]), axis=1).tolist()
    return values, influence


def mixed(job):
    _, seed, quarter, rep = job
    rows = []
    source = cohorts()["quarters"][quarter]
    for design in M1["architectures"]:
        scenario, new = realized_inventory(seed, quarter, placement_rep=rep, architecture=design)
        model = RiskModel(scenario, CONFIG)
        actions = actions_for(scenario)
        budgets = budgets_for(actions, GRID)
        planner = Planner(model, actions)
        plans = baselines(model, actions, budgets, planner, "instance")
        del plans["Two-tier (KEV-first)"]
        diag = floor_sweep(model, planner, actions, budgets, plans)
        findings = {}
        for k, v in scenario.vulnerabilities.items():
            ti = source[v.cve]["ssvc_ti_t0"]
            findings[k] = v if ti is None else replace(v, foothold=ti == "total")
        for key, mode, observed in (("SSVC-Total FH", "ssvc", replace(scenario, vulnerabilities=findings)),
                                    ("Legacy-AV-Foothold", "legacy_av", scenario)):
            arm = RiskModel(observed, replace(CONFIG, foothold_mode=mode))
            plans[key] = (plans[MAIN] if arm.edge_instances == model.edge_instances
                          else Planner(arm, actions).run(budgets))
        prefix = tuple(a for a in order_for(model, actions, "EPSS")
                       if source[scenario.vulnerabilities[a.id].cve]["kev_known_t0"])
        forced = planner.run(budgets, initial=prefix) if prefix else plans[MAIN]
        plans["KEV-prefix"] = [prefix[:b] if b < len(prefix) else p for b, p in zip(budgets, forced)]
        row = dict(name="M1_mixed", seed=seed, year=quarter, rep=rep, mode="instance", design=design,
                   budgets=budgets, minimum=1, curves={}, influence={}, alignment=[], diagnostics=diag,
                   deployed=len(new), positives=sum(new.values()), prefix_size=len(prefix))
        for label, realized in (("new", new), ("all", {k: source[k]["kev_all_365d"] for k in new})):
            for rate in M1["background_unreported_rates"]:
                metric = f"M1_{label}_{rate}"
                sim = RealizedOutcomeSimulator(scenario, realized, seed+50231, p_bg=rate)
                row["curves"][metric], row["influence"][metric] = realized_curves(sim, plans, budgets)
                if design == "isolated" and quarter == "2024-Q1" and not rep and metric == "M1_new_0.002":
                    mean = packed_means(sim)
                    row["alignment"] = alignment(planner, actions, budgets,
                        {metric: lambda sets: np.array(list(map(mean, sets)))}, seed)
        rows.append(row)
    return rows


def mixed_jobs():
    for q in M1["cohorts"]:
        for s in SEEDS:
            for r in range(M1["placement_reps"]):
                yield "Mixed", s, q, r


def audit(job):
    name, seed, year = job
    enterprise = name == "Enterprise-120"
    stress = name.startswith("Stress-")
    if year:
        scenario, _ = realized_inventory(seed, year, name)
        model = RiskModel(scenario, CONFIG)
        actions = actions_for(scenario)
        budgets = budgets_for(actions, GRID)
        planner = Planner(model, actions)
        return [dict(name=name, seed=seed, year=year,
                     diagnostic=network_diagnostic(model, actions, budgets, planner.run(budgets)))]
    if enterprise:
        scenario = scenario_from_dict(generate(120, seed))
    elif stress:
        scenario = stress_inventory(seed, name == "Stress-3Way")
    else:
        scenario = load_named_scenario(name)
    model = RiskModel(scenario, CONFIG)
    metrics = measures(scenario, seed)
    result = []
    for mode in ("instance", "bundle"):
        actions = actions_for(scenario, mode)
        budgets = budgets_for(actions, GRID)
        planner = Planner(model, actions)
        row = dict(name=name, year=year, seed=seed, mode=mode, budgets=budgets,
                   minimum=min(a.cost for a in actions), curves={}, alignment=[])
        plans = {} if stress else baselines(model, actions, budgets, planner, mode)
        if name != "OpenPLC":
            f = factorial(planner, budgets, plans.get("VulRG-Static") or static(planner, actions, budgets),
                          plans.get(MAIN) or planner.run(budgets))
            plans.update(f)
        if mode == "instance" and enterprise:
            row["diagnostics"] = floor_sweep(model, planner, actions, budgets, plans)
            for mix in DIAG["R9_lambda_pareto_grid"]:
                plans[f"lambda={mix}"] = plans[MAIN] if mix == .5 else planner.run(budgets, mix=mix)
            alt = Planner(RiskModel(scenario, replace(CONFIG, local_aggregation="noisy_or")), actions)
            plans["noisy_or"] = alt.run(budgets)
        if enterprise:
            row["alignment"] = alignment(planner, actions, budgets, metrics, seed)
        for key, evaluate in metrics.items():
            if name in SMALL:
                oracle = evaluate
                if key == "M3":
                    mean = packed_means(Simulator(scenario, seed+150231, trials=MODELS["M3_sim_ref"]["trials"]))
                    oracle = lambda sets: np.array(list(map(mean, sets)))
                plans["Oracle-Opt"] = exact_outcome(actions, budgets, oracle)
            row["curves"][key] = curves(plans, budgets, evaluate)
        result.append(row)
    return result


def jobs():
    stats = PROTOCOL["statistical_inference"]
    for name in stats["single_system_case_studies"] + stats["supplement_only_trivial_graph"]:
        yield name, 0, None
    for seed in SEEDS:
        yield "Enterprise-120", seed, None
        yield "Stress-120", seed, None
        yield "Stress-3Way", seed, None
        for year in ("2023", "2024", "2025"):
            yield "M1_snapshot", seed, year
            yield "M1_prospective", seed, year


def checkpoint(job):
    return CACHE / ("_".join(map(str, job)) + ".json")


def process(tasks, worker, workers, resume):
    CACHE.mkdir(parents=True, exist_ok=True)
    with ProcessPoolExecutor(max_workers=workers, mp_context=mp.get_context("spawn")) as pool:
        active = {pool.submit(worker, j): j for j in tasks if not (resume and checkpoint(j).exists())}
        for future in as_completed(active):
            job = active[future]
            rows = future.result()
            file = checkpoint(job)
            tmp = file.with_suffix(".tmp")
            tmp.write_text(json.dumps(rows, allow_nan=False, separators=(",", ":")))
            tmp.replace(file)
            print(job, flush=True)


def invariance(seed, actions, budgets):
    settings = {
        "global": LEGACY,
        "connected_local": replace(LEGACY, phi_mode="connected", component_local_centrality=True),
        "connected_uniform": replace(CONFIG, phi_mode="connected", uniform_centrality=True,
                                     criticality_weights=(0., 1.)),
    }
    output = []
    references = {}
    cases = [(n, False) for n in DIAG["R9_isolated_local_hosts_added"]]
    cases.extend((n, True) for n in DIAG["connected_local_only"])
    for count, connected in cases:
        scenario = with_isolates(seed, count, connected)
        for name, config in settings.items():
            model = RiskModel(scenario, config)
            planner = Planner(model, actions)
            scores = [planner.gain(0, planner.bits[a], planner.mix) for a in actions]
            # Keep the experimental choice set and absolute budgets fixed.
            sets = [set(p) for p in planner.run(budgets[:5])]
            if not count:
                references[name] = scores, sets, model.initial.host_total, model.phi, model.initial.network
            old, previous, host_total, phi, network = references[name]
            tau = 1. if old == scores else kendalltau(old, scores).statistic
            overlaps = {str(GRID[i]): len(sets[i] & previous[i]) / len(sets[i] | previous[i])
                        for i in (1, 2, 4)}
            # Even local-only hosts receive physical background exposure on their new links.
            ratio = model.initial.host_total / host_total if connected else 1.
            output.append(dict(setting=name, added=count, tau=float(tau), phi=model.phi,
                               attachment="connected_local_only" if connected else "disconnected",
                               theoretical_phi_ratio=ratio, empirical_phi_ratio=model.phi / phi,
                               network_ratio=model.initial.network / network,
                               max_score_shift=float(np.max(np.abs(np.subtract(old, scores)))),
                               jaccard=overlaps))
    return output


def settings():
    for name, value, config in sensitivity_settings(0):
        if name not in ("alpha", "beta", "gamma"):
            yield name, value, replace(CONFIG, **{name: getattr(config, name)},
                                       uniform_centrality=name != "criticality_weights")
    for hops in (0, 1, 2, 3, 5):
        yield "max_cascade_hops", hops, replace(CONFIG, no_dependency=not hops, max_cascade_hops=max(1, hops))
    for eta in (0., .2, .4, .6):
        yield "availability_gate", eta, replace(CONFIG, availability_weight=eta)
    rng = np.random.default_rng(20311)
    for i in range(20):
        yield "dirichlet", i, replace(CONFIG, network_mix=float(rng.dirichlet([8, 8])[0]),
            availability_weight=float(rng.dirichlet([8, 8])[0]),
            propagation_weights=tuple(rng.dirichlet([8, 8])))


def sensitivity(job):
    _, seed = job
    scenario = scenario_from_dict(generate(120, seed))
    actions = actions_for(scenario)
    budgets = budgets_for(actions, GRID)
    sim = Simulator(scenario, seed+50231, trials=MODELS["M3_sim_ref"]["trials"])
    outcome = lru_cache(4096)(packed_means(sim))
    base = np.array(outcome(frozenset()))
    main = Planner(RiskModel(scenario, CONFIG), actions)
    records = []
    for name, value, config in settings():
        planner = (main if replace(config, network_mix=CONFIG.network_mix) == CONFIG
                   else Planner(RiskModel(scenario, config), actions))
        rows = {}
        for policy, portfolios in ((MAIN, planner.run(budgets, mix=config.network_mix)),
                                   ("VulRG-Static", static(planner, actions, budgets, config.network_mix))):
            data = np.array([outcome(_patches(p)) for p in portfolios]) / base
            rows[policy] = np.vstack((data[[1, 2, 4]], TRAP(data, GRID, axis=0))).tolist()
        records.append(dict(parameter=name, value=value, results=rows, mix=config.network_mix,
                            availability_gate=config.availability_weight, criticality=config.criticality_weights, propagation=config.propagation_weights))
    return dict(seed=seed, sensitivity=records, invariance=invariance(seed, actions, budgets))


def boutique_trace():
    from experiments.statistics import FRACTIONS
    scenario = load_named_scenario("Boutique")
    output = []
    sim = packed_means(Simulator(scenario, 50231, trials=MODELS["M3_sim_ref"]["trials"]))
    for prior in ("Pure-EPSS", "VulRG-EL"):
        model = RiskModel(scenario, replace(CONFIG, prior=prior))
        for mode in ("instance", "bundle"):
            actions = actions_for(scenario, mode)
            planner = Planner(model, actions)
            for grid in (GRID, FRACTIONS):
                budgets = budgets_for(actions, grid)
                oracle = exact_oracle_portfolios(model, actions, budgets)
                previous = set()
                for f, b, p in zip(grid, budgets, planner.run(budgets)):
                    optimum = oracle[b]
                    selected, optimal = set(p), set(optimum)
                    rolling, best = model.full(_patches(p)), model.full(_patches(optimum))
                    output.append(dict(prior=prior, mode=mode, schedule=f"nested_{len(grid)}",
                        fraction=float(f), budget=b, spent=_cost(p), oracle_spent=_cost(optimum),
                        actions_added=sorted(a.id for a in selected-previous),
                        locked_in=sorted(a.id for a in previous-optimal),
                        rolling_only=sorted(a.id for a in selected-optimal),
                        oracle_only=sorted(a.id for a in optimal-selected),
                        index_gap=rolling.system-best.system,
                        local_gap=rolling.host_total-best.host_total,
                        network_gap=model.phi*(rolling.network-best.network),
                        rolling_M3=sim(rolling.patched), oracle_M3=sim(best.patched)))
                    previous = selected
    return output


def switch_controls(job):
    _, seed = job
    from experiments.v5_arch_noise import evaluate, outcomes
    rows = []
    for variant, untied in (("planted", False), ("untied", True)):
        sc = scenario_from_dict(generate(120, seed, untied_relays=untied))
        actions = actions_for(sc, "instance")
        budgets = budgets_for(actions, GRID)
        for prior in ("Pure-EPSS", "Pure-CVSS"):
            model = RiskModel(sc, replace(CONFIG, prior=prior))
            planner = Planner(model, actions)
            st = static(planner, actions, budgets)
            full = planner.run(budgets)
            plans = factorial(planner, budgets, st, full)
            metrics = islice(outcomes(sc, seed), 2)
            row = evaluate(seed, actions, budgets, plans, metrics,
                           variant=variant, prior=prior, inventory=ENTERPRISE, mode="instance")
            rows.append(row)
    return rows


def combined():
    from experiments.v5_statistics import aggregate, diagnostics, floor_results, summarize, summarize_diagnostic
    legacy = [r for j in jobs() if j[2] for r in json.loads(checkpoint(j).read_text())]
    rows = [r for j in jobs() if not j[2] for r in json.loads(checkpoint(j).read_text())]
    enterprise = [r for r in rows if "diagnostics" in r]
    floors = list(floor_results(enterprise, "Enterprise-120", ("M3", "M2_cvss")))
    diagnostic = {name: summarize_diagnostic([r["diagnostic"] for r in legacy if r["name"] == name])
                  for name in ("M1_prospective", "M1_snapshot")}
    baseline, factors, align, pareto = aggregate(rows)
    for design in M1["architectures"]:
        panel = [r for j in mixed_jobs() for r in json.loads(checkpoint(j).read_text())
                 if r["design"] == design]
        floors.extend(floor_results(panel, design, ("M1_new_0.002",)))
        if design == "isolated":
            diagnostic["M1_mixed"] = summarize_diagnostic([r["diagnostics"][0] for r in panel])
        mixed_base, _, mixed_align, _ = aggregate(panel)
        baseline["results"].extend(mixed_base["results"])
        align["alignment"].extend(mixed_align["alignment"])
        del panel
    baseline.update(m1_diagnostics=diagnostic, floor_sensitivity=floors, ssvc_audit=cohorts()["ssvc_audit"],
                    diagnostic_definition="Distinct link-exposed foothold findings per snapshot, scope-adjusted strength above any exposing floor, raw EPSS quantiles, incremental singleton network gain > 0. Jaccard at 10 and 20 percent.")
    baseline.update(
        inference=dict(draws=PROTOCOL["statistical_inference"]["bootstrap_draws"],
            cluster="Paired topology seeds, M1 adds global centered Poisson CVE influences to seed totals",
            statistic="ratio of means, sequential minus comparator",
            p_raw="Two-sided absolute centered bootstrap tail with plus one in numerator and denominator",
            p_holm="Eight sequential contrasts per inventory, model, mode and primary budget",
            ci95="Percentile interval over paired clusters"),
        homer_self_evaluation="M2_epss critical_compromise for Homer-Hardening-Seq",
        realized=dict(trials=2000, hop_decay=1., quarters=M1["cohorts"], placements=M1["placement_reps"],
            source_selection=cohorts()["selection_audit"],
            signal="Day-sealed observation per CVE, external labels reserved for outcomes",
            assignment="Role and zone matched images replicated over two or three pods",
            prefix="Supplement only, known KEV ordered by EPSS per cost before sequential planning"),
        comparator_notes=dict(oracle_index="Independent frozen index optimum",
            oracle_opt="Independent loss optimum with compromise tie break and separate M3 planning draws",
            homer="EPSS hardening evaluated on both atomic modes"))
    cap_comparison = []
    for name in ("ES", "Enterprise-120", "Stress-120", "Stress-3Way"):
        for mode in ("instance", "bundle"):
            for guard in (False, True):
                suffix = "+Beam" if guard else ""
                differences = [abs(x-y) for row in rows if row["name"] == name and row["mode"] == mode
                               for policies in row["curves"].values()
                               for left, right in zip(policies["Seq+Pair"+suffix], policies["Seq+mWay"+suffix])
                               for x, y in zip(left, right)]
                cap_comparison.append(dict(inventory=name, mode=mode, guard=guard, cells=len(differences),
                                           changed=sum(x > 0 for x in differences), max_abs=max(differences)))
    sw_rows = [r for seed in SEEDS for r in json.loads(checkpoint(("SwitchCtrl", seed)).read_text())]
    extended_switches = []
    for variant in ("planted", "untied"):
        for prior in ("Pure-EPSS", "Pure-CVSS"):
            group = [r for r in sw_rows if r["variant"] == variant and r["prior"] == prior]
            for metric in ("M3", "M2_cvss"):
                extended_switches.append(
                    dict(variant=variant, prior=prior, inventory=ENTERPRISE, mode="instance", model=metric,
                         **summarize(group, metric, [x["name"] for x in PROTOCOL["planner_factorial_R3"]],
                                     factorial=True, inference=True))
                )
    factors.update(switches=PROTOCOL["planner_factorial_R3"], cap_comparison=cap_comparison,
                   extended_switches=extended_switches,
                   effects="Average marginal residual changes, interaction is the difference of differences")
    align.update(boutique=boutique_trace(), portfolio_count=DIAG["R5_fixed_cost_random_portfolios"],
                 sampling="Uniform conditional on exact cost, so partial rank equals ordinary rank",
                 M1_quarter="2024-Q1", placement_rep=0, trace_endpoints=PROTOCOL["endpoints"])
    pareto.update(diagnostics([json.loads(checkpoint(("R9", seed)).read_text()) for seed in SEEDS]))
    return baseline, factors, align, pareto


def write_payload(name, payload, *, output=None):
    path = output or OUTPUT / f"v5_{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    metadata = dict(protocol=PROTOCOL["protocol_id"], version=PROTOCOL["version"],
                    prior=CONFIG.prior, config=asdict(CONFIG), grid=GRID,
                    seeds=list(SEEDS) if name != "r6_scaling" else [5419])
    text = json.dumps(metadata | payload, indent=2, allow_nan=False) + "\n"
    path.write_text(text, encoding="utf-8")


def consolidate():
    from experiments import v5_arch_noise, v5_walkthrough
    baseline, factors, align, pareto = combined()
    baseline.update(v5_arch_noise.supplements())
    for name, payload in (("r1_r2_baselines", baseline), ("r3_factorial", factors),
                          ("r5_alignment", align), ("r9_pareto_invariance", pareto)):
        write_payload(name, payload)
    write_payload("walkthrough", v5_walkthrough.build())
    write_payload("rq3_architecture", v5_arch_noise.summarize_architecture())
    write_payload("rq4_noise_breach", v5_arch_noise.summarize_stress())


def finish(*, skip_scaling=False):
    from experiments.v5_report import decision_report

    def read(name):
        return json.loads((OUTPUT / f"v5_{name}.json").read_text())

    if skip_scaling and not (OUTPUT / "v5_r6_scaling.json").exists():
        print("Deferred r6_scaling and decision report (--skip-scaling)")
        return
    if skip_scaling:
        scaling = read("r6_scaling")
    else:
        scaling = v5_scaling.summary()
        write_payload("r6_scaling", scaling)
    report = decision_report(read("r1_r2_baselines"), read("r3_factorial"), read("r5_alignment"),
                             scaling, read("r9_pareto_invariance"), read("walkthrough"),
                             read("rq3_architecture"), read("rq4_noise_breach"))
    (OUTPUT / "v5_decision_report.md").write_text(report, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--timing-workers", type=int, choices=[1], default=1)
    parser.add_argument("--resume", action="store_true", help="Reuse completed samples from this same audit")
    parser.add_argument("--skip-scaling", action="store_true", help="Defer single-worker timing to idle v5_scaling.py run")
    args = parser.parse_args()
    started = perf_counter()
    process(jobs(), audit, args.workers, args.resume)
    process(mixed_jobs(), mixed, args.workers, args.resume)
    process([("R9", seed) for seed in SEEDS], sensitivity, args.workers, args.resume)
    process([("SwitchCtrl", seed) for seed in SEEDS], switch_controls, args.workers, args.resume)
    from experiments import v5_arch_noise
    v5_arch_noise.run(args.workers, args.resume)
    consolidate()
    if not args.skip_scaling:
        v5_scaling.run(args.timing_workers, args.resume)
    finish(skip_scaling=args.skip_scaling)
    print(f"Elapsed seconds for this invocation {perf_counter()-started:.2f}")


if __name__ == "__main__":
    main()
