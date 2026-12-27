"""Run the predeclared empirical audit, with optional recovery from local checkpoints."""
import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from copy import copy
from dataclasses import asdict, replace
from functools import lru_cache
from itertools import combinations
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
from experiments.v5_config import MAIN_CONFIG, PROTOCOL
from vulrg import RiskModel, actions_for, exact_oracle_portfolios, load_named_scenario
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
    homer = homer_hardening_schedules(model.scenario, tail, room) if not prefix else None
    if prefix:
        # Condition only the exposed findings, preserving the same topology.
        patched = _patches(prefix)
        scenario = replace(model.scenario, vulnerabilities={k: v for k, v in model.scenario.vulnerabilities.items()
                                                           if k not in patched})
        homer = [p + r for p, r in zip(fixed, homer_hardening_schedules(scenario, tail, room))]
        for name in (MAIN, "AttackGraph-Only-Seq", "DepGraph-Only-Seq", "EPSS-Reachability-Seq"):
            schedules[name] = [p if b < price else row for p, b, row in zip(fixed, budgets, schedules[name])]
    schedules["Homer-Hardening-Seq"] = homer
    return schedules


def factorial(planner, budgets, static, full):
    rows = {}
    for f in PROTOCOL["planner_factorial_R3"]:
        pair, beam = f["synergy"], f["guard"]
        rows[f["name"]] = (static if not f["sequential"] else full if pair and beam else
                           planner.run(budgets, pair=pair, beam=beam))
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


def alignment(planner, actions, budgets, metrics, seed):
    result = []
    for index in (2, 4):
        portfolios = fixed_portfolios(actions, budgets[index], DIAG["R5_fixed_cost_random_portfolios"],
                                      seed + 100 * index)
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


def measures(scenario, seed, labels, prospective=False):
    metrics = {}
    trial_seed = seed + 50231
    if not prospective:
        for mode in MODELS["M2_homer_mulval"]["atomic_probability_modes"]:
            metrics["M2_" + mode] = HomerEvaluator(scenario, atomic_mode=mode).evaluate_many
    if labels is None:
        sims = [("M3", Simulator(scenario, trial_seed, trials=MODELS["M3_sim_ref"]["trials"]))]
    else:
        rates = [.002] if prospective else M1["background_unreported_rates"]
        sims = [(("M1_prospective_" if prospective else "M1_snapshot_") + str(rate),
                 RealizedOutcomeSimulator(scenario, labels, trial_seed, p_bg=rate)) for rate in rates]
    for name, simulator in sims:
        mean = lru_cache(4096)(packed_means(simulator))
        metrics[name] = lambda portfolios, mean=mean: np.array(list(map(mean, portfolios)))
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


def audit(job):
    name, seed, year = job
    labels = None
    prospective = name == "M1_prospective"
    enterprise = name == "Enterprise-120"
    stress = name == "Stress-120"
    if year:
        scenario, labels = realized_inventory(seed, year, name)
    elif enterprise:
        scenario = scenario_from_dict(generate(120, seed))
    elif stress:
        scenario = stress_inventory(seed)
    else:
        scenario = load_named_scenario(name)
    model = RiskModel(scenario, CONFIG)
    metrics = measures(scenario, seed, labels, prospective)
    result = []
    for mode in ("instance", "bundle"):
        actions = actions_for(scenario, mode)
        budgets = budgets_for(actions, GRID)
        planner = Planner(model, actions)
        row = dict(name=name, year=year, seed=seed, mode=mode, budgets=budgets,
                   minimum=min(a.cost for a in actions), curves={}, alignment=[])
        plans = {} if stress else baselines(model, actions, budgets, planner, mode)
        if not prospective and name != "OpenPLC":
            f = factorial(planner, budgets, plans.get("VulRG-Static") or static(planner, actions, budgets),
                          plans.get(MAIN) or planner.run(budgets))
            plans.update(f)
        if mode == "instance" and (enterprise or (year and not prospective)):
            for mix in DIAG["R9_lambda_pareto_grid"]:
                plans[f"lambda={mix}"] = plans[MAIN] if mix == .5 else planner.run(budgets, mix=mix)
        if enterprise and mode == "instance":
            alt = Planner(RiskModel(scenario, replace(CONFIG, local_aggregation="noisy_or")), actions)
            plans["noisy_or"] = alt.run(budgets)
        if enterprise or (year == "2024" and not prospective):
            subset = {k: v for k, v in metrics.items() if k in ("M1_snapshot_0.002", "M2_epss", "M3")
                      and (k.startswith("M1") == bool(year))}
            row["alignment"] = alignment(planner, actions, budgets, subset, seed)
        shared = None
        if year and not prospective:
            prefix = tuple(a for a in order_for(model, actions, "EPSS")
                           if any(scenario.vulnerabilities[k].kev for k in a.instances))
            shared = baselines(model, actions, budgets, planner, mode, prefix)
            row["prefix_size"] = len(prefix)
        for key, evaluate in metrics.items():
            if name in SMALL:
                oracle = evaluate
                if key == "M3":
                    mean = packed_means(Simulator(scenario, seed+150231, trials=MODELS["M3_sim_ref"]["trials"]))
                    oracle = lambda sets: np.array(list(map(mean, sets)))
                plans["Oracle-Opt"] = exact_outcome(actions, budgets, oracle)
            row["curves"][key] = curves(plans, budgets, evaluate)
            if shared is not None and key.startswith("M1"):
                row["curves"][key + "_shared"] = curves(shared, budgets, evaluate)
        result.append(row)
    return result


def jobs():
    stats = PROTOCOL["statistical_inference"]
    for name in stats["single_system_case_studies"] + stats["supplement_only_trivial_graph"]:
        yield name, 0, None
    for seed in SEEDS:
        yield "Enterprise-120", seed, None
        yield "Stress-120", seed, None
        for year in M1["cohorts"]:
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
    for count in DIAG["R9_isolated_local_hosts_added"]:
        scenario = with_isolates(seed, count)
        for name, config in settings.items():
            model = RiskModel(scenario, config)
            planner = Planner(model, actions)
            scores = [planner.gain(0, planner.bits[a], planner.mix) for a in actions]
            # Keep the experimental choice set and absolute budgets fixed.
            sets = [set(p) for p in planner.run(budgets[:5])]
            if not count:
                references[name] = scores, sets
            old, previous = references[name]
            tau = 1. if old == scores else kendalltau(old, scores).statistic
            overlaps = {str(GRID[i]): len(sets[i] & previous[i]) / len(sets[i] | previous[i])
                        for i in (1, 2, 4)}
            output.append(dict(setting=name, added=count, tau=float(tau), phi=model.phi,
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


def combined():
    from experiments.v5_statistics import aggregate, diagnostics
    rows = [r for j in jobs() for r in json.loads(checkpoint(j).read_text())]
    baseline, factors, align, pareto = aggregate(rows)
    baseline.update(
        inference=dict(draws=PROTOCOL["statistical_inference"]["bootstrap_draws"],
            cluster="topology seed, paired across policies and years",
            statistic="ratio of means, sequential minus comparator",
            p_raw="Two-sided absolute centered bootstrap tail with plus one in numerator and denominator",
            p_holm="Eight sequential contrasts per inventory, model, mode and primary budget",
            ci95="Percentile interval over paired clusters"),
        homer_self_evaluation="M2_epss critical_compromise for Homer-Hardening-Seq",
        realized=dict(trials=2000, hop_decay=1., years=M1["cohorts"],
            source_selection=cohorts()["selection_audit"],
            signal="Day-sealed observation per CVE, external labels reserved for outcomes",
            assignment="Role and zone matched images replicated over two or three pods",
            prefix="Snapshot KEV actions ordered by EPSS per cost before any remaining actions"),
        comparator_notes=dict(oracle_index="Independent frozen index optimum",
            oracle_opt="Independent loss optimum with compromise tie break and separate M3 planning draws",
            homer="EPSS hardening evaluated on both atomic modes"))
    factors.update(switches=PROTOCOL["planner_factorial_R3"],
                   effects="Average marginal residual changes, interaction is the difference of differences")
    align.update(boutique=boutique_trace(), portfolio_count=DIAG["R5_fixed_cost_random_portfolios"],
                 sampling="Uniform conditional on exact cost, so partial rank equals ordinary rank",
                 M1_year="2024", trace_endpoints=PROTOCOL["endpoints"])
    pareto.update(diagnostics([json.loads(checkpoint(("R9", seed)).read_text()) for seed in SEEDS]))
    return baseline, factors, align, pareto


def write_payload(name, payload):
    metadata = dict(protocol=PROTOCOL["protocol_id"], version=PROTOCOL["version"],
                    prior=CONFIG.prior, config=asdict(CONFIG), grid=GRID,
                    seeds=list(SEEDS) if name != "r6_scaling" else [5419])
    text = json.dumps(metadata | payload, indent=2, allow_nan=False) + "\n"
    (OUTPUT / f"v5_{name}.json").write_text(text, encoding="utf-8")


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


def finish():
    from experiments.v5_report import decision_report

    def read(name):
        return json.loads((OUTPUT / f"v5_{name}.json").read_text())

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
    args = parser.parse_args()
    started = perf_counter()
    process(jobs(), audit, args.workers, args.resume)
    process([("R9", seed) for seed in SEEDS], sensitivity, args.workers, args.resume)
    from experiments import v5_arch_noise
    v5_arch_noise.run(args.workers, args.resume)
    consolidate()
    v5_scaling.run(args.timing_workers, args.resume)
    finish()
    print(f"Elapsed seconds for this invocation {perf_counter()-started:.2f}")


if __name__ == "__main__":
    main()
