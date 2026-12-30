"""Matched service interventions, prior portability and clean-truth stress tests."""
from collections import defaultdict
from dataclasses import replace
import json
from random import Random

import numpy as np

from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from data.scenarios.synthetic_generator import generate
from experiments.architecture import _matched_scenario, FANOUTS
from experiments.evaluation import budgets_for
from experiments.homer_mulval import HomerEvaluator, homer_hardening_schedules
from experiments.noise import perturb
from experiments.policies import order_for
from experiments.simulation import RULE_STRENGTHS, Simulator
from experiments.v5_outcomes import packed_means
from experiments.v5_planner import Planner, ordered, reachability_schedule
from experiments.v5_config import EXP_NO_DEP, NO_DEP, NO_EXP, PROTOCOL
from experiments.v5_statistics import holm, DRAWS, ENDPOINTS, GRID, LABELS, SEQ, summarize
from experiments.v5_suite import (CONFIG, LEGACY, MAIN, SEEDS, MODELS, checkpoint, curves,
                                  index_plans, process)
from vulrg import RiskModel, actions_for, load_named_scenario
from vulrg.optimizer import _cost
from vulrg.scenario import scenario_from_dict

REACH, HOMER = SEQ[1], SEQ[-1]
DEPTHS = {
    MAIN: CONFIG,
    EXP_NO_DEP: replace(CONFIG, no_dependency=True),
    NO_DEP: replace(CONFIG, no_dependency=True, exposure_conditioned_local=False),
    "1-Hop": replace(CONFIG, max_cascade_hops=1),
    "2-Hop": replace(CONFIG, max_cascade_hops=2),
}
ABLATIONS = {
    NO_EXP: replace(CONFIG, exposure_conditioned_local=False),
    "No-Network": replace(CONFIG, network_mix=0.),
    EXP_NO_DEP: DEPTHS[EXP_NO_DEP],
    NO_DEP: DEPTHS[NO_DEP],
    "Global-Phi+3Centrality": replace(LEGACY, exposure_conditioned_local=True),
    "Same-Host-Cascade": replace(CONFIG, cascade_mode="same_host"),
    "Legacy-AV-Foothold": replace(CONFIG, foothold_mode="legacy_av"),
    "Host-NoisyOR": replace(CONFIG, local_aggregation="noisy_or"),
}
PRIORS = ("Pure-EPSS", "Two-tier", "Pure-CVSS", "VulRG-EL")
FAULTS = dict(failover_failure_prob=.15, common_cause_prob=.10)
TRIALS = MODELS["M3_sim_ref"]["trials"]
RATES = (0., .05, .10, .15, .20, .30)
KINDS = ("missing_edges", "spurious_edges", "foothold_flips", "combined")


def outcomes(scenario, seed, pi=0., faults=None, homer_faults=None):
    options = faults or {}
    homer_options = options if homer_faults is None else homer_faults
    sim = Simulator(scenario, seed+50231, trials=TRIALS, internal_foothold_prob=pi, **options)
    mean = packed_means(sim)
    yield "M3", lambda sets: np.array(list(map(mean, sets)))
    if not pi:
        for name, mode in (("M2_cvss", "cvss_expl"), ("M2_epss", "epss")):
            yield name, HomerEvaluator(scenario, atomic_mode=mode, strict_exact=True, **homer_options).evaluate_many


def evaluate(seed, actions, budgets, schedules, metrics, **tags):
    return dict(seed=seed, budgets=budgets, minimum=min(a.cost for a in actions),
                curves={key: curves(schedules, budgets, fn) for key, fn in metrics}, **tags)


def external(model, actions, budgets):
    return {REACH: reachability_schedule(model, actions, budgets),
            HOMER: homer_hardening_schedules(model.scenario, actions, budgets, strict_exact=True)}


def omission_plans(base, scenario, actions, budgets, seed, count):
    added = scenario.dependencies[len(base.dependencies):]
    if count == 1 and added[0].prerequisite != "a0006.service":
        raise ValueError("Missing broker dependency")
    random_arcs = Random(70100+seed).sample(base.dependencies, count)
    for label, removed in (("Provider omission", added[:count]), ("Random omission", random_arcs)):
        observed = replace(scenario, dependencies=tuple(d for d in scenario.dependencies if d not in removed))
        if len(scenario.dependencies) - len(observed.dependencies) != count:
            raise ValueError("Mismatched omission count")
        yield label, Planner(RiskModel(observed, CONFIG), actions).run(budgets)


def architecture(job):
    _, seed = job
    boutique = seed == 0
    base = load_named_scenario("Boutique") if boutique else scenario_from_dict(generate(120, seed))
    designs = [("Boutique", 0)] if boutique else [
        ("isolated", 0), ("shared_transitive", 8), ("shared_two_brokers", 8),
        ("shared_redundant", 8),
        ("shared_spof_dos", 8), ("shared_transitive_dos", 8),
        ("shared_two_brokers_dos", 8), ("shared_redundant_dos", 8),
        ("shared_spof_leaf", 8), ("shared_transitive_leaf", 8),
        ("shared_two_brokers_leaf", 8), ("shared_redundant_leaf", 8),
        *(("shared_spof", f) for f in FANOUTS if f)]
    cached = {}
    rows = []
    for design, fanout in designs:
        s = _matched_scenario(base, seed, design, fanout)
        models = {k: RiskModel(s, cfg) for k, cfg in DEPTHS.items()}
        noexp_model = RiskModel(s, replace(CONFIG, exposure_conditioned_local=False))
        variant = "dos" if design.endswith("_dos") else "leaf" if design.endswith("_leaf") else "std"
        for mode in ("instance", "bundle"):
            actions = actions_for(s, mode)
            budgets = budgets_for(actions, GRID)
            model = models[MAIN]
            key = mode, variant
            if key not in cached:
                cached[key] = external(model, actions, budgets)
                cached[key][EXP_NO_DEP] = Planner(models[EXP_NO_DEP], actions).run(budgets)
                cached[key][NO_DEP] = Planner(models[NO_DEP], actions).run(budgets)
            planner = Planner(model, actions)
            plans = {MAIN: planner.run(budgets), "VulRG-0.75": planner.run(budgets, mix=.75),
                     NO_EXP: Planner(noexp_model, actions).run(budgets),
                     "AttackGraph-Only-Seq": planner.run(budgets, mix=1., attack=True, beam=False),
                     "EPSS": ordered(order_for(model, actions, "EPSS"), budgets)}
            for k in ("1-Hop", "2-Hop"):
                plans[k] = Planner(models[k], actions).run(budgets)
            plans.update(cached[key])
            plans["Oracle-Index"] = index_plans(model, actions, budgets, ())
            tags = dict(mode=mode, design=design, fanout=fanout)
            if fanout == 8 and design in ("shared_transitive", "shared_spof"):
                tags["omitted"] = 1 if design == "shared_transitive" else 24
                plans.update(omission_plans(base, s, actions, budgets, seed, tags["omitted"]))
            if boutique:
                ceilings = range(_cost(actions)+1)
                exact = index_plans(model, actions, ceilings, ())
                mismatch = [b for b, p in enumerate(exact) if set(planner.run([b])[0]) != set(p)]
                tags["single_window"] = dict(total=len(ceilings), matches=len(ceilings)-len(mismatch),
                                              mismatched_budgets=mismatch, includes_zero=True)
            rows.append(evaluate(seed, actions, budgets, plans, outcomes(s, seed), **tags))
            if design.removeprefix("shared_") in ("redundant", "redundant_dos", "redundant_leaf"):
                tags["design"] = design + "_faults"
                rows.append(evaluate(seed, actions, budgets, plans, outcomes(s, seed, faults=FAULTS), **tags))
    return rows


def misspecification(job):
    """Hold locked nominal plans fixed while changing true transfer and replica-pool probabilities."""
    _, seed = job
    rows = []
    base = scenario_from_dict(generate(120, seed))
    for design in ("shared_transitive", "shared_redundant"):
        scenario = _matched_scenario(base, seed, design, 8)
        ha = design == "shared_redundant"
        actions = actions_for(scenario)
        budgets = budgets_for(actions, GRID)
        model = RiskModel(scenario, CONFIG)
        planner = Planner(model, actions)
        plans = {MAIN: planner.run(budgets),
                 SEQ[2]: planner.run(budgets, mix=1., attack=True, beam=False),
                 REACH: reachability_schedule(model, actions, budgets)}
        rng = Random(92300+seed)
        unit = [rng.uniform(-1., 1.) for _ in range(len(scenario.dependencies)+1)]
        for delta in PROTOCOL["diagnostics"]["misspecification"]:
            def multiplier(i):
                return 1 + (float(delta[:-1])/100 if isinstance(delta, str) else delta * unit[i])
            fault_opts = {}
            if ha:
                if delta == 0:
                    fault_opts = dict(FAULTS)
                else:
                    # Preserve the shared cause and scale the combined fault probability exactly.
                    common = FAULTS["common_cause_prob"]
                    fault = 1 - (1-common)*(1-FAULTS["failover_failure_prob"])
                    fault_opts = dict(common_cause_prob=common,
                                      failover_failure_prob=(fault*multiplier(-1)-common)/(1-common))
            if delta == 0:
                sim_opts, homer_opts = dict(fault_opts), dict(fault_opts)
            else:
                sim_rates = [min(.98, max(.05, max(RULE_STRENGTHS[r] for r in d.rules) * multiplier(i)))
                             for i, d in enumerate(scenario.dependencies)]
                homer_rates = [min(.98, max(.05, d.tau * multiplier(i)))
                               for i, d in enumerate(scenario.dependencies)]
                sim_opts = fault_opts | dict(transfer_rates=sim_rates)
                homer_opts = fault_opts | dict(transfer_rates=homer_rates)
            metrics = ((m, f) for m, f in outcomes(scenario, seed, faults=sim_opts, homer_faults=homer_opts)
                       if m != "M2_epss")
            rows.append(evaluate(seed, actions, budgets, plans, metrics,
                                 design=design+"_faults" if ha else design, delta=delta))
    return rows


def portability(job):
    _, seed = job
    s = scenario_from_dict(generate(120, seed))
    results = []
    for mode in ("instance", "bundle"):
        actions = actions_for(s, mode)
        budgets = budgets_for(actions, GRID)
        plans = {}
        for prior in PRIORS:
            model = RiskModel(s, replace(CONFIG, prior=prior))
            plans[prior] = Planner(model, actions).run(budgets)
            plans[prior + " only"] = ordered(order_for(model, actions, "Prior-Only"), budgets)
        for label, cfg in ABLATIONS.items():
            plans[label] = Planner(RiskModel(s, cfg), actions).run(budgets)
        results.append(evaluate(seed, actions, budgets, plans, outcomes(s, seed), mode=mode))
    return results


def stress(job):
    _, seed = job
    raw = generate(120, seed) if seed else None
    truth = scenario_from_dict(raw) if seed else load_named_scenario("ES")
    actions = actions_for(truth)
    budgets = budgets_for(actions, GRID)
    model = RiskModel(truth, CONFIG)
    planner = Planner(model, actions)
    plans = {f"lambda={x}": planner.run(budgets, mix=x) for x in (.5, .25, .75, 1.)}
    plans.update(external(model, actions, budgets))
    plans["EPSS"] = ordered(order_for(model, actions, "EPSS"), budgets)
    cases = []
    for pi in (0., .25, .5, .75):
        cases.append(evaluate(seed, actions, budgets, plans, [next(outcomes(truth, seed, pi))],
                              inventory="Enterprise-120" if seed else "ES", pi=pi))
    if not seed:
        return cases
    noise = {"EPSS": plans["EPSS"], MAIN: plans["lambda=0.5"]}
    for i, kind in enumerate(KINDS, 1):
        for rate in RATES[1:]:
            observed = perturb(raw, kind, rate, seed + 1000*i)
            noise[f"{kind}/{rate}"] = Planner(RiskModel(observed, CONFIG), actions).run(budgets)
    cases.append(evaluate(seed, actions, budgets, noise, outcomes(truth, seed)))
    return cases


def read_jobs(name, seeds):
    for seed in seeds:
        yield from json.loads(checkpoint((name, seed)).read_text())


def grouped(rows, keys):
    groups = defaultdict(list)
    for row in rows:
        for metric in row["curves"]:
            groups[metric, *(row.get(k) for k in keys)].append(row)
    for (metric, *values), group in groups.items():
        yield dict(zip(keys, values), model=metric), group


def summarize_architecture():
    results, sweep = [], []
    for tags, rows in grouped(read_jobs("Architecture", (0, *SEEDS)), ("mode", "design", "fanout")):
        model = tags["model"]
        data = summarize(rows, model, list(rows[0]["curves"][model]), inference=True, extended=True)
        for label in LABELS:
            point = data["points"][label]
            if point["feasible"] and len(rows) > 1:
                holm([point[e]["policies"][k] for e in ENDPOINTS
                      for k in (EXP_NO_DEP, "VulRG-0.75", SEQ[2], REACH, HOMER)])
        for k in ("single_window", "omitted"):
            if k in rows[0]:
                data[k] = rows[0][k]
        if tags["design"] in ("isolated", "shared_spof"):
            sweep.append(tags | data)
        if tags["fanout"] in (0, 8):
            results.append(tags | data)
    misspec = [tags | summarize(rows, tags["model"], [MAIN, SEQ[2], REACH], inference=True)
               for tags, rows in grouped(read_jobs("Transfer", SEEDS), ("design", "delta"))]
    return dict(results=results, fanout=sweep, misspecification=misspec,
                misspecification_rule="Locked nominal CONFIG planner, model-specific nominal transfer baselines scaled and clipped to [0.05, 0.98], scaled HA fault probability with shared cause held fixed", pool_faults=FAULTS, consumer_count=24,
                fanout_unit="Pods with three consumers each, zero uses the isolated design",
                inference=dict(draws=DRAWS, contrast="VulRG minus comparator, paired topology seeds",
                               family=PROTOCOL["statistical_inference"]["rq3"],
                               interval="Percentile 95%, single-system cases descriptive"),
                omission="Planner only, provider arcs or equal count drawn from intra-pod dependencies")


def supplements():
    portability, mechanisms = [], []
    for tags, rows in grouped(read_jobs("Supplement", SEEDS), ("mode",)):
        model = tags["model"]
        for prior in PRIORS:
            policies = {MAIN: prior, "Prior-Only": prior+" only"}
            data = renamed(rows, model, policies)
            portability.append(tags | dict(prior=prior) | data)
        policies = {MAIN: CONFIG.prior, **{k: k for k in ABLATIONS}}
        mechanisms.append(tags | renamed(rows, model, policies))
    return dict(portability=portability, mechanisms=mechanisms)


def renamed(rows, model, policies):
    samples = [r | dict(curves={model: {k: r["curves"][model][v] for k, v in policies.items()}})
               for r in rows]
    return summarize(samples, model, list(policies), inference=True)


def crossing(deltas):
    """First observed loss of advantage, with linear interpolation and no extrapolation."""
    if deltas[0] >= 0:
        return 0.
    for a, b, lo, hi in zip(deltas, deltas[1:], RATES, RATES[1:]):
        if a < 0 <= b:
            return lo - a*(hi-lo)/(b-a)
    return None


def summarize_stress():
    all_rows = list(read_jobs("Stress", (0, *SEEDS)))
    breach, noise, breakeven = [], [], []
    for tags, rows in grouped([r for r in all_rows if "pi" in r], ("inventory", "pi")):
        metric = tags["model"]
        breach.append(tags | summarize(rows, metric, list(rows[0]["curves"][metric]), inference=True))
    samples = [r for r in all_rows if "pi" not in r]
    for model in samples[0]["curves"]:
        for kind in KINDS:
            rates = []
            for rate in RATES:
                name = f"{kind}/{rate}" if rate else MAIN
                rates.append(dict(model=model, kind=kind, rate=rate) |
                             renamed(samples, model, {MAIN: name, "EPSS": "EPSS"}))
            noise.extend(rates)
            for label in LABELS:
                for endpoint in ENDPOINTS:
                    deltas = [r["points"][label][endpoint]["policies"]["EPSS"]["delta"] for r in rates]
                    breakeven.append(dict(model=model, kind=kind, budget=label, endpoint=endpoint,
                                          rate=crossing(deltas), deltas=deltas))
    return dict(breach=breach, noise=noise, breakeven=breakeven, rates=RATES, mode="instance",
                trials=TRIALS, evaluation="Clean outcomes, corrupted planner inputs only",
                combined="Half-rate edge removal and insertion with mitigation jitter",
                crossing="First nonnegative sequential minus EPSS residual, null if no crossing in range")


def run(workers, resume):
    process([("Architecture", s) for s in (0, *SEEDS)], architecture, workers, resume)
    process([("Transfer", s) for s in SEEDS], misspecification, workers, resume)
    process([("Supplement", s) for s in SEEDS], portability, workers, resume)
    process([("Stress", s) for s in (0, *SEEDS)], stress, workers, resume)


if __name__ == "__main__":
    import argparse
    from experiments.v5_suite import write_payload
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    run(args.workers, args.resume)
    write_payload("rq3_architecture", summarize_architecture())
    write_payload("rq4_noise_breach", summarize_stress())
