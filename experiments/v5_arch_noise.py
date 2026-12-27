"""Matched service interventions, prior portability and clean-truth stress tests."""
from collections import defaultdict
from dataclasses import replace
import json
from random import Random

import numpy as np

from data.scenarios.synthetic_generator import generate
from experiments.architecture import _matched_scenario, FANOUTS
from experiments.evaluation import budgets_for
from experiments.homer_mulval import HomerEvaluator, homer_hardening_schedules
from experiments.noise import perturb
from experiments.policies import order_for
from experiments.simulation import Simulator
from experiments.v5_outcomes import packed_means
from experiments.v5_planner import Planner, ordered, reachability_schedule
from experiments.v5_statistics import DRAWS, ENDPOINTS, GRID, LABELS, SEQ, summarize
from experiments.v5_suite import (CONFIG, LEGACY, MAIN, SEEDS, MODELS, checkpoint, curves,
                                  index_plans, process)
from vulrg import RiskModel, actions_for, load_named_scenario
from vulrg.optimizer import _cost
from vulrg.scenario import scenario_from_dict

REACH, HOMER = SEQ[1], SEQ[-1]
DEPTHS = {MAIN: CONFIG, "No-Dep": replace(CONFIG, no_dependency=True),
          "1-Hop": replace(CONFIG, max_cascade_hops=1), "2-Hop": replace(CONFIG, max_cascade_hops=2)}
ABLATIONS = {"No-Network": replace(CONFIG, network_mix=0.), "No-Dep": DEPTHS["No-Dep"],
             "Global-Phi+3Centrality": LEGACY, "Same-Host-Cascade": replace(CONFIG, cascade_mode="same_host"),
             "Legacy-AV-Foothold": replace(CONFIG, foothold_mode="legacy_av"),
             "Host-NoisyOR": replace(CONFIG, local_aggregation="noisy_or")}
PRIORS = ("Pure-EPSS", "Two-tier", "Pure-CVSS", "VulRG-EL")
FAULTS = dict(failover_failure_prob=.15, common_cause_prob=.10)
TRIALS = MODELS["M3_sim_ref"]["trials"]
RATES = (0., .05, .10, .15, .20, .30)
KINDS = ("missing_edges", "spurious_edges", "foothold_flips", "combined")


def outcomes(scenario, seed, pi=0., faults=None):
    options = faults or {}
    sim = Simulator(scenario, seed+50231, trials=TRIALS, internal_foothold_prob=pi, **options)
    mean = packed_means(sim)
    yield "M3", lambda sets: np.array(list(map(mean, sets)))
    if not pi:
        yield "M2_epss", HomerEvaluator(scenario, **options).evaluate_many


def evaluate(seed, actions, budgets, schedules, metrics, **tags):
    return dict(seed=seed, budgets=budgets, minimum=min(a.cost for a in actions),
                curves={key: curves(schedules, budgets, fn) for key, fn in metrics}, **tags)


def external(model, actions, budgets):
    return {REACH: reachability_schedule(model, actions, budgets),
            HOMER: homer_hardening_schedules(model.scenario, actions, budgets)}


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
        ("shared_redundant", 8), ("shared_spof_dos", 8),
        *(("shared_spof", f) for f in FANOUTS if f)]
    cached = {}
    rows = []
    for design, fanout in designs:
        s = _matched_scenario(base, seed, design, fanout)
        models = {k: RiskModel(s, cfg) for k, cfg in DEPTHS.items()}
        for mode in ("instance", "bundle"):
            actions = actions_for(s, mode)
            budgets = budgets_for(actions, GRID)
            model = models[MAIN]
            key = mode, design == "shared_spof_dos"
            if key not in cached:
                cached[key] = external(model, actions, budgets)
                cached[key]["No-Dep"] = Planner(models["No-Dep"], actions).run(budgets)
            planner = Planner(model, actions)
            plans = {MAIN: planner.run(budgets)}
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
            if design == "shared_redundant":
                tags["design"] = "shared_redundant_faults"
                rows.append(evaluate(seed, actions, budgets, plans, outcomes(s, seed, faults=FAULTS), **tags))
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
        for k in ("single_window", "omitted"):
            if k in rows[0]:
                data[k] = rows[0][k]
        if tags["design"] in ("isolated", "shared_spof"):
            sweep.append(tags | data)
        if tags["fanout"] in (0, 8):
            results.append(tags | data)
    return dict(results=results, fanout=sweep, pool_faults=FAULTS, consumer_count=24,
                fanout_unit="Pods with three consumers each, zero uses the isolated design",
                inference=dict(draws=DRAWS, contrast="VulRG-Seq minus comparator, paired topology seeds",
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
    process([("Supplement", s) for s in SEEDS], portability, workers, resume)
    process([("Stress", s) for s in (0, *SEEDS)], stress, workers, resume)
