"""Matched prior comparisons, exposure-conditioned patch planning and fixed-cost alignment."""
import argparse
from dataclasses import replace
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

import numpy as np

from data.scenarios.synthetic_generator import generate
from experiments.architecture import _matched_scenario
from experiments.evaluation import budgets_for
from experiments.homer_mulval import homer_hardening_schedules
from experiments.v5_arch_noise import FAULTS, evaluate, outcomes
from experiments.v5_config import DESIGNS, ENTERPRISE, HOMER, MAIN, REACH, SEQ, Data
from experiments.v5_outcomes import RealizedOutcomeSimulator, cohorts, packed_means, realized_inventory
from experiments.v5_planner import Planner, reachability_schedule
from experiments.v5_statistics import DRAWS, ENDPOINTS, GRID, LABELS, holm, summarize
from experiments.v5_suite import (CONFIG, DIAG, M1, MODELS, OUTPUT, SEEDS, alignment, checkpoint,
                                  index_plans, mixed_jobs, process, realized_curves, write_payload)
from vulrg import RiskModel, actions_for, load_named_scenario
from vulrg.optimizer import _cost, _patches
from vulrg.scenario import can_gain_foothold, scenario_from_dict

EPSS, CVSS = PRIORS = ("Pure-EPSS", "Pure-CVSS")
EXP, FIXED, MIX75 = "VulRG-Exp", "VulRG-Exp-Pi0", "VulRG-0.75"
ATTACK, GENERIC = SEQ[2], "Reachability-Seq"
FACTORIAL = [MAIN, EXP, ATTACK, GENERIC, HOMER]
ABLATION = [EXP, MAIN, MIX75, ATTACK, REACH, HOMER]
BOTH = M1["architectures"]
HELD = range(SEEDS.stop, SEEDS.stop + len(SEEDS))
RATES = (0., .25, .5, .75)
CHECKS = {"10%": GRID.index(.1), "20%": GRID.index(.2)}
WINDOW = "M1_new_0.002"
SAMPLES = 100


def schedules(scenario, actions, budgets, prior, external=None):
    model = RiskModel(scenario, replace(CONFIG, prior=prior))
    conditioned = RiskModel(scenario, replace(model.config, exposure_conditioned_local=True))
    planner = Planner(model, actions)
    exp = Planner(conditioned, actions)
    plans = {MAIN: planner.run(budgets), EXP: exp.run(budgets),
             ATTACK: planner.run(budgets, mix=1., attack=True, beam=False)}
    if external is None:
        external = {GENERIC: reachability_schedule(model, actions, budgets),
                    HOMER: homer_hardening_schedules(scenario, actions, budgets, strict_exact=True,
                                                     atomic_mode="epss" if prior == EPSS else "pure_cvss")}
    return plans | external, model, conditioned, planner, exp


def kev_counts(plans, scenario, new, pool):
    known = {k for k, v in scenario.vulnerabilities.items() if pool[v.cve]["kev_known_t0"]}
    positive = {k for k, v in scenario.vulnerabilities.items() if new[v.cve]}
    counts = {}
    for label, i in CHECKS.items():
        counts[label] = {}
        for name, schedule in plans.items():
            selected = _patches(schedule[i])
            counts[label][name] = dict(spent=_cost(schedule[i]), known=len(selected & known),
                                       positives=len(positive), patched=len(selected & positive))
    return counts


def mixed(job):
    _, seed, quarter, rep = job
    pool = cohorts()["quarters"][quarter]
    rows = []
    external = {}
    for design in BOTH:
        scenario, new = realized_inventory(seed, quarter, placement_rep=rep, architecture=design)
        actions = actions_for(scenario)
        budgets = budgets_for(actions, GRID)
        plans = {}
        for prior in PRIORS:
            arm, _, _, planner, _ = schedules(scenario, actions, budgets, prior, external.get(prior))
            # The two designs differ only in dependencies, invisible to these two comparators.
            external[prior] = {p: arm[p] for p in (GENERIC, HOMER)}
            plans.update({(prior, p): schedule for p, schedule in arm.items()})
            if prior == EPSS:
                baseline = planner
        row = dict(seed=seed, quarter=quarter, rep=rep, design=design, minimum=1, budgets=budgets,
                   curves={}, influence={}, alignment=[], diagnostics={}, positive=any(new.values()))
        for prior in PRIORS:
            arm = {p: plans[prior, p] for p in FACTORIAL}
            row["diagnostics"][prior] = kev_counts(arm, scenario, new, pool)
        all_labels = {k: pool[k]["kev_all_365d"] for k in new}
        for metric, labels, rate in ((WINDOW, new, .002), ("M1_new_0.0", new, 0.),
                                     ("M1_all_0.002", all_labels, .002)):
            sim = RealizedOutcomeSimulator(scenario, labels, seed+50231, trials=M1["trials"], p_bg=rate)
            values, effects = realized_curves(sim, plans, budgets)
            # Preserve insertion order so the influence array and policy rows stay aligned.
            row["curves"][metric] = {f"{prior}/{p}": v for (prior, p), v in values.items()}
            row["influence"][metric] = effects
            if design == "isolated" and not rep and metric == WINDOW:
                mean = packed_means(sim)
                row["alignment"] = alignment(baseline, actions, budgets,
                    {metric: lambda sets: np.array(list(map(mean, sets)))}, seed, count=SAMPLES)
        rows.append(row)
    return rows


def panel_jobs():
    return [("C13Mixed", seed, q, rep) for _, seed, q, rep in mixed_jobs()]


def ledger(model, plan):
    gain = model.reduction(model.initial, model.full(_patches(plan)))
    return {field + "_share": getattr(gain, field) / gain.total
            for field in ("direct", "indirect", "network")}


def decomposition(model, conditioned, plans):
    """Measure each instance portfolio against the same unconditioned index."""
    result = []
    vs = model.scenario.vulnerabilities
    exposure = conditioned.enet0
    median = float(np.median(list(exposure.values())))
    for name in (MAIN, EXP, ATTACK, REACH):
        for label, i in CHECKS.items():
            plan = plans[name][i]
            costs = [a.cost for a in plan]
            values = np.repeat([exposure[vs[a.id].asset] for a in plan], costs)
            fh0 = sum(a.cost for a in plan if not can_gain_foothold(vs[a.id], model.config.foothold_mode))
            entry = dict(policy=name, budget=label, spent=sum(costs), exposure=values.tolist(),
                         le_asset_median=int(np.count_nonzero(values <= median)), fh0=fh0,
                         baseline=ledger(model, plan))
            if name == EXP:
                entry["own"] = ledger(conditioned, plan)
            result.append(entry)
    return result


def portfolio_summary(rows):
    for group in zip(*(r["decomposition"] for r in rows), strict=True):
        first = group[0]
        spent = sum(r["spent"] for r in group)
        values = np.concatenate([r["exposure"] for r in group])
        q25, median, q75 = np.percentile(values, [25, 50, 75]).tolist()
        shares = {index: {k: float(np.mean([r[index][k] for r in group])) for k in first[index]}
                  for index in ("baseline", "own") if index in first}
        yield dict(design=rows[0]["design"], policy=first["policy"], budget=first["budget"],
                   seeds=len(rows), spent=spent, **shares,
                   exposure=dict(mean=float(values.mean()), p25=q25, median=median, p75=q75),
                   le_asset_median=sum(r["le_asset_median"] for r in group) / spent,
                   lt_005=float(np.mean(values < .05)), fh0=sum(r["fh0"] for r in group) / spent)


def breach(scenario, seed, inventory, actions, budgets, plans):
    for pi in RATES:
        arm = {FIXED: plans[EXP], MAIN: plans[MAIN], ATTACK: plans[ATTACK]}
        if pi:
            config = replace(CONFIG, exposure_conditioned_local=True, assumed_breach_pi=pi)
            arm[EXP] = Planner(RiskModel(scenario, config), actions).run(budgets)
        else:
            arm[EXP] = plans[EXP]
        yield evaluate(seed, actions, budgets, arm, [next(outcomes(scenario, seed, pi))],
                       inventory=inventory, pi=pi)


def enterprise(job):
    _, seed = job
    base = scenario_from_dict(generate(120, seed))
    rows = []
    primary = seed in SEEDS
    designs = DESIGNS if primary else BOTH
    for design in designs:
        if design == "shared_redundant_faults":
            continue  # Same choices as the nominal design, evaluated below.
        scenario = _matched_scenario(base, seed, design, 0 if design == "isolated" else 8)
        actions = actions_for(scenario)
        budgets = budgets_for(actions, GRID)
        plans, model, conditioned, planner, exp = schedules(scenario, actions, budgets, EPSS)
        plans[REACH] = plans.pop(GENERIC)
        plans[MIX75] = planner.run(budgets, mix=.75)
        extras = {}
        if primary and design in BOTH:
            extras["decomposition"] = decomposition(model, conditioned, plans)
            cvss = schedules(scenario, actions, budgets, CVSS)[0]
            plans.update({f"{CVSS}/{p}": arm for p, arm in cvss.items()})
            for mix in DIAG["R9_lambda_pareto_grid"]:
                plans[f"lambda={mix}"] = plans[EXP] if mix == exp.mix else exp.run(budgets, mix=mix)
            if design == "isolated":
                extras["breach"] = list(breach(scenario, seed, ENTERPRISE, actions, budgets, plans))
        for faults in ([None, FAULTS] if design == "shared_redundant" else [None]):
            metrics = outcomes(scenario, seed, faults=faults)
            rows.append(evaluate(seed, actions, budgets, plans, [next(metrics), next(metrics)],
                                 design="shared_redundant_faults" if faults else design, **extras))
    if primary:
        scenario = load_named_scenario("ES")
        actions = actions_for(scenario)
        budgets = budgets_for(actions, GRID)
        plans = schedules(scenario, actions, budgets, EPSS)[0]
        rows[0]["breach"].extend(breach(scenario, seed, "ES", actions, budgets, plans))
    return rows


def sanity():
    result = {}
    for name in ("ES", "Boutique"):
        model = RiskModel(load_named_scenario(name), replace(CONFIG, exposure_conditioned_local=True))
        result[name] = {}
        for mode in ("instance", "bundle"):
            actions = actions_for(model.scenario, mode)
            planner = Planner(model, actions)
            if name == "ES":
                order = sorted(actions, key=lambda a: (-planner.gain(0, planner.bits[a], planner.mix) / a.cost, a.id))
                plans = planner.run(budgets_for(actions, GRID))
                result[name][mode] = dict(top_actions=[a.id for a in order[:5]],
                                         selected={k: [a.id for a in plans[i]] for k, i in CHECKS.items()})
            else:
                budgets = range(_cost(actions)+1)
                optima = index_plans(model, actions, budgets, ())
                misses = [b for b, p in enumerate(optima) if set(planner.run([b])[0]) != set(p)]
                result[name][mode] = dict(total=len(budgets), matches=len(budgets)-len(misses),
                                          mismatched_budgets=misses, includes_zero=True)
    return result


def comparison(rows, metric, policies, *, factorial=False, **tags):
    table = summarize(rows, metric, policies, inference=True)
    table.update(tags, model=metric, reference=policies[0], bootstrap_draws=DRAWS, mode="instance")
    comparators = policies[2:] if factorial else policies[1:]
    # Match the protocol's separate family at each checkpoint, within prior and design.
    checkpoints = CHECKS if factorial else LABELS
    for label in checkpoints:
        point = table["points"][label]
        holm([point[e]["policies"][p] for e in ENDPOINTS if point.get(e, {}).get("policies")
              for p in comparators])
    return table


def factorial_summary(rows, metric, prior):
    mixed_panel = metric.startswith("M1")
    # Project both the curves and the corresponding influence rows into the same order.
    if mixed_panel or prior == CVSS:
        keys = [f"{prior}/{p}" for p in FACTORIAL]
    else:
        keys = [REACH if p == GENERIC else p for p in FACTORIAL]
    panel = []
    for row in rows:
        curves = row["curves"][metric]
        entry = dict(seed=row["seed"], minimum=row["minimum"], budgets=row["budgets"],
                     curves={metric: {p: curves[k] for p, k in zip(FACTORIAL, keys, strict=True)}})
        if mixed_panel:
            indices = [list(curves).index(k) for k in keys]
            entry["influence"] = {metric: {cve: [effects[i] for i in indices]
                                          for cve, effects in row["influence"][metric].items()}}
        panel.append(entry)
    table = comparison(panel, metric, FACTORIAL, factorial=True, prior=prior, design=rows[0]["design"],
                       inventory="Mixed M1" if mixed_panel else ENTERPRISE,
                       same_cvss_family=metric == "M2_cvss" and prior == CVSS)
    if mixed_panel:
        table["snapshots_with_positive"] = sum(bool(r["influence"][metric]) for r in panel)
        table["positive_deployments"] = sum(len(r["influence"][metric]) for r in panel)
    return table


def diagnostics(rows, prior):
    for label in CHECKS:
        for policy in FACTORIAL:
            counts = [r["diagnostics"][prior][label][policy] for r in rows]
            totals = {k: sum(r[k] for r in counts) for k in counts[0]}
            yield dict(prior=prior, design=rows[0]["design"], policy=policy, budget=label, snapshots=len(rows),
                       spent=totals["spent"], kev_known_t0_spent=totals["known"],
                       kev_known_t0_share=totals["known"]/totals["spent"],
                       window_new_positives=totals["positives"], positives_patched=totals["patched"],
                       positives_patched_share=totals["patched"]/totals["positives"] if totals["positives"] else None)


def rank_summary(rows, archived):
    def collect(group):
        result = []
        for label, index in CHECKS.items():
            for endpoint in ENDPOINTS:
                values = [item["rho"] for r in group for item in r["alignment"]
                          if item["fraction"] == GRID[index] and item["endpoint"] == endpoint
                          and item["rho"] is not None]
                result.append(dict(budget=label, endpoint=endpoint, snapshots=len(group), valid=len(values),
                                   mean=float(np.mean(values)) if values else None,
                                   iqr=np.quantile(values, [.25, .75]).tolist() if values else None))
        return result

    panel = [r for r in rows if r["rep"] == 0 and r["design"] == "isolated"]
    quarter = archived["M1_quarter"]
    single = [r for r in panel if r["quarter"] == quarter]
    return dict(design="isolated", placement_rep=0, model=WINDOW, prior=EPSS, portfolios=SAMPLES,
                sampling="Uniform subsets at exact spend, mean of within-snapshot Spearman coefficients",
                positive_definition="At least one deployed Window-New CVE",
                all_quarters_positive=collect([r for r in panel if r["positive"]]),
                all_quarters=collect(panel), quarter=quarter, single_quarter=collect(single),
                single_quarter_positive=collect([r for r in single if r["positive"]]),
                archived_portfolios=archived["portfolio_count"],
                archived_single_quarter=[{k: v for k, v in r.items() if k != "samples"}
                                         for r in archived["alignment"] if r["model"] == WINDOW])


def summarize_enterprise(rows, payload):
    primary = [r for r in rows if r["seed"] in SEEDS]
    for split, seeds, designs in (("primary", SEEDS, DESIGNS), ("held_out", HELD, BOTH)):
        for design in designs:
            group = [r for r in rows if r["design"] == design and r["seed"] in seeds]
            if [r["seed"] for r in group] != list(seeds):
                raise ValueError((split, design, "Incomplete seed panel"))
            for metric in ("M3", "M2_cvss"):
                payload[split].append(comparison(group, metric, ABLATION, design=design, prior=EPSS))
                if split == "primary" and design in BOTH:
                    payload["factorial"].extend(factorial_summary(group, metric, prior) for prior in PRIORS)
                    names = [f"lambda={x}" for x in DIAG["R9_lambda_pareto_grid"]]
                    payload["lambda_sweep"].append(dict(design=design, model=metric, prior=EPSS, policy=EXP,
                                                        **summarize(group, metric, names)))
            if split == "primary" and design in BOTH:
                payload["decomposition"].extend(portfolio_summary(group))
    for inventory in ("ES", ENTERPRISE):
        for pi in RATES:
            cases = [r for row in primary for r in row.get("breach", [])
                     if r["inventory"] == inventory and r["pi"] == pi]
            if [r["seed"] for r in cases] != list(SEEDS):
                raise ValueError((inventory, pi, "Incomplete breach panel"))
            payload["breach"].append(comparison(cases, "M3", [EXP, FIXED, MAIN, ATTACK],
                                                inventory=inventory, prior=EPSS, pi=pi))


def assemble(data):
    result = dict(priors=PRIORS, held_out_seeds=list(HELD), mode="instance",
                  fanout={design: 0 if design == "isolated" else 8 for design in DESIGNS},
                  exposure_rule="Frozen unpatched exposure floored by pi and remote delivery for non-foothold disruptions",
                  kev_unit="Deployed finding instances, pooled across snapshots at actual spend",
                  breach_seeds="Common simulation seeds for ES, paired topology and simulation seeds for Enterprise-120",
                  m1=dict(quarters=M1["cohorts"], placement_reps=M1["placement_reps"], trials=M1["trials"]),
                  m3_trials=MODELS["M3_sim_ref"]["trials"], m2_atomic_mode="cvss_expl", faults=FAULTS,
                  inference=dict(draws=DRAWS, statistic="Residual ratio of means, reference minus comparator",
                      cluster="Paired seeds, adding centered global positive-CVE jackknife weights for M1",
                      factorial="Holm per prior, design, model and primary budget, three comparators x two endpoints",
                      ablation="Holm per design, split, model and checkpoint, five comparators x two endpoints",
                      breach="Holm per inventory, pi and checkpoint, three comparators x two endpoints"),
                  decomposition_rule="Mean within-seed gain shares, cost-pooled instance exposure and fractions",
                  factorial=[], kev_diagnostics=[], decomposition=[], primary=[], held_out=[],
                  lambda_sweep=[], breach=[], sanity=sanity())
    panel = [row for job in panel_jobs() for row in json.loads(checkpoint(job).read_text())]
    for design in BOTH:
        group = [r for r in panel if r["design"] == design]
        if [(r["seed"], r["quarter"], r["rep"]) for r in group] != [j[1:] for j in panel_jobs()]:
            raise ValueError("Incomplete mixed panel")
        for prior in PRIORS:
            result["kev_diagnostics"].extend(diagnostics(group, prior))
            for metric in (WINDOW, "M1_new_0.0", "M1_all_0.002"):
                result["factorial"].append(factorial_summary(group, metric, prior))
    result["alignment"] = rank_summary(panel, data.align)
    rows = [row for seed in (*SEEDS, *HELD)
            for row in json.loads(checkpoint(("C13Enterprise", seed)).read_text())]
    summarize_enterprise(rows, result)
    return result


def verify(payload, data):
    """Check shared estimands, including all grid values and matched unadjusted contrasts."""
    tolerance = 1e-12
    checks = {}

    def check(source, name, actual, expected):
        diff = np.abs(np.asarray(actual) - np.asarray(expected))
        if not np.all(diff <= tolerance):
            raise ArithmeticError((source, name, actual, expected))
        stats = checks.setdefault(source, dict(cells=0, max_abs=0.))
        stats["cells"] += int(diff.size)
        stats["max_abs"] = max(stats["max_abs"], float(diff.max()))

    def compare(row, ref, source, policies):
        tags = row["design"], row["model"]
        for key in ("systems", "clusters", "positive_cve_clusters", "positive_deployments", "snapshots_with_positive"):
            if key in ref:
                check(source, (*tags, key), row[key], ref[key])
        for label in LABELS:
            for key in ("feasible", "eligible"):
                check(source, (*tags, label, key), int(row["points"][label][key]), int(ref["points"][label][key]))
        for e in ENDPOINTS:
            for p in policies:
                original = REACH if p == GENERIC else p
                check(source, (*tags, e, p), row["trajectories"][p][e], ref["trajectories"][original][e])
            for label in LABELS:
                actual = row["points"][label][e]
                expected = ref["points"][label][e]
                for key in ("positive_baselines", "mean_baseline"):
                    check(source, (*tags, e, label, key), actual[key], expected[key])
                for p in policies:
                    original = REACH if p == GENERIC else p
                    a, b = actual["policies"][p], expected["policies"][original]
                    fields = ["ratio_of_means", "per_system"]
                    # With the same reference the raw tests coincide. Holm families differ.
                    if row["reference"] == MAIN and p != MAIN:
                        fields.extend(("delta", "ci95", "p_raw", "valid_draws"))
                    for key in fields:
                        check(source, (*tags, label, e, p, key), a[key], b[key])

    for row in payload["factorial"] + payload["primary"]:
        if row["prior"] != EPSS:
            continue
        design, metric = row["design"], row["model"]
        policies = [MAIN, ATTACK, GENERIC, HOMER] if row["reference"] == MAIN else ABLATION[1:]
        if metric.startswith("M1"):
            inventory = "Realized-120" if design == "isolated" else "Realized-120 (1-Broker)"
            compare(row, data.baseline(inventory, metric), "r1_r2_baselines", policies)
        else:
            compare(row, data.design(design, model=metric), "rq3_architecture", policies)
            if design == "isolated":
                compare(row, data.baseline(model=metric), "r1_r2_baselines", [p for p in policies if p != MIX75])
    for row in payload["breach"]:
        if row["inventory"] == ENTERPRISE and row["pi"] == 0:
            row = dict(row, design="isolated")
            compare(row, data.baseline(), "r1_r2_baselines", [MAIN, ATTACK])
            compare(row, data.design("isolated"), "rq3_architecture", [MAIN, ATTACK])
    if set(checks) != {"r1_r2_baselines", "rq3_architecture"}:
        raise ValueError("Missing overlapping results")
    return dict(tolerance=tolerance, archives=checks)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--fresh", action="store_true", help="Recompute completed panel checkpoints")
    args = parser.parse_args()
    data = Data(OUTPUT)
    process(panel_jobs(), mixed, args.workers, resume=not args.fresh)
    jobs = [("C13Enterprise", seed) for seed in (*SEEDS, *HELD)]
    process(jobs, enterprise, args.workers, resume=not args.fresh)
    payload = assemble(data)
    payload["verification"] = verify(payload, data)
    write_payload("c1_c3", payload)
    print(payload["verification"])


if __name__ == "__main__":
    main()
