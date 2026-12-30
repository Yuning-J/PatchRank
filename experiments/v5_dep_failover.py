"""Post-hoc matched dependency and exposure factorial with fixed-plan HA controls."""
import argparse
from copy import copy
from dataclasses import replace
from itertools import islice
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np

from data.scenarios.synthetic_generator import generate
from experiments.architecture import _matched_scenario
from experiments.evaluation import budgets_for
from experiments.homer_mulval import homer_hardening_schedules
from experiments.v5_arch_noise import FAULTS, TRIALS, evaluate, outcomes
from experiments.v5_c1_c3 import ATTACK, CHECKS, EPSS, GENERIC, PRIORS, ledger, portfolio_summary
from experiments.v5_config import (ENTERPRISE, EXP, EXP_NO_DEP, HOMER, MAIN, NO_DEP, NO_EXP,
                                   OFF_PATH_DESIGNS, ON_PATH_DESIGNS, PROTOCOL, REACH, one)
from experiments.v5_planner import Planner, reachability_schedule
from experiments.v5_statistics import (DRAWS, ENDPOINTS, GRID, INDICES, LABELS, TRAP, holm, paired,
                                       summarize, summary_values, weights)
from experiments.v5_suite import CONFIG, OUTPUT, checkpoint, process, write_payload
from vulrg import RiskModel, actions_for
from vulrg.optimizer import _cost
from vulrg.scenario import can_gain_foothold, scenario_from_dict

EXTENSION = PROTOCOL["post_hoc_extensions"]
FACTORIAL = EXTENSION["matched_dependency_factorial"]
SPLITS = {name: range(lo, hi + 1) for name, (lo, hi) in FACTORIAL["splits"].items()}
POLICIES = FACTORIAL["comparators"]
NON_DEP_COMPARATORS = [EXP_NO_DEP, GENERIC, ATTACK, HOMER]
MODELS = FACTORIAL["models"]
DESIGNS = FACTORIAL["designs"]
SWEEP = EXTENSION["fixed_plan_failover_sweep"]
HA, HA_FAULTS = EXTENSION["phi_scale_control"]["design"]
REDUNDANCY_CAL = EXTENSION["redundancy_calibration"]
GAMMAS = tuple(REDUNDANCY_CAL["gammas"])
# Each pair contributes its first residual minus its second.
DEP_PAIRS = {"dep_under_exp": (MAIN, EXP_NO_DEP), "dep_under_seq": (NO_EXP, NO_DEP)}
CONTRASTS = DEP_PAIRS | {"exp_under_dep": (MAIN, NO_EXP), "exp_vs_reach": (MAIN, GENERIC)}
SCALES = {"each_own": (MAIN, EXP_NO_DEP), "both_full": (MAIN, "Exp-No-Dep@full"),
          "both_no_dep": ("VulRG@no_dep", EXP_NO_DEP)}
RED_POLICIES = {1.0: MAIN, 0.25: "VulRG@g=0.25", 0.0: "VulRG@g=0.0"}
REDUNDANCY_PAIRS = {
    "dep_g100": (MAIN, EXP_NO_DEP),
    "dep_g025": ("VulRG@g=0.25", EXP_NO_DEP),
    "dep_g000": ("VulRG@g=0.0", EXP_NO_DEP),
    "cal_025_vs_100": ("VulRG@g=0.25", MAIN),
    "cal_000_vs_100": ("VulRG@g=0.0", MAIN),
}
REPORT_INDICES = [*INDICES, GRID.index(.4)]
REPORT = [*LABELS[:-1], "40%", LABELS[-1]]
D3_INDICES = [GRID.index(.05), GRID.index(.10), GRID.index(.15), GRID.index(.20)]
D3_LABELS = ("5%", "10%", "15%", "20%", "aurc_21pt")
SIDE_FILES = {"failover_sweep": "V53Failover", "scale_control": "V53Scale", "redundancy_cal": "V53Red"}


def planning_model(scenario, prior, policy, redundancy_factor=1.0):
    config = replace(CONFIG, prior=prior, no_dependency=policy in (NO_DEP, EXP_NO_DEP),
                     exposure_conditioned_local=policy in (MAIN, EXP_NO_DEP),
                     redundancy_factor=redundancy_factor)
    return RiskModel(scenario, config)


def with_phi(model, phi):
    """Planner reads phi when compiling routes. Preserve the fitted local risks and enet0."""
    scaled = copy(model)
    scaled.phi = phi
    return scaled


def fault_rates(t):
    return {key: maximum * t for key, maximum in FAULTS.items()}


def independent_plans(scenario, prior, actions, budgets, model, planner):
    nodep = planning_model(scenario, prior, EXP_NO_DEP)
    plans = {
        NO_DEP: Planner(planning_model(scenario, prior, NO_DEP), actions).run(budgets),
        EXP_NO_DEP: Planner(nodep, actions).run(budgets),
        GENERIC: reachability_schedule(model, actions, budgets, prior=prior),
        ATTACK: planner.run(budgets, mix=1., attack=True, beam=False),
        HOMER: homer_hardening_schedules(scenario, actions, budgets, strict_exact=True,
                                         atomic_mode="epss" if prior == EPSS else "pure_cvss"),
    }
    return plans, nodep


def scale_control(full, nodep, actions, budgets):
    """Only the arm whose scale changes requires a new schedule."""
    return {"Exp-No-Dep@full": Planner(with_phi(nodep, full.phi), actions).run(budgets),
            "VulRG@no_dep": Planner(with_phi(full, nodep.phi), actions).run(budgets)}


def redundancy_control(scenario, prior, actions, budgets):
    """Vary only the planner's replica-group attenuation on 4-Replica HA."""
    return {
        RED_POLICIES[g]: Planner(planning_model(scenario, prior, MAIN, redundancy_factor=g), actions).run(budgets)
        for g in GAMMAS if g != 1.0
    }


def replica_spending(scenario, plans, budgets):
    replica_cids = {d.prerequisite for d in scenario.dependencies if d.redundancy_group is not None}
    spent = {}
    for g, pol in RED_POLICIES.items():
        spent[f"{g:.2f}"] = {
            label: sum(a.cost for a in plans[pol][idx]
                       if any(scenario.vulnerabilities[k].component in replica_cids for k in a.instances))
            for label, idx in CHECKS.items()
        }
    for key, pol in (("nodep", EXP_NO_DEP), ("seq", NO_EXP), ("nodep_seq", NO_DEP)):
        spent[key] = {
            label: sum(a.cost for a in plans[pol][idx]
                       if any(scenario.vulnerabilities[k].component in replica_cids for k in a.instances))
            for label, idx in CHECKS.items()
        }
    return spent | {"budgets": {label: budgets[idx] for label, idx in CHECKS.items()}}


def decomposition(noexp, conditioned, nodep, plans):
    """Use the unconditioned ledger per design and prior plus own conditioned indices."""
    vs = noexp.scenario.vulnerabilities
    exposure = conditioned.enet0
    median = np.median(list(exposure.values()))
    exposed = {k for keys in noexp.edge_instances.values() for k in keys}
    above = {k for edge, keys in noexp.edge_instances.items() for k in keys
             if noexp.exploit_values[k] > noexp.edge_floor(edge)}
    own = {MAIN: conditioned, EXP_NO_DEP: nodep}
    for policy in (MAIN, NO_EXP, EXP_NO_DEP, GENERIC, ATTACK):
        for label, index in CHECKS.items():
            plan = plans[policy][index]
            values = np.repeat([exposure[vs[a.id].asset] for a in plan], [a.cost for a in plan])
            fh0 = sum(a.cost for a in plan if not can_gain_foothold(vs[a.id], noexp.config.foothold_mode))
            entry = dict(policy=policy, budget=label, spent=_cost(plan), exposure=values.tolist(),
                         le_asset_median=int(np.count_nonzero(values <= median)), fh0=fh0,
                         fh_total=len(exposed), fh_above_floor=len(above), baseline=ledger(noexp, plan))
            if policy in own:
                entry["own"] = ledger(own[policy], plan)
            yield entry


def evaluate_plans(seed, scenario, actions, budgets, arms, faults=None):
    # Pool priors and controls so each distinct patch set is evaluated once per outcome.
    schedules = {(prior, p): plan for prior, arm in arms.items() for p, plan in arm.items()}
    metrics = islice(outcomes(scenario, seed, faults=faults), len(MODELS))
    row = evaluate(seed, actions, budgets, schedules, metrics)
    if list(row["curves"]) != MODELS:
        raise ValueError("Outcome models differ from the extension protocol")
    return row


def project(row, policies, **tags):
    curves = {metric: {prior: {p: values[prior, p] for p in policies} for prior in PRIORS}
              for metric, values in row["curves"].items()}
    return row | tags | dict(curves=curves)


def failover_sweep(seed, scenario, actions, budgets, arms, endpoints):
    fixed = {prior: {p: arm[p] for p in (MAIN, EXP_NO_DEP, NO_EXP, NO_DEP)} for prior, arm in arms.items()}
    for t in SWEEP["t_grid"]:
        rates = fault_rates(t)
        row = endpoints.get(t)
        if row is None:
            row = evaluate_plans(seed, scenario, actions, budgets, fixed, rates)
        yield project(row, fixed[EPSS], design=HA, t=t, **rates)


def dep_failover_seed(job):
    _, seed = job
    base = scenario_from_dict(generate(120, seed))
    cached = {}
    result = dict(seed=seed, matched=[], decomposition=[], failover_sweep=[],
                  scale_control=[], redundancy_cal=[], redundancy_spending=[])
    for design in DESIGNS:
        if design.endswith("_faults"):
            continue
        # _matched_scenario checks equality modulo dependencies, with separate DoS and Leaf variants.
        scenario = _matched_scenario(base, seed, design, 0 if design == "isolated" else 8)
        actions = actions_for(scenario)
        budgets = budgets_for(actions, GRID)
        arms = {}
        variant = "dos" if design.endswith("_dos") else "leaf" if design.endswith("_leaf") else "std"
        for prior in PRIORS:
            noexp = planning_model(scenario, prior, NO_EXP)
            full = planning_model(scenario, prior, MAIN)
            planner = Planner(noexp, actions)
            key = prior, variant
            if key not in cached:
                cached[key] = independent_plans(scenario, prior, actions, budgets, noexp, planner)
            independent, nodep = cached[key]
            plans = independent | {NO_EXP: planner.run(budgets), MAIN: Planner(full, actions).run(budgets)}
            result["decomposition"].append(dict(design=design, prior=prior, seed=seed,
                decomposition=list(decomposition(noexp, full, nodep, plans))))
            if design == HA:
                plans.update(scale_control(full, nodep, actions, budgets))
                plans.update(redundancy_control(scenario, prior, actions, budgets))
                result["redundancy_spending"].append(
                    dict(seed=seed, prior=prior, **replica_spending(scenario, plans, budgets))
                )
            arms[prior] = plans

        nominal = evaluate_plans(seed, scenario, actions, budgets, arms)
        result["matched"].append(project(nominal, POLICIES, design=design))
        if design in ("shared_redundant", "shared_redundant_dos", "shared_redundant_leaf"):
            fault_design = design + "_faults"
            faulty = evaluate_plans(seed, scenario, actions, budgets, arms, FAULTS)
            result["matched"].append(project(faulty, POLICIES, design=fault_design))
            if design == HA:
                scale_policies = tuple(dict.fromkeys(p for pair in SCALES.values() for p in pair))
                red_policies = tuple(dict.fromkeys(p for pair in REDUNDANCY_PAIRS.values() for p in pair))
                for name, row in ((HA, nominal), (HA_FAULTS, faulty)):
                    result["scale_control"].append(project(row, scale_policies, design=name))
                    result["redundancy_cal"].append(project(row, red_policies, design=name))
                result["failover_sweep"] = list(failover_sweep(
                    seed, scenario, actions, budgets, arms, {0.: nominal, 1.: faulty}))
    return result


def contrasts(rows, metric, pairs, *, factorial=False, apply_holm=None):
    """Resample paired seed differences and the common unpatched denominator together."""
    policies = list(dict.fromkeys(p for terms in pairs.values() for p in terms))
    base, data = summary_values(rows, metric, policies, REPORT_INDICES)
    values = dict(zip(policies, data.transpose(1, 0, 2, 3), strict=True))
    effects = {name: values[left] - values[right] for name, (left, right) in pairs.items()}
    if factorial:
        effects["interaction"] = effects["dep_under_exp"] - effects["dep_under_seq"]
    differences = np.stack(list(effects.values()), axis=-1)
    seeds = tuple(r["seed"] for r in rows)
    draws = weights(seeds) if len(set(seeds)) > 1 else None
    results = {}
    do_holm = factorial if apply_holm is None else apply_holm
    for i, label in enumerate(REPORT):
        eligible = np.array([i == len(REPORT_INDICES) or r["budgets"][REPORT_INDICES[i]] >= r["minimum"]
                             for r in rows])
        family = []
        point = results[label] = {}
        for j, endpoint in enumerate(ENDPOINTS):
            denominator = base[eligible, j]
            if denominator.sum() <= 0:
                point[endpoint] = None
                continue
            raw = differences[eligible, i, j]
            estimates = raw.sum(axis=0) / denominator.sum()
            samples = None
            if draws is not None:
                w = draws[:, eligible]
                norm = w @ denominator
                valid = norm > 0
                samples = (w @ raw)[valid] / norm[valid, None]
            records = point[endpoint] = {
                name: paired(float(estimates[k]), None if samples is None else samples[:, k])
                for k, name in enumerate(effects)}
            family.extend(records.values())
        if do_holm and label in CHECKS:
            holm(family)
    return results


def vs_best_non_dep_summary(rows, metric):
    """Compare VulRG against best(Exp-No-Dep, Reachability-Seq, AttackGraph-Only-Seq, Homer-Hardening-Seq)."""
    pols = [MAIN] + NON_DEP_COMPARATORS
    raw_grid = np.array([[r["curves"][metric][k] for k in pols] for r in rows])  # (n_seeds, n_pols, 21, 2)
    base = raw_grid[:, 0, 0, :]  # (n_seeds, 2)
    seeds = tuple(r["seed"] for r in rows)
    draws = weights(seeds) if len(set(seeds)) > 1 else None
    curve_out = {}
    summary_out = {}
    for j, ep in enumerate(ENDPOINTS):
        denom = base[:, j]
        if denom.sum() <= 0:
            curve_out[ep] = None
            summary_out[ep] = None
            continue
        # Normalized cohort curves at each of the 21 grid points
        ratios_21 = raw_grid[:, :, :, j].sum(axis=0) / denom.sum()  # (n_pols, 21)
        curve_rows = []
        for idx, frac in enumerate(GRID):
            comp_idx = 1 + int(np.argmin(ratios_21[1:, idx]))
            diff_raw = raw_grid[:, 0, idx, j] - raw_grid[:, comp_idx, idx, j]
            est = float(diff_raw.sum() / denom.sum())
            samples = None if draws is None else (draws @ diff_raw) / (draws @ denom)
            st = paired(est, samples)
            curve_rows.append(dict(
                fraction=float(frac), budget_pct=int(round(frac * 100)),
                best_comparator=pols[comp_idx], vulrg=float(ratios_21[0, idx]),
                best_non_dep=float(ratios_21[comp_idx, idx]),
                delta=st["delta"], ci95=st["ci95"], p_raw=st["p_raw"],
            ))
        curve_out[ep] = curve_rows
        # Summary checkpoints: 5%, 10%, 15%, 20%, aurc_21pt
        aurc_vals = TRAP(raw_grid[:, :, :, j], GRID, axis=2)  # (n_seeds, n_pols)
        aurc_ratios = aurc_vals.sum(axis=0) / denom.sum()
        ep_sum = {}
        for idx, lbl in zip(D3_INDICES, D3_LABELS[:-1], strict=True):
            c_row = curve_rows[idx]
            ep_sum[lbl] = {k: c_row[k] for k in ("best_comparator", "vulrg", "best_non_dep", "delta", "ci95", "p_raw")}
        comp_idx = 1 + int(np.argmin(aurc_ratios[1:]))
        diff_raw = aurc_vals[:, 0] - aurc_vals[:, comp_idx]
        est = float(diff_raw.sum() / denom.sum())
        samples = None if draws is None else (draws @ diff_raw) / (draws @ denom)
        st = paired(est, samples)
        ep_sum["aurc_21pt"] = dict(
            best_comparator=pols[comp_idx], vulrg=float(aurc_ratios[0]),
            best_non_dep=float(aurc_ratios[comp_idx]),
            delta=st["delta"], ci95=st["ci95"], p_raw=st["p_raw"],
        )
        summary_out[ep] = ep_sum
    return summary_out, curve_out


def matched_factorial(rows, metric, **tags):
    table = summarize(rows, metric, POLICIES, inference=True, extended=True)
    tests = contrasts(rows, metric, CONTRASTS, factorial=True)
    for label, point in table["points"].items():
        if point["feasible"]:
            for endpoint in ENDPOINTS:
                point[endpoint]["contrasts"] = tests[label][endpoint]
    vs_best, vs_best_curves = vs_best_non_dep_summary(rows, metric)
    return dict(**tags, model=metric, mode="instance", reference=MAIN, bootstrap_draws=DRAWS,
                vs_best_non_dep=vs_best, vs_best_non_dep_curves=vs_best_curves, **table)


def summarize_decomposition(rows):
    groups = zip(*(r["decomposition"] for r in rows), strict=True)
    for summary, group in zip(portfolio_summary(rows), groups, strict=True):
        yield summary | dict(
            prior=rows[0]["prior"], fh_total=sum(r["fh_total"] for r in group),
            fh_above_floor=sum(r["fh_above_floor"] for r in group),
            spend_pct_le_median=100 * summary["le_asset_median"],
            spend_pct_lt_005=100 * summary["lt_005"], spend_pct_fh0=100 * summary["fh0"],
            channel_shares={k: summary["baseline"][field + "_share"]
                            for k, field in zip("DIN", ("direct", "indirect", "network"))})


def direction_counts(tables, splits):
    """Count signs across all shared, on-path, off-path, distinct-planning, and HA-fault cells."""
    def count(cells, label, endpoint, name):
        if name == "vs_best_non_dep":
            if label not in D3_LABELS:
                return None
            records = [r["vs_best_non_dep"][endpoint][label] for r in cells]
        else:
            records = [r["points"][label][endpoint]["contrasts"][name] for r in cells]
        return dict(cells=len(records), negative=sum(x["delta"] < 0 for x in records),
                    positive=sum(x["delta"] > 0 for x in records), zero=sum(x["delta"] == 0 for x in records),
                    below_zero=sum(x["ci95"] is not None and x["ci95"][1] < 0 for x in records),
                    above_zero=sum(x["ci95"] is not None and x["ci95"][0] > 0 for x in records))

    shared = [r for r in tables if r["design"] != "isolated"]
    on_path_set = set(ON_PATH_DESIGNS)
    off_path_set = set(OFF_PATH_DESIGNS)
    groups = {s: [s] for s in splits}
    if "primary" in splits and "second" in splits:
        groups["primary+second"] = ["primary", "second"]
    for split, members in groups.items():
        for prior in PRIORS:
            cells = [r for r in shared if r["split"] in members and r["prior"] == prior]
            distinct = [r for r in cells if not r["design"].endswith("_faults")]
            on_path = [r for r in cells if r["design"] in on_path_set]
            off_path = [r for r in cells if r["design"] in off_path_set]
            faults = [r for r in cells if r["design"].endswith("_faults")]
            panels_map = (("shared", cells), ("distinct_planning", distinct),
                          ("on_path", on_path), ("off_path", off_path), ("ha_faults", faults))
            for label in REPORT:
                row = dict(split=split, prior=prior, budget=label)
                for endpoint in ENDPOINTS:
                    names = (*CONTRASTS, "interaction", "vs_best_non_dep")
                    row[endpoint] = {key: {n: count(panel, label, endpoint, n) for n in names if count(panel, label, endpoint, n) is not None}
                                     for key, panel in panels_map}
                yield row


def save_seed(job):
    """Publish both control files before process() marks this seed complete."""
    result = dep_failover_seed(job)
    for section, prefix in SIDE_FILES.items():
        path = checkpoint((prefix, job[1]))
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(result.pop(section), allow_nan=False, separators=(",", ":")))
        tmp.replace(path)
    return result


def load_seed(seed):
    row = json.loads(checkpoint(("V53Ext", seed)).read_text())
    for section, prefix in SIDE_FILES.items():
        row[section] = json.loads(checkpoint((prefix, seed)).read_text())
    if row["seed"] != seed or any(r["seed"] != seed for key in ("matched", "decomposition", "redundancy_spending", *SIDE_FILES)
                                  for r in row[key]):
        raise ValueError(f"Mismatched checkpoints for seed {seed}")
    return row


def panels(seeds, section, keys, expected):
    groups = {}
    for seed in seeds:
        for row in seed[section]:
            key = tuple(row[k] for k in keys)
            groups.setdefault(key, []).append(row)
    if set(groups) != set(expected):
        raise ValueError(f"Unexpected {section} panel")
    for key, rows in groups.items():
        if [r["seed"] for r in rows] != [s["seed"] for s in seeds]:
            raise ValueError((section, key, "Incomplete seed panel"))
        yield dict(zip(keys, key, strict=True)), rows


def budget_interaction(rows, metric, pair):
    """Compute paired (20% - 10%) calibration interactions on 4-Replica HA."""
    left, right = pair
    idx10, idx20 = CHECKS["10%"], CHECKS["20%"]
    base, data = summary_values(rows, metric, (left, right), (idx10, idx20))
    seeds = tuple(r["seed"] for r in rows)
    draws = weights(seeds) if len(set(seeds)) > 1 else None
    eligible = np.array([min(r["budgets"][idx10], r["budgets"][idx20]) >= r["minimum"] for r in rows])
    out = {}
    for j, endpoint in enumerate(ENDPOINTS):
        denom = base[eligible, j]
        if denom.sum() <= 0:
            out[endpoint] = None
            continue
        raw10 = data[eligible, 0, 0, j] - data[eligible, 1, 0, j]
        raw20 = data[eligible, 0, 1, j] - data[eligible, 1, 1, j]
        raw = raw20 - raw10
        est = float(raw.sum() / denom.sum())
        samples = None
        if draws is not None:
            w = draws[:, eligible]
            norm = w @ denom
            valid = norm > 0
            samples = (w @ raw)[valid] / norm[valid]
        out[endpoint] = paired(est, samples)
    return out


def assemble(splits=tuple(SPLITS)):
    payload = dict(extension_version=EXTENSION["version"], version=PROTOCOL["version"],
                   splits={s: list(SPLITS[s]) for s in splits}, seeds=[i for s in splits for i in SPLITS[s]],
                   inventory=ENTERPRISE, mode="instance", trials=TRIALS, atomic_mode="cvss_expl",
                   inference=dict(draws=DRAWS, statistic="Paired residual ratios of means, lower is better",
                                  family="Five contrasts x two endpoints separately at 10% and 20% per split, prior, design and model",
                                  budget_interaction_family="Twelve exploratory Ideal-HA M3 (20% minus 10%) cal_025_vs_100 contrasts across three splits, two priors, and two endpoints",
                                  interval="Pointwise paired seed-cluster percentile 95%"),
                   decomposition_rule="Cost-pooled spend percentages, exposed foothold counts and mean within-seed D/I/N shares on the unconditioned index",
                   matched_factorial=[], failover_sweep=[], scale_control=[],
                   redundancy_calibration=[], redundancy_budget_interaction=[],
                   redundancy_spending=[], decomposition=[])
    sections = (("matched", ("design",), [(d,) for d in DESIGNS]),
                ("failover_sweep", ("design", "t"), [(HA, t) for t in SWEEP["t_grid"]]),
                ("scale_control", ("design",), [(HA,), (HA_FAULTS,)]),
                ("redundancy_cal", ("design",), [(HA,), (HA_FAULTS,)]))
    interaction_family = []
    for split in splits:
        seeds = [load_seed(i) for i in SPLITS[split]]
        for section, keys, expected in sections:
            for tags, group in panels(seeds, section, keys, expected):
                for prior in PRIORS:
                    rows = [r | dict(curves={m: r["curves"][m][prior] for m in MODELS}) for r in group]
                    for metric in MODELS:
                        info = dict(split=split, prior=prior, **tags)
                        if section == "matched":
                            payload["matched_factorial"].append(matched_factorial(rows, metric, **info))
                        else:
                            pairs = (DEP_PAIRS if section == "failover_sweep"
                                     else SCALES if section == "scale_control"
                                     else REDUNDANCY_PAIRS)
                            if section == "failover_sweep":
                                info.update(fault_rates(tags["t"]))
                            target = "redundancy_calibration" if section == "redundancy_cal" else section
                            for label, point in contrasts(rows, metric, pairs,
                                                          apply_holm=(section == "redundancy_cal")).items():
                                payload[target].append(dict(**info, model=metric, budget=label, **point))
                            if section == "redundancy_cal":
                                inter = budget_interaction(rows, metric, REDUNDANCY_PAIRS["cal_025_vs_100"])
                                entry = dict(**info, model=metric, comparison="cal_025_vs_100_20_minus_10", **inter)
                                payload["redundancy_budget_interaction"].append(entry)
                                if tags["design"] == HA and metric == "M3":
                                    for endpoint in ENDPOINTS:
                                        if inter[endpoint] is not None:
                                            interaction_family.append(inter[endpoint])
        for tags, group in panels(seeds, "redundancy_spending", ("prior",), [(p,) for p in PRIORS]):
            for label in CHECKS:
                bmean = float(np.mean([r["budgets"][label] for r in group]))
                payload["redundancy_spending"].append(dict(
                    split=split, budget=label, budget_mean=bmean, **tags,
                    replica_cost={k: float(np.mean([r[k][label] for r in group]))
                                  for k in ("1.00", "0.25", "0.00", "nodep", "seq", "nodep_seq")},
                ))
        expected = [(d, p) for d in EXTENSION["enterprise_prior_decomposition"]["designs"] for p in PRIORS]
        for _, group in panels(seeds, "decomposition", ("design", "prior"), expected):
            payload["decomposition"].extend(dict(split=split, **r) for r in summarize_decomposition(group))
    if interaction_family:
        holm(interaction_family)
    payload["direction_counts"] = list(direction_counts(payload["matched_factorial"], splits))
    return payload


def verify(payload, folder=OUTPUT):
    """Check archived instance trajectories and checkpoint estimands on overlapping cohorts."""
    tolerance = 1e-12
    checks = {}
    paths = {key: folder / f"v5_{key}.json" for key in ("c1_c3", "rq3_architecture")}
    if set(payload["splits"]) != set(SPLITS) or not all(p.exists() for p in paths.values()):
        return dict(tolerance=tolerance, archives=checks, skipped="Requires all splits and both archives")
    archives = {key: json.loads(path.read_text()) for key, path in paths.items()}
    for source, archive in archives.items():
        if archive["version"] != PROTOCOL["version"] or archive["grid"] != GRID:
            raise ValueError(f"Inconsistent protocol for {source}")

    def compare(source, ref, split, prior, policies):
        tags = dict(split=split, prior=prior, design=ref["design"], model=ref["model"])
        row = one(payload["matched_factorial"], **tags)
        stats = checks.setdefault(source, dict(cells=0, max_abs=0.))

        def check(field, actual, expected):
            a, b = np.asarray(actual, dtype=float), np.asarray(expected, dtype=float)
            if a.shape != b.shape or not np.all(np.abs(a - b) <= tolerance):
                raise ArithmeticError((source, tags, field, actual, expected))
            stats["cells"] += int(a.size)
            stats["max_abs"] = max(stats["max_abs"], float(np.max(np.abs(a - b))))

        for key in ("systems", "clusters"):
            check(key, row[key], ref[key])
        for policy in policies:
            original = REACH if policy == GENERIC and REACH in ref["trajectories"] else policy
            for e in ENDPOINTS:
                check((policy, e), row["trajectories"][policy][e], ref["trajectories"][original][e])
                for label, point in ref["points"].items():
                    a = row["points"][label][e]["policies"][policy]
                    b = point[e]["policies"][original]
                    for key in ("ratio_of_means", "per_system"):
                        check((policy, label, e, key), a[key], b[key])

    c1 = archives["c1_c3"]
    for split, key in (("primary", "primary"), ("second", "held_out")):
        for ref in c1[key]:
            compare("c1_c3", ref, split, EPSS, (MAIN, NO_EXP, EXP_NO_DEP, NO_DEP, GENERIC, ATTACK, HOMER))
    for ref in c1["factorial"]:
        if ref["inventory"] == ENTERPRISE:
            compare("c1_c3", ref, "primary", ref["prior"], (MAIN, EXP_NO_DEP, GENERIC, ATTACK, HOMER))
    for ref in archives["rq3_architecture"]["results"]:
        if ref["mode"] == "instance" and ref["design"] in DESIGNS and ref["model"] in MODELS:
            compare("rq3_architecture", ref, "primary", EPSS, (MAIN, EXP_NO_DEP, NO_EXP, NO_DEP, GENERIC, ATTACK, HOMER))
    if set(checks) != set(paths):
        raise ValueError("Missing overlapping results")
    return dict(tolerance=tolerance, archives=checks)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--fresh", action="store_true", help="Recompute all selected seed checkpoints")
    parser.add_argument("--splits", nargs="+", choices=list(SPLITS), default=list(SPLITS))
    args = parser.parse_args()
    splits = [key for key in SPLITS if key in args.splits]
    jobs = [("V53Ext", seed) for split in splits for seed in SPLITS[split]
            if args.fresh or not all(checkpoint((name, seed)).exists()
                                     for name in ("V53Ext", *SIDE_FILES.values()))]
    if jobs:
        process(jobs, save_seed, args.workers, resume=False)
    payload = assemble(splits)
    payload["verification"] = verify(payload)
    write_payload("dep_failover", payload)
    print(payload["verification"])


if __name__ == "__main__":
    main()
