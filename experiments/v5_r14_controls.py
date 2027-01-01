"""Additive R14 verification controls: 3-slot diagnostic, 11-step replica weight sweep, and 4-cell bundle check."""
import os

for variable in ("OMP_NUM_THREADS", "VECLIB_MAXIMUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(variable, "1")

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
import json
import multiprocessing as mp
from pathlib import Path
import sys
from time import perf_counter

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np

from data.scenarios.synthetic_generator import generate
from experiments.architecture import _matched_scenario
from experiments.evaluation import budgets_for
from experiments.v5_arch_noise import FAULTS
from experiments.v5_c1_c3 import CHECKS, EPSS, PRIORS
from experiments.v5_config import DESIGNS, EXP_NO_DEP, MAIN, NO_DEP, NO_EXP, one
from experiments.v5_dep_failover import (
    HA,
    HA_FAULTS,
    MODELS,
    RED_POLICIES,
    REDUNDANCY_PAIRS,
    SPLITS,
    SWEEP,
    budget_interaction,
    contrasts,
    evaluate_plans,
    fault_rates,
    planning_model,
    project,
    redundancy_control,
    replica_spending,
)
from experiments.v5_planner import Planner
from experiments.v5_review_controls import build_alt_layout
from experiments.v5_statistics import DRAWS, ENDPOINTS, GRID, holm, paired, summarize, weights
from experiments.v5_suite import write_payload
from vulrg import actions_for
from vulrg.scenario import scenario_from_dict

SUPPLIER_COMPONENTS = {
    "shared_spof": "a0006.service",
    "shared_transitive": "a0016.service",
    "shared_two_brokers": "a0026.service",
    "alt_spof": "a0084.service",
    "alt_one_broker": "a0063.service",
    "alt_two_brokers": "a0106.service",
}
RESERVED_POLICY = "Reserved-3"
RESERVED_PAIRS = {
    "vulrg_vs_nodep": (MAIN, EXP_NO_DEP),
    "reserved_vs_nodep": (RESERVED_POLICY, EXP_NO_DEP),
    "vulrg_vs_reserved": (MAIN, RESERVED_POLICY),
}
SWEEP_RED_PAIRS = {
    "g100_vs_nodep": (MAIN, EXP_NO_DEP),
    "g025_vs_nodep": (RED_POLICIES[0.25], EXP_NO_DEP),
    "g000_vs_nodep": (RED_POLICIES[0.0], EXP_NO_DEP),
    "g025_vs_g100": (RED_POLICIES[0.25], MAIN),
}
TIGHT_GRID = tuple(GRID[:5])
TIGHT_LABELS = ("5%", "10%", "15%", "20%")
SWEEP_GRID = (GRID[0], GRID[2], GRID[4])
SWEEP_LABELS = ("10%", "20%")
BUNDLE_DESIGNS = ("shared_spof", "alt_spof", HA)
CACHE_DIR = Path(__file__).resolve().parents[1] / "results/.v5/r14-ctrl"


def _ckpt_path(job):
    return CACHE_DIR / ("_".join(map(str, job)) + ".json")


def _scenario_for(base, seed, design):
    if design.startswith("alt_"):
        return build_alt_layout(base, seed, design)
    return _matched_scenario(base, seed, design, 8)


def _reserved_schedule(scenario, base, actions, budgets, base_schedule, supplier_cid):
    added_consumers = sum(
        1 for d in scenario.dependencies if d not in base.dependencies and d.prerequisite == supplier_cid
    )
    if added_consumers != 24:
        raise ValueError(f"Expected 24 added direct consumers on {supplier_cid}, got {added_consumers}")
    reserved = tuple(a for a in actions if scenario.vulnerabilities[a.id].component == supplier_cid)
    if len(reserved) != 3 or any(a.cost != 1 for a in reserved):
        raise ValueError(f"Expected 3 unit-cost findings on {supplier_cid}, got {len(reserved)}")
    out = []
    for budget, base_plan in zip(budgets, base_schedule, strict=True):
        if budget < 3:
            out.append(base_plan)
            continue
        merged = reserved + tuple(a for a in base_plan if a not in reserved)
        out.append(merged[:budget])
    return out, reserved


def _checkpoint_summary(rows, metric, policies, labels, pairs, apply_holm=True):
    """Paired seed-cluster bootstrap ratios and contrasts across fixed budget checkpoints (no 21-pt AURC)."""
    raw = np.array([[r["curves"][metric][k] for k in policies] for r in rows])  # (n_seeds, n_pols, 1+len(labels), 2)
    base = raw[:, 0, 0, :]
    if not np.allclose(raw[:, :, 0, :], base[:, None, :], atol=1e-13, rtol=0):
        raise ValueError("Policies do not share a common baseline")
    seeds = tuple(r["seed"] for r in rows)
    draws = weights(seeds) if len(set(seeds)) > 1 else None
    points = {}
    for idx_pos, b_lbl in enumerate(labels, 1):
        b_idx = idx_pos
        eligible = np.array([r["budgets"][b_idx] >= r["minimum"] for r in rows])
        pt = points[b_lbl] = dict(feasible=bool(eligible.any()), eligible=int(eligible.sum()))
        if not pt["feasible"]:
            continue
        family = []
        for ep_idx, ep in enumerate(ENDPOINTS):
            denom = base[eligible, ep_idx]
            vals_ep = raw[eligible, :, b_idx, ep_idx]
            ratios = vals_ep.sum(axis=0) / denom.sum()
            pol_dict = {pol: dict(ratio_of_means=float(ratios[i])) for i, pol in enumerate(policies)}
            c_dict = {}
            w = None if draws is None else draws[:, eligible]
            norm = None if w is None else w @ denom
            for cname, (left, right) in pairs.items():
                li, ri = policies.index(left), policies.index(right)
                diff_raw = vals_ep[:, li] - vals_ep[:, ri]
                est = float(diff_raw.sum() / denom.sum())
                samples = None if w is None else ((w @ diff_raw)[norm > 0] / norm[norm > 0])
                c_dict[cname] = paired(est, samples)
                family.append(c_dict[cname])
            pt[ep] = dict(policies=pol_dict, contrasts=c_dict)
        if apply_holm and family:
            holm(family)
    return dict(systems=len(rows), clusters=len(set(seeds)), points=points)


def _seed_worker(job):
    _, seed = job
    base = scenario_from_dict(generate(120, seed))
    prev_path = CACHE_DIR / f"R14Ctrl2_{seed}.json"
    prev = json.loads(prev_path.read_text()) if prev_path.exists() else None

    if prev is not None:
        version_counts = prev["cvss_counts"]
        vecs30 = prev["cvss_vecs_30"]
        vecs31 = prev["cvss_vecs_31"]
    else:
        counts = Counter()
        vset = {"3.0": set(), "3.1": set()}
        for v in base.vulnerabilities.values():
            vec = v.cvss_vector or ""
            if vec.startswith("CVSS:3.0/"):
                counts["CVSS:3.0"] += 1
                vset["3.0"].add(vec)
            elif vec.startswith("CVSS:3.1/"):
                counts["CVSS:3.1"] += 1
                vset["3.1"].add(vec)
        version_counts = dict(counts)
        vecs30 = sorted(vset["3.0"])
        vecs31 = sorted(vset["3.1"])

    # 1. Six-layout 3-slot reserved heuristic on exact rolling GRID[:5] (0, 5, 10, 15, 20%)
    reserved_rows = []
    hit_rows = []
    cached_nodep_tight = {}
    for design, supplier_cid in SUPPLIER_COMPONENTS.items():
        sc = _scenario_for(base, seed, design)
        actions = actions_for(sc, "instance")
        budgets = budgets_for(actions, TIGHT_GRID)
        family = "alt" if design.startswith("alt_") else "std"
        arms = {}
        for prior in PRIORS:
            if (family, prior) not in cached_nodep_tight:
                cached_nodep_tight[family, prior] = Planner(planning_model(sc, prior, EXP_NO_DEP), actions).run(budgets)
            nodep_plan = cached_nodep_tight[family, prior]
            vulrg_plan = Planner(planning_model(sc, prior, MAIN), actions).run(budgets)
            res_plan, res_actions = _reserved_schedule(sc, base, actions, budgets, nodep_plan, supplier_cid)
            res_set = set(res_actions)
            arms[prior] = {
                MAIN: vulrg_plan,
                EXP_NO_DEP: nodep_plan,
                RESERVED_POLICY: res_plan,
            }
            for b_lbl, b_idx in (("10%", 2), ("20%", 4)):
                hit_rows.append(dict(
                    seed=seed, design=design, prior=prior, budget=b_lbl,
                    vulrg_hit=int(any(a in res_set for a in vulrg_plan[b_idx])),
                    nodep_hit=int(any(a in res_set for a in nodep_plan[b_idx])),
                    vulrg_slots=sum(a.cost for a in vulrg_plan[b_idx] if a in res_set),
                    nodep_slots=sum(a.cost for a in nodep_plan[b_idx] if a in res_set),
                ))
        eval_row = evaluate_plans(seed, sc, actions, budgets, arms)
        reserved_rows.append(project(eval_row, (MAIN, EXP_NO_DEP, RESERVED_POLICY), design=design))

    # 2. 11-step failover sweep on 4-Replica HA planning on GRID[:5] and evaluating (0, 10, 20%)
    ha_sc = _scenario_for(base, seed, HA)
    ha_acts = actions_for(ha_sc, "instance")
    ha_plan_budgets = budgets_for(ha_acts, TIGHT_GRID)
    ha_eval_budgets = budgets_for(ha_acts, SWEEP_GRID)
    ha_arms = {}
    sweep_pols = (MAIN, EXP_NO_DEP, RED_POLICIES[0.25], RED_POLICIES[0.0])
    for prior in PRIORS:
        full_plans = {
            MAIN: Planner(planning_model(ha_sc, prior, MAIN), ha_acts).run(ha_plan_budgets),
            EXP_NO_DEP: cached_nodep_tight["std", prior],
        }
        full_plans.update(redundancy_control(ha_sc, prior, ha_acts, ha_plan_budgets))
        ha_arms[prior] = {k: [v[0], v[2], v[4]] for k, v in full_plans.items()}
    gamma_sweep_rows = []
    for t in SWEEP["t_grid"]:
        rates = fault_rates(t)
        eval_row = evaluate_plans(seed, ha_sc, ha_acts, ha_eval_budgets, ha_arms, None if t == 0.0 else rates)
        gamma_sweep_rows.append(project(eval_row, sweep_pols, design=HA, t=t, **rates))

    # 3. 4-cell bundle generalizability sweep on full 21-point GRID (reusing R14Ctrl2 if already computed)
    if prev is not None:
        bundle_rows = prev["bundle_rows"]
        bundle_redcal = prev["bundle_redcal"]
        bundle_spend = prev["bundle_spend"]
    else:
        bundle_rows = []
        bundle_redcal = []
        bundle_spend = []
        cached_nodep_bundle = {}
        for design in BUNDLE_DESIGNS:
            sc = _scenario_for(base, seed, design)
            actions = actions_for(sc, "bundle")
            budgets = budgets_for(actions, GRID)
            family = "alt" if design.startswith("alt_") else "std"
            arms = {}
            for prior in PRIORS:
                if (family, prior) not in cached_nodep_bundle:
                    cached_nodep_bundle[family, prior] = Planner(planning_model(sc, prior, EXP_NO_DEP), actions).run(budgets)
                plans = {
                    MAIN: Planner(planning_model(sc, prior, MAIN), actions).run(budgets),
                    EXP_NO_DEP: cached_nodep_bundle[family, prior],
                    NO_EXP: Planner(planning_model(sc, prior, NO_EXP), actions).run(budgets),
                    NO_DEP: Planner(planning_model(sc, prior, NO_DEP), actions).run(budgets),
                }
                if design == HA:
                    plans.update(redundancy_control(sc, prior, actions, budgets))
                    bundle_spend.append(dict(seed=seed, prior=prior, **replica_spending(sc, plans, budgets)))
                arms[prior] = plans
            nominal = evaluate_plans(seed, sc, actions, budgets, arms)
            base_pols = (MAIN, EXP_NO_DEP, NO_EXP, NO_DEP)
            bundle_rows.append(project(nominal, base_pols, design=design))
            if design == HA:
                faulty = evaluate_plans(seed, sc, actions, budgets, arms, FAULTS)
                bundle_rows.append(project(faulty, base_pols, design=HA_FAULTS))
                rnames = tuple(dict.fromkeys(p for pair_t in REDUNDANCY_PAIRS.values() for p in pair_t))
                bundle_redcal.append(project(nominal, rnames, design=HA))
                bundle_redcal.append(project(faulty, rnames, design=HA_FAULTS))

    return dict(
        seed=seed,
        cvss_counts=version_counts,
        cvss_vecs_30=vecs30,
        cvss_vecs_31=vecs31,
        reserved_rows=reserved_rows,
        hit_rows=hit_rows,
        gamma_sweep_rows=gamma_sweep_rows,
        bundle_rows=bundle_rows,
        bundle_redcal=bundle_redcal,
        bundle_spend=bundle_spend,
    )


def _group(seed_outputs, field, key_fn):
    out = {}
    for s in seed_outputs:
        for r in s[field]:
            out.setdefault(key_fn(r), []).append(r)
    for rows in out.values():
        rows.sort(key=lambda r: r["seed"])
    return out


def _project_prior(rows, prior):
    return [r | dict(curves={m: r["curves"][m][prior] for m in MODELS}) for r in rows]


def _run_parallel(jobs, workers, resume=False):
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    todo = [j for j in jobs if not (resume and _ckpt_path(j).exists())]
    if todo:
        print(f"[r14_controls] running {len(todo)} seeds on {workers} workers", flush=True)
        with ProcessPoolExecutor(max_workers=workers, mp_context=mp.get_context("spawn")) as ex:
            futs = {ex.submit(_seed_worker, j): j for j in todo}
            for i, f in enumerate(as_completed(futs), 1):
                job = futs[f]
                data = f.result()
                path = _ckpt_path(job)
                tmp = path.with_suffix(".tmp")
                tmp.write_text(json.dumps(data, allow_nan=False, separators=(",", ":")))
                tmp.replace(path)
                if i <= 3 or i % 20 == 0 or i == len(todo):
                    print(f"[r14_controls] {i}/{len(todo)} done", flush=True)
    return [json.loads(_ckpt_path(j).read_text()) for j in jobs]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    started = perf_counter()

    all_seeds = [s for sps in SPLITS.values() for s in sps]
    jobs = [("R14Ctrl3", s) for s in all_seeds]
    seed_outputs = sorted(_run_parallel(jobs, args.workers, args.resume), key=lambda r: r["seed"])

    cvss_total = Counter()
    vecs30, vecs31 = set(), set()
    for s in seed_outputs:
        cvss_total.update(s["cvss_counts"])
        vecs30.update(s["cvss_vecs_30"])
        vecs31.update(s["cvss_vecs_31"])
    cvss_audit = dict(
        counts=dict(cvss_total),
        total=sum(cvss_total.values()),
        distinct_30=len(vecs30),
        distinct_31=len(vecs31),
        distinct_total=len(vecs30 | vecs31),
    )

    # 1. Reserved 3-slot diagnostic summary
    res_by_d = _group(seed_outputs, "reserved_rows", lambda r: r["design"])
    reserved_summary = []
    for sp, seeds in SPLITS.items():
        s_set = set(seeds)
        for d in SUPPLIER_COMPONENTS:
            group = [r for r in res_by_d[d] if r["seed"] in s_set]
            for prior in PRIORS:
                hits_sub = [
                    r for s in seed_outputs if s["seed"] in s_set
                    for r in s["hit_rows"] if r["design"] == d and r["prior"] == prior
                ]
                hits_by_b = {}
                for b_lbl in ("10%", "20%"):
                    sub = [r for r in hits_sub if r["budget"] == b_lbl]
                    hits_by_b[b_lbl] = dict(
                        seeds=len(sub),
                        vulrg_hit=sum(r["vulrg_hit"] for r in sub),
                        nodep_hit=sum(r["nodep_hit"] for r in sub),
                        vulrg_mean_slots=float(np.mean([r["vulrg_slots"] for r in sub])),
                        nodep_mean_slots=float(np.mean([r["nodep_slots"] for r in sub])),
                    )
                prows = _project_prior(group, prior)
                for metric in MODELS:
                    tab = _checkpoint_summary(
                        prows, metric, (MAIN, EXP_NO_DEP, RESERVED_POLICY),
                        TIGHT_LABELS, RESERVED_PAIRS, apply_holm=True,
                    )
                    reserved_summary.append(dict(
                        split=sp, prior=prior, design=d, supplier=SUPPLIER_COMPONENTS[d],
                        model=metric, selection_hits=hits_by_b, **tab,
                    ))

    # 2. 11-step gamma_red failover sweep + sign brackets
    gs_by_t = _group(seed_outputs, "gamma_sweep_rows", lambda r: (r["design"], r["t"]))
    gamma_sweep_summary = []
    gamma_brackets = []
    for sp, seeds in SPLITS.items():
        s_set = set(seeds)
        for prior in PRIORS:
            by_t_metric = {m: [] for m in MODELS}
            for t in SWEEP["t_grid"]:
                group = [r for r in gs_by_t[HA, t] if r["seed"] in s_set]
                prows = _project_prior(group, prior)
                rates = fault_rates(t)
                for metric in MODELS:
                    tab = _checkpoint_summary(
                        prows, metric, (MAIN, EXP_NO_DEP, RED_POLICIES[0.25], RED_POLICIES[0.0]),
                        SWEEP_LABELS, SWEEP_RED_PAIRS, apply_holm=False,
                    )
                    for b_lbl in SWEEP_LABELS:
                        entry = dict(split=sp, prior=prior, design=HA, model=metric, budget=b_lbl, t=t,
                                     **rates, **{ep: tab["points"][b_lbl][ep]["contrasts"] for ep in ENDPOINTS})
                        gamma_sweep_summary.append(entry)
                        if b_lbl == "10%":
                            by_t_metric[metric].append(entry)
            for metric in MODELS:
                seq = sorted(by_t_metric[metric], key=lambda x: x["t"])
                for key in SWEEP_RED_PAIRS:
                    signs = [x["business_loss"][key]["delta"] for x in seq]
                    bracket = None
                    for i in range(len(seq) - 1):
                        if (signs[i] < 0 < signs[i + 1]) or (signs[i] > 0 > signs[i + 1]):
                            bracket = [seq[i]["t"], seq[i + 1]["t"]]
                            break
                    gamma_brackets.append(dict(
                        split=sp, prior=prior, model=metric, budget="10%", contrast=key,
                        sign_change_bracket=bracket, t0=seq[0]["business_loss"][key],
                        t1=seq[-1]["business_loss"][key],
                        all_negative=all(x["business_loss"][key]["delta"] < 0 for x in seq),
                        negative_ci_count=sum(x["business_loss"][key]["ci95"][1] < 0 for x in seq),
                    ))

    # 3. 4-cell bundle generalizability summary
    b_designs_all = ("shared_spof", "alt_spof", HA, HA_FAULTS)
    b_by_d = _group(seed_outputs, "bundle_rows", lambda r: r["design"])
    b_red_by_d = _group(seed_outputs, "bundle_redcal", lambda r: r["design"])
    bundle_matched = []
    for sp, seeds in SPLITS.items():
        s_set = set(seeds)
        for d in b_designs_all:
            group = [r for r in b_by_d[d] if r["seed"] in s_set]
            for prior in PRIORS:
                prows = _project_prior(group, prior)
                for metric in MODELS:
                    tab = summarize(prows, metric, (MAIN, EXP_NO_DEP, NO_EXP, NO_DEP), inference=False)
                    con = contrasts(prows, metric, {
                        "dep_under_exp": (MAIN, EXP_NO_DEP),
                        "dep_under_seq": (NO_EXP, NO_DEP),
                        "exp_under_dep": (MAIN, NO_EXP),
                    }, apply_holm=True)
                    for b_lbl, pt in tab["points"].items():
                        if b_lbl in con:
                            for ep in ENDPOINTS:
                                if pt.get(ep) and con[b_lbl].get(ep):
                                    pt[ep]["contrasts"] = con[b_lbl][ep]
                    bundle_matched.append(dict(split=sp, prior=prior, design=d, mode="bundle", model=metric, **tab))

    bundle_redcal = []
    bundle_inter = []
    inter_family = []
    for sp, seeds in SPLITS.items():
        s_set = set(seeds)
        for d in (HA, HA_FAULTS):
            group = [r for r in b_red_by_d[d] if r["seed"] in s_set]
            for prior in PRIORS:
                prows = _project_prior(group, prior)
                for metric in MODELS:
                    for b_lbl, point in contrasts(prows, metric, REDUNDANCY_PAIRS, apply_holm=True).items():
                        bundle_redcal.append(dict(split=sp, design=d, prior=prior, model=metric, mode="bundle", budget=b_lbl, **point))
                    inter = budget_interaction(prows, metric, REDUNDANCY_PAIRS["cal_025_vs_100"])
                    bundle_inter.append(dict(split=sp, design=d, prior=prior, model=metric, mode="bundle",
                                             comparison="cal_025_vs_100_20_minus_10", **inter))
                    if d == HA and metric == "M3":
                        for ep in ENDPOINTS:
                            if inter[ep] is not None:
                                inter_family.append(inter[ep])
    if inter_family:
        holm(inter_family)

    bundle_spend = []
    for sp, seeds in SPLITS.items():
        s_set = set(seeds)
        for prior in PRIORS:
            rows = [r for s in seed_outputs if s["seed"] in s_set for r in s["bundle_spend"] if r["prior"] == prior]
            for b_lbl in ("10%", "20%"):
                bundle_spend.append(dict(
                    split=sp, prior=prior, mode="bundle", budget=b_lbl,
                    budget_mean=float(np.mean([r["budgets"][b_lbl] for r in rows])),
                    replica_cost={k: float(np.mean([r[k][b_lbl] for r in rows]))
                                  for k in ("1.00", "0.25", "0.00", "nodep", "seq", "nodep_seq")},
                ))

    # Cross-archive numerical equivalence verification (<= 1e-12)
    root = Path(__file__).resolve().parents[1]
    dep_path = root / "results/v5_dep_failover.json"
    ctrl_path = root / "results/v5_review_controls.json"
    arch_path = root / "results/v5_rq3_architecture.json"
    max_diff = 0.0
    if dep_path.exists():
        dep_arch = json.loads(dep_path.read_text())
        dep_m = {(r["split"], r["prior"], r["design"], r["model"]): r for r in dep_arch["matched_factorial"]}
        for r in reserved_summary:
            if not r["design"].startswith("alt_"):
                ref = dep_m[r["split"], r["prior"], r["design"], r["model"]]
                for b_lbl in ("5%", "10%", "20%"):
                    for p in (MAIN, EXP_NO_DEP):
                        for ep in ENDPOINTS:
                            a = r["points"][b_lbl][ep]["policies"][p]["ratio_of_means"]
                            b = ref["points"][b_lbl][ep]["policies"][p]["ratio_of_means"]
                            max_diff = max(max_diff, abs(a - b))
        sw_m = {(r["split"], r["prior"], r["model"], r["budget"], r["t"]): r for r in dep_arch["failover_sweep"]}
        for r in gamma_sweep_summary:
            if r["prior"] == EPSS:
                ref = sw_m[r["split"], r["prior"], r["model"], r["budget"], r["t"]]
                for ep in ENDPOINTS:
                    a = r[ep]["g100_vs_nodep"]["delta"]
                    b = ref[ep]["dep_under_exp"]["delta"]
                    max_diff = max(max_diff, abs(a - b))
    if ctrl_path.exists():
        ctrl_arch = json.loads(ctrl_path.read_text())
        alt_m = {(r["split"], r["prior"], r["design"], r["model"]): r for r in ctrl_arch["alt_layout"]["matched"]}
        for r in reserved_summary:
            if r["design"].startswith("alt_"):
                ref = alt_m[r["split"], r["prior"], r["design"], r["model"]]
                for b_lbl in ("10%", "20%"):
                    for p in (MAIN, EXP_NO_DEP):
                        for ep in ENDPOINTS:
                            a = r["points"][b_lbl][ep]["policies"][p]["ratio_of_means"]
                            b = ref["points"][b_lbl][ep]["policies"][p]["ratio_of_means"]
                            max_diff = max(max_diff, abs(a - b))
    if arch_path.exists():
        arch_d = json.loads(arch_path.read_text())["results"]
        for d in ("shared_spof", HA, HA_FAULTS):
            ref = one(arch_d, mode="bundle", design=d, model="M3")
            cur = one(bundle_matched, split="primary", prior=EPSS, design=d, model="M3")
            for p in (MAIN, EXP_NO_DEP, NO_EXP, NO_DEP):
                for ep in ENDPOINTS:
                    max_diff = max(max_diff, float(np.max(np.abs(
                        np.asarray(cur["trajectories"][p][ep]) - np.asarray(ref["trajectories"][p][ep])
                    ))))
    if max_diff > 1e-12:
        raise ArithmeticError(f"Cross-archive mismatch: {max_diff}")

    payload = dict(
        extension_version="5.5-ext",
        verification=dict(max_archive_diff=max_diff),
        cvss_audit=cvss_audit,
        reserved_rule=reserved_summary,
        gamma_failover_sweep=gamma_sweep_summary,
        gamma_brackets=gamma_brackets,
        bundle_controls=dict(
            matched=bundle_matched,
            redundancy_calibration=bundle_redcal,
            redundancy_budget_interaction=bundle_inter,
            redundancy_spending=bundle_spend,
        ),
        elapsed_seconds=perf_counter() - started,
    )
    write_payload("r14_controls", payload)
    print(f"Wrote results/v5_r14_controls.json in {payload['elapsed_seconds']:.1f}s (max_diff={max_diff:.2e})")


if __name__ == "__main__":
    main()
