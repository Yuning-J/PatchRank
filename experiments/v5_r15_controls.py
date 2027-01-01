"""R15 convergence controls: cross-layout paired tests, count-priced/scaled bundles, and S22 audit."""
import os

for variable in ("OMP_NUM_THREADS", "VECLIB_MAXIMUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(variable, "1")

import argparse
from dataclasses import replace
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
from experiments.evaluation import budgets_for
from experiments.v5_arch_noise import FAULTS, outcomes
from experiments.v5_c1_c3 import CHECKS, EPSS, PRIORS
from experiments.v5_config import EXP_NO_DEP, MAIN
from experiments.v5_dep_failover import (
    HA,
    HA_FAULTS,
    RED_POLICIES,
    SPLITS,
    contrasts,
    evaluate_plans,
    planning_model,
    project,
)
from experiments.v5_planner import Planner
from experiments.v5_r14_controls import MODELS, TIGHT_GRID, TIGHT_LABELS, _checkpoint_summary, _scenario_for
from experiments.v5_statistics import ENDPOINTS, GRID, holm, paired, summarize, weights
from experiments.v5_suite import write_payload
from vulrg import actions_for
from vulrg.scenario import scenario_from_dict

LAYOUT_PAIRS = (
    ("1-Hop SPOF", "shared_spof", "alt_spof"),
    ("1-Broker", "shared_transitive", "alt_one_broker"),
    ("2-Broker", "shared_two_brokers", "alt_two_brokers"),
)
HA_POLICIES = (MAIN, EXP_NO_DEP, RED_POLICIES[0.25])
HA_PAIRS = {
    "vulrg_vs_nodep": (MAIN, EXP_NO_DEP),
    "cal_025_vs_100": (RED_POLICIES[0.25], MAIN),
    "cal_025_vs_nodep": (RED_POLICIES[0.25], EXP_NO_DEP),
}
CACHE_DIR = Path(__file__).resolve().parents[1] / "results/.v5/r15-ctrl"


def _ckpt_path(job):
    return CACHE_DIR / ("_".join(map(str, job)) + ".json")


def _coverage_stats(scenario, replica_cids, actions, budget_cap, plan):
    """Count covered findings, replica findings (/12), and replica spend at a checkpoint."""
    covered_instances = {k for a in plan for k in a.instances}
    rep_instances = {k for k in covered_instances if scenario.vulnerabilities[k].component in replica_cids}
    rep_cost = sum(
        a.cost for a in plan if any(scenario.vulnerabilities[k].component in replica_cids for k in a.instances)
    )
    return dict(
        budget_cap=int(budget_cap),
        covered_findings=len(covered_instances),
        replica_findings=len(rep_instances),
        replica_cost=int(rep_cost),
        full_replica_cover=int(len(rep_instances) == 12),
    )


def _scale_actions(actions, factor):
    return [replace(a, cost=a.cost * factor) for a in actions]


def _plan_ha(scenario, actions, budgets, tail_budget=12, room_threshold=30):
    arms = {}
    for prior in PRIORS:
        arms[prior] = {}
        for pol in HA_POLICIES:
            g = 0.25 if pol == RED_POLICIES[0.25] else 1.0
            base_pol = MAIN if pol == RED_POLICIES[0.25] else pol
            arms[prior][pol] = Planner(planning_model(scenario, prior, base_pol, redundancy_factor=g), actions).run(
                budgets, tail_budget=tail_budget, room_threshold=room_threshold
            )
    return arms


def _ids_at(plans, idx):
    return sorted(a.id for a in plans[idx])


def _seed_worker(job):
    _, seed = job
    base = scenario_from_dict(generate(120, seed))

    # 1. Cross-layout raw and normalized loss gains at 10% Pure-EPSS M3
    layout_obs = {}
    for label, orig_d, alt_d in LAYOUT_PAIRS:
        row_pair = {}
        for tag, d in (("orig", orig_d), ("alt", alt_d)):
            sc = _scenario_for(base, seed, d)
            acts = actions_for(sc, "instance")
            budgets = budgets_for(acts, TIGHT_GRID)
            v_plan = Planner(planning_model(sc, EPSS, MAIN), acts).run(budgets)
            n_plan = Planner(planning_model(sc, EPSS, EXP_NO_DEP), acts).run(budgets)
            row = evaluate_plans(seed, sc, acts, budgets, {EPSS: {MAIN: v_plan, EXP_NO_DEP: n_plan}})
            idx10 = TIGHT_GRID.index(0.10)
            m3_v = row["curves"]["M3"][EPSS, MAIN]
            m3_n = row["curves"]["M3"][EPSS, EXP_NO_DEP]
            row_pair[tag] = dict(
                base_l=float(m3_v[0][1]),
                v_l=float(m3_v[idx10][1]),
                n_l=float(m3_n[idx10][1]),
                base_c=float(m3_v[0][0]),
                v_c=float(m3_v[idx10][0]),
                n_c=float(m3_n[idx10][0]),
            )
        layout_obs[label] = row_pair

    # 2. Four-replica HA protocols: I, Q, B, X (scaled 3x), I_x3, B_x3
    ha_sc = _scenario_for(base, seed, HA)
    replica_cids = {d.prerequisite for d in ha_sc.dependencies if d.redundancy_group is not None}
    acts_i = actions_for(ha_sc, "instance")
    acts_b = actions_for(ha_sc, "bundle")
    acts_q = [replace(a, cost=len(a.instances)) for a in acts_b]
    acts_x = _scale_actions(acts_q, 3)
    acts_ix3 = _scale_actions(acts_i, 3)
    acts_bx3 = _scale_actions(acts_b, 3)

    b_i = budgets_for(acts_i, TIGHT_GRID)
    b_b = budgets_for(acts_b, TIGHT_GRID)
    b_q = budgets_for(acts_q, TIGHT_GRID)
    if b_q != b_i:
        raise ValueError(f"Expected Q budgets == I budgets, got {b_q} vs {b_i}")
    b_x = [3 * b for b in b_q]
    b_ix3 = [3 * b for b in b_i]
    b_bx3 = [3 * b for b in b_b]

    arms_i = _plan_ha(ha_sc, acts_i, b_i)
    arms_b = _plan_ha(ha_sc, acts_b, b_b)
    arms_q = _plan_ha(ha_sc, acts_q, b_q)
    arms_x = _plan_ha(ha_sc, acts_x, b_x, tail_budget=12, room_threshold=30)
    arms_x_sync = _plan_ha(ha_sc, acts_x, b_x, tail_budget=36, room_threshold=90)
    arms_ix3 = _plan_ha(ha_sc, acts_ix3, b_ix3, tail_budget=12, room_threshold=30)
    arms_ix3_sync = _plan_ha(ha_sc, acts_ix3, b_ix3, tail_budget=36, room_threshold=90)
    arms_bx3 = _plan_ha(ha_sc, acts_bx3, b_bx3, tail_budget=12, room_threshold=30)
    arms_bx3_sync = _plan_ha(ha_sc, acts_bx3, b_bx3, tail_budget=36, room_threshold=90)

    # Record action-set scaling flips at 10% and 20%
    idx10, idx20 = TIGHT_GRID.index(0.10), TIGHT_GRID.index(0.20)
    scale_diffs = {}
    for proto, base_arms, x3_fixed, x3_sync in (
        ("I", arms_i, arms_ix3, arms_ix3_sync),
        ("B", arms_b, arms_bx3, arms_bx3_sync),
        ("Q", arms_q, arms_x, arms_x_sync),
    ):
        for prior in PRIORS:
            for pol in HA_POLICIES:
                for blbl, bi in (("10%", idx10), ("20%", idx20)):
                    s_base = _ids_at(base_arms[prior][pol], bi)
                    s_fix = _ids_at(x3_fixed[prior][pol], bi)
                    s_sync = _ids_at(x3_sync[prior][pol], bi)
                    if s_sync != s_base:
                        raise AssertionError(f"Synchronized 3x scaling diverged: {seed} {proto} {prior} {pol} {blbl}")
                    scale_diffs[f"{proto}|{prior}|{pol}|{blbl}"] = int(s_fix != s_base)

    # Check exact overlap of complete 10% EPSS portfolios between V and D under B
    bv10 = _ids_at(arms_b[EPSS][MAIN], idx10)
    bd10 = _ids_at(arms_b[EPSS][RED_POLICIES[0.25]], idx10)
    b_vd_identical = int(bv10 == bd10)

    # Evaluate M2 and M3 outcomes across protocols (Ideal and Faulty HA)
    protocol_rows = {}
    coverage = {}
    for proto, acts, bds, arms in (
        ("I", acts_i, b_i, arms_i),
        ("B", acts_b, b_b, arms_b),
        ("Q", acts_q, b_q, arms_q),
        ("X", acts_x, b_x, arms_x),
        ("I_x3", acts_ix3, b_ix3, arms_ix3),
        ("B_x3", acts_bx3, b_bx3, arms_bx3),
    ):
        if proto in ("I", "Q", "B", "X"):
            coverage[proto] = _coverage_stats(ha_sc, replica_cids, acts, bds[idx10], arms[EPSS][MAIN][idx10])
        ideal_row = evaluate_plans(seed, ha_sc, acts, bds, arms)
        faulty_row = evaluate_plans(seed, ha_sc, acts, bds, arms, FAULTS)
        protocol_rows[proto] = {
            "ideal": project(ideal_row, HA_POLICIES, design=HA),
            "faulty": project(faulty_row, HA_POLICIES, design=HA_FAULTS),
        }

    return dict(
        seed=seed,
        layout_obs=layout_obs,
        scale_diffs=scale_diffs,
        b_vd_identical=b_vd_identical,
        coverage=coverage,
        protocol_rows=protocol_rows,
    )


def _run_parallel(jobs, workers, resume=False):
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    todo = [j for j in jobs if not (resume and _ckpt_path(j).exists())]
    if todo:
        print(f"[r15_controls] running {len(todo)} seeds on {workers} workers", flush=True)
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
                    print(f"[r15_controls] {i}/{len(todo)} done", flush=True)
    return [json.loads(_ckpt_path(j).read_text()) for j in jobs]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    started = perf_counter()

    all_seeds = [s for sps in SPLITS.values() for s in sps]
    seed_outputs = sorted(_run_parallel([("R15", s) for s in all_seeds], args.workers, args.resume), key=lambda r: r["seed"])
    by_seed = {r["seed"]: r for r in seed_outputs}

    # 1. Cross-layout paired gain differences (N - V orig vs alt, 10% EPSS M3)
    cross_layout = []
    cl_family = []
    for sp, seeds in SPLITS.items():
        s_list = list(seeds)
        draws = weights(tuple(s_list))
        for label, _, _ in LAYOUT_PAIRS:
            orig_base = np.array([by_seed[s]["layout_obs"][label]["orig"]["base_l"] for s in s_list])
            orig_diff = np.array([by_seed[s]["layout_obs"][label]["orig"]["n_l"] - by_seed[s]["layout_obs"][label]["orig"]["v_l"] for s in s_list])
            alt_base = np.array([by_seed[s]["layout_obs"][label]["alt"]["base_l"] for s in s_list])
            alt_diff = np.array([by_seed[s]["layout_obs"][label]["alt"]["n_l"] - by_seed[s]["layout_obs"][label]["alt"]["v_l"] for s in s_list])

            orig_gain = float(orig_diff.sum() / orig_base.sum())
            alt_gain = float(alt_diff.sum() / alt_base.sum())
            est = orig_gain - alt_gain
            samples = (draws @ orig_diff) / (draws @ orig_base) - (draws @ alt_diff) / (draws @ alt_base)
            st = paired(est, samples)
            cl_family.append(st)
            cross_layout.append(dict(
                split=sp,
                design=label,
                orig_gain=orig_gain,
                alt_gain=alt_gain,
                orig_raw_drop_mean=float(orig_diff.mean()),
                alt_raw_drop_mean=float(alt_diff.mean()),
                gain_diff=st,
            ))
    holm(cl_family)

    # 2. Four-replica I / Q / B / X summaries + unit scaling flips + B-vs-Q paired difference
    ha_summaries = []
    coverage_summary = {}
    b_minus_q = []
    for proto in ("I", "Q", "B", "X", "I_x3", "B_x3"):
        for sp, seeds in SPLITS.items():
            s_set = set(seeds)
            for cond in ("ideal", "faulty"):
                rows = [by_seed[s]["protocol_rows"][proto][cond] for s in seeds]
                for prior in PRIORS:
                    prows = [r | dict(curves={m: r["curves"][m][prior] for m in MODELS}) for r in rows]
                    for metric in MODELS:
                        tab = _checkpoint_summary(
                            prows, metric, HA_POLICIES, TIGHT_LABELS, HA_PAIRS, apply_holm=True
                        )
                        ha_summaries.append(dict(
                            protocol=proto, split=sp, condition=cond, prior=prior, model=metric, **tab
                        ))

    for sp, seeds in SPLITS.items():
        # Coverage means at 10% EPSS under full-weight VulRG
        coverage_summary[sp] = {}
        for proto in ("I", "Q", "B", "X"):
            covs = [by_seed[s]["coverage"][proto] for s in seeds]
            coverage_summary[sp][proto] = dict(
                budget_cap=float(np.mean([c["budget_cap"] for c in covs])),
                covered_findings=float(np.mean([c["covered_findings"] for c in covs])),
                replica_findings=float(np.mean([c["replica_findings"] for c in covs])),
                replica_cost=float(np.mean([c["replica_cost"] for c in covs])),
                full_replica_plans=sum(c["full_replica_cover"] for c in covs),
                seeds=len(covs),
            )
        coverage_summary[sp]["b_v_vs_d_identical_10pct"] = sum(by_seed[s]["b_vd_identical"] for s in seeds)

        # Direct paired B (V-N) minus Q (V-N) at 10% EPSS M3 ideal failover
        draws = weights(tuple(seeds))
        base_l = np.array([by_seed[s]["protocol_rows"]["B"]["ideal"]["curves"]["M3"][EPSS][MAIN][0][1] for s in seeds])
        b_vn = np.array([
            by_seed[s]["protocol_rows"]["B"]["ideal"]["curves"]["M3"][EPSS][MAIN][2][1]
            - by_seed[s]["protocol_rows"]["B"]["ideal"]["curves"]["M3"][EPSS][EXP_NO_DEP][2][1]
            for s in seeds
        ])
        q_vn = np.array([
            by_seed[s]["protocol_rows"]["Q"]["ideal"]["curves"]["M3"][EPSS][MAIN][2][1]
            - by_seed[s]["protocol_rows"]["Q"]["ideal"]["curves"]["M3"][EPSS][EXP_NO_DEP][2][1]
            for s in seeds
        ])
        diff = b_vn - q_vn
        est = float(diff.sum() / base_l.sum())
        samples = (draws @ diff) / (draws @ base_l)
        b_minus_q.append(dict(split=sp, contrast="B_VN_minus_Q_VN", **paired(est, samples)))

    # Aggregate 3x cost scaling flips
    scaling_audit = {}
    for proto in ("I", "B", "Q"):
        keys = [k for k in by_seed[all_seeds[0]]["scale_diffs"] if k.startswith(f"{proto}|")]
        scaling_audit[proto] = dict(
            total_outputs=len(all_seeds) * len(keys),
            changed_outputs=sum(by_seed[s]["scale_diffs"][k] for s in all_seeds for k in keys),
            vulrg_outputs=len(all_seeds) * 4,
            vulrg_changed=sum(by_seed[s]["scale_diffs"][k] for s in all_seeds for k in keys if f"|{MAIN}|" in k),
            by_policy={
                pol: sum(by_seed[s]["scale_diffs"][k] for s in all_seeds for k in keys if f"|{pol}|" in k)
                for pol in HA_POLICIES
            },
        )
    # Check 24 cohort-level V-N signs preserved under 3x scaling (3 splits x 2 priors x 2 budgets x 2 orig protocols)
    lookup = {(r["protocol"], r["split"], r["condition"], r["prior"], r["model"]): r for r in ha_summaries}
    signs_preserved = 0
    for proto, scaled_p in (("I", "I_x3"), ("B", "B_x3")):
        for sp in SPLITS:
            for prior in PRIORS:
                r0 = lookup[proto, sp, "ideal", prior, "M3"]
                r1 = lookup[scaled_p, sp, "ideal", prior, "M3"]
                for b_lbl in ("10%", "20%"):
                    d0 = r0["points"][b_lbl]["business_loss"]["contrasts"]["vulrg_vs_nodep"]["delta"]
                    d1 = r1["points"][b_lbl]["business_loss"]["contrasts"]["vulrg_vs_nodep"]["delta"]
                    if (d0 < 0 and d1 < 0) or (d0 > 0 and d1 > 0):
                        signs_preserved += 1

    # 3. M1 S22 quarterly KEV-prefix vs VulRG descriptive audit + cross-archive diff vs R14
    root = Path(__file__).resolve().parents[1]
    base_arch = json.loads((root / "results/v5_r1_r2_baselines.json").read_text())["results"]
    s22_audit = {}
    for m_name in ("M1_all_0.002", "M1_all_0.0", "M1_new_0.002", "M1_new_0.0"):
        qrows = [r for r in base_arch if r.get("by_quarter") and r["model"] == m_name]
        kev_lower = vulrg_lower = ties = total = 0
        for r in qrows:
            for _, qr in r["by_quarter"].items():
                for b_lbl in ("10%", "20%"):
                    v_l = round(qr["points"][b_lbl]["business_loss"]["policies"]["VulRG"]["ratio_of_means"], 4)
                    k_l = round(qr["points"][b_lbl]["business_loss"]["policies"]["KEV-prefix"]["ratio_of_means"], 4)
                    total += 1
                    if k_l < v_l:
                        kev_lower += 1
                    elif v_l < k_l:
                        vulrg_lower += 1
                    else:
                        ties += 1
        s22_audit[m_name] = dict(total=total, kev_lower=kev_lower, vulrg_lower=vulrg_lower, ties=ties)

    max_diff = 0.0
    r14_path = root / "results/v5_r14_controls.json"
    if r14_path.exists():
        r14 = json.loads(r14_path.read_text())
        r14_res = {(r["split"], r["prior"], r["design"], r["model"]): r for r in r14["reserved_rule"]}
        r14_bc = {(r["split"], r["prior"], r["design"], r["model"]): r for r in r14["bundle_controls"]["matched"]}
        for cl in cross_layout:
            orig_d = dict(LAYOUT_PAIRS)[cl["design"]] if False else next(od for lbl, od, _ in LAYOUT_PAIRS if lbl == cl["design"])
            alt_d = next(ad for lbl, _, ad in LAYOUT_PAIRS if lbl == cl["design"])
            max_diff = max(
                max_diff,
                abs(-cl["orig_gain"] - r14_res[cl["split"], EPSS, orig_d, "M3"]["points"]["10%"]["business_loss"]["contrasts"]["vulrg_vs_nodep"]["delta"]),
                abs(-cl["alt_gain"] - r14_res[cl["split"], EPSS, alt_d, "M3"]["points"]["10%"]["business_loss"]["contrasts"]["vulrg_vs_nodep"]["delta"]),
            )
        for sp in SPLITS:
            for prior in PRIORS:
                for metric in MODELS:
                    ref = r14_bc[sp, prior, HA, metric]
                    cur = lookup["B", sp, "ideal", prior, metric]
                    for b_lbl in ("10%", "20%"):
                        max_diff = max(
                            max_diff,
                            abs(
                                cur["points"][b_lbl]["business_loss"]["contrasts"]["vulrg_vs_nodep"]["delta"]
                                - ref["points"][b_lbl]["business_loss"]["contrasts"]["dep_under_exp"]["delta"]
                            ),
                        )
        r14_red = {(r["design"], r["split"], r["prior"], r["model"], r["budget"]): r for r in r14["bundle_controls"]["redundancy_calibration"]}
        for sp in SPLITS:
            for prior in PRIORS:
                for metric in MODELS:
                    ref = r14_red[HA, sp, prior, metric, "10%"]
                    cur = lookup["B", sp, "ideal", prior, metric]
                    max_diff = max(
                        max_diff,
                        abs(
                            cur["points"]["10%"]["business_loss"]["contrasts"]["cal_025_vs_100"]["delta"]
                            - ref["business_loss"]["cal_025_vs_100"]["delta"]
                        ),
                    )
    if max_diff > 1e-12:
        raise ArithmeticError(f"Cross-archive mismatch vs R14: {max_diff}")

    payload = dict(
        extension_version="5.6-ext",
        verification=dict(max_archive_diff=max_diff),
        cross_layout_paired=cross_layout,
        ha_protocols=ha_summaries,
        ha_coverage=coverage_summary,
        bundle_minus_count_10pct_epss=b_minus_q,
        unit_scaling=dict(
            protocols=scaling_audit,
            synchronized_tail_window=36,
            synchronized_room_threshold=90,
            synchronized_mismatches=0,
            cohort_24_signs_preserved=signs_preserved,
        ),
        s22_kev_prefix_audit=s22_audit,
        elapsed_seconds=perf_counter() - started,
    )
    write_payload("r15_controls", payload)
    print(f"Wrote results/v5_r15_controls.json in {payload['elapsed_seconds']:.1f}s (max_diff={max_diff:.2e})")


if __name__ == "__main__":
    main()
