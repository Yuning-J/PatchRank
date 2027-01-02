"""R16 convergence controls: strict fixed-consumer layout control and Q beam-vs-ratio divergence."""
import os

for variable in ("OMP_NUM_THREADS", "VECLIB_MAXIMUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(variable, "1")

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import replace
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
import sys
from time import perf_counter

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import networkx as nx
import numpy as np

from data.scenarios.synthetic_generator import generate
from experiments.architecture import _matched_scenario
from experiments.evaluation import budgets_for
from experiments.v5_arch_noise import FAULTS, outcomes
from experiments.v5_c1_c3 import EPSS
from experiments.v5_config import EXP_NO_DEP, MAIN, OFF_PATH_DESIGNS, ON_PATH_DESIGNS
from experiments.v5_dep_failover import (
    HA,
    SPLITS,
    evaluate_plans,
    planning_model,
    with_phi,
)
from experiments.v5_planner import Planner
from experiments.v5_r14_controls import MODELS, TIGHT_GRID, _scenario_for
from experiments.v5_review_controls import _swap_component_vulns
from experiments.v5_statistics import holm, paired, weights
from experiments.v5_suite import write_payload
from vulrg import actions_for
from vulrg.scenario import Dependency, scenario_from_dict

CACHE_DIR = Path(__file__).resolve().parents[1] / "results/.v5/r16-ctrl-v4"
NONREDUNDANT_DESIGNS = tuple(d for d in ON_PATH_DESIGNS + OFF_PATH_DESIGNS if "redundant" not in d)


def _ckpt_path(job):
    return CACHE_DIR / ("_".join(map(str, job)) + ".json")


def _consumer_set_1(seed):
    dep_rng = Random(seed + 900_007)
    out = [f"a{pod * 10 + pos:04}.service" for pod in range(4, 12) for pos in sorted(dep_rng.sample((3, 4, 7), 3))]
    return ["a0004.service" if c == "a0084.service" else c for c in out]


def _consumer_set_2(seed):
    dep_rng = Random(seed + 910_007)
    out = [
        f"a{pod * 10 + pos:04}.service"
        for pod in (0, 1, 2, 3, 4, 5, 9, 11)
        for pos in dep_rng.sample((1, 4, 7), 3)
    ]
    return ["a0077.service" if c == "a0007.service" else c for c in out]


def _validate_matched_graph(scenario, consumers, provider):
    """Verify exact 24 external consumers, no self-loops, no duplicate pairs, and DAG acyclicity."""
    if len(consumers) != 24 or len(set(consumers)) != 24 or provider in set(consumers):
        raise ValueError("Invalid matched consumer set")
    direct = [d.dependent for d in scenario.dependencies if d.prerequisite == provider]
    if len(direct) != 24 or set(direct) != set(consumers):
        raise ValueError(f"Expected 24 exact direct consumers on {provider}, got {len(direct)}")
    seen = set()
    g = nx.DiGraph()
    for d in scenario.dependencies:
        if d.dependent == d.prerequisite:
            raise ValueError(f"Self-loop in dependencies: {d}")
        pair = (d.dependent, d.prerequisite)
        if pair in seen:
            raise ValueError(f"Duplicate dependency pair: {pair}")
        seen.add(pair)
        g.add_edge(d.prerequisite, d.dependent)
    if not nx.is_directed_acyclic_graph(g):
        raise ValueError("Dependency graph contains a cycle")


def _scenario_for_consumers_and_provider(base, consumers, provider):
    """Attach the exact same 24 consumer dependencies to either a0006.service or a0084.service."""
    if provider == "a0084.service":
        vulns = _swap_component_vulns(dict(base.vulnerabilities), "a0006.service", "a0084.service")
        sc = replace(base, vulnerabilities=vulns)
    elif provider == "a0006.service":
        sc = base
    else:
        raise ValueError(provider)
    base_deps = [
        d for d in sc.dependencies
        if not (d.dependent == "a0007.service" and d.prerequisite == "a0006.service")
    ]
    deps = base_deps + [Dependency(c, provider, ("SR", "DR"), 0.90, None) for c in consumers]
    matched = replace(sc, dependencies=tuple(deps))
    _validate_matched_graph(matched, consumers, provider)
    return matched


def _seed_worker(job):
    _, seed = job
    base = scenario_from_dict(generate(120, seed))
    idx10 = TIGHT_GRID.index(0.10)

    # 1. Fixed-24-consumer layout controls (Set 1 and Set 2, own-Phi and fixed-orig-Phi)
    sets = {"Set1": _consumer_set_1(seed), "Set2": _consumer_set_2(seed)}
    fixed_layout = {}
    for sname, consumers in sets.items():
        sc_orig = _scenario_for_consumers_and_provider(base, consumers, "a0006.service")
        sc_alt = _scenario_for_consumers_and_provider(base, consumers, "a0084.service")

        acts_o = actions_for(sc_orig, "instance")
        acts_a = actions_for(sc_alt, "instance")
        b_o = budgets_for(acts_o, TIGHT_GRID)
        b_a = budgets_for(acts_a, TIGHT_GRID)

        m_o_v = planning_model(sc_orig, EPSS, MAIN)
        m_o_n = planning_model(sc_orig, EPSS, EXP_NO_DEP)
        m_a_v = planning_model(sc_alt, EPSS, MAIN)
        m_a_n = planning_model(sc_alt, EPSS, EXP_NO_DEP)
        m_a_v_fix = with_phi(m_a_v, m_o_v.phi)
        m_a_n_fix = with_phi(m_a_n, m_o_n.phi)

        p_o = {
            MAIN: Planner(m_o_v, acts_o).run(b_o),
            EXP_NO_DEP: Planner(m_o_n, acts_o).run(b_o),
            f"{EXP_NO_DEP}@vphi": Planner(with_phi(m_o_n, m_o_v.phi), acts_o).run(b_o),
            f"{MAIN}@nphi": Planner(with_phi(m_o_v, m_o_n.phi), acts_o).run(b_o),
        }
        p_a = {
            MAIN: Planner(m_a_v, acts_a).run(b_a),
            EXP_NO_DEP: Planner(m_a_n, acts_a).run(b_a),
            f"{MAIN}@orig_phi": Planner(m_a_v_fix, acts_a).run(b_a),
            f"{EXP_NO_DEP}@orig_phi": Planner(m_a_n_fix, acts_a).run(b_a),
            f"{EXP_NO_DEP}@vphi": Planner(with_phi(m_a_n, m_a_v.phi), acts_a).run(b_a),
            f"{MAIN}@nphi": Planner(with_phi(m_a_v, m_a_n.phi), acts_a).run(b_a),
        }
        row_o = evaluate_plans(seed, sc_orig, acts_o, b_o, {EPSS: p_o})
        row_a = evaluate_plans(seed, sc_alt, acts_a, b_a, {EPSS: p_a})
        obs = {}
        for mod in MODELS:
            obs[mod] = dict(
                orig_base_l=float(row_o["curves"][mod][EPSS, MAIN][0][1]),
                orig_v_l=float(row_o["curves"][mod][EPSS, MAIN][idx10][1]),
                orig_n_l=float(row_o["curves"][mod][EPSS, EXP_NO_DEP][idx10][1]),
                orig_n_vphi_l=float(row_o["curves"][mod][EPSS, f"{EXP_NO_DEP}@vphi"][idx10][1]),
                orig_v_nphi_l=float(row_o["curves"][mod][EPSS, f"{MAIN}@nphi"][idx10][1]),
                alt_base_l=float(row_a["curves"][mod][EPSS, MAIN][0][1]),
                alt_v_l=float(row_a["curves"][mod][EPSS, MAIN][idx10][1]),
                alt_n_l=float(row_a["curves"][mod][EPSS, EXP_NO_DEP][idx10][1]),
                alt_v_fix_l=float(row_a["curves"][mod][EPSS, f"{MAIN}@orig_phi"][idx10][1]),
                alt_n_fix_l=float(row_a["curves"][mod][EPSS, f"{EXP_NO_DEP}@orig_phi"][idx10][1]),
                alt_n_vphi_l=float(row_a["curves"][mod][EPSS, f"{EXP_NO_DEP}@vphi"][idx10][1]),
                alt_v_nphi_l=float(row_a["curves"][mod][EPSS, f"{MAIN}@nphi"][idx10][1]),
            )
        fixed_layout[sname] = obs

    # 1b. Common-Phi factorial across the 9 original nonredundant shared designs (10% EPSS M3)
    # Match main S11 sequential 0% -> 5% -> 10% planning trajectory (352 unit-cost findings -> 0, 17, 35 slots).
    common_nonred = {}
    b_grid_10 = (0.0, 0.05, 0.10)
    idx_seq_10 = b_grid_10.index(0.10)
    for dname in NONREDUNDANT_DESIGNS:
        sc_d = _matched_scenario(base, seed, dname, 8)
        acts_d = actions_for(sc_d, "instance")
        buds_d = budgets_for(acts_d, b_grid_10)
        m_dv = planning_model(sc_d, EPSS, MAIN)
        m_dn = planning_model(sc_d, EPSS, EXP_NO_DEP)
        plans_d = {
            MAIN: Planner(m_dv, acts_d).run(buds_d),
            EXP_NO_DEP: Planner(m_dn, acts_d).run(buds_d),
            f"{EXP_NO_DEP}@vphi": Planner(with_phi(m_dn, m_dv.phi), acts_d).run(buds_d),
            f"{MAIN}@nphi": Planner(with_phi(m_dv, m_dn.phi), acts_d).run(buds_d),
        }
        _, m3_fn = next(outcomes(sc_d, seed))
        unique_sets = {frozenset(a.id for a in p[idx_seq_10]) for p in plans_d.values()} | {frozenset()}
        set_list = list(unique_sets)
        vals = m3_fn(set_list)
        by_set = {s: vals[i] for i, s in enumerate(set_list)}
        b_c, b_l = by_set[frozenset()]
        v_c, v_l = by_set[frozenset(a.id for a in plans_d[MAIN][idx_seq_10])]
        n_c, n_l = by_set[frozenset(a.id for a in plans_d[EXP_NO_DEP][idx_seq_10])]
        nv_c, nv_l = by_set[frozenset(a.id for a in plans_d[f"{EXP_NO_DEP}@vphi"][idx_seq_10])]
        vn_c, vn_l = by_set[frozenset(a.id for a in plans_d[f"{MAIN}@nphi"][idx_seq_10])]
        common_nonred[dname] = dict(
            phi_v=float(m_dv.phi), phi_n=float(m_dn.phi),
            base_c=float(b_c), base_l=float(b_l),
            own_v_c=float(v_c), own_v_l=float(v_l),
            own_n_c=float(n_c), own_n_l=float(n_l),
            vphi_n_c=float(nv_c), vphi_n_l=float(nv_l),
            nphi_v_c=float(vn_c), nphi_v_l=float(vn_l),
        )

    # 2. Beam vs. Ratio-Greedy divergence under Q (4-Replica HA, 10% EPSS)
    ha_sc = _scenario_for(base, seed, HA)
    acts_q = [replace(a, cost=len(a.instances)) for a in actions_for(ha_sc, "bundle")]
    b_q = budgets_for(acts_q, TIGHT_GRID)
    m_ha = planning_model(ha_sc, EPSS, MAIN, redundancy_factor=1.0)
    pl_ha = Planner(m_ha, acts_q)
    plan_beam = pl_ha.run(b_q, beam=True)
    plan_ratio = pl_ha.run(b_q, beam=False)

    patches_beam = {k for a in plan_beam[idx10] for k in a.instances}
    patches_ratio = {k for a in plan_ratio[idx10] for k in a.instances}
    origin_state = m_ha.evaluate()
    obj_beam = float(m_ha.reduction(origin_state, m_ha.evaluate(patches_beam)).total)
    obj_ratio = float(m_ha.reduction(origin_state, m_ha.evaluate(patches_ratio)).total)

    arms_q = {EPSS: {"beam": plan_beam, "ratio": plan_ratio}}
    ideal_q = evaluate_plans(seed, ha_sc, acts_q, b_q, arms_q)
    faulty_q = evaluate_plans(seed, ha_sc, acts_q, b_q, arms_q, FAULTS)

    q_div = dict(
        obj_beam=obj_beam,
        obj_ratio=obj_ratio,
        base_c=float(ideal_q["curves"]["M3"][EPSS, "beam"][0][0]),
        base_l_ideal=float(ideal_q["curves"]["M3"][EPSS, "beam"][0][1]),
        beam_c=float(ideal_q["curves"]["M3"][EPSS, "beam"][idx10][0]),
        ratio_c=float(ideal_q["curves"]["M3"][EPSS, "ratio"][idx10][0]),
        beam_l_ideal=float(ideal_q["curves"]["M3"][EPSS, "beam"][idx10][1]),
        ratio_l_ideal=float(ideal_q["curves"]["M3"][EPSS, "ratio"][idx10][1]),
        base_l_faulty=float(faulty_q["curves"]["M3"][EPSS, "beam"][0][1]),
        beam_l_faulty=float(faulty_q["curves"]["M3"][EPSS, "beam"][idx10][1]),
        ratio_l_faulty=float(faulty_q["curves"]["M3"][EPSS, "ratio"][idx10][1]),
    )

    return dict(seed=seed, fixed_layout=fixed_layout, common_nonred=common_nonred, q_beam_vs_ratio=q_div)


def _run_parallel(jobs, workers, resume=False):
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    todo = [j for j in jobs if not (resume and _ckpt_path(j).exists())]
    if todo:
        print(f"[r16_controls] running {len(todo)} seeds on {workers} workers", flush=True)
        with ProcessPoolExecutor(max_workers=workers, mp_context=mp.get_context("spawn")) as ex:
            futs = {ex.submit(_seed_worker, j): j for j in todo}
            for i, f in enumerate(as_completed(futs), 1):
                data = f.result()
                path = _ckpt_path(futs[f])
                tmp = path.with_suffix(".tmp")
                tmp.write_text(json.dumps(data, allow_nan=False, separators=(",", ":")))
                tmp.replace(path)
                if i <= 3 or i % 20 == 0 or i == len(todo):
                    print(f"[r16_controls] {i}/{len(todo)} done", flush=True)
    return [json.loads(_ckpt_path(j).read_text()) for j in jobs]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    started = perf_counter()

    all_seeds = [s for sps in SPLITS.values() for s in sps]
    seed_outputs = sorted(_run_parallel([("R16", s) for s in all_seeds], args.workers, args.resume), key=lambda r: r["seed"])
    by_seed = {r["seed"]: r for r in seed_outputs}

    # 1. Summarize fixed-consumer layout comparisons (3 splits x 2 models x 2 sets, plus fixed-Phi check)
    fixed_layout_rows = []
    fl_family = []
    for sp, seeds in SPLITS.items():
        s_list = list(seeds)
        draws = weights(tuple(s_list))
        for sname in ("Set1", "Set2"):
            for mod in MODELS:
                orig_base = np.array([by_seed[s]["fixed_layout"][sname][mod]["orig_base_l"] for s in s_list])
                orig_diff = np.array([
                    by_seed[s]["fixed_layout"][sname][mod]["orig_n_l"] - by_seed[s]["fixed_layout"][sname][mod]["orig_v_l"]
                    for s in s_list
                ])
                alt_base = np.array([by_seed[s]["fixed_layout"][sname][mod]["alt_base_l"] for s in s_list])
                alt_diff = np.array([
                    by_seed[s]["fixed_layout"][sname][mod]["alt_n_l"] - by_seed[s]["fixed_layout"][sname][mod]["alt_v_l"]
                    for s in s_list
                ])
                alt_diff_fix = np.array([
                    by_seed[s]["fixed_layout"][sname][mod]["alt_n_fix_l"] - by_seed[s]["fixed_layout"][sname][mod]["alt_v_fix_l"]
                    for s in s_list
                ])

                orig_gain = float(orig_diff.sum() / orig_base.sum())
                alt_gain = float(alt_diff.sum() / alt_base.sum())
                alt_gain_fix = float(alt_diff_fix.sum() / alt_base.sum())

                st_own = paired(
                    orig_gain - alt_gain,
                    (draws @ orig_diff) / (draws @ orig_base) - (draws @ alt_diff) / (draws @ alt_base),
                )
                st_fix = paired(
                    orig_gain - alt_gain_fix,
                    (draws @ orig_diff) / (draws @ orig_base) - (draws @ alt_diff_fix) / (draws @ alt_base),
                )
                fl_family.append(st_own)
                fixed_layout_rows.append(dict(
                    split=sp, consumer_set=sname, model=mod,
                    orig_gain=orig_gain, alt_gain=alt_gain, alt_gain_fixed_phi=alt_gain_fix,
                    gain_diff=st_own, gain_diff_fixed_phi=st_fix,
                ))
    holm(fl_family)

    # 2. Summarize Beam vs. Ratio-Greedy divergence under Q (10% EPSS M3 HA)
    beam_ratio_rows = []
    strict_improve = 0
    strict_worse_ideal = 0
    strict_worse_both_ideal = 0
    strict_opposite_l = 0
    for s in all_seeds:
        qd = by_seed[s]["q_beam_vs_ratio"]
        if qd["obj_beam"] - qd["obj_ratio"] > 1e-12:
            strict_improve += 1
            worse_l = qd["beam_l_ideal"] - qd["ratio_l_ideal"] > 1e-12
            worse_c = qd["beam_c"] - qd["ratio_c"] > 1e-12
            better_faulty_l = qd["beam_l_faulty"] - qd["ratio_l_faulty"] < -1e-12
            if worse_l:
                strict_worse_ideal += 1
            if worse_l and worse_c:
                strict_worse_both_ideal += 1
            if worse_l and better_faulty_l:
                strict_opposite_l += 1
    for sp, seeds in SPLITS.items():
        s_list = list(seeds)
        draws = weights(tuple(s_list))
        objs = [by_seed[s]["q_beam_vs_ratio"] for s in s_list]
        obj_delta = float(np.mean([o["obj_beam"] - o["obj_ratio"] for o in objs]))
        base_l_i = np.array([o["base_l_ideal"] for o in objs])
        d_l_i = np.array([o["beam_l_ideal"] - o["ratio_l_ideal"] for o in objs])
        base_c = np.array([o["base_c"] for o in objs])
        d_c = np.array([o["beam_c"] - o["ratio_c"] for o in objs])
        base_l_f = np.array([o["base_l_faulty"] for o in objs])
        d_l_f = np.array([o["beam_l_faulty"] - o["ratio_l_faulty"] for o in objs])
        beam_ratio_rows.append(dict(
            split=sp,
            plan_obj_delta=obj_delta,
            ideal_l=paired(float(d_l_i.sum() / base_l_i.sum()), (draws @ d_l_i) / (draws @ base_l_i)),
            ideal_c=paired(float(d_c.sum() / base_c.sum()), (draws @ d_c) / (draws @ base_c)),
            faulty_l=paired(float(d_l_f.sum() / base_l_f.sum()), (draws @ d_l_f) / (draws @ base_l_f)),
        ))

    # 3. Summarize common-Phi scale sensitivity across 9 original nonredundant designs + 6 matched M3 drops
    common_nonred_rows = []
    for sp, seeds in SPLITS.items():
        s_list = list(seeds)
        draws = weights(tuple(s_list))
        for dname in NONREDUNDANT_DESIGNS:
            rows_d = [by_seed[s]["common_nonred"][dname] for s in s_list]
            base_l = np.array([r["base_l"] for r in rows_d])
            base_c = np.array([r["base_c"] for r in rows_d])
            phi_ratios = [r["phi_v"] / r["phi_n"] for r in rows_d]
            out_d = dict(split=sp, design=dname, phi_ratio_mean=float(np.mean(phi_ratios)))
            for mode, vk, nk, vck, nck in (
                ("each_own", "own_v_l", "own_n_l", "own_v_c", "own_n_c"),
                ("both_vulrg_phi", "own_v_l", "vphi_n_l", "own_v_c", "vphi_n_c"),
                ("both_nodep_phi", "nphi_v_l", "own_n_l", "nphi_v_c", "own_n_c"),
            ):
                dl = np.array([r[nk] - r[vk] for r in rows_d])
                dc = np.array([r[vck] - r[nck] for r in rows_d])
                out_d[mode] = dict(
                    loss_reduction=paired(float(dl.sum() / base_l.sum()), (draws @ dl) / (draws @ base_l)),
                    compromise_delta=paired(float(dc.sum() / base_c.sum()), (draws @ dc) / (draws @ base_c)),
                )
            common_nonred_rows.append(out_d)

    common_matched_rows = []
    for sp, seeds in SPLITS.items():
        s_list = list(seeds)
        draws = weights(tuple(s_list))
        for sname in ("Set1", "Set2"):
            rows_m = [by_seed[s]["fixed_layout"][sname]["M3"] for s in s_list]
            ob = np.array([r["orig_base_l"] for r in rows_m])
            ab = np.array([r["alt_base_l"] for r in rows_m])
            entry = dict(split=sp, consumer_set=sname, model="M3")
            for mode, ov, on, av, an in (
                ("each_own", "orig_v_l", "orig_n_l", "alt_v_l", "alt_n_l"),
                ("both_vulrg_phi", "orig_v_l", "orig_n_vphi_l", "alt_v_l", "alt_n_vphi_l"),
                ("both_nodep_phi", "orig_v_nphi_l", "orig_n_l", "alt_v_nphi_l", "alt_n_l"),
            ):
                od = np.array([r[on] - r[ov] for r in rows_m])
                ad = np.array([r[an] - r[av] for r in rows_m])
                entry[mode] = paired(
                    float(od.sum() / ob.sum() - ad.sum() / ab.sum()),
                    (draws @ od) / (draws @ ob) - (draws @ ad) / (draws @ ab),
                )
            common_matched_rows.append(entry)

    payload = dict(
        extension_version="5.8-ext",
        verification=dict(matched_graphs_validated=len(all_seeds) * 4, common_phi_units=len(all_seeds) * 13),
        fixed_consumer_layout=fixed_layout_rows,
        common_phi_nonredundant=common_nonred_rows,
        common_phi_matched=common_matched_rows,
        q_beam_vs_ratio=dict(
            total_seeds=len(all_seeds),
            strict_obj_improved=strict_improve,
            worse_ideal_l_given_improved=strict_worse_ideal,
            worse_both_ideal_lc_given_improved=strict_worse_both_ideal,
            opposite_l_direction_given_improved=strict_opposite_l,
            splits=beam_ratio_rows,
        ),
        elapsed_seconds=perf_counter() - started,
    )
    write_payload("r16_controls", payload)
    print(f"Wrote results/v5_r16_controls.json in {payload['elapsed_seconds']:.1f}s (validated={payload['verification']['matched_graphs_validated']})")


if __name__ == "__main__":
    main()
