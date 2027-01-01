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

import numpy as np

from data.scenarios.synthetic_generator import generate
from experiments.evaluation import budgets_for
from experiments.v5_arch_noise import FAULTS
from experiments.v5_c1_c3 import EPSS
from experiments.v5_config import EXP_NO_DEP, MAIN
from experiments.v5_dep_failover import (
    HA,
    SPLITS,
    evaluate_plans,
    planning_model,
    project,
    with_phi,
)
from experiments.v5_planner import Planner
from experiments.v5_r14_controls import MODELS, TIGHT_GRID, _scenario_for
from experiments.v5_review_controls import _swap_component_vulns
from experiments.v5_statistics import holm, paired, weights
from experiments.v5_suite import write_payload
from vulrg import actions_for
from vulrg.scenario import Dependency, scenario_from_dict

CACHE_DIR = Path(__file__).resolve().parents[1] / "results/.v5/r16-ctrl"


def _ckpt_path(job):
    return CACHE_DIR / ("_".join(map(str, job)) + ".json")


def _consumer_set_1(seed):
    dep_rng = Random(seed + 900_007)
    # Match scenario_from_dict's sorted dependency order on shared_spof.
    return [f"a{pod * 10 + pos:04}.service" for pod in range(4, 12) for pos in sorted(dep_rng.sample((3, 4, 7), 3))]


def _consumer_set_2(seed):
    dep_rng = Random(seed + 910_007)
    return [
        f"a{pod * 10 + pos:04}.service"
        for pod in (0, 1, 2, 3, 4, 5, 9, 11)
        for pos in dep_rng.sample((1, 4, 7), 3)
    ]


def _scenario_for_consumers_and_provider(base, consumers, provider):
    """Attach the exact same 24 consumer dependencies to either original a0006.service or relocated a0084.service."""
    if provider == "a0084.service":
        vulns = _swap_component_vulns(dict(base.vulnerabilities), "a0006.service", "a0084.service")
        vulns = _swap_component_vulns(vulns, "a0016.service", "a0063.service")
        vulns = _swap_component_vulns(vulns, "a0026.service", "a0106.service")
        vulns = _swap_component_vulns(vulns, "a0036.service", "a0116.service")
        sc = replace(base, vulnerabilities=vulns)
    elif provider == "a0006.service":
        sc = base
    else:
        raise ValueError(provider)
    deps = list(sc.dependencies) + [Dependency(c, provider, ("SR", "DR"), 0.90, None) for c in consumers]
    return replace(sc, dependencies=tuple(deps))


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
        }
        p_a = {
            MAIN: Planner(m_a_v, acts_a).run(b_a),
            EXP_NO_DEP: Planner(m_a_n, acts_a).run(b_a),
            f"{MAIN}@orig_phi": Planner(m_a_v_fix, acts_a).run(b_a),
            f"{EXP_NO_DEP}@orig_phi": Planner(m_a_n_fix, acts_a).run(b_a),
        }
        row_o = evaluate_plans(seed, sc_orig, acts_o, b_o, {EPSS: p_o})
        row_a = evaluate_plans(seed, sc_alt, acts_a, b_a, {EPSS: p_a})
        obs = {}
        for mod in MODELS:
            obs[mod] = dict(
                orig_base_l=float(row_o["curves"][mod][EPSS, MAIN][0][1]),
                orig_v_l=float(row_o["curves"][mod][EPSS, MAIN][idx10][1]),
                orig_n_l=float(row_o["curves"][mod][EPSS, EXP_NO_DEP][idx10][1]),
                alt_base_l=float(row_a["curves"][mod][EPSS, MAIN][0][1]),
                alt_v_l=float(row_a["curves"][mod][EPSS, MAIN][idx10][1]),
                alt_n_l=float(row_a["curves"][mod][EPSS, EXP_NO_DEP][idx10][1]),
                alt_v_fix_l=float(row_a["curves"][mod][EPSS, f"{MAIN}@orig_phi"][idx10][1]),
                alt_n_fix_l=float(row_a["curves"][mod][EPSS, f"{EXP_NO_DEP}@orig_phi"][idx10][1]),
            )
        fixed_layout[sname] = obs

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

    return dict(seed=seed, fixed_layout=fixed_layout, q_beam_vs_ratio=q_div)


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
    for s in all_seeds:
        qd = by_seed[s]["q_beam_vs_ratio"]
        if qd["obj_beam"] - qd["obj_ratio"] > 1e-12:
            strict_improve += 1
            if qd["beam_l_ideal"] - qd["ratio_l_ideal"] > 1e-12:
                strict_worse_ideal += 1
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

    # Cross-check Set1 orig (shared_spof) & Set2 alt (alt_spof) against v5_r15_controls.json
    root = Path(__file__).resolve().parents[1]
    max_diff = 0.0
    r15_path = root / "results/v5_r15_controls.json"
    if r15_path.exists():
        r15 = json.loads(r15_path.read_text())
        cl_map = {(r["split"], r["design"]): r for r in r15["cross_layout_paired"]}
        for row in fixed_layout_rows:
            if row["model"] == "M3":
                ref = cl_map[row["split"], "1-Hop SPOF"]
                if row["consumer_set"] == "Set1":
                    max_diff = max(max_diff, abs(row["orig_gain"] - ref["orig_gain"]))
                elif row["consumer_set"] == "Set2":
                    max_diff = max(max_diff, abs(row["alt_gain"] - ref["alt_gain"]))
    if max_diff > 1e-12:
        raise ArithmeticError(f"Cross-archive mismatch vs R15: {max_diff}")

    payload = dict(
        extension_version="5.7-ext",
        verification=dict(max_archive_diff=max_diff),
        fixed_consumer_layout=fixed_layout_rows,
        q_beam_vs_ratio=dict(
            total_seeds=len(all_seeds),
            strict_obj_improved=strict_improve,
            worse_ideal_l_given_improved=strict_worse_ideal,
            splits=beam_ratio_rows,
        ),
        elapsed_seconds=perf_counter() - started,
    )
    write_payload("r16_controls", payload)
    print(f"Wrote results/v5_r16_controls.json in {payload['elapsed_seconds']:.1f}s (max_diff={max_diff:.2e})")


if __name__ == "__main__":
    main()
