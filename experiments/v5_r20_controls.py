"""R20 convergence controls: Alt-SPOF hop-decay resolution, full q in [0,1] failover, and Chaos-measured Boutique rates."""
import os

for variable in ("OMP_NUM_THREADS", "VECLIB_MAXIMUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(variable, "1")

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import replace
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
from experiments.homer_mulval import HomerEvaluator, homer_hardening_schedules
from experiments.policies import order_for
from experiments.simulation import RULE_STRENGTHS, Simulator
from experiments.v5_c1_c3 import CVSS, EPSS
from experiments.v5_config import EXP_NO_DEP, HOMER, MAIN, REACH
from experiments.v5_dep_failover import (
    GAMMAS,
    HA,
    RED_POLICIES,
    SPLITS,
    evaluate_plans,
    planning_model,
    redundancy_control,
)
from experiments.v5_outcomes import packed_means
from experiments.v5_planner import Planner, ordered, reachability_schedule
from experiments.v5_r14_controls import (
    RESERVED_POLICY,
    SUPPLIER_COMPONENTS,
    TIGHT_GRID,
    _reserved_schedule,
    _scenario_for,
)
from experiments.v5_statistics import GRID, INDICES, TRAP, holm, paired, summarize, weights
from experiments.v5_suite import write_payload
from vulrg import actions_for, load_named_scenario
from vulrg.scenario import scenario_from_dict

ROOT = Path(__file__).resolve().parents[1]
CACHE_DIR = ROOT / "results/.v5/r20-ctrl-v1"
DECAYS = (0.86, 0.90, 0.95, 1.00)
FAILOVER_REGIMES = (
    ("ideal", 0.0, 0.0, 0.0),
    ("measured_kill", 0.0012, 0.0, 0.0012),
    ("t_0_4", 0.06, 0.04, 1.0 - 0.94 * 0.96),
    ("t_1_0_prev_cap", 0.15, 0.10, 1.0 - 0.85 * 0.90),
    ("mid_joint", 0.30, 0.20, 1.0 - 0.70 * 0.80),
    ("high_joint", 0.50, 0.40, 1.0 - 0.50 * 0.60),
    ("measured_stall", 0.0, 0.9772, 0.9772),
    ("measured_redis", 0.0, 0.9881, 0.9881),
    ("complete_fault", 0.0, 1.0, 1.0),
)
MEASURED_EDGES = {
    ("productcatalog.app", "frontend.app"): "B_pc_outage",
    ("productcatalog.app", "checkout.app"): "B_pc_outage",
    ("productcatalog.app", "recommendation.app"): "B_pc_outage",
    ("cart.app", "frontend.app"): "B_cart_outage",
    ("cart.app", "checkout.app"): "B_cart_outage",
    ("redis.db", "cart.app"): "B_redis_outage",
}


def _ckpt_path(job):
    return CACHE_DIR / ("_".join(map(str, job)) + ".json")


def _hub_unpatched_stats(scenario, hub_cid, seed):
    model = planning_model(scenario, EPSS, MAIN)
    a_id = scenario.components[hub_cid].asset
    enet = float(model.initial.exposure.get(a_id, 0.0))
    rind_sum = float(sum(model.risks[vid].indirect for vid, v in scenario.vulnerabilities.items() if v.component == hub_cid))
    ev2 = HomerEvaluator(scenario, atomic_mode="epss", strict_exact=True)
    m2_comp = float(ev2.compromise_probs().get(a_id, 0.0))

    sim = Simulator(scenario, seed + 50231, trials=5000, internal_foothold_prob=0.75)
    reached = np.zeros((sim.external + 1, sim.words), dtype=np.uint8)
    reached[sim.external] = 255
    reached[: sim.external] |= sim.initial_footholds
    allowed = np.zeros_like(sim.background)
    comp_arr = np.zeros((sim.external, sim.words), dtype=np.uint8)
    np.bitwise_or.at(
        comp_arr,
        sim.instance_assets,
        sim.vuln_draws
        & sim.initial_footholds[sim.instance_assets]
        & np.where((sim.foothold_capable | sim.local_vulns)[:, None], np.uint8(255), np.uint8(0)),
    )
    links_f, inst_f = sim.link_foothold_vulns
    vuln = sim.background.copy()
    np.bitwise_or.at(vuln, links_f, sim.vuln_draws[inst_f])
    entry = vuln | sim.forwarding[:, None]
    for acc in sim.access:
        perm = reached[sim.sources] & acc
        allowed |= perm
        np.bitwise_or.at(comp_arr, sim.targets, perm & vuln)
        fol = reached.copy()
        np.bitwise_or.at(fol, sim.targets, perm & entry)
        if np.array_equal(fol, reached):
            break
        reached = fol
    off = np.zeros((len(sim.component_assets), sim.words), dtype=np.uint8)
    seeds_arr = sim.vuln_draws & sim.disrupts & comp_arr[sim.instance_assets]
    ld, id_ = sim.link_disrupt_vulns
    np.bitwise_or.at(seeds_arr, id_, sim.vuln_draws[id_] & sim.disrupts[id_] & allowed[ld])
    np.bitwise_or.at(off, sim.instance_components, seeds_arr)
    a_idx = list(scenario.assets).index(a_id)
    c_idx = list(scenario.components).index(hub_cid)
    m3_comp = float(np.unpackbits(comp_arr[a_idx], count=sim.trials).mean())
    m3_off = float(np.unpackbits(off[c_idx], count=sim.trials).mean())
    return dict(enet=enet, rind_sum=rind_sum, m2_comp=m2_comp, m3_comp=m3_comp, m3_off=m3_off)


def _seed_worker(job):
    _, seed = job
    base = scenario_from_dict(generate(120, seed))
    idx10 = TIGHT_GRID.index(0.10)

    # 1. Alt-SPOF vs Shared-SPOF unpatched provider rates + M3 hop_decay sweep
    hub_stats = {}
    for dname in ("shared_spof", "alt_spof"):
        sc = _scenario_for(base, seed, dname)
        hub_stats[dname] = _hub_unpatched_stats(sc, SUPPLIER_COMPONENTS[dname], seed)

    alt_sc = _scenario_for(base, seed, "alt_spof")
    alt_acts = actions_for(alt_sc, "instance")
    alt_buds = budgets_for(alt_acts, TIGHT_GRID)
    m_alt_v = planning_model(alt_sc, EPSS, MAIN)
    m_alt_n = planning_model(alt_sc, EPSS, EXP_NO_DEP)
    p_v = Planner(m_alt_v, alt_acts).run(alt_buds)
    p_n = Planner(m_alt_n, alt_acts).run(alt_buds)
    p_r, _ = _reserved_schedule(alt_sc, base, alt_acts, alt_buds, p_n, SUPPLIER_COMPONENTS["alt_spof"])
    set_map = {
        MAIN: frozenset(k for a in p_v[idx10] for k in a.instances),
        EXP_NO_DEP: frozenset(k for a in p_n[idx10] for k in a.instances),
        RESERVED_POLICY: frozenset(k for a in p_r[idx10] for k in a.instances),
    }
    eval_sets = [frozenset(), set_map[MAIN], set_map[EXP_NO_DEP], set_map[RESERVED_POLICY]]
    decay_results = {}
    for decay in DECAYS:
        sim = Simulator(alt_sc, seed + 50231, trials=5000, internal_foothold_prob=0.75, hop_decay=decay)
        mean = packed_means(sim)
        vals = [mean(s) for s in eval_sets]
        decay_results[f"{decay:.2f}"] = dict(
            base_c=float(vals[0][0]), base_l=float(vals[0][1]),
            v_c=float(vals[1][0]), v_l=float(vals[1][1]),
            n_c=float(vals[2][0]), n_l=float(vals[2][1]),
            r_c=float(vals[3][0]), r_l=float(vals[3][1]),
        )

    # 2. Full q in [0, 1] 4-Replica HA extended failover sweep (10% Pure-EPSS)
    ha_sc = _scenario_for(base, seed, HA)
    ha_acts = actions_for(ha_sc, "instance")
    ha_plan_buds = budgets_for(ha_acts, TIGHT_GRID)
    ha_eval_buds = (ha_plan_buds[0], ha_plan_buds[idx10])
    ha_plans = {
        MAIN: Planner(planning_model(ha_sc, EPSS, MAIN, redundancy_factor=1.0), ha_acts).run(ha_plan_buds),
        EXP_NO_DEP: Planner(planning_model(ha_sc, EPSS, EXP_NO_DEP), ha_acts).run(ha_plan_buds),
    }
    ha_plans.update(redundancy_control(ha_sc, EPSS, ha_acts, ha_plan_buds))
    ha_arms = {EPSS: {k: [v[0], v[idx10]] for k, v in ha_plans.items()}}
    ha_sweep = {}
    for rname, s_prob, c_prob, _ in FAILOVER_REGIMES:
        faults = None if (s_prob == 0.0 and c_prob == 0.0) else dict(failover_failure_prob=s_prob, common_cause_prob=c_prob)
        res = evaluate_plans(seed, ha_sc, ha_acts, ha_eval_buds, ha_arms, faults)
        m3c = res["curves"]["M3"]
        ha_sweep[rname] = dict(
            base_c=float(m3c[EPSS, MAIN][0][0]),
            base_l=float(m3c[EPSS, MAIN][0][1]),
            v_c=float(m3c[EPSS, MAIN][1][0]),
            v_l=float(m3c[EPSS, MAIN][1][1]),
            n_c=float(m3c[EPSS, EXP_NO_DEP][1][0]),
            n_l=float(m3c[EPSS, EXP_NO_DEP][1][1]),
            d_c=float(m3c[EPSS, RED_POLICIES[0.25]][1][0]),
            d_l=float(m3c[EPSS, RED_POLICIES[0.25]][1][1]),
            g0_c=float(m3c[EPSS, RED_POLICIES[0.0]][1][0]),
            g0_l=float(m3c[EPSS, RED_POLICIES[0.0]][1][1]),
        )

    return dict(seed=seed, hub_stats=hub_stats, decay_results=decay_results, ha_sweep=ha_sweep)


def _boutique_measured_eval():
    chaos = json.loads((ROOT / "results/chaos_boutique/summary_metrics.json").read_text())
    tau_obs = {k: float(chaos["tau_1rep"][k]["pooled_rate"]) for k in ("B_pc_outage", "B_cart_outage", "B_redis_outage")}
    base = load_named_scenario("Boutique")
    # Build Chaos-calibrated scenario copy where measured edges keep mitigation=1.0 for exact Simulator cascade rate injection
    new_deps = []
    rates = []
    for dep in base.dependencies:
        key = (dep.prerequisite, dep.dependent)
        if key in MEASURED_EDGES:
            rates.append(tau_obs[MEASURED_EDGES[key]])
            new_deps.append(replace(dep, mitigation=1.0))
        else:
            rates.append(RULE_STRENGTHS[max(dep.rules, key=lambda r: RULE_STRENGTHS[r])])
            new_deps.append(dep)
    cal_sc = replace(base, dependencies=tuple(new_deps))
    sim_assumed = packed_means(Simulator(base, 50231, trials=5000, internal_foothold_prob=0.75))
    sim_measured = packed_means(Simulator(cal_sc, 50231, trials=5000, internal_foothold_prob=0.75, transfer_rates=rates))

    idx10, idx20 = GRID.index(0.10), GRID.index(0.20)
    rows = []
    for mode in ("instance", "bundle"):
        acts = actions_for(base, mode)
        buds = budgets_for(acts, GRID)
        for prior in (EPSS, CVSS):
            m_v = planning_model(base, prior, MAIN)
            m_n = planning_model(base, prior, EXP_NO_DEP)
            # Also evaluate recalibrated planner (updating ER rule/mitigation=1.0 on measured edges where supported)
            recal_deps = [
                replace(d, rules=("ER",), mitigation=1.0) if (d.prerequisite, d.dependent) in MEASURED_EDGES else d
                for d in base.dependencies
            ]
            recal_sc = replace(base, dependencies=tuple(recal_deps))
            m_recal = planning_model(recal_sc, prior, MAIN)
            pols = {
                MAIN: Planner(m_v, acts).run(buds),
                "VulRG (ER-recal)": Planner(m_recal, actions_for(recal_sc, mode)).run(buds),
                EXP_NO_DEP: Planner(m_n, acts).run(buds),
                REACH: reachability_schedule(m_v, acts, buds, prior=prior),
                HOMER: homer_hardening_schedules(base, acts, buds, strict_exact=True,
                                                 atomic_mode="epss" if prior == EPSS else "pure_cvss"),
                prior: ordered(order_for(m_v, acts, "EPSS" if prior == EPSS else "CVSS-Base"), buds),
            }

            for sim_name, fn in (("assumed", sim_assumed), ("chaos_measured", sim_measured)):
                cache = {}
                def eval_set(s):
                    if s not in cache:
                        cache[s] = fn(s)
                    return cache[s]

                base_c, base_l = eval_set(frozenset())
                out_pol = {}
                for pname, plans in pols.items():
                    pts = np.array([eval_set(frozenset(k for a in p for k in a.instances)) for p in plans])
                    aurc_c = float(TRAP(pts[:, 0], GRID) / base_c)
                    aurc_l = float(TRAP(pts[:, 1], GRID) / base_l)
                    out_pol[pname] = {
                        "10%": {"C": float(pts[idx10, 0] / base_c), "L": float(pts[idx10, 1] / base_l)},
                        "20%": {"C": float(pts[idx20, 0] / base_c), "L": float(pts[idx20, 1] / base_l)},
                        "aurc_21pt": {"C": aurc_c, "L": aurc_l},
                    }
                rows.append(dict(mode=mode, prior=prior, outcome_rates=sim_name, policies=out_pol))
    return dict(measured_rates=tau_obs, rows=rows)


def _run_parallel(jobs, workers, resume=False):
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    todo = [j for j in jobs if not (resume and _ckpt_path(j).exists())]
    if todo:
        print(f"[r20_controls] running {len(todo)} seeds on {workers} workers", flush=True)
        with ProcessPoolExecutor(max_workers=workers, mp_context=mp.get_context("spawn")) as ex:
            futs = {ex.submit(_seed_worker, j): j for j in todo}
            for i, f in enumerate(as_completed(futs), 1):
                data = f.result()
                path = _ckpt_path(futs[f])
                tmp = path.with_suffix(".tmp")
                tmp.write_text(json.dumps(data, allow_nan=False, separators=(",", ":")))
                tmp.replace(path)
                if i <= 3 or i % 20 == 0 or i == len(todo):
                    print(f"[r20_controls] {i}/{len(todo)} done", flush=True)
    return [json.loads(_ckpt_path(j).read_text()) for j in jobs]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    started = perf_counter()

    all_seeds = [s for sps in SPLITS.values() for s in sps]
    seed_outputs = sorted(_run_parallel([("R20", s) for s in all_seeds], args.workers, args.resume), key=lambda r: r["seed"])
    by_seed = {r["seed"]: r for r in seed_outputs}

    # Summarize hub stats
    hub_summary = {}
    for dname in ("shared_spof", "alt_spof"):
        hub_summary[dname] = {
            k: float(np.mean([by_seed[s]["hub_stats"][dname][k] for s in all_seeds]))
            for k in ("enet", "rind_sum", "m2_comp", "m3_comp", "m3_off")
        }

    # Summarize Alt-SPOF hop_decay sweep
    decay_rows = []
    decay_family = []
    for sp, seeds in SPLITS.items():
        s_list = list(seeds)
        draws = weights(tuple(s_list))
        for decay in DECAYS:
            dk = f"{decay:.2f}"
            rs = [by_seed[s]["decay_results"][dk] for s in s_list]
            bl = np.array([r["base_l"] for r in rs])
            bc = np.array([r["base_c"] for r in rs])
            dr_l = np.array([r["r_l"] - r["v_l"] for r in rs])
            dr_c = np.array([r["r_c"] - r["v_c"] for r in rs])
            dvn_l = np.array([r["v_l"] - r["n_l"] for r in rs])
            st_rl = paired(float(dr_l.sum() / bl.sum()), (draws @ dr_l) / (draws @ bl))
            st_rc = paired(float(dr_c.sum() / bc.sum()), (draws @ dr_c) / (draws @ bc))
            st_vn = paired(float(dvn_l.sum() / bl.sum()), (draws @ dvn_l) / (draws @ bl))
            decay_family.extend([st_rl, st_rc])
            decay_rows.append(dict(
                split=sp, hop_decay=decay,
                vulrg_l=float(np.sum([r["v_l"] for r in rs]) / bl.sum()),
                reserved_l=float(np.sum([r["r_l"] for r in rs]) / bl.sum()),
                nodep_l=float(np.sum([r["n_l"] for r in rs]) / bl.sum()),
                reserved_minus_vulrg_l=st_rl,
                reserved_minus_vulrg_c=st_rc,
                vulrg_minus_nodep_l=st_vn,
            ))
    holm(decay_family)

    # Summarize full q in [0,1] failover sweep
    sweep_rows = []
    for sp, seeds in SPLITS.items():
        s_list = list(seeds)
        draws = weights(tuple(s_list))
        for rname, s_prob, c_prob, q_marg in FAILOVER_REGIMES:
            rs = [by_seed[s]["ha_sweep"][rname] for s in s_list]
            bl = np.array([r["base_l"] for r in rs])
            bc = np.array([r["base_c"] for r in rs])
            def diff_stat(num_key_a, num_key_b, ep_base, l_or_c):
                da = np.array([r[f"{num_key_a}_{l_or_c}"] - r[f"{num_key_b}_{l_or_c}"] for r in rs])
                return paired(float(da.sum() / ep_base.sum()), (draws @ da) / (draws @ ep_base))
            v_minus_n_l = diff_stat("v", "n", bl, "l")
            v_minus_n_c = diff_stat("v", "n", bc, "c")
            d_minus_n_l = diff_stat("d", "n", bl, "l")
            d_minus_v_l = diff_stat("d", "v", bl, "l")
            g0_minus_v_l = diff_stat("g0", "v", bl, "l")
            g0_minus_n_l = diff_stat("g0", "n", bl, "l")
            holm([v_minus_n_l, v_minus_n_c, d_minus_n_l, d_minus_v_l, g0_minus_v_l, g0_minus_n_l])
            sweep_rows.append(dict(
                split=sp, regime=rname, s=s_prob, c=c_prob, q_marg=q_marg,
                v_minus_n_l=v_minus_n_l, v_minus_n_c=v_minus_n_c,
                d_minus_n_l=d_minus_n_l, d_minus_v_l=d_minus_v_l,
                g0_minus_v_l=g0_minus_v_l, g0_minus_n_l=g0_minus_n_l,
            ))

    boutique_measured = _boutique_measured_eval()

    payload = dict(
        extension_version="5.9-ext",
        hub_unpatched_summary=hub_summary,
        alt_spof_hop_decay_sweep=decay_rows,
        extended_failover_q_sweep=sweep_rows,
        boutique_measured_tau=boutique_measured,
        elapsed_seconds=perf_counter() - started,
    )
    write_payload("r20_controls", payload)
    print(f"Wrote results/v5_r20_controls.json in {payload['elapsed_seconds']:.1f}s")


if __name__ == "__main__":
    main()
