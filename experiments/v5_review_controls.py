"""Pre-submission sensitivity controls: vector-consistent CVSS, Exp horizons, M1/Boutique Exp-No-Dep, and alt layout."""
import os

for variable in ("OMP_NUM_THREADS", "VECLIB_MAXIMUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(variable, "1")

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import replace
from functools import lru_cache
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
import sys
from time import perf_counter

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cvss import CVSS3
import networkx as nx
import numpy as np

from data.scenarios.synthetic_generator import generate
from experiments.architecture import _matched_scenario
from experiments.evaluation import budgets_for
from experiments.homer_mulval import HomerEvaluator
from experiments.simulation import Simulator
from experiments.v5_arch_noise import FAULTS, TRIALS, outcomes
from experiments.v5_c1_c3 import BOTH, CVSS, EPSS, PRIORS, WINDOW
from experiments.v5_config import AREA, C, DESIGNS, ENTERPRISE, EXP, L, MAIN, MAIN_CONFIG, NO_EXP, PROTOCOL
from experiments.v5_dep_failover import (
    EXP_NO_DEP,
    HA,
    HA_FAULTS,
    MODELS,
    NO_DEP,
    REDUNDANCY_PAIRS,
    SPLITS,
    budget_interaction,
    contrasts,
    decomposition as failover_decomposition,
    evaluate_plans,
    planning_model,
    project,
    redundancy_control,
    replica_spending,
    summarize_decomposition,
)
from experiments.v5_outcomes import RealizedOutcomeSimulator, cohorts, realized_inventory
from experiments.v5_planner import Planner, reachability_schedule
from experiments.v5_statistics import DRAWS, ENDPOINTS, GRID, holm, paired, summarize, summary_values, weights
from experiments.v5_suite import M1, mixed_jobs, realized_curves, write_payload
from vulrg import RiskModel, actions_for
from vulrg.optimizer import _cost
from vulrg.scenario import Dependency, is_pure_dos_vector, scenario_from_dict

ALT_DESIGNS = (
    "alt_isolated",
    "alt_spof",
    "alt_one_broker",
    "alt_two_brokers",
    "alt_ha_3rep",
    "alt_ha_3rep_faults",
)
SHARED_DESIGNS = tuple(d for d in DESIGNS if d != "isolated")
DEPTH_DESIGNS = ("shared_spof", "shared_transitive", "shared_two_brokers", "shared_redundant", "shared_spof_dos")
LEGACY_CTRL_DESIGNS = (
    "isolated",
    "shared_spof",
    "shared_transitive",
    "shared_two_brokers",
    "shared_redundant",
    "shared_redundant_faults",
    "shared_spof_dos",
)
DEPTH_PAIRS = {
    "h3_vs_h1": ("Exp-H3", "Exp-H1"),
    "h3_vs_h2": ("Exp-H3", "Exp-H2"),
    "h2_vs_h1": ("Exp-H2", "Exp-H1"),
    "h3_vs_nodep": ("Exp-H3", EXP_NO_DEP),
}
CONSISTENT_SPECIAL_VECTORS = {
    "SYN-provider-RCE": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "SYN-provider-DoS-A": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "SYN-provider-DoS-B": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H",
    "SYN-provider-DoS-C": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "SYN-bottleneck-A": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "SYN-bottleneck-B": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
}


@lru_cache(1)
def _real_vector_buckets():
    raw = json.loads((Path(__file__).resolve().parents[1] / "data/scenarios/realized_cohorts.json").read_text())
    buckets = {}
    for row in raw["vectors"]:
        vec = row.get("cvss_vector")
        if not vec:
            continue
        parsed = CVSS3(vec)
        key = row["av"], is_pure_dos_vector(vec)
        buckets.setdefault(key, []).append(
            (
                vec,
                float(parsed.base_score),
                round(float(parsed.esc), 2),
                round(float(parsed.isc), 2),
                "/S:C/" in vec,
            )
        )
    for key in list(buckets):
        buckets[key] = sorted(set(buckets[key]))
    return buckets


def _vector_tuple(vec):
    parsed = CVSS3(vec)
    return (
        vec,
        float(parsed.base_score),
        round(float(parsed.esc), 2),
        round(float(parsed.isc), 2),
        "/S:C/" in vec,
    )


def apply_consistent_cvss(scenario, seed):
    """Replace synthetic CVSS scalars with joint real NVD CVSS v3 vectors matching (av, DoS)."""
    buckets = _real_vector_buckets()
    assigned = {}
    updated = {}
    for key, vuln in scenario.vulnerabilities.items():
        if vuln.cve not in assigned:
            dos = is_pure_dos_vector(vuln.cvss_vector)
            if vuln.cve in CONSISTENT_SPECIAL_VECTORS:
                vec, base, esc, isc, scope = _vector_tuple(CONSISTENT_SPECIAL_VECTORS[vuln.cve])
            else:
                pool = buckets[vuln.av, dos]
                pick = Random(f"{seed}/{vuln.cve}/{vuln.av}/{int(dos)}").choice(pool)
                vec, base, esc, isc, scope = pick
            assigned[vuln.cve] = (vec, base, esc, isc, scope, vuln.av != "L" and not dos)
        vec, base, esc, isc, scope, fh = assigned[vuln.cve]
        updated[key] = replace(
            vuln,
            cvss=base,
            exploitability=esc,
            impact=isc,
            scope_changed=scope,
            foothold=fh,
            cvss_vector=vec,
        )
    out = replace(scenario, vulnerabilities=updated)
    mismatches = count_vector_mismatches(out)
    if mismatches:
        raise ValueError(f"Expected 0 CVSS vector mismatches, found {mismatches}")
    return out


def count_vector_mismatches(scenario):
    bad = 0
    for vuln in scenario.vulnerabilities.values():
        parsed = CVSS3(vuln.cvss_vector)
        if (
            abs(round(float(parsed.base_score), 1) - round(vuln.cvss, 1)) > 1e-9
            or abs(round(float(parsed.esc), 2) - round(vuln.exploitability, 2)) > 1e-9
            or abs(round(float(parsed.isc), 2) - round(vuln.impact, 2)) > 1e-9
        ):
            bad += 1
    return bad


def _swap_component_vulns(vulns, cid_a, cid_b):
    asset_a = cid_a.split(".", 1)[0]
    asset_b = cid_b.split(".", 1)[0]
    from_a = [v for v in vulns.values() if v.component == cid_a]
    from_b = [v for v in vulns.values() if v.component == cid_b]
    kept = {k: v for k, v in vulns.items() if v.component not in (cid_a, cid_b)}
    for v in from_a:
        nid = f"{cid_b}:{v.cve}"
        kept[nid] = replace(v, id=nid, asset=asset_b, component=cid_b)
    for v in from_b:
        nid = f"{cid_a}:{v.cve}"
        kept[nid] = replace(v, id=nid, asset=asset_a, component=cid_a)
    return kept


def build_alt_layout(base, seed, architecture):
    """Build an alternate 3-replica/relocated-provider 120-asset layout preserving inventory size and validity."""
    # Relocate providers from pods 0..3 pos=6 to mixed tiers (pods 8, 6, 10; roles db, app, service)
    # and clean unused a0036.service by swapping with a0116.service.
    vulns = dict(base.vulnerabilities)
    for src, dst in (("a0006.service", "a0084.service"), ("a0016.service", "a0063.service"),
                     ("a0026.service", "a0106.service"), ("a0036.service", "a0116.service")):
        vulns = _swap_component_vulns(vulns, src, dst)
    alt_base = replace(base, vulnerabilities=vulns)
    if architecture == "alt_isolated":
        return alt_base
    pool = ("a0084.service", "a0063.service", "a0106.service")
    deps = list(alt_base.dependencies)
    if architecture in ("alt_one_broker", "alt_two_brokers"):
        deps.append(Dependency("a0063.service", "a0084.service", ("ER",), 0.95))
    if architecture == "alt_two_brokers":
        deps.append(Dependency("a0106.service", "a0063.service", ("ER",), 0.95))
    sources = (
        pool if architecture in ("alt_ha_3rep", "alt_ha_3rep_faults")
        else ("a0084.service",) if architecture == "alt_spof"
        else ("a0063.service",) if architecture == "alt_one_broker"
        else ("a0106.service",)
    )
    dep_rng = Random(seed + 910_007)
    consumer_pods = (0, 1, 2, 3, 4, 5, 9, 11)
    for pod in consumer_pods:
        for pos in dep_rng.sample((1, 4, 7), 3):
            target = f"a{pod * 10 + pos:04}.service"
            for src in sources:
                rg = f"rg-{target}" if len(sources) > 1 else None
                deps.append(Dependency(target, src, ("SR", "DR"), 0.90, rg))
    graph = nx.DiGraph((d.prerequisite, d.dependent) for d in deps)
    if not nx.is_directed_acyclic_graph(graph):
        raise ValueError(f"Cycle in alt layout {architecture}")
    return replace(alt_base, dependencies=tuple(deps))


def _horizon_schedules(scenario, actions, budgets, prior):
    full = planning_model(scenario, prior, EXP)
    nodep = planning_model(scenario, prior, EXP_NO_DEP)
    h1 = RiskModel(scenario, replace(full.config, max_cascade_hops=1))
    h2 = RiskModel(scenario, replace(full.config, max_cascade_hops=2))
    return {
        EXP_NO_DEP: Planner(nodep, actions).run(budgets),
        "Exp-H1": Planner(h1, actions).run(budgets),
        "Exp-H2": Planner(h2, actions).run(budgets),
        "Exp-H3": Planner(full, actions).run(budgets),
    }


def _seed_controls_worker(job):
    _, seed = job
    base_cons = scenario_from_dict(generate(120, seed))
    cons_scenarios = {
        d: _matched_scenario(base_cons, seed, d, 0 if d == "isolated" else 8)
        for d in DEPTH_DESIGNS if d != HA_FAULTS
    }
    base_leg = scenario_from_dict(generate(120, seed, legacy_cvss=True))
    leg_scenarios = {
        d: _matched_scenario(base_leg, seed, d, 0 if d == "isolated" else 8, legacy_cvss=True)
        for d in LEGACY_CTRL_DESIGNS if d != HA_FAULTS
    }

    # 1. Baseline consistent-CVSS audit vs legacy CVSS mismatch audit
    ha_cons = cons_scenarios[HA]
    ha_leg = leg_scenarios[HA]
    cons_mismatches = count_vector_mismatches(ha_cons)
    mismatch_count = count_vector_mismatches(ha_leg)
    distinct_vecs = {v.cvss_vector for v in ha_cons.vulnerabilities.values()}
    legacy_distinct_vecs = {v.cvss_vector for v in ha_leg.vulnerabilities.values()}

    # 2. Matched VulRG horizon depth (H=1,2,3 vs Exp-No-Dep) on default consistent-CVSS inventories
    depth_rows = []
    cached_nodep = {}
    for design in DEPTH_DESIGNS:
        sc = cons_scenarios[design]
        actions = actions_for(sc)
        budgets = budgets_for(actions, GRID)
        arms = {}
        variant = "dos" if design.endswith("_dos") else "leaf" if design.endswith("_leaf") else "std"
        for prior in PRIORS:
            if (prior, variant) not in cached_nodep:
                cached_nodep[prior, variant] = Planner(planning_model(sc, prior, EXP_NO_DEP), actions).run(budgets)
            full = planning_model(sc, prior, MAIN)
            h1 = RiskModel(sc, replace(full.config, max_cascade_hops=1))
            h2 = RiskModel(sc, replace(full.config, max_cascade_hops=2))
            arms[prior] = {
                EXP_NO_DEP: cached_nodep[prior, variant],
                "Exp-H1": Planner(h1, actions).run(budgets),
                "Exp-H2": Planner(h2, actions).run(budgets),
                "Exp-H3": Planner(full, actions).run(budgets),
            }
        nominal = evaluate_plans(seed, sc, actions, budgets, arms)
        pnames = (EXP_NO_DEP, "Exp-H1", "Exp-H2", "Exp-H3")
        depth_rows.append(project(nominal, pnames, design=design))
        if design == HA:
            faulty = evaluate_plans(seed, sc, actions, budgets, arms, FAULTS)
            depth_rows.append(project(faulty, pnames, design=HA_FAULTS))

    # 3. Legacy-CVSS sensitivity control (legacy_cvss=True across shared designs, HA redundancy, & Isolated decomp)
    leg_matched = []
    leg_redcal = []
    leg_spend = []
    leg_decomp = []
    cached_leg_ind = {}
    for design in LEGACY_CTRL_DESIGNS:
        if design == HA_FAULTS:
            continue
        sc = leg_scenarios[design]
        actions = actions_for(sc)
        budgets = budgets_for(actions, GRID)
        arms = {}
        variant = "dos" if design.endswith("_dos") else "leaf" if design.endswith("_leaf") else "std"
        for prior in PRIORS:
            if (prior, variant) not in cached_leg_ind:
                m_ep = planning_model(sc, prior, NO_EXP)
                cached_leg_ind[prior, variant] = {
                    EXP_NO_DEP: Planner(planning_model(sc, prior, EXP_NO_DEP), actions).run(budgets),
                    NO_DEP: Planner(planning_model(sc, prior, NO_DEP), actions).run(budgets),
                    "Reachability-Seq": reachability_schedule(m_ep, actions, budgets, prior=prior),
                    "AttackGraph-Only-Seq": Planner(m_ep, actions).run(budgets, mix=1., attack=True, beam=False),
                }
            noexp = planning_model(sc, prior, NO_EXP)
            full = planning_model(sc, prior, MAIN)
            nodep = planning_model(sc, prior, EXP_NO_DEP)
            plans = dict(cached_leg_ind[prior, variant])
            plans[NO_EXP] = Planner(noexp, actions).run(budgets)
            plans[MAIN] = Planner(full, actions).run(budgets)
            if design == "isolated" and prior == EPSS:
                leg_decomp.append(dict(design=design, prior=prior, seed=seed,
                    decomposition=list(failover_decomposition(noexp, full, nodep, plans))))
            if design == HA:
                plans.update(redundancy_control(sc, prior, actions, budgets))
                leg_spend.append(dict(seed=seed, prior=prior, **replica_spending(sc, plans, budgets)))
            arms[prior] = plans
        nominal = evaluate_plans(seed, sc, actions, budgets, arms)
        pnames = (MAIN, NO_EXP, EXP_NO_DEP, NO_DEP)
        leg_matched.append(project(nominal, pnames, design=design))
        if design == HA:
            faulty = evaluate_plans(seed, sc, actions, budgets, arms, FAULTS)
            leg_matched.append(project(faulty, pnames, design=HA_FAULTS))
            rnames = tuple(dict.fromkeys(p for pair_t in REDUNDANCY_PAIRS.values() for p in pair_t))
            leg_redcal.append(project(nominal, rnames, design=HA))
            leg_redcal.append(project(faulty, rnames, design=HA_FAULTS))

    # 4. Alternate 3-replica / relocated-provider service layout on default consistent-CVSS base
    alt_rows = []
    alt_redcal = []
    alt_spend = []
    cached_alt_ind = {}
    for arch in ALT_DESIGNS:
        if arch == "alt_ha_3rep_faults":
            continue
        sc = build_alt_layout(base_cons, seed, arch)
        actions = actions_for(sc)
        budgets = budgets_for(actions, GRID)
        arms = {}
        for prior in PRIORS:
            if prior not in cached_alt_ind:
                cached_alt_ind[prior] = {
                    EXP_NO_DEP: Planner(planning_model(sc, prior, EXP_NO_DEP), actions).run(budgets),
                    NO_DEP: Planner(planning_model(sc, prior, NO_DEP), actions).run(budgets),
                }
            plans = dict(cached_alt_ind[prior])
            full = planning_model(sc, prior, MAIN)
            plans[NO_EXP] = Planner(planning_model(sc, prior, NO_EXP), actions).run(budgets)
            plans[MAIN] = Planner(full, actions).run(budgets)
            if arch == "alt_two_brokers":
                plans["Exp-H1"] = Planner(RiskModel(sc, replace(full.config, max_cascade_hops=1)), actions).run(budgets)
                plans["Exp-H2"] = Planner(RiskModel(sc, replace(full.config, max_cascade_hops=2)), actions).run(budgets)
            if arch == "alt_ha_3rep":
                plans.update(redundancy_control(sc, prior, actions, budgets))
                alt_spend.append(dict(seed=seed, prior=prior, **replica_spending(sc, plans, budgets)))
            arms[prior] = plans
        nominal = evaluate_plans(seed, sc, actions, budgets, arms)
        pnames = tuple(arms[EPSS])
        alt_rows.append(project(nominal, pnames, design=arch))
        if arch == "alt_ha_3rep":
            faulty = evaluate_plans(seed, sc, actions, budgets, arms, FAULTS)
            alt_rows.append(project(faulty, pnames, design="alt_ha_3rep_faults"))
            rnames = tuple(dict.fromkeys(p for pair_t in REDUNDANCY_PAIRS.values() for p in pair_t))
            alt_redcal.append(project(nominal, rnames, design="alt_ha_3rep"))
            alt_redcal.append(project(faulty, rnames, design="alt_ha_3rep_faults"))

    return dict(
        seed=seed,
        ha_records=len(ha_leg.vulnerabilities),
        cons_mismatches=cons_mismatches,
        ha_mismatches=mismatch_count,
        ha_vectors=sorted(distinct_vecs),
        legacy_vectors=sorted(legacy_distinct_vecs),
        depth_rows=depth_rows,
        leg_matched=leg_matched,
        leg_redcal=leg_redcal,
        leg_spend=leg_spend,
        leg_decomp=leg_decomp,
        alt_rows=alt_rows,
        alt_redcal=alt_redcal,
        alt_spend=alt_spend,
    )


def _m1_exp_nodep_worker(job):
    _, seed, quarter, rep = job
    rows = []
    cached_nodep = {}
    for design in BOTH:
        scenario, new = realized_inventory(seed, quarter, placement_rep=rep, architecture=design)
        pool = cohorts()["quarters"][quarter]
        actions = actions_for(scenario)
        budgets = budgets_for(actions, GRID)
        plans = {}
        for prior in PRIORS:
            if prior not in cached_nodep:
                cached_nodep[prior] = Planner(planning_model(scenario, prior, EXP_NO_DEP), actions).run(budgets)
            plans[(prior, EXP)] = Planner(planning_model(scenario, prior, EXP), actions).run(budgets)
            plans[(prior, EXP_NO_DEP)] = cached_nodep[prior]
        row = dict(seed=seed, quarter=quarter, rep=rep, design=design, minimum=1, budgets=budgets,
                   curves={}, influence={})
        all_labels = {k: pool[k]["kev_all_365d"] for k in new}
        for metric, labels, rate in ((WINDOW, new, 0.002), ("M1_new_0.0", new, 0.0), ("M1_all_0.002", all_labels, 0.002)):
            sim = RealizedOutcomeSimulator(scenario, labels, seed + 50231, trials=M1["trials"], p_bg=rate)
            values, effects = realized_curves(sim, plans, budgets)
            row["curves"][metric] = {f"{prior}/{p}": v for (prior, p), v in values.items()}
            row["influence"][metric] = effects
        rows.append(row)
    return rows


def evaluate_boutique():
    from vulrg import load_named_scenario
    sc = load_named_scenario("Boutique")
    out = []
    for mode in ("instance", "bundle"):
        actions = actions_for(sc, mode)
        budgets = budgets_for(actions, GRID)
        arms = {}
        for prior in PRIORS:
            full = planning_model(sc, prior, MAIN)
            nodep = planning_model(sc, prior, EXP_NO_DEP)
            seq = planning_model(sc, prior, NO_EXP)
            h1 = RiskModel(sc, replace(full.config, max_cascade_hops=1))
            h2 = RiskModel(sc, replace(full.config, max_cascade_hops=2))
            arms[prior] = {
                MAIN: Planner(full, actions).run(budgets),
                EXP_NO_DEP: Planner(nodep, actions).run(budgets),
                "Exp-H1": Planner(h1, actions).run(budgets),
                "Exp-H2": Planner(h2, actions).run(budgets),
                NO_EXP: Planner(seq, actions).run(budgets),
                NO_DEP: Planner(planning_model(sc, prior, NO_DEP), actions).run(budgets),
            }
        schedules = {(prior, p): plan for prior, arm in arms.items() for p, plan in arm.items()}
        from experiments.v5_suite import curves as eval_curves
        for mname, fn in outcomes(sc, 0):
            vals = eval_curves(schedules, budgets, fn)
            for prior in PRIORS:
                res_row = dict(seed=0, minimum=min(a.cost for a in actions), budgets=budgets,
                               curves={mname: {p: vals[prior, p] for p in arms[prior]}})
                s = summarize([res_row], mname, list(arms[prior]), inference=False)
                out.append(dict(design="Boutique", mode=mode, prior=prior, model=mname, **s))
    return out


def evaluate_pair_perturbation(seeds):
    draws = weights(tuple(seeds))
    idx5, idx10 = GRID.index(0.05), GRID.index(0.10)
    out = []
    for delta in (0.0, 0.01, 0.04, 0.08, 0.12):
        rows = []
        for seed in seeds:
            sc_truth = scenario_from_dict(generate(120, seed))
            vs = {
                k: replace(v, epss=round(0.68 + delta, 2)) if "bottleneck-A" in k
                else replace(v, epss=round(0.68 - delta, 2)) if "bottleneck-B" in k else v
                for k, v in sc_truth.vulnerabilities.items()
            }
            sc_plan = replace(sc_truth, vulnerabilities=vs)
            actions = actions_for(sc_plan)
            budgets = budgets_for(actions, GRID)
            planner = Planner(RiskModel(sc_plan, MAIN_CONFIG), actions)
            arms = {
                "greedy": planner.run(budgets, pair=False, beam=False),
                "pair": planner.run(budgets, pair=True, beam=False),
            }
            r = evaluate_plans(seed, sc_truth, actions, budgets, {EPSS: arms})
            rows.append(dict(seed=seed, budgets=budgets, minimum=min(a.cost for a in actions),
                             curves={"M3": {p: r["curves"]["M3"][EPSS, p] for p in arms}}))
        s = summarize(rows, "M3", ("greedy", "pair"), inference=False)
        base_c, data = summary_values(rows, "M3", ("greedy", "pair"), [idx5, idx10])
        diffs = {}
        for name, b_i, ep_i in (("5%_C", 0, 0), ("5%_L", 0, 1), ("10%_L", 1, 1)):
            denom = base_c[:, ep_i]
            raw = data[:, 1, b_i, ep_i] - data[:, 0, b_i, ep_i]
            diffs[name] = paired(float(raw.sum() / denom.sum()), (draws @ raw) / (draws @ denom))
        out.append(dict(
            delta=delta,
            high=round(0.68 + delta, 2),
            low=round(0.68 - delta, 2),
            greedy_5pct=dict(C=s["points"]["5%"]["critical_compromise"]["policies"]["greedy"]["ratio_of_means"],
                             L=s["points"]["5%"]["business_loss"]["policies"]["greedy"]["ratio_of_means"]),
            pair_5pct=dict(C=s["points"]["5%"]["critical_compromise"]["policies"]["pair"]["ratio_of_means"],
                           L=s["points"]["5%"]["business_loss"]["policies"]["pair"]["ratio_of_means"]),
            contrasts=diffs,
        ))
    return out


def _group_rows(seed_outputs, field, designs):
    out = {}
    for s in seed_outputs:
        for r in s[field]:
            out.setdefault(r["design"], []).append(r)
    for d in designs:
        out[d].sort(key=lambda r: r["seed"])
    return out


def _project_prior_rows(rows, prior):
    return [r | dict(curves={m: r["curves"][m][prior] for m in MODELS}) for r in rows]


def _summarize_redundancy_family(rows_by_design, designs, splits, pairs):
    out = []
    interactions = []
    family_draws = []
    for sp, seeds in splits.items():
        s_set = set(seeds)
        for d in designs:
            group = [r for r in rows_by_design[d] if r["seed"] in s_set]
            for prior in PRIORS:
                prows = _project_prior_rows(group, prior)
                for metric in MODELS:
                    for b_lbl, point in contrasts(prows, metric, pairs, apply_holm=True).items():
                        out.append(dict(split=sp, design=d, prior=prior, model=metric, budget=b_lbl, **point))
                    inter = budget_interaction(prows, metric, REDUNDANCY_PAIRS["cal_025_vs_100"])
                    row = dict(split=sp, design=d, prior=prior, model=metric,
                               comparison="cal_025_vs_100_20_minus_10", **inter)
                    interactions.append(row)
                    if d == designs[0] and metric == "M3":
                        for ep in ENDPOINTS:
                            if inter[ep] is not None:
                                family_draws.append(inter[ep])
    if family_draws:
        holm(family_draws)
    return out, interactions


CACHE_DIR = Path(__file__).resolve().parents[1] / "results/.v5/5.4-ext"


def _ckpt_path(job):
    return CACHE_DIR / ("_".join(map(str, job)) + ".json")


def _redundancy_spending_summary(seed_outputs, field):
    out = []
    for sp, seeds in SPLITS.items():
        s_set = set(seeds)
        for prior in PRIORS:
            rows = [r for s in seed_outputs if s["seed"] in s_set for r in s[field] if r["prior"] == prior]
            for b_lbl in ("10%", "20%"):
                out.append(dict(
                    split=sp, prior=prior, budget=b_lbl,
                    budget_mean=float(np.mean([r["budgets"][b_lbl] for r in rows])),
                    replica_cost={k: float(np.mean([r[k][b_lbl] for r in rows]))
                                  for k in ("1.00", "0.25", "0.00", "nodep", "seq", "nodep_seq")},
                ))
    return out


def _run_parallel(jobs, fn, workers, label="jobs", resume=False):
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    jobs = list(jobs)
    todo = [j for j in jobs if not (resume and _ckpt_path(j).exists())]
    if todo:
        total = len(todo)
        print(f"[{label}] starting {total} tasks on {workers} workers", flush=True)
        with ProcessPoolExecutor(max_workers=workers, mp_context=mp.get_context("spawn")) as ex:
            futs = {ex.submit(fn, j): j for j in todo}
            for i, f in enumerate(as_completed(futs), 1):
                job = futs[f]
                data = f.result()
                path = _ckpt_path(job)
                tmp = path.with_suffix(".tmp")
                tmp.write_text(json.dumps(data, allow_nan=False, separators=(",", ":")))
                tmp.replace(path)
                if i <= 3 or i % 20 == 0 or i == total:
                    print(f"[{label}] {i}/{total} done", flush=True)
    return [json.loads(_ckpt_path(j).read_text()) for j in jobs]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    started = perf_counter()

    all_seeds = [s for sps in SPLITS.values() for s in sps]
    seed_jobs = [("V54Ctrl", s) for s in all_seeds]
    seed_outputs = sorted(
        _run_parallel(seed_jobs, _seed_controls_worker, args.workers, "seeds", args.resume),
        key=lambda r: r["seed"],
    )

    # Verify Exp-H3 and Exp-No-Dep match archived v5_dep_failover.json to 1e-12
    dep_path = Path(__file__).resolve().parents[1] / "results/v5_dep_failover.json"
    max_arch_diff = 0.0
    depth_by_d = _group_rows(seed_outputs, "depth_rows", (*DEPTH_DESIGNS, HA_FAULTS))
    depth_summary = []
    for sp, seeds in SPLITS.items():
        s_set = set(seeds)
        for d in (*DEPTH_DESIGNS, HA_FAULTS):
            group = [r for r in depth_by_d[d] if r["seed"] in s_set]
            for prior in PRIORS:
                prows = _project_prior_rows(group, prior)
                for metric in MODELS:
                    tab = summarize(prows, metric, (EXP_NO_DEP, "Exp-H1", "Exp-H2", "Exp-H3"), inference=False)
                    con = contrasts(prows, metric, DEPTH_PAIRS, apply_holm=True)
                    for b_lbl, pt in tab["points"].items():
                        if b_lbl in con:
                            for ep in ENDPOINTS:
                                if pt.get(ep) and con[b_lbl].get(ep):
                                    pt[ep]["contrasts"] = con[b_lbl][ep]
                    depth_summary.append(dict(split=sp, prior=prior, design=d, model=metric, **tab))

    if dep_path.exists():
        dep_arch = json.loads(dep_path.read_text())["matched_factorial"]
        by_key = {(r["split"], r["prior"], r["design"], r["model"]): r for r in dep_arch}
        for r in depth_summary:
            ref = by_key[r["split"], r["prior"], r["design"], r["model"]]
            for ep in ENDPOINTS:
                a = np.asarray(r["trajectories"]["Exp-H3"][ep])
                b = np.asarray(ref["trajectories"][EXP][ep])
                max_arch_diff = max(max_arch_diff, float(np.max(np.abs(a - b))))
                a2 = np.asarray(r["trajectories"][EXP_NO_DEP][ep])
                b2 = np.asarray(ref["trajectories"][EXP_NO_DEP][ep])
                max_arch_diff = max(max_arch_diff, float(np.max(np.abs(a2 - b2))))
        if max_arch_diff > 1e-12:
            raise ArithmeticError(f"Exp-H3 / Exp-No-Dep mismatch vs archive: {max_arch_diff}")

    # Legacy-CVSS sensitivity summaries (when legacy_cvss=True draws were used)
    leg_by_d = _group_rows(seed_outputs, "leg_matched", LEGACY_CTRL_DESIGNS)
    leg_red_by_d = _group_rows(seed_outputs, "leg_redcal", (HA, HA_FAULTS))
    leg_matched_summary = []
    leg_decomp_summary = []
    for sp, seeds in SPLITS.items():
        s_set = set(seeds)
        for d in LEGACY_CTRL_DESIGNS:
            group = [r for r in leg_by_d[d] if r["seed"] in s_set]
            for prior in PRIORS:
                prows = _project_prior_rows(group, prior)
                for metric in MODELS:
                    tab = summarize(prows, metric, (MAIN, NO_EXP, EXP_NO_DEP, NO_DEP), inference=False)
                    con = contrasts(prows, metric, {"dep_under_exp": (MAIN, EXP_NO_DEP),
                                                    "dep_under_seq": (NO_EXP, NO_DEP),
                                                    "exp_under_dep": (MAIN, NO_EXP)}, apply_holm=True)
                    for b_lbl, pt in tab["points"].items():
                        if b_lbl in con:
                            for ep in ENDPOINTS:
                                if pt.get(ep) and con[b_lbl].get(ep):
                                    pt[ep]["contrasts"] = con[b_lbl][ep]
                    leg_matched_summary.append(dict(split=sp, prior=prior, design=d, model=metric, **tab))
        dec_group = [r for s in seed_outputs if s["seed"] in s_set for r in s["leg_decomp"]]
        leg_decomp_summary.extend(dict(split=sp, **r) for r in summarize_decomposition(dec_group))
    leg_redcal, leg_inter = _summarize_redundancy_family(
        leg_red_by_d, (HA, HA_FAULTS), SPLITS, REDUNDANCY_PAIRS
    )
    leg_spend = _redundancy_spending_summary(seed_outputs, "leg_spend")

    # Alternate layout summaries
    alt_by_d = _group_rows(seed_outputs, "alt_rows", ALT_DESIGNS)
    alt_red_by_d = _group_rows(seed_outputs, "alt_redcal", ("alt_ha_3rep", "alt_ha_3rep_faults"))
    alt_summary = []
    for sp, seeds in SPLITS.items():
        s_set = set(seeds)
        for d in ALT_DESIGNS:
            group = [r for r in alt_by_d[d] if r["seed"] in s_set]
            for prior in PRIORS:
                prows = _project_prior_rows(group, prior)
                pairs = {"dep_under_exp": (MAIN, EXP_NO_DEP), "dep_under_seq": (NO_EXP, NO_DEP)}
                if d == "alt_two_brokers":
                    pairs.update({"h3_vs_h1": (MAIN, "Exp-H1"), "h3_vs_h2": (MAIN, "Exp-H2")})
                for metric in MODELS:
                    pnames = tuple(prows[0]["curves"][metric])
                    tab = summarize(prows, metric, pnames, inference=False)
                    con = contrasts(prows, metric, pairs, apply_holm=True)
                    for b_lbl, pt in tab["points"].items():
                        if b_lbl in con:
                            for ep in ENDPOINTS:
                                if pt.get(ep) and con[b_lbl].get(ep):
                                    pt[ep]["contrasts"] = con[b_lbl][ep]
                    alt_summary.append(dict(split=sp, prior=prior, design=d, model=metric, **tab))
    alt_redcal, alt_inter = _summarize_redundancy_family(
        alt_red_by_d, ("alt_ha_3rep", "alt_ha_3rep_faults"), SPLITS, REDUNDANCY_PAIRS
    )
    alt_spend = _redundancy_spending_summary(seed_outputs, "alt_spend")

    # M1 Exp-No-Dep across all 720 snapshots per design
    m1_raw = [r for res in _run_parallel(mixed_jobs(), _m1_exp_nodep_worker, args.workers, "m1", args.resume) for r in res]
    m1_summary = []
    c1_path = Path(__file__).resolve().parents[1] / "results/v5_c1_c3.json"
    c1_ref = json.loads(c1_path.read_text())["factorial"] if c1_path.exists() else []
    max_m1_diff = 0.0
    for design in BOTH:
        drows = [r for r in m1_raw if r["design"] == design]
        drows.sort(key=lambda r: (r["seed"], r["quarter"], r["rep"]))
        for prior in PRIORS:
            keys = [f"{prior}/{EXP}", f"{prior}/{EXP_NO_DEP}"]
            for metric in (WINDOW, "M1_new_0.0", "M1_all_0.002"):
                panel = [
                    dict(seed=r["seed"], minimum=r["minimum"], budgets=r["budgets"],
                         curves={metric: {EXP: r["curves"][metric][keys[0]],
                                          EXP_NO_DEP: r["curves"][metric][keys[1]]}},
                         influence={metric: {cve: [ef[list(r["curves"][metric]).index(k)] for k in keys]
                                             for cve, ef in r["influence"][metric].items()}})
                    for r in drows
                ]
                tab = summarize(panel, metric, (EXP, EXP_NO_DEP), inference=True)
                row = dict(design=design, prior=prior, model=metric, **tab)
                m1_summary.append(row)
                if c1_ref:
                    ref = next((x for x in c1_ref if x.get("inventory") == "Mixed M1" and x["design"] == design
                                and x["prior"] == prior and x["model"] == metric), None)
                    if ref is not None:
                        for ep in ENDPOINTS:
                            max_m1_diff = max(max_m1_diff, float(np.max(
                                np.abs(np.asarray(row["trajectories"][EXP][ep]) - np.asarray(ref["trajectories"][MAIN][ep]))
                            )))
    if max_m1_diff > 1e-12:
        raise ArithmeticError(f"M1 VulRG mismatch vs v5_c1_c3: {max_m1_diff}")

    boutique = evaluate_boutique()
    pair_perturbation = evaluate_pair_perturbation(list(SPLITS["primary"]))

    payload = dict(
        extension_version="5.4-ext",
        legacy_vector_audit=dict(
            seeds=len(seed_outputs),
            records_per_seed=seed_outputs[0]["ha_records"],
            total_records=sum(r["ha_records"] for r in seed_outputs),
            mismatches=sum(r["ha_mismatches"] for r in seed_outputs),
            mismatch_rate=sum(r["ha_mismatches"] for r in seed_outputs) / sum(r["ha_records"] for r in seed_outputs),
            distinct_vectors=len({v for r in seed_outputs for v in r["legacy_vectors"]}),
        ),
        consistent_cvss_audit=dict(
            seeds=len(seed_outputs),
            records_per_seed=seed_outputs[0]["ha_records"],
            total_records=sum(r["ha_records"] for r in seed_outputs),
            mismatches=sum(r["cons_mismatches"] for r in seed_outputs),
            distinct_vectors=len({v for r in seed_outputs for v in r["ha_vectors"]}),
            special_vectors=CONSISTENT_SPECIAL_VECTORS,
        ),
        verification=dict(max_arch_diff=max_arch_diff, max_m1_diff=max_m1_diff),
        exp_depth=depth_summary,
        legacy_cvss=dict(
            matched=leg_matched_summary,
            redundancy_calibration=leg_redcal,
            redundancy_budget_interaction=leg_inter,
            redundancy_spending=leg_spend,
            decomposition=leg_decomp_summary,
        ),
        alt_layout=dict(
            matched=alt_summary,
            redundancy_calibration=alt_redcal,
            redundancy_budget_interaction=alt_inter,
            redundancy_spending=alt_spend,
        ),
        m1_exp_nodep=m1_summary,
        boutique_exp_nodep=boutique,
        pair_perturbation=pair_perturbation,
        elapsed_seconds=perf_counter() - started,
    )
    write_payload("review_controls", payload)
    print(f"Wrote results/v5_review_controls.json in {payload['elapsed_seconds']:.1f}s "
          f"(max_arch_diff={max_arch_diff:.2e}, max_m1_diff={max_m1_diff:.2e})")


if __name__ == "__main__":
    main()
