"""Matched prior comparisons, exposure-conditioned patch planning and fixed-cost alignment."""
import argparse
from copy import copy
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
from experiments.v5_config import (DESIGNS, ENTERPRISE, EXP_NO_DEP, HOMER, MAIN, NO_DEP, NO_EXP,
                                   REACH, SEQ, Data)
from experiments.v5_outcomes import RealizedOutcomeSimulator, cohorts, packed_means, realized_inventory
from experiments.v5_planner import Planner, ordered, reachability_schedule
from experiments.v5_statistics import DRAWS, ENDPOINTS, GRID, LABELS, holm, paired, summarize, two_way_draws
from experiments.v5_suite import (CONFIG, DIAG, M1, MODELS, OUTPUT, SEEDS, alignment, checkpoint,
                                  index_plans, mixed_jobs, process, realized_curves, write_payload)
from vulrg import RiskModel, actions_for, load_named_scenario
from vulrg.optimizer import _cost, _patches
from vulrg.scenario import can_gain_foothold, scenario_from_dict

EPSS, CVSS = PRIORS = ("Pure-EPSS", "Pure-CVSS")
EXP, FIXED, MIX75 = MAIN, "VulRG (pi=0)", "VulRG-0.75"
ATTACK, GENERIC = SEQ[2], "Reachability-Seq"
FACTORIAL = [MAIN, EXP_NO_DEP, ATTACK, GENERIC, HOMER]
ABLATION = [MAIN, NO_EXP, EXP_NO_DEP, NO_DEP, MIX75, ATTACK, REACH, HOMER]
BOTH = M1["architectures"]
HELD = range(SEEDS.stop, SEEDS.stop + len(SEEDS))
RATES = (0., .25, .5, .75)
CHECKS = {"10%": GRID.index(.1), "20%": GRID.index(.2)}
SWEEP_CHECKS = {"5%": GRID.index(.05), "10%": GRID.index(.1), "20%": GRID.index(.2)}
WINDOW = "M1_new_0.002"
SAMPLES = 100
SWITCH_FULL = ("Static", "Seq-Greedy", "Seq+Pair", "Seq+mWay")
SWITCH_BEAM = ("Seq+Beam", "Seq+Pair+Beam", "Seq+mWay+Beam")


def schedules(scenario, actions, budgets, prior, external=None):
    model = RiskModel(scenario, replace(CONFIG, prior=prior))
    noexp = RiskModel(scenario, replace(model.config, exposure_conditioned_local=False))
    nodep = RiskModel(scenario, replace(model.config, no_dependency=True))
    planner = Planner(model, actions)
    plans = {
        MAIN: planner.run(budgets),
        NO_EXP: Planner(noexp, actions).run(budgets),
        EXP_NO_DEP: external[EXP_NO_DEP] if external else Planner(nodep, actions).run(budgets),
        ATTACK: planner.run(budgets, mix=1., attack=True, beam=False),
    }
    if external is None:
        external = {
            EXP_NO_DEP: plans[EXP_NO_DEP],
            GENERIC: reachability_schedule(model, actions, budgets, prior=prior),
            HOMER: homer_hardening_schedules(scenario, actions, budgets, strict_exact=True,
                                             atomic_mode="epss" if prior == EPSS else "pure_cvss"),
        }
    else:
        plans[GENERIC] = external[GENERIC]
        plans[HOMER] = external[HOMER]
    return plans | external, model, noexp, planner, nodep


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


def _m1_switch_plans(model, planner, actions, budgets, full_plan):
    idx20 = CHECKS["20%"]
    b20 = budgets[: idx20 + 1]
    arity = max((len(v) for v in model.edge_instances.values()), default=0)
    order = sorted(actions, key=lambda a: (-planner.gain(0, planner.bits[a], planner.mix) / a.cost, a.id))
    st_plan = ordered(order, budgets)
    sg_plan = planner.run(budgets, pair=False, beam=False)
    pair_cap = copy(planner)
    pair_cap.cap = 2
    if arity > 2:
        sp_plan = pair_cap.run(budgets, pair=True, beam=False)
        sm_plan = planner.run(budgets, pair=True, beam=False)
        spb_20 = pair_cap.run(b20, pair=True, beam=True)
    else:
        sp_plan = sm_plan = planner.run(budgets, pair=True, beam=False)
        spb_20 = full_plan[: idx20 + 1]
    sb_20 = planner.run(b20, pair=False, beam=True)
    pad = len(budgets) - len(b20)
    return {
        "switch/Static": st_plan,
        "switch/Seq-Greedy": sg_plan,
        "switch/Seq+Pair": sp_plan,
        "switch/Seq+mWay": sm_plan,
        "switch/Seq+Beam": list(sb_20) + [sb_20[-1]] * pad,
        "switch/Seq+Pair+Beam": list(spb_20) + [spb_20[-1]] * pad,
        "switch/Seq+mWay+Beam": full_plan,
    }


def mixed(job):
    _, seed, quarter, rep = job
    pool = cohorts()["quarters"][quarter]
    idx20 = CHECKS["20%"]
    rows = []
    external = {}
    cve_rows = None
    for design in BOTH:
        sc_arch = "isolated" if design == "isolated" else design
        scenario, new = realized_inventory(seed, quarter, placement_rep=rep, architecture=sc_arch)
        actions = actions_for(scenario)
        budgets = budgets_for(actions, GRID)
        plans = {}
        for prior in PRIORS:
            arm, model, _, planner, _ = schedules(scenario, actions, budgets, prior, external.get(prior))
            external[prior] = {p: arm[p] for p in (EXP_NO_DEP, GENERIC, HOMER)}
            for p, schedule in arm.items():
                plans[prior, p] = schedule
            for sk, sp in _m1_switch_plans(model, planner, actions, budgets, arm[MAIN]).items():
                plans[prior, sk] = sp
            if prior == EPSS:
                baseline = planner
        if design == "isolated":
            cve_meta = {}
            cve_epss = {}
            for v in scenario.vulnerabilities.values():
                if not new[v.cve]:
                    continue
                cve_meta.setdefault(v.cve, (v.cvss, v.foothold, v.av))
                cve_epss.setdefault(v.cve, []).append(v.epss)
            p_counts = {}
            for prior in PRIORS:
                for pol in (MAIN, NO_EXP):
                    patched = _patches(plans[prior, pol][idx20])
                    counts = {}
                    for k in patched:
                        v = scenario.vulnerabilities[k]
                        if new[v.cve]:
                            counts[v.cve] = counts.get(v.cve, 0) + 1
                    p_counts[f"{prior}/{pol}"] = counts
            cve_rows = dict(meta=cve_meta, epss=cve_epss, patched=p_counts)

        row = dict(seed=seed, quarter=quarter, rep=rep, design=design, minimum=1, budgets=budgets,
                   curves={}, influence={}, alignment=[], diagnostics={}, positive=any(new.values()))
        for prior in PRIORS:
            arm = {p: plans[prior, p] for p in (*FACTORIAL, NO_EXP)}
            row["diagnostics"][prior] = kev_counts(arm, scenario, new, pool)
        all_labels = {k: pool[k]["kev_all_365d"] for k in new}
        # Deduplicate distinct patch trajectories before calling realized_curves.
        uniq = {}
        key_to_uid = {}
        for k, p in plans.items():
            sig = tuple(_patches(s) for s in p)
            if sig not in uniq:
                uniq[sig] = len(uniq)
            key_to_uid[k] = uniq[sig]
        uid_to_plan = {}
        for k, uid in key_to_uid.items():
            if uid not in uid_to_plan:
                uid_to_plan[uid] = plans[k]
        ordered_keys = list(plans)
        for metric, labels, rate in ((WINDOW, new, .002), ("M1_new_0.0", new, 0.),
                                     ("M1_all_0.002", all_labels, .002)):
            sim = RealizedOutcomeSimulator(scenario, labels, seed+50231, trials=M1["trials"], p_bg=rate)
            u_vals, u_eff = realized_curves(sim, uid_to_plan, budgets)
            row["curves"][metric] = {f"{prior}/{p}": u_vals[key_to_uid[prior, p]] for prior, p in ordered_keys}
            row["influence"][metric] = {
                cve: [vec[key_to_uid[k]] for k in ordered_keys] for cve, vec in u_eff.items()
            }
            if design == "isolated" and not rep and metric == WINDOW:
                mean = packed_means(sim)
                row["alignment"] = alignment(baseline, actions, budgets,
                    {metric: lambda sets: np.array(list(map(mean, sets)))}, seed, count=SAMPLES)
        rows.append(row)
    return dict(cve_rows=cve_rows, rows=rows)


def panel_jobs():
    return [("C13Mixed", seed, q, rep) for _, seed, q, rep in mixed_jobs()]


def ledger(model, plan):
    gain = model.reduction(model.initial, model.full(_patches(plan)))
    return {field + "_share": getattr(gain, field) / gain.total
            for field in ("direct", "indirect", "network")}


def decomposition(model, noexp, plans):
    """Measure each instance portfolio against the unconditioned index (No-Exp) and own conditioned index."""
    result = []
    vs = model.scenario.vulnerabilities
    exposure = model.enet0
    median = float(np.median(list(exposure.values())))
    for name in (MAIN, NO_EXP, EXP_NO_DEP, ATTACK, REACH):
        for label, i in CHECKS.items():
            plan = plans[name][i]
            costs = [a.cost for a in plan]
            values = np.repeat([exposure[vs[a.id].asset] for a in plan], costs)
            fh0 = sum(a.cost for a in plan if not can_gain_foothold(vs[a.id], model.config.foothold_mode))
            entry = dict(policy=name, budget=label, spent=sum(costs), exposure=values.tolist(),
                         le_asset_median=int(np.count_nonzero(values <= median)), fh0=fh0,
                         baseline=ledger(noexp, plan))
            if name in (MAIN, EXP_NO_DEP):
                entry["own"] = ledger(model, plan)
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
        arm = {FIXED: plans[MAIN], NO_EXP: plans[NO_EXP], ATTACK: plans[ATTACK]}
        if pi:
            config = replace(CONFIG, exposure_conditioned_local=True, assumed_breach_pi=pi)
            arm[MAIN] = Planner(RiskModel(scenario, config), actions).run(budgets)
        else:
            arm[MAIN] = plans[MAIN]
        yield evaluate(seed, actions, budgets, arm, [next(outcomes(scenario, seed, pi))],
                       inventory=inventory, pi=pi)


def enterprise(job):
    _, seed = job
    base = scenario_from_dict(generate(120, seed))
    rows = []
    primary = seed in SEEDS
    designs = DESIGNS if primary else BOTH
    nodep_cache = {}
    for design in designs:
        if design.endswith("_faults"):
            continue  # Same choices as the nominal design, evaluated below.
        scenario = _matched_scenario(base, seed, design, 0 if design == "isolated" else 8)
        actions = actions_for(scenario)
        budgets = budgets_for(actions, GRID)
        variant = "dos" if design.endswith("_dos") else "leaf" if design.endswith("_leaf") else "std"
        if variant not in nodep_cache:
            m_epss = RiskModel(scenario, replace(CONFIG, prior=EPSS))
            ext = {
                EXP_NO_DEP: Planner(RiskModel(scenario, replace(CONFIG, prior=EPSS, no_dependency=True)), actions).run(budgets),
                GENERIC: reachability_schedule(m_epss, actions, budgets, prior=EPSS),
                HOMER: homer_hardening_schedules(scenario, actions, budgets, strict_exact=True, atomic_mode="epss"),
            }
            nodep_cache[variant] = ext
        plans, model, noexp, planner, _ = schedules(scenario, actions, budgets, EPSS, nodep_cache[variant])
        plans[NO_DEP] = Planner(RiskModel(scenario, replace(CONFIG, prior=EPSS, no_dependency=True,
                                                            exposure_conditioned_local=False)), actions).run(budgets)
        plans[REACH] = plans[GENERIC]
        plans[MIX75] = planner.run(budgets, mix=.75)
        extras = {}
        if primary and design in BOTH:
            extras["decomposition"] = decomposition(model, noexp, plans)
            cvss = schedules(scenario, actions, budgets, CVSS)[0]
            plans.update({f"{CVSS}/{p}": arm for p, arm in cvss.items()})
            for mix in DIAG["R9_lambda_pareto_grid"]:
                plans[f"lambda={mix}"] = plans[MAIN] if mix == planner.mix else planner.run(budgets, mix=mix)
            if design == "isolated":
                extras["breach"] = list(breach(scenario, seed, ENTERPRISE, actions, budgets, plans))
        for faults in ([None, FAULTS] if design in ("shared_redundant", "shared_redundant_dos", "shared_redundant_leaf")
                       else [None]):
            metrics = outcomes(scenario, seed, faults=faults)
            rows.append(evaluate(seed, actions, budgets, plans, [next(metrics), next(metrics)],
                                 design=design + "_faults" if faults else design, **extras))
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
        model = RiskModel(load_named_scenario(name), CONFIG)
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
    comparators = policies[1:]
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


def _m1_prior_switch_rows(panel):
    from experiments.v5_statistics import paired as paired_stat, summary_values
    planners = (*FACTORIAL, NO_EXP)
    out = []
    budgets_lbl = ("5%", "10%", "20%", "aurc_21pt")
    for design in BOTH:
        drows = [r for r in panel if r["design"] == design]
        for metric in (WINDOW, "M1_new_0.0", "M1_all_0.002"):
            for pol in planners:
                pair_keys = [f"{CVSS}/{pol}", f"{EPSS}/{pol}"]
                base, data = summary_values(drows, metric, pair_keys)
                draws, n_cves = two_way_draws(drows, metric, pair_keys)
                denom_sum = base.sum(axis=0)
                ratios = np.divide(data.sum(axis=0), denom_sum, out=np.full(data.shape[1:], np.nan), where=denom_sum > 0)
                denom = draws[:, 0, 0, :]
                for b_idx, lbl in enumerate(budgets_lbl):
                    for ep_idx, ep in enumerate(ENDPOINTS):
                        valid = denom[:, ep_idx] > 1e-12
                        est = float(ratios[0, b_idx, ep_idx] - ratios[1, b_idx, ep_idx])
                        boot = ((draws[valid, 0, b_idx + 1, ep_idx] - draws[valid, 1, b_idx + 1, ep_idx]) / denom[valid, ep_idx]
                                if np.any(valid) else None)
                        stat = paired_stat(est, boot) if denom_sum[ep_idx] > 0 else dict(delta=None, ci95=None, p_raw=None)
                        out.append(dict(
                            design=design, metric=metric, planner=pol, budget=lbl, endpoint=ep,
                            epss=float(ratios[1, b_idx, ep_idx]), cvss=float(ratios[0, b_idx, ep_idx]),
                            cvss_minus_epss=est, ci95=stat["ci95"], p_raw=stat["p_raw"],
                            positive_cve_clusters=n_cves,
                        ))
    return out


def _m1_cve_breakdown_rows(ckpts, panel):
    iso_rows = [r for r in panel if r["design"] == "isolated"]
    pair_keys = [f"{CVSS}/{MAIN}", f"{EPSS}/{MAIN}", f"{CVSS}/{NO_EXP}", f"{EPSS}/{NO_EXP}"]
    from experiments.v5_statistics import summary_values
    idx20 = CHECKS["20%"]
    base, data = summary_values(iso_rows, WINDOW, pair_keys)
    denom_L = float(base[:, 1].sum())
    full_main = float((data[:, 0, 2, 1].sum() - data[:, 1, 2, 1].sum()) / denom_L)
    full_noexp = float((data[:, 2, 2, 1].sum() - data[:, 3, 2, 1].sum()) / denom_L)
    # Sum LOO loss changes across all isolated rows per positive CVE
    cve_base_loss = {}
    cve_delta_main = {}
    cve_delta_noexp = {}
    for row in iso_rows:
        order = list(row["curves"][WINDOW])
        idxs = [order.index(k) for k in pair_keys]
        for cve, eff in row["influence"][WINDOW].items():
            # eff[k][0] is 0% (unpatched baseline L increment); eff[k][3] is 20% L increment
            cve_base_loss[cve] = cve_base_loss.get(cve, 0.0) + eff[idxs[0]][0][1]
            cve_delta_main[cve] = cve_delta_main.get(cve, 0.0) + (eff[idxs[0]][3][1] - eff[idxs[1]][3][1])
            cve_delta_noexp[cve] = cve_delta_noexp.get(cve, 0.0) + (eff[idxs[2]][3][1] - eff[idxs[3]][3][1])
    cve_meta = {}
    cve_snaps = {}
    cve_epss = {}
    patched = {f"{pr}/{pl}": {} for pr in PRIORS for pl in (MAIN, NO_EXP)}
    for ck in ckpts:
        row0 = next(r for r in ck["rows"] if r["design"] == "isolated")
        key_snap = (row0["seed"], row0["quarter"], row0["rep"])
        info = ck["cve_rows"]
        for c, m in info["meta"].items():
            cve_meta.setdefault(c, m)
        for c, el in info["epss"].items():
            cve_epss.setdefault(c, []).extend(el)
            cve_snaps.setdefault(c, set()).add(key_snap)
        for pk, cdict in info["patched"].items():
            for c, cnt in cdict.items():
                patched[pk][c] = patched[pk].get(c, 0) + cnt
    out = []
    for cve in sorted(cve_meta):
        cvss_v, fh_v, av_v = cve_meta[cve]
        ev = cve_epss[cve]
        d_main = float((data[:, 0, 2, 1].sum() - data[:, 1, 2, 1].sum() - cve_delta_main.get(cve, 0.0)) /
                       (denom_L - cve_base_loss.get(cve, 0.0)))
        d_noexp = float((data[:, 2, 2, 1].sum() - data[:, 3, 2, 1].sum() - cve_delta_noexp.get(cve, 0.0)) /
                        (denom_L - cve_base_loss.get(cve, 0.0)))
        out.append(dict(
            cve=cve, snapshots=len(cve_snaps[cve]), instances=len(ev), cvss=cvss_v,
            av=av_v, foothold=fh_v, epss_min=float(min(ev)), epss_max=float(max(ev)), epss_mean=float(np.mean(ev)),
            patched_20_epss_main=patched[f"{EPSS}/{MAIN}"].get(cve, 0),
            patched_20_cvss_main=patched[f"{CVSS}/{MAIN}"].get(cve, 0),
            patched_20_epss_noexp=patched[f"{EPSS}/{NO_EXP}"].get(cve, 0),
            patched_20_cvss_noexp=patched[f"{CVSS}/{NO_EXP}"].get(cve, 0),
            unpatched_loss_share_pct=100.0 * cve_base_loss.get(cve, 0.0) / denom_L,
            loo_cvss_minus_epss_20_L_main=d_main,
            loo_cvss_minus_epss_20_L_noexp=d_noexp,
            full_cvss_minus_epss_20_L_main=full_main,
            full_cvss_minus_epss_20_L_noexp=full_noexp,
        ))
    return out


def _m1_switches_rows(panel):
    factors = list(SWITCH_FULL) + list(SWITCH_BEAM)
    ordered_f = ["Static", "Seq-Greedy", "Seq+Beam", "Seq+Pair", "Seq+Pair+Beam", "Seq+mWay", "Seq+mWay+Beam"]
    out = []
    for design in BOTH:
        drows = [r for r in panel if r["design"] == design]
        for prior in PRIORS:
            keys = [f"{prior}/switch/{f}" for f in ordered_f]
            for metric in (WINDOW, "M1_all_0.002"):
                sw_panel = [
                    dict(seed=r["seed"], minimum=r["minimum"], budgets=r["budgets"],
                         curves={metric: {f: r["curves"][metric][k] for f, k in zip(ordered_f, keys)}},
                         influence={metric: {cve: [ef[list(r["curves"][metric]).index(k)] for k in keys]
                                             for cve, ef in r["influence"][metric].items()}})
                    for r in drows
                ]
                tab = summarize(sw_panel, metric, ordered_f, factorial=True, inference=True)
                out.append(dict(design=design, prior=prior, model=metric, beam_scope="0-20% exact", **tab))
    return out


def _m1_exp_vs_nodep_36_rows(factorial_rows):
    rows = []
    for r in factorial_rows:
        if r.get("inventory") != "Mixed M1":
            continue
        for b in ("10%", "20%", "aurc_21pt"):
            for ep in ENDPOINTS:
                st = r["points"][b][ep]["policies"][EXP_NO_DEP]
                # factorial stores ref - comp = VulRG - Exp-No-Dep!
                rows.append(dict(
                    design=r["design"], prior=r["prior"], metric=r["model"], budget=b, endpoint=ep,
                    vulrg_val=r["points"][b][ep]["policies"][MAIN]["ratio_of_means"],
                    nodep_val=st["ratio_of_means"], delta=st["delta"], ci95=st["ci95"], p_raw=st["p_raw"],
                    p_holm_endpoint=None, p_holm=None,
                ))
    for ep in ENDPOINTS:
        fam = [x for x in rows if x["endpoint"] == ep]
        holm(fam)
        for x in fam:
            x["p_holm_endpoint"] = x["p_holm"]
    holm(rows)
    return rows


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
                    payload["lambda_sweep"].append(dict(design=design, model=metric, prior=EPSS, policy=MAIN,
                                                        **summarize(group, metric, names)))
            if split == "primary" and design in BOTH:
                payload["decomposition"].extend(portfolio_summary(group))
    for inventory in ("ES", ENTERPRISE):
        for pi in RATES:
            cases = [r for row in primary for r in row.get("breach", [])
                     if r["inventory"] == inventory and r["pi"] == pi]
            if [r["seed"] for r in cases] != list(SEEDS):
                raise ValueError((inventory, pi, "Incomplete breach panel"))
            payload["breach"].append(comparison(cases, "M3", [MAIN, FIXED, NO_EXP, ATTACK],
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
                      factorial="Holm per prior, design, model and primary budget, four comparators x two endpoints",
                      ablation="Holm per design, split, model and checkpoint, seven comparators x two endpoints",
                      breach="Holm per inventory, pi and checkpoint, three comparators x two endpoints"),
                  decomposition_rule="Mean within-seed gain shares, cost-pooled instance exposure and fractions",
                  factorial=[], kev_diagnostics=[], decomposition=[], primary=[], held_out=[],
                  lambda_sweep=[], breach=[], m1_prior_switch=[], m1_cve_breakdown=[],
                  m1_switches=[], m1_exp_vs_nodep_36=[], sanity=sanity())
    ckpts = [json.loads(checkpoint(job).read_text()) for job in panel_jobs()]
    panel = [row for ck in ckpts for row in ck["rows"]]
    for design in BOTH:
        group = [r for r in panel if r["design"] == design]
        if [(r["seed"], r["quarter"], r["rep"]) for r in group] != [j[1:] for j in panel_jobs()]:
            raise ValueError("Incomplete mixed panel")
        for prior in PRIORS:
            result["kev_diagnostics"].extend(diagnostics(group, prior))
            for metric in (WINDOW, "M1_new_0.0", "M1_all_0.002"):
                result["factorial"].append(factorial_summary(group, metric, prior))
    result["m1_prior_switch"] = _m1_prior_switch_rows(panel)
    result["m1_cve_breakdown"] = _m1_cve_breakdown_rows(ckpts, panel)
    result["m1_switches"] = _m1_switches_rows(panel)
    result["m1_exp_vs_nodep_36"] = _m1_exp_vs_nodep_36_rows(result["factorial"])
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

    for row in payload["factorial"]:
        if row["prior"] != EPSS:
            continue
        design, metric = row["design"], row["model"]
        policies = [MAIN, ATTACK, GENERIC, HOMER]
        if metric.startswith("M1"):
            inventory = "Realized-120" if design == "isolated" else "Realized-120 (1-Broker)"
            compare(row, data.baseline(inventory, metric), "r1_r2_baselines", policies)
        else:
            compare(row, data.design(design, model=metric), "rq3_architecture", policies)
            if design == "isolated":
                compare(row, data.baseline(model=metric), "r1_r2_baselines", policies)
    for row in payload["primary"]:
        design, metric = row["design"], row["model"]
        compare(row, data.design(design, model=metric), "rq3_architecture", ABLATION)
        if design == "isolated":
            compare(row, data.baseline(model=metric), "r1_r2_baselines", [MAIN, ATTACK, REACH, HOMER])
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
