"""Paired system inference for the fixed grid and cluster-preserving cohort ratios."""
from collections import defaultdict
from functools import lru_cache
import json
from pathlib import Path

import numpy as np

from experiments.statistics import BOOTSTRAP_SEED

P = json.loads(Path(__file__).with_name("protocol_v5.json").read_text())
GRID = P["budget_protocol"]["planning_grid_fractions"]
POINTS = P["budget_protocol"]["primary_report_fractions_multi_system"]
INDICES = [GRID.index(x) for x in POINTS]
LABELS = [f"{int(x*100)}%" for x in POINTS] + ["aurc_21pt"]
ENDPOINTS = P["endpoints"]
SEQ = P["comparators"]["sequential_primary"]
DRAWS = P["statistical_inference"]["bootstrap_draws"]
FACTORS = [x["name"] for x in P["planner_factorial_R3"]]
TRAP = getattr(np, "trapezoid", None) or np.trapz


def holm(records):
    valid = sorted((r for r in records if r["p_raw"] is not None), key=lambda r: r["p_raw"])
    current = 0.
    for i, row in enumerate(valid):
        current = max(current, (len(records)-i) * row["p_raw"])
        row["p_holm"] = min(1., current)


@lru_cache(16)
def weights(seeds):
    distinct, indices = np.unique(seeds, return_inverse=True)
    n = len(distinct)
    rng = np.random.default_rng(BOOTSTRAP_SEED + n)
    counts = rng.multinomial(n, np.full(n, 1/n), size=DRAWS)
    return counts[:, indices].astype(float)


def summary_values(rows, metric, policies, indices=INDICES):
    data = np.array([[r["curves"][metric][k] for k in policies] for r in rows])
    values = np.concatenate([data[:, :, indices], TRAP(data, GRID, axis=2)[:, :, None]], axis=2)
    base = data[:, 0, 0]
    if not np.allclose(data[:, :, 0], base[:, None], atol=1e-13, rtol=0):
        raise ValueError("Policies do not share a common baseline")
    return base, values


def paired(points, bootstrap):
    if bootstrap is None:
        return dict(delta=points, ci95=None, p_raw=None, p_holm=None)
    # Center paired bootstrap replicates at the observed difference under the null.
    b = int(np.count_nonzero(np.abs(bootstrap-points) >= abs(points)))
    return dict(delta=points, ci95=np.quantile(bootstrap, [.025, .975]).tolist(),
                p_raw=(b+1)/(len(bootstrap)+1), valid_draws=len(bootstrap), p_holm=None)


def two_way_draws(rows, metric, policies, draws=DRAWS, seed=BOOTSTRAP_SEED):
    """Paired seed totals plus a centered, global CVE jackknife perturbation.

    The first column is the unpatched denominator. A CVE has one weight across
    the entire panel. Perturbations add to seed totals without reweighting
    seed-CVE intersections twice. The observed statistic is never perturbed.
    """
    base, data = summary_values(rows, metric, policies)
    totals = np.concatenate((np.broadcast_to(base[:, None, None, :],
                              (len(rows), len(policies), 1, len(ENDPOINTS))), data), axis=2)
    seeds, inverse = np.unique([r["seed"] for r in rows], return_inverse=True)
    grouped = np.zeros((len(seeds), *totals.shape[1:]))
    np.add.at(grouped, inverse, totals)
    influence = {}
    for row in rows:
        order = list(row["curves"][metric])
        indices = [order.index(p) for p in policies]
        for cve, effect in row["influence"][metric].items():
            if cve not in influence:
                influence[cve] = np.zeros(totals.shape[1:])
            influence[cve] += np.asarray(effect)[indices]
    rng = np.random.default_rng(seed + len(seeds))
    counts = rng.multinomial(len(seeds), np.full(len(seeds), 1/len(seeds)), size=draws)
    samples = counts @ grouped.reshape(len(seeds), -1)
    if influence:
        perturb = np.random.default_rng(seed+871).poisson(1., (draws, len(influence))) - 1
        effects = np.stack([influence[k] for k in sorted(influence)])
        samples += perturb @ effects.reshape(len(influence), -1)
    return samples.reshape((draws, *totals.shape[1:])), len(influence)


def summarize_diagnostic(rows):
    total = lambda k: sum(r[k] for r in rows)
    ep = [v for r in rows for v in r["epss"]]
    return dict(snapshots=len(rows), footholds=total("fh"), above=total("above"),
                above_pct=100*total("above")/total("fh"), mean_network=total("network")/len(rows),
                positive_pct=100*total("positive")/total("actions"),
                epss_median_p90=np.quantile(ep, [.5, .9]).tolist(),
                floor_range=[min(r["floor_range"][0] for r in rows), max(r["floor_range"][1] for r in rows)],
                jaccard=np.mean([r["jaccard"] for r in rows], axis=0).tolist())


def floor_results(rows, design, metrics):
    arms = list(zip(*(row["diagnostics"] for row in rows), strict=True))
    policies = [group[0]["policy"] for group in arms]
    for metric in metrics:
        summary = summarize(rows, metric, policies)
        for group, key in zip(arms, policies):
            residuals = {e: [(point[e]["policies"] or {}).get(key, {}).get("ratio_of_means")
                             for point in summary["points"].values()] for e in ENDPOINTS}
            yield dict(design=design, model=metric, floor=group[0]["floor"], residuals=residuals,
                       **summarize_diagnostic(group))


def summarize(rows, metric, policies, *, inference=False, primary=False, factorial=False, extended=False):
    indices = INDICES + [GRID.index(.4)] if extended else INDICES
    labels = [f"{int(GRID[i]*100)}%" for i in indices] + [LABELS[-1]]
    base, data = summary_values(rows, metric, policies, indices)
    seeds = tuple(r["seed"] for r in rows)
    point_data = {}
    result = dict(systems=len(rows), clusters=len(set(seeds)), points=point_data)
    panel = None
    if inference and "influence" in rows[0]:
        if extended or any(r["minimum"] > r["budgets"][1] for r in rows):
            raise ValueError("Mixed panel requires a common feasible grid")
        panel, result["positive_cve_clusters"] = two_way_draws(rows, metric, policies)
        result["bootstrap_draws"] = DRAWS
    raw_grid = np.array([[r["curves"][metric][k] for k in policies] for r in rows])
    denom = base.sum(axis=0)
    result["trajectories"] = {k: {e: (g[:, j] / denom[j]).tolist() if denom[j] > 0 else None
                                  for j, e in enumerate(ENDPOINTS)}
                              for k, g in zip(policies, raw_grid.sum(axis=0))}
    for i, label in enumerate(labels):
        feasible = np.ones(len(rows), dtype=bool) if i == len(indices) else np.array(
            [r["budgets"][indices[i]] >= r["minimum"] for r in rows])
        point = point_data[label] = dict(feasible=bool(feasible.any()), eligible=int(feasible.sum()))
        if not feasible.any():
            point["value"] = None
            continue
        family = []
        for j, endpoint in enumerate(ENDPOINTS):
            keep = feasible & (base[:, j] > 0)
            valid = int(keep.sum())
            item = point[endpoint] = dict(positive_baselines=valid,
                                          mean_baseline=float(base[feasible, j].mean()))
            if valid == 0:
                item["policies"] = None
                continue
            raw = data[feasible, :, i, j]
            denominator = base[feasible, j]
            ratios = raw.sum(axis=0) / denominator.sum()
            per_system = (data[keep, :, i, j] / base[keep, j, None]).mean(axis=0)
            records = item["policies"] = {}
            draws = None
            if panel is not None:
                accepted = panel[:, 0, 0, j] > 1e-12
                norm = panel[accepted, 0, 0, j]
                samples = panel[accepted, :, i+1, j]
                draws = (samples[:, :1] - samples) / norm[:, None]
            elif inference and len(set(seeds)) > 1:
                w = weights(seeds)[:, feasible]
                norm = w @ denominator
                accepted = norm > 0
                draws = (w @ (raw[:, :1] - raw))[accepted] / norm[accepted, None]
            for k, policy in enumerate(policies):
                entry = records[policy] = dict(ratio_of_means=float(ratios[k]), per_system=float(per_system[k]))
                if k and inference:
                    entry.update(paired(float(ratios[0]-ratios[k]), None if draws is None else draws[:, k]))
                    if primary and i in (1, 2) and policy in SEQ[1:]:
                        family.append(entry)
            if "Oracle-Opt" in records:
                ref = records["EPSS"]["ratio_of_means"]
                gap = ref - records["Oracle-Opt"]["ratio_of_means"]
                item["gap_closed_pct"] = (100 * (ref - ratios[0]) / gap if gap >= 1e-4 else None)
            if factorial:
                _, g, b, p, both, multi, full = ratios
                item["effects"] = dict(pair=((p-g)+(both-b))/2, beam=((b-g)+(both-p))/2,
                                       interaction=both-b-p+g, full_minus_static=full-ratios[0],
                                       m_way=multi-p, m_way_guarded=full-both)
        if family:
            holm(family)
    return result


def aggregate(records):
    groups = defaultdict(list)
    align = defaultdict(list)
    for r in records:
        for metric in r["curves"]:
            groups[r["name"], r["mode"], metric, r.get("design", "")].append(r)
        for row in r["alignment"]:
            align[row["model"], r["mode"], row["fraction"], row["endpoint"]].append(
                dict(seed=r["seed"], rho=row["rho"], spent=row["cost"]))
    baseline, supplement, factorial, pareto, rollup = [], [], [], [], []
    for (name, mode, model, design), rows in sorted(groups.items()):
        policies = rows[0]["curves"][model]
        info = dict(inventory="Realized-120" if name.startswith("M1") else name, mode=mode, model=model)
        if name.startswith("M1"):
            info.update(slice=name, design=design, cohorts=sorted(set(r["year"] for r in rows)),
                        mean_prefix_size=float(np.mean([r["prefix_size"] for r in rows])),
                        snapshots_with_positive=sum(bool(r["influence"][model]) for r in rows),
                        positive_deployments=sum(len(r["influence"][model]) for r in rows))
            if design == "shared_transitive":
                info["inventory"] = "Realized-120 (1-Broker)"
        if len(rows) == 1:
            r = rows[0]
            info["checkpoints"] = [dict(fraction=f, budget=b, feasible=b >= r["minimum"])
                                   for f, b in zip(GRID, r["budgets"])]
        if not name.startswith("Stress-"):
            names = SEQ + list(P["comparators"]["static_reference"])
            names += [k for k in ("EPSS-Knapsack", "Oracle-Index", "Oracle-Opt") if k in policies]
            if name.startswith("M1"):
                names = SEQ + [k for k in policies if k not in SEQ]
            primary = name == "Enterprise-120" or model == "M1_new_0.002"
            table = summarize(rows, model, names, inference=True, primary=primary)
            table["primary_holm"] = primary
            if name.startswith("M1"):
                table["by_quarter"] = {
                    q: dict(summarize(panel, model, names),
                            positive_cve_clusters=len(set().union(*(r["influence"][model] for r in panel))),
                            snapshots_with_positive=sum(bool(r["influence"][model]) for r in panel))
                    for q in info["cohorts"] for panel in [[r for r in rows if r["year"] == q]]}
            (supplement if name == "OpenPLC" else baseline).append(info | table)
        if "Seq-Greedy" in policies:
            factorial.append(info | summarize(rows, model, FACTORS, factorial=True))
        if "lambda=0.5" in policies:
            names = [k for k in policies if k.startswith("lambda=")] + ["VulRG-Static", SEQ[1], SEQ[-1], "EPSS"]
            table = summarize(rows, model, names)
            for point in table["points"].values():
                vectors = {k: tuple(point[e]["policies"][k]["ratio_of_means"] for e in ENDPOINTS)
                           for k in names}
                def dominates(x, y):
                    return all(a <= b for a, b in zip(x, y)) and x != y
                point["nondominated"] = [k for k, v in vectors.items()
                                         if not any(dominates(u, v) for u in vectors.values())]
            pareto.append(info | table)
        if "noisy_or" in policies:
            rollup.append(info | summarize(rows, model, [SEQ[0], "noisy_or"]))
    alignment = []
    for (model, mode, fraction, endpoint), samples in sorted(align.items()):
        values = [x["rho"] for x in samples if x["rho"] is not None]
        alignment.append(dict(model=model, mode=mode, fraction=fraction, endpoint=endpoint,
            mean=float(np.mean(values)) if values else None, valid=len(values),
            iqr=np.quantile(values, [.25, .75]).tolist() if values else None, samples=samples))
    return (dict(results=baseline, supplement=supplement),
            dict(results=factorial), dict(alignment=alignment), dict(pareto=pareto, rollup=rollup))


def diagnostics(records):
    settings = []
    for samples in zip(*(r["sensitivity"] for r in records), strict=True):
        row = samples[0].copy()
        row["results"] = {k: np.mean([s["results"][k] for s in samples], axis=0).tolist()
                          for k in row["results"]}
        settings.append(row)
    invariance = []
    for samples in zip(*(r["invariance"] for r in records), strict=True):
        r = samples[0]
        taus = [1. if x["max_score_shift"] == 0 else x["tau"] for x in samples]
        invariance.append(dict(setting=r["setting"], added=r["added"], attachment=r["attachment"],
            **{key: float(np.mean([x[key] for x in samples]))
               for key in ("theoretical_phi_ratio", "empirical_phi_ratio", "network_ratio")},
            mean_tau=float(np.mean(taus)), min_tau=min(taus),
            mean_phi=float(np.mean([x["phi"] for x in samples])),
            max_score_shift=max(x["max_score_shift"] for x in samples),
            jaccard={k: float(np.mean([x["jaccard"][k] for x in samples])) for k in r["jaccard"]}))
    return dict(systems=len(records), sensitivity_model="M3", mode="instance", sensitivity=settings,
                row_order=LABELS, column_order=ENDPOINTS, invariance=invariance)
