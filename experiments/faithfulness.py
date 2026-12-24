"""Counterfactual witness interventions with frozen valuation and normalization."""
from copy import copy
from dataclasses import replace
import json
from itertools import pairwise
import math
from pathlib import Path

import networkx as nx
import numpy as np
from scipy.stats import spearmanr

from experiments.simulation import Simulator
from experiments.statistics import METRICS
from vulrg.model import EPSILON
from vulrg.paths import noisy_or

HARDENING = .1


def _network_intervention(model, pair):
    link = model.links[pair]
    state = model.initial
    if hasattr(model.config, "respect_forwarding"):
        # Let the core handle target-specific forwarding on the hardened link.
        changed = copy(model)
        hardened = replace(link, mitigation=min(link.mitigation, HARDENING))
        changed.links = model.links | {pair: hardened}
        if changed.config.respect_forwarding and hardened.forwarding:
            changed.forwarding_weights = model.forwarding_weights | {
                pair: -math.log(changed.edge_probability(hardened, 1.0))
            }
        changed.scenario = replace(model.scenario, links=tuple(changed.links.values()))
        return model.reduction(state, changed.full(())).network
    probability = min(link.mitigation, HARDENING) * link.access * state.exploits[pair]
    weights = state.weights | {pair: -math.log(max(EPSILON, probability))}
    delta = math.fsum(model.criticality[target] * (state.exposure[target] -
                      noisy_or(model.path_scores(target, weights))) for target in model.targets)
    return model.config.network_mix * model.phi * delta


def _dependency_intervention(model, pair):
    original = next(dep for dep in model.scenario.dependencies
                    if (dep.prerequisite, dep.dependent) == pair)
    distance = -math.log(original.tau * min(original.mitigation, HARDENING))
    if hasattr(model.config, "cascade_mode"):
        # Re-evaluate the active cascade rule with valuation and phi frozen.
        changed = copy(model)
        hardened = replace(original, mitigation=min(original.mitigation, HARDENING))
        changed.scenario = replace(model.scenario, dependencies=tuple(
            hardened if dep == original else dep for dep in model.scenario.dependencies))
        changed.propagation = model.propagation.copy()
        changed.fd = model.fd.copy()
        attrs = dict(distance=distance, rho=original.tau * min(original.mitigation, HARDENING))
        changed.propagation.add_edge(*pair, **attrs)
        changed.fd.add_edge(*reversed(pair), **attrs)
        changed.risks = changed._instance_risks()
        return model.reduction(model.initial, changed.full(())).indirect
    host = model.scenario.assets[model.scenario.components[pair[0]].asset].host
    components = [c.id for a in model.assets_by_host[host] for c in model.components_by_asset[a.id]]
    subgraph = model.propagation.subgraph(components).copy()
    if not subgraph.has_edge(*pair):
        return 0.0
    subgraph[pair[0]][pair[1]]["distance"] = distance
    deltas = []
    for key in model.instances_by_host.get(host, ()):
        risk = model.risks[key]
        vuln = model.scenario.vulnerabilities[key]
        if not risk.downstream:
            continue
        lengths = nx.single_source_dijkstra_path_length(subgraph, vuln.component, weight="distance")
        attenuated = math.fsum(math.exp(-length) * model.centrality[c] for c, length in lengths.items()
                               if c != vuln.component)
        new = risk.el * risk.pl * risk.impact * attenuated
        deltas.append(model.criticality[vuln.asset] * (risk.indirect - new))
    return (1 - model.config.network_mix) * math.fsum(deltas)


def _random_comparison(controls, cache, actual, rng):
    drawn = [controls[index] for index in rng.integers(len(controls), size=16)]
    values = [cache[edge] for edge in drawn]
    return dict(controls=drawn, control_risk_drops=values, random_mean=float(np.mean(values)),
                wins=sum(actual > other + 1e-12 for other in values),
                ties=sum(abs(actual - other) <= 1e-12 for other in values),
                controls_drawn=len(drawn))


def _summarize(interventions):
    summary = []
    for kind in ("network", "dependency"):
        records = [r for r in interventions if r["kind"] == kind]
        attrs = [r["attributed"] for r in records]
        actual = [r["risk_drop"] for r in records]
        correlation = (float(spearmanr(attrs, actual).statistic) if len(set(attrs)) > 1
                       and len(set(actual)) > 1 else None)
        comparisons = sum(r["controls_drawn"] for r in records)
        summary.append(dict(kind=kind, cases=len(records), comparisons=comparisons, spearman=correlation,
                            win_rate=sum(r["wins"] for r in records) / comparisons if comparisons else None,
                            tie_rate=sum(r["ties"] for r in records) / comparisons if comparisons else None,
                            mean_witness_drop=float(np.mean(actual)) if actual else None,
                            mean_random_drop=float(np.mean([r["random_mean"] for r in records]))
                            if records else None))
    return summary


def _external_drops(model, seed, trials):
    baseline = Simulator(model.scenario, seed, trials).outcome(())
    drops = {}
    for kind, pairs, option in (("network", model.links, "link_mitigation_overrides"),
                                ("dependency", model.propagation.edges, "dep_mitigation_overrides")):
        for pair in pairs:
            hardened = Simulator(model.scenario, seed, trials, **{option: {pair: HARDENING}})
            drops[kind, pair] = (baseline - hardened.outcome(())).mean(axis=1, dtype=float)
    return baseline.mean(axis=1, dtype=float), drops


def _external_rows(witness, controls, baseline, drops, seed, trials):
    kind, pair = witness["kind"], witness["edge"]
    for i, endpoint in enumerate(METRICS):
        actual = float(drops[kind, pair][i])
        values = [float(drops[kind, edge][i]) for edge in controls]
        scale = float(baseline[i])
        yield dict(**witness, endpoint=endpoint, seed=seed, trials=trials, baseline=scale,
                   raw_drop=actual, normalized_drop=actual / scale if scale else None,
                   controls=controls, controls_drawn=len(controls), control_raw_drops=values,
                   control_normalized_drops=[v / scale if scale else None for v in values],
                   wins=sum(actual > v + 1e-12 for v in values),
                   ties=sum(abs(actual - v) <= 1e-12 for v in values))


def _correlation(x, y):
    if len(set(x)) > 1 and len(set(y)) > 1:
        return float(spearmanr(x, y).statistic)
    return None


def _external_summary(rows):
    summary = []
    for kind in ("network", "dependency"):
        for endpoint in METRICS:
            group = [r for r in rows if r["kind"] == kind and r["endpoint"] == endpoint]
            n = sum(r["controls_drawn"] for r in group)
            row = dict(kind=kind, endpoint=endpoint, cases=len(group), comparisons=n,
                       win_rate=sum(r["wins"] for r in group) / n if n else None,
                       tie_rate=sum(r["ties"] for r in group) / n if n else None)
            for scale in ("raw", "normalized"):
                valid = [r for r in group if r[scale + "_drop"] is not None]
                values = [r[scale + "_drop"] for r in valid]
                controls = [np.mean(r["control_" + scale + "_drops"]) for r in valid]
                row[f"mean_{scale}_drop"] = float(np.mean(values)) if values else None
                row[f"mean_{scale}_control_drop"] = float(np.mean(controls)) if controls else None
                row[f"spearman_{scale}"] = _correlation([r["attributed"] for r in valid], values)
                row[f"model_spearman_{scale}"] = _correlation([r["risk_drop"] for r in valid], values)
            summary.append(row)
    return summary


def evaluate(models, ledgers, trials=5000, quick=False):
    if quick:
        trials = 512
    rng = np.random.default_rng(11011)
    restricted_rng = np.random.default_rng(11012)
    closures, interventions, restricted = [], [], []
    external, matched = [], []
    for idx, (name, model) in enumerate(models.items()):
        seed = 71001 + idx
        baseline, drops = _external_drops(model, seed, trials)
        clusters = {node: i for i, nodes in enumerate(nx.weakly_connected_components(model.propagation))
                    for node in nodes}
        ledger = ledgers[name]
        network_cache = {pair: _network_intervention(model, pair) for pair in model.links}
        dependency_cache = {pair: _dependency_intervention(model, pair)
                            for pair in model.propagation.edges}
        hosts = {c.id: model.scenario.assets[c.asset].host
                 for c in model.scenario.components.values()}
        for card in ledger["explanation_cards"].values():
            error = abs((card["system_before"] - card["system_after"]) - card["total"])
            network_error = abs(card["network"] - math.fsum(
                row["contribution"] for row in card["asset_effects"]))
            path_error = abs(card["network"] - math.fsum(
                row["contribution"] for row in card["path_witnesses"]))
            dependency_error = abs(card["indirect"] - math.fsum(
                row["contribution"] for row in card["dependency_witnesses"]))
            closures.append(dict(scenario=name, action=card["action"], mode=card["mode"],
                                 closure_error=error, network_asset_error=network_error,
                                 network_path_error=path_error, downstream_error=dependency_error,
                                 passed=max(error, network_error, path_error, dependency_error) < 1e-12))
            for kind, rows, cache in (
                ("network", card["cut_witnesses"], network_cache),
                ("dependency", card["dependency_witnesses"], dependency_cache),
            ):
                if not rows:
                    continue
                first = rows[0]
                candidates = (first["changed_edges"] if kind == "network" else tuple(pairwise(first["path"])))
                if not candidates:
                    continue
                chosen = tuple(candidates[0])
                controls = sorted(cache.keys() - {chosen})
                if not controls:
                    continue
                actual = cache[chosen]
                witness = dict(scenario=name, action=card["action"], mode=card["mode"],
                               kind=kind, edge=chosen, risk_drop=actual,
                               attributed=first["gross_route_drop" if kind == "network" else "contribution"])
                random = _random_comparison(controls, cache, actual, rng)
                interventions.append(witness | random)
                external.extend(_external_rows(witness, random["controls"], baseline, drops, seed, trials))
                if kind == "dependency":
                    host = hosts[chosen[0]]
                    eligible = [edge for edge in controls
                                if hosts[edge[0]] == hosts[edge[1]] == host and cache[edge] > 1e-12]
                    scope = {"host": host}
                else:
                    target = first["asset"]
                    eligible = sorted(set(model.target_edges[target]) - {chosen})
                    scope = {"target": target}
                if eligible:
                    comparison = _random_comparison(eligible, cache, actual, restricted_rng)
                    restricted.append(witness | scope | {"eligible_edges": len(eligible)} | comparison)
                if kind == "dependency":
                    eligible = [edge for edge in controls if cache[edge] > 1e-12 and
                                (hosts[edge[0]] == hosts[chosen[0]]
                                 or clusters[edge[0]] == clusters[chosen[0]])]
                if eligible:
                    # Enumerate the entire matched set once. Sparse dependency
                    # clusters often contain fewer than 16 distinct alternatives.
                    matched.extend(_external_rows(witness | scope | {"eligible_edges": len(eligible)},
                                                  eligible, baseline, drops, seed, trials))
    return dict(closures=closures, interventions=interventions, summary=_summarize(interventions),
                external_interventions=external, external_summary=_external_summary(external),
                external_restricted_interventions=matched,
                external_restricted_summary=_external_summary(matched),
                restricted_interventions=restricted, restricted_summary=_summarize(restricted))


def main():
    """Regenerate only E4 from the existing walkthrough and scenario fixtures."""
    from experiments.evaluation import CASES
    from vulrg import RiskModel, load_scenario

    root = Path(__file__).resolve().parents[1]
    models = {name: RiskModel(load_scenario(root / "data/scenarios" / filename, variant))
              for name, filename, variant in CASES}
    results = root / "results"
    ledgers = json.loads((results / "walkthrough.json").read_text(encoding="utf-8"))
    path = results / "e4_faithfulness.json"
    previous = json.loads(path.read_text(encoding="utf-8"))
    updated = json.loads(json.dumps(evaluate(models, ledgers), allow_nan=False))
    for key in ("closures", "interventions", "summary"):
        if previous[key] != updated[key]:
            raise ValueError(f"Frozen E4 field changed: {key}")
    path.write_text(json.dumps(updated, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(json.dumps(updated["restricted_summary"], indent=2))


if __name__ == "__main__":
    main()
