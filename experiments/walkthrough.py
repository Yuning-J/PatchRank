"""Auditable multi-level ledgers and factorial topology contrasts."""
from dataclasses import asdict
from itertools import pairwise
import math

from vulrg.optimizer import IncrementalEvaluator, actions_for


def _ranking(values):
    return [dict(rank=index, id=key, risk=value) for index, (key, value) in enumerate(
        sorted(values.items(), key=lambda item: (-item[1], item[0])), 1)]


def walkthrough(model):
    scenario, before = model.scenario, model.initial
    evaluator = IncrementalEvaluator(model)
    components = []
    for key, component in scenario.components.items():
        components.append(asdict(component) | dict(
            centrality=model.centrality[key],
            **{f"{metric}_raw": values[key] for metric, values in model.centrality_raw.items()},
            **{f"{metric}_normalized": values[key] for metric, values in model.centrality_normalized.items()}))
    assets = [asdict(asset) | dict(centrality=model.asset_centrality[key], business=model.business[key],
                                   criticality=model.criticality[key], high_value=key in model.targets,
                                   network_exposure=before.exposure.get(key))
              for key, asset in scenario.assets.items()]
    levels = model.levels(before)
    cards = {}
    rankings = {}
    for mode in ("instance", "bundle"):
        rows = []
        for action in actions_for(scenario, mode):
            after = evaluator.preview(action.instances)
            explanation = model.explain(before, after)
            cards[action.id] = explanation | dict(action=action.id, patches=sorted(action.instances),
                                                  mode=mode, system_before=before.system,
                                                  system_after=after.system)
            row = dict(id=action.id, cost=action.cost, downtime_hours=action.downtime_hours,
                       delta_direct=explanation["direct"], delta_indirect=explanation["indirect"],
                       delta_network=explanation["network"], delta_system=explanation["total"],
                       delta_per_cost=explanation["total"] / action.cost)
            if mode == "instance":
                vuln, risk = scenario.vulnerabilities[action.id], model.risks[action.id]
                row.update(asdict(vuln), el=risk.el, pl=risk.pl, impact_normalized=risk.impact,
                           direct=risk.direct, indirect=risk.indirect, vulnerability_risk=risk.direct + risk.indirect)
            rows.append(row)
        rankings[mode] = [dict(rank=index, **row) for index, row in enumerate(
            sorted(rows, key=lambda x: (-x["delta_per_cost"], x["id"])), 1)]
    network_edges = [asdict(link) | dict(vuln_exploit=before.exploits[pair],
                                       q=math.exp(-before.weights[pair]), distance=before.weights[pair])
                     for pair, link in model.links.items()]
    dependency_edges = [asdict(dep) | dict(tau=dep.tau,
                        rho=model.propagation[dep.prerequisite][dep.dependent]["rho"])
                        for dep in scenario.dependencies]
    return dict(scenario=scenario.id, snapshot_date=scenario.snapshot_date,
                provenance=scenario.provenance, config=asdict(model.config), targets=model.targets,
                components=components, assets=assets, network_edges=network_edges,
                dependency_edges=dependency_edges, initial_paths=before.paths,
                level_rankings={key: _ranking(levels[key]) for key in ("component", "asset", "host")},
                system=levels["system"], instance_ranking=rankings["instance"],
                bundle_ranking=rankings["bundle"], explanation_cards=cards)


def np_factorial(walkthroughs):
    names = ("NP-1", "NP-1a", "NP-1b", "NP-2")
    cases = [walkthroughs[name] for name in names]
    baseline_phi = cases[0]["system"]["phi"]
    baseline_mix = cases[0]["config"]["network_mix"]
    score_rows = []
    for case in cases:
        score = case["system"]
        score_rows.append(dict(topology=case["scenario"], host=score["host"], network=score["network"],
                               risk_common_scale=(1 - baseline_mix) * score["host"]
                               + baseline_mix * baseline_phi * score["network"], own_scale=score["system"]))

    def effects(rows):
        base, cut_a, cut_b, both = rows
        return dict(vpn_dc_at_baseline=cut_a - base, ext_fw2_at_baseline=cut_b - base,
                    vpn_dc_average=((cut_a - base) + (both - cut_b)) / 2,
                    ext_fw2_average=((cut_b - base) + (both - cut_a)) / 2,
                    interaction=both - cut_a - cut_b + base, total=both - base)

    lookup = [{row["id"]: row for row in case["instance_ranking"]} for case in cases]
    instance_rows = []
    for key in sorted(lookup[0]):
        rows = [r[key] for r in lookup]
        aligned = [row["delta_direct"] + row["delta_indirect"] +
                   baseline_mix * baseline_phi * math.fsum(
                       a["delta_exposure"] * next(x["criticality"] for x in case["assets"] if x["id"] == a["asset"])
                       for a in case["explanation_cards"][key]["asset_effects"])
                   for row, case in zip(rows, cases, strict=True)]
        instance_rows.append(dict(id=key, cve=rows[0]["cve"], **dict(zip(names, aligned, strict=True)),
                                  **effects(aligned)))
    return dict(common_phi=baseline_phi, topologies=score_rows,
                system_effects=effects([row["risk_common_scale"] for row in score_rows]),
                network_effects=effects([row["network"] for row in score_rows]), instances=instance_rows)
