"""Auditable multi-level ledgers and factorial topology contrasts."""
from dataclasses import asdict
from itertools import combinations
import math

from experiments.simulation import Simulator
from vulrg import RiskModel, load_named_scenario
from vulrg.optimizer import IncrementalEvaluator, actions_for, sequential_extend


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


def es_pair_audit(model=None, *, trials=5000, seed=50231, tol=1e-12):
    """Compare all two-patch reductions and simulate the budget choices on common trials.

    Portfolios are reported in single-action rank order. Compromise is a fraction
    and business loss is the mean offline business weight.
    """
    if model is None:
        model = RiskModel(load_named_scenario("ES"))
    actions = actions_for(model.scenario, "instance")
    if len(actions) < 2 or trials < 1 or not math.isfinite(tol) or tol < 0:
        raise ValueError("Expected at least two actions, positive trials and a finite nonnegative tolerance")
    evaluator = IncrementalEvaluator(model)
    gains = {a.id: evaluator.marginal(a.instances).total for a in actions}
    ranked = sorted(actions, key=lambda a: (-gains[a.id], a.id))
    ranks = {a.id: i for i, a in enumerate(ranked, 1)}

    additive = superadditive = subadditive = 0
    best_joint = runner_up = -math.inf
    for a1, a2 in combinations(ranked, 2):
        joint = evaluator.marginal(a1.instances | a2.instances).total
        singles = gains[a1.id] + gains[a2.id]
        interaction = joint - singles
        if abs(interaction) <= tol:
            additive += 1
        elif interaction > tol:
            superadditive += 1
        else:
            subadditive += 1
        if joint > best_joint:
            runner_up, best_joint = best_joint, joint
            best_pair = dict(actions=[a1.id, a2.id], ranks=[ranks[a1.id], ranks[a2.id]],
                             joint=joint, sum_of_singles=singles, interaction=interaction)
        else:
            runner_up = max(runner_up, joint)

    ev_roll = IncrementalEvaluator(model)
    p1 = sequential_extend(ev_roll, actions, 1)
    p12 = sequential_extend(ev_roll, actions, 2, p1)
    direct = sequential_extend(IncrementalEvaluator(model), actions, 2)
    simulator = Simulator(model.scenario, seed, trials)

    def portfolio(selected):
        ids = sorted((a.id for a in selected), key=ranks.get)
        patches = frozenset().union(*(a.instances for a in selected))
        comp, loss = simulator.outcome(patches).mean(axis=1, dtype=float)
        return dict(actions=ids, ranks=[ranks[key] for key in ids],
                    joint=evaluator.marginal(patches).total,
                    critical_compromise=float(comp), business_loss=float(loss))

    return dict(scenario=model.scenario.id, trials=trials, seed=seed, tol=tol,
                action_count=len(actions), total_pairs=additive + superadditive + subadditive,
                additive_pairs=additive, superadditive_pairs=superadditive, subadditive_pairs=subadditive,
                best_pair=best_pair, unique_optimum=best_joint - runner_up > tol,
                unpatched=portfolio(()), top2=portfolio(ranked[:2]),
                rolling_b1_b2=portfolio(p12), direct_b2=portfolio(direct))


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
