"""Explicit benchmark policies, each applied to the same patch action inventory."""
import math

from cvss import CVSS3
import networkx as nx

from vulrg.optimizer import IncrementalEvaluator, static_order
from vulrg.priors import likelihood
from vulrg.scenario import EXT

SEQ_PRIORS = {"VulRG-Seq": "VulRG-EL", "VulRG-Seq (EPSS)": "Pure-EPSS",
              "VulRG-Seq (Two-tier)": "Two-tier"}
POLICIES = ("CVSS-Base", "EPSS", "Two-tier (KEV-first)", "CVSS-Env", "DepGraph-Only",
            "AttackGraph-Only", "EPSS-Topology", "VulRG-Static", *SEQ_PRIORS)


def _environmental(vuln, biz_level):
    requirement = "H" if biz_level >= 5 else "L" if biz_level <= 2 else "M"
    if vuln.cvss_vector:
        return float(CVSS3(vuln.cvss_vector + f"/CR:{requirement}/IR:{requirement}/AR:{requirement}")
                     .environmental_score) / 10
    # Fixtures without a full vector carry only subscores.
    multiplier = {"L": .75, "M": 1.0, "H": 1.5}[requirement]
    raw_impact = multiplier * vuln.impact
    return min(10., raw_impact + (vuln.exploitability or 0)) / 10


def _ep_ss_topology(model, prior="Pure-EPSS"):
    """Deterministic prior-weighted shortest-path reachability baseline motivated by ILLATION."""
    graph = model.network_graph.copy()
    forwarding = getattr(model.config, "respect_forwarding", True)
    for (u, v), edge in model.links.items():
        signal = max((likelihood(model.scenario.vulnerabilities[key], prior)
                      for key in model.edge_instances[u, v]), default=0)
        factor = max(model.edge_floor(edge), signal)
        base = edge.access * edge.mitigation
        graph[u][v]["terminal"] = -math.log(max(1e-6, base * factor))
        transit = 1. if forwarding and edge.forwarding else factor
        graph[u][v]["distance"] = -math.log(max(1e-6, base * transit))
    forward = nx.single_source_dijkstra_path_length(graph, EXT, weight="distance")
    influence = dict.fromkeys(model.scenario.assets, 0.0)
    for target in model.targets:
        # On the reversed graph the first hop is the terminal edge.
        def distance(v, u, data):
            return data["terminal" if v == target else "distance"]

        paths = nx.single_source_dijkstra_path_length(graph.reverse(copy=False), target, weight=distance)
        for asset in model.scenario.assets.keys() & paths.keys() & forward.keys():
            if asset == target:
                cost = min((forward.get(u, math.inf) + data["terminal"]
                            for u, data in graph.pred[target].items()), default=math.inf)
            else:
                cost = forward[asset] + paths[asset]
            influence[asset] += model.criticality[target] * math.exp(-cost)
    return influence


def order_for(model, actions, policy):
    vulns = model.scenario.vulnerabilities
    if policy == "VulRG-Static":
        return static_order(model, actions)
    if policy in ("AttackGraph-Only", "DepGraph-Only"):
        evaluator = IncrementalEvaluator(model)
        scores = {}
        for action in actions:
            delta = evaluator.marginal(action.instances)
            scores[action.id] = delta.network if policy == "AttackGraph-Only" else delta.direct + delta.indirect
    else:
        if policy == "CVSS-Base":
            node = {key: v.cvss / 10 for key, v in vulns.items()}
        elif policy == "EPSS":
            node = {key: v.epss or 0 for key, v in vulns.items()}
        elif policy == "Two-tier (KEV-first)":
            node = {key: likelihood(v, "Two-tier") for key, v in vulns.items()}
        elif policy == "CVSS-Env":
            node = {key: _environmental(v, model.scenario.assets[v.asset].biz_level) for key, v in vulns.items()}
        elif policy in ("EPSS-Topology", "CVSS-Reachability"):
            prior = "Pure-EPSS" if policy == "EPSS-Topology" else "Pure-CVSS"
            influence = _ep_ss_topology(model, prior)
            node = {key: likelihood(v, prior) * influence[v.asset] for key, v in vulns.items()}
        elif policy == "Prior-Only":
            node = {key: risk.el for key, risk in model.risks.items()}
        else:
            raise ValueError(f"Unknown policy: {policy}")
        scores = {a.id: math.fsum(node[key] for key in sorted(a.instances)) for a in actions}
        if policy == "Two-tier (KEV-first)":
            tiers = {a.id: any(vulns[key].kev or vulns[key].active_exploitation for key in a.instances)
                     for a in actions}
            return tuple(sorted(actions, key=lambda a: (-tiers[a.id], -scores[a.id] / a.cost, a.id)))
    return tuple(sorted(actions, key=lambda a: (-scores[a.id] / a.cost, a.id)))
