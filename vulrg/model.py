"""Dual-graph model. The frozen inventory and criticalities survive patching."""
from __future__ import annotations

from dataclasses import dataclass, replace
from functools import lru_cache
from itertools import pairwise
import gc
import math

import networkx as nx

from .paths import noisy_or, yen
from .priors import DEFAULT_WEIGHTS, PRIORS, likelihood
from .scenario import EXT, FOOTHOLD_MODES, can_gain_foothold, can_remotely_disrupt, group

EPSILON = 1e-6
CASCADE_MODES = ("cross_host", "same_host", "legacy_pl", "none")
AVAILABILITY_LEVELS = {"H": 1.0, "L": .5, "N": 0.0}


@dataclass(frozen=True)
class Config:
    prior: str = "VulRG-EL"
    el_weights: tuple[float, float, float] = DEFAULT_WEIGHTS
    propagation_weights: tuple[float, float] = (.5, .5)
    criticality_weights: tuple[float, float] = (.5, .5)
    component_floor: float = .5
    propagation_threshold: float = .25
    criticality_threshold: float = 0.0
    network_mix: float = .5
    scope_bonus: float = .25
    k: int = 5
    no_dependency: bool = False
    uniform_centrality: bool = False
    uniform_business: bool = False
    no_mitigation: bool = False
    cascade_mode: str = "cross_host"
    max_cascade_hops: int = 3
    availability_weight: float = .5
    intra_asset_cascade_weight: float = .15
    respect_forwarding: bool = True
    foothold_mode: str = "annotated"
    redundancy_factor: float = 1.0
    remote_dos_reachability: bool = False
    phi_mode: str = "global"
    component_local_centrality: bool = False
    local_aggregation: str = "sum"

    planner_edge_floor: float | None = None
    edge_bundle_cap: int | None = None
    exposure_conditioned_local: bool = False
    assumed_breach_pi: float = 0.0

    def __post_init__(self):
        if (type(self.exposure_conditioned_local) is not bool
                or type(self.assumed_breach_pi) not in (int, float)
                or not 0 <= self.assumed_breach_pi <= 1):
            raise ValueError("Invalid exposure conditioning settings")
        floor, cap = self.planner_edge_floor, self.edge_bundle_cap
        if floor is not None and (type(floor) not in (int, float) or not 0 <= floor <= .15):
            raise ValueError("Invalid planner edge floor")
        if cap is not None and (type(cap) is not int or cap < 2):
            raise ValueError("Invalid edge bundle cap")
        for weights, length in ((self.el_weights, 3), (self.propagation_weights, 2),
                                (self.criticality_weights, 2)):
            if (len(weights) != length or not all(0 <= w <= 1 for w in weights)
                    or not math.isclose(math.fsum(weights), 1, abs_tol=1e-12)):
                raise ValueError("Weights must be nonnegative and sum to one")
        if ((self.assumed_breach_pi > 0 and not self.exposure_conditioned_local)
                or self.prior not in PRIORS or not 0 < self.component_floor <= 1
                or not all(0 <= x <= 1 for x in (self.propagation_threshold, self.criticality_threshold,
                                                 self.network_mix, self.scope_bonus,
                                                 self.availability_weight,
                                                 self.intra_asset_cascade_weight))
                or type(self.k) is not int or self.k < 1
                or self.cascade_mode not in CASCADE_MODES
                or self.foothold_mode not in FOOTHOLD_MODES
                or not 0 <= self.redundancy_factor <= 1
                or type(self.max_cascade_hops) is not int or self.max_cascade_hops < 1
                or type(self.respect_forwarding) is not bool
                or self.phi_mode not in ("global", "connected", "unit")
                or type(self.component_local_centrality) is not bool
                or self.local_aggregation not in ("sum", "noisy_or")
                or type(self.remote_dos_reachability) is not bool):
            raise ValueError("Invalid model settings")

    @property
    def effective_cascade_mode(self):
        return "none" if self.no_dependency else self.cascade_mode


@dataclass(frozen=True)
class InstanceRisk:
    el: float
    pl: float
    impact: float
    direct: float
    indirect: float
    downstream: tuple  # (path, attenuation, cascade term of the path's last component)


@dataclass(frozen=True)
class Reduction:
    direct: float
    indirect: float
    network: float

    @property
    def total(self):
        return math.fsum((self.direct, self.indirect, self.network))


@dataclass(frozen=True)
class RiskState:
    """Risk of one patched inventory.

    ``exploits`` and ``weights`` describe every link as the last hop into its own target asset;
    ``transit_weights`` describe the same link crossed on the way to a farther target.
    """
    patched: frozenset[str]
    hosts: dict
    exploits: dict
    weights: dict
    paths: dict
    exposure: dict
    direct: float
    indirect: float
    network: float
    system: float
    transit_weights: dict

    @property
    def host_total(self):
        return math.fsum((self.direct, self.indirect))


def minmax(values):
    lower, upper = min(values.values()), max(values.values())
    return {key: (value - lower) / (upper - lower) if upper > lower else .5
            for key, value in values.items()}


def availability_impact(vuln):
    """Normalized CVSS Availability impact; the impact subscore stands in when no vector states it."""
    for metric in (vuln.cvss_vector or "").split("/"):
        name, _, level = metric.partition(":")
        if name == "A":
            if level not in AVAILABILITY_LEVELS:
                raise ValueError(f"Unsupported Availability metric for {vuln.id}: {vuln.cvss_vector}")
            return AVAILABILITY_LEVELS[level]
    return min(1.0, vuln.impact / 6.0)


def bounded_hop_paths(graph, source, max_hops):
    """Minimum-distance path from source to every node within max_hops edges.

    Synchronous Bellman-Ford rounds: after round h a label is the best walk of at most h edges,
    so no path exceeds the bound. Equal distances resolve to the lexicographically smallest path.
    Returns (distances, paths) keyed by node, source included.
    """
    labels = {source: (0.0, (source,))}
    frontier = labels
    for _ in range(max_hops):
        improved = {}
        for node, (distance, path) in frontier.items():
            for neighbor, attributes in graph[node].items():
                candidate = (distance + attributes["distance"], path + (neighbor,))
                incumbent = improved.get(neighbor) or labels.get(neighbor)
                if incumbent is None or candidate < incumbent:
                    improved[neighbor] = candidate
        if not improved:
            break
        labels = labels | improved
        frontier = improved
    distances, paths = {}, {}
    for node, (distance, path) in labels.items():
        distances[node] = distance
        paths[node] = path
    return distances, paths


def _exact_weighted_betweenness(digraph, weight="distance"):
    """Normalized directed betweenness, computed one weakly connected component at a time.

    Shortest paths never leave a component, so the per-component pair counts equal the
    whole-graph counts. Each component is copied in graph order: a subgraph view iterates
    its node set, whose order follows the string hash seed of the process.
    """
    betweenness = dict.fromkeys(digraph.nodes, 0.0)
    node_count = len(digraph)
    if node_count <= 2:
        return betweenness
    scale = 1.0 / ((node_count - 1) * (node_count - 2))
    order = {node: index for index, node in enumerate(digraph)}
    for members in nx.weakly_connected_components(digraph):
        # A directed path needs an interior node, so one or two nodes carry no betweenness.
        if len(members) <= 2:
            continue
        component = nx.DiGraph()
        component.add_nodes_from(sorted(members, key=order.__getitem__))
        for node in component:
            for neighbor, attributes in digraph[node].items():
                if neighbor in members:
                    component.add_edge(node, neighbor, **attributes)
        pair_counts = nx.betweenness_centrality(component, weight=weight, normalized=False)
        for node, pair_count in pair_counts.items():
            betweenness[node] = pair_count * scale
    return betweenness


def _pagerank_without_scipy(graph):
    """Unweighted PageRank with uniform personalization for core-only installs."""
    n = len(graph)
    rank = dict.fromkeys(graph, 1 / n)
    for _ in range(1000):
        dangling = math.fsum(rank[u] for u in graph if not graph[u])
        updated = dict.fromkeys(graph, (.15 + .85 * dangling) / n)
        for u in graph:
            for v in graph[u]:
                updated[v] += .85 * rank[u] / len(graph[u])
        if math.fsum(abs(rank[u] - updated[u]) for u in graph) < n * 1e-13:
            return updated
        rank = updated
    raise nx.PowerIterationFailedConvergence(1000)


class RiskModel:
    def __init__(self, scenario, config=Config()):
        # Repeated scans of the growing snapshot can dominate large builds.
        # Defer cyclic collection for this allocation burst only.
        defer = (len(scenario.assets) >= 5000 and gc.isenabled()
                 and (config.uniform_centrality or config.criticality_weights[0] == 0))
        if defer:
            gc.disable()
        try:
            self._initialize(scenario, config)
        finally:
            if defer:
                gc.enable()

    def _initialize(self, scenario, config):
        self.scenario = scenario
        self.config = config
        self.components_by_asset = group(scenario.components.values(), lambda c: c.asset)
        self.assets_by_host = group(scenario.assets.values(), lambda a: a.host)
        self.instances_by_component = group(scenario.vulnerabilities.values(), lambda v: v.component)
        self.host_of = {v.id: scenario.assets[v.asset].host for v in scenario.vulnerabilities.values()}
        self.instances_by_host = group(scenario.vulnerabilities, self.host_of.__getitem__)
        self.fd = nx.DiGraph()
        self.fd.add_nodes_from(scenario.components)
        for dep in scenario.dependencies:
            rho = dep.tau * (1.0 if config.no_mitigation else dep.mitigation)
            if dep.redundancy_group is not None:
                rho *= config.redundancy_factor
                if not rho:
                    continue
            self.fd.add_edge(dep.dependent, dep.prerequisite, rho=rho, distance=-math.log(rho))
        if config.uniform_centrality or config.criticality_weights[0] == 0:
            self.propagation = self.fd.reverse(copy=False)
            self.centrality_raw = {}
            self.centrality_normalized = {}
            self.centrality = dict.fromkeys(
                scenario.components, config.component_floor + (1 - config.component_floor) * .5)
        else:
            self.propagation = self.fd.reverse(copy=True)
            degree = dict(self.propagation.out_degree(weight="rho"))
            between = _exact_weighted_betweenness(self.propagation)
            try:
                rank = nx.pagerank(self.fd, alpha=.85, weight=None, tol=1e-13, max_iter=1000)
            except ModuleNotFoundError as exc:
                if exc.name != "scipy":
                    raise
                rank = _pagerank_without_scipy(self.fd)
            self.centrality_raw = dict(degree=degree, betweenness=between, pagerank=rank)
            self.centrality_normalized = {name: minmax(values) for name, values in self.centrality_raw.items()}
            if config.component_local_centrality:
                for members in nx.weakly_connected_components(self.fd):
                    local = self.fd.subgraph(sorted(members)).copy()
                    measures = dict(degree={c: degree[c] for c in members},
                                    betweenness=_exact_weighted_betweenness(local.reverse()),
                                    pagerank=_pagerank_without_scipy(local))
                    for name, values in measures.items():
                        self.centrality_raw[name].update(values)
                        self.centrality_normalized[name].update(minmax(values))
            self.centrality = {
                c: config.component_floor + (1 - config.component_floor) * (
                    math.fsum(
                        values[c] for values in self.centrality_normalized.values()) / 3)
                for c in scenario.components
            }
        self.asset_centrality = {asset: math.fsum(self.centrality[c.id] for c in components)
                                 / len(components) for asset, components in self.components_by_asset.items()}
        self.business = {a.id: .5 if config.uniform_business else a.biz_level / 6
                         for a in scenario.assets.values()}
        wc, wb = config.criticality_weights
        self.criticality = {a: wc * self.asset_centrality[a] + wb * self.business[a]
                            for a in scenario.assets}
        self.targets = tuple(a for a, crit in self.criticality.items()
                             if crit >= config.criticality_threshold)
        self.risks = self._instance_risks()
        self.links = {(edge.source, edge.target): edge for edge in scenario.links}
        self.incoming = group(self.links, lambda e: e[1])
        self.network_graph = nx.DiGraph()
        self.network_graph.add_nodes_from((EXT, *scenario.assets))
        self.network_graph.add_edges_from(self.links)
        self.target_graphs = {}
        self.target_edges = {}
        self.ancestral_targets = {}
        reachable = nx.descendants(self.network_graph, EXT) | {EXT}
        for target in self.targets:
            local = self._ancestor_graph(target, reachable)
            self.target_graphs[target] = local
            edges = tuple((u, v) for u, neighbors in local.items() for v in neighbors)
            self.target_edges[target] = edges
            for edge in edges:
                self.ancestral_targets.setdefault(edge, set()).add(target)
        cache_size = max(12000, 8 * len(self.targets))
        self._cached_paths = lru_cache(maxsize=cache_size)(self._paths_for_weights)
        self.exploit_values = {
            v.id: min(1, self.risks[v.id].el * (1 + config.scope_bonus * v.scope_changed))
            for v in scenario.vulnerabilities.values() if can_gain_foothold(v, config.foothold_mode)
        }
        eligible = group(self.exploit_values, lambda key: scenario.vulnerabilities[key].asset)
        self.edge_instances = {}
        for pair, edge in self.links.items():
            keys = (key for key in eligible.get(edge.target, ())
                    if edge.exposes(scenario.vulnerabilities[key]))
            self.edge_instances[pair] = tuple(sorted(keys, key=lambda k: (-self.exploit_values[k], k)))
        reverse = {key: [] for key in self.exploit_values}
        for pair, keys in self.edge_instances.items():
            for key in keys:
                reverse[key].append(pair)
        self.instance_edges = {key: tuple(edges) for key, edges in reverse.items()}
        # A permitted forwarding rule relays transit traffic without exploiting the forwarding
        # asset, so these weights hold whatever is patched there.
        self.forwarding_weights = {}
        if config.respect_forwarding:
            for pair, edge in self.links.items():
                if edge.forwarding:
                    self.forwarding_weights[pair] = -math.log(self.edge_probability(edge, 1.0))
        self.phi = 1.0
        self.local_multipliers = {}
        baseline = self.full(())
        if config.exposure_conditioned_local:
            self.enet0 = dict(baseline.exposure)
            for asset in scenario.assets.keys() - self.enet0.keys():
                graph = self._ancestor_graph(asset, reachable)
                weights = {(u, v): (baseline.weights if v == asset else baseline.transit_weights)[u, v]
                           for u, neighbors in graph.items() for v in neighbors}
                self.enet0[asset] = noisy_or(yen(graph, weights, EXT, asset, config.k))
            self.r_ext = self._external_delivery()
            for key, vuln in scenario.vulnerabilities.items():
                mult = max(self.enet0[vuln.asset], float(config.assumed_breach_pi))
                if key not in self.exploit_values and can_remotely_disrupt(vuln):
                    mult = max(mult, self.r_ext[vuln.component])
                self.local_multipliers[key] = mult
                self._scale_local(key, mult)
            baseline = self.full(())
        elif config.remote_dos_reachability:
            self.r_ext = self._external_delivery()
            self._weight_remote_disruptions(self._baseline_scale(baseline))
            baseline = self.full(())
        self.phi = self._baseline_scale(baseline)
        self.initial = self._state(baseline.patched, baseline.hosts, baseline.exploits,
                                   baseline.weights, baseline.paths, baseline.exposure,
                                   baseline.transit_weights)

    def _ancestor_graph(self, target, reachable):
        # Build the induced graph backwards so a shared external source
        # need never rescan every pod's entry for each target.
        incoming = self.incoming
        adjacency = {target: []}
        pending = [target] if target in reachable else []
        while pending:
            node = pending.pop()
            for source, _ in incoming.get(node, ()):
                if source not in reachable or source == target:
                    continue
                if source not in adjacency:
                    adjacency[source] = []
                    pending.append(source)
                adjacency[source].append(node)
        return {node: tuple(sorted(adjacency[node])) for node in sorted(adjacency)}

    def _baseline_scale(self, state):
        if self.config.phi_mode == "unit" or state.network <= 0:
            return 1.0
        total = state.host_total
        if self.config.phi_mode == "connected":
            incident = {a for edge in self.links for a in edge if a != EXT}
            if len(incident) != len(self.scenario.assets):
                # A host can contain both incident and disconnected assets.
                omit = {k for k, v in self.scenario.vulnerabilities.items() if v.asset not in incident}
                hosts = {self.scenario.assets[a].host for a in incident}
                total = math.fsum(x for host in hosts for x in self.host_risk(host, omit))
            else:
                total = math.fsum(x for pair in state.hosts.values() for x in pair)
        return total / max(state.network, EPSILON)

    def _external_delivery(self):
        """Compute external delivery via forwarding paths and an exposed final link."""
        adjacency = {node: [] for node in self.network_graph}
        for source, target in self.forwarding_weights:
            adjacency[source].append(target)
        reach = {EXT: 1.0}
        for asset in self.scenario.assets:
            reach[asset] = noisy_or(yen(adjacency, self.forwarding_weights, EXT, asset, self.config.k))

        delivery = {}
        for cid, component in self.scenario.components.items():
            links = (self.links[pair] for pair in self.incoming.get(component.asset, ()))
            delivery[cid] = 1.0 - math.prod(
                1.0 - reach[edge.source] * self.edge_probability(edge, 1.0)
                for edge in links if reach[edge.source] > 0
                and (not edge.exposed_components or cid in edge.exposed_components))
        return delivery

    def _weight_remote_disruptions(self, phi0):
        """Freeze the local multiplier once, before recomputing the final scale."""
        for key, vuln in self.scenario.vulnerabilities.items():
            if key in self.exploit_values or not can_remotely_disrupt(vuln):
                continue
            mult = 1.0 + phi0 * self.r_ext[vuln.component]
            self._scale_local(key, mult)

    def _scale_local(self, key, mult):
        if mult != 1.0:
            risk = self.risks[key]
            downstream = tuple((path, attenuation, term * mult)
                               for path, attenuation, term in risk.downstream)
            self.risks[key] = replace(risk, direct=risk.direct * mult, indirect=risk.indirect * mult,
                                      downstream=downstream)

    def _instance_risks(self):
        config, scenario = self.config, self.scenario
        mode = config.effective_cascade_mode
        delta, theta = config.propagation_weights
        witnesses = {}
        risks = {}
        for key, vuln in scenario.vulnerabilities.items():
            source = vuln.component
            el = likelihood(vuln, config.prior, config.el_weights)
            impact = min(1, vuln.impact / 6)
            pl = delta * vuln.scope_changed + theta * vuln.propagating_malware
            if config.cascade_mode == "legacy_pl":
                cascades = pl >= config.propagation_threshold and pl > 0
            else:
                eta = config.availability_weight
                pl = min(1.0, eta * availability_impact(vuln) + (1.0 - eta) * pl)
                cascades = pl > 0
            downstream = ()
            if mode != "none" and cascades:
                if source not in witnesses:
                    witnesses[source] = self._downstream_witnesses(source, mode)
                downstream = witnesses[source]
            indirect = el * pl * impact * math.fsum(row[2] for row in downstream)
            risks[key] = InstanceRisk(el, pl, impact, el * impact * self.centrality[source],
                                      indirect, downstream)
        return risks

    def _downstream_witnesses(self, source, mode):
        """(path, attenuation, cascade term) for every component a failure of source disrupts."""
        scenario = self.scenario
        source_asset = scenario.components[source].asset
        graph = self.propagation
        if mode != "cross_host":
            host_components = []
            for asset in self.assets_by_host[scenario.assets[source_asset].host]:
                for component in self.components_by_asset[asset.id]:
                    host_components.append(component.id)
            graph = self.propagation.subgraph(host_components)
        if mode == "legacy_pl":
            distance, paths = nx.single_source_dijkstra(graph, source, weight="distance")
        else:
            distance, paths = bounded_hop_paths(graph, source, self.config.max_cascade_hops)
        witnesses = []
        for target in sorted(distance):
            if target != source:
                attenuation = math.exp(-distance[target])
                witnesses.append((tuple(paths[target]), attenuation,
                                  self._cascade_term(mode, source_asset, target, attenuation)))
        return tuple(witnesses)

    def _cascade_term(self, mode, source_asset, target, attenuation):
        centrality = self.centrality[target]
        if mode == "legacy_pl":
            return attenuation * centrality
        target_asset = self.scenario.components[target].asset
        if target_asset == source_asset:
            return self.config.intra_asset_cascade_weight * attenuation * centrality
        # Every instance is later weighted by its own asset's criticality; the ratio makes a
        # cross-asset disruption count at the criticality of the disrupted asset instead.
        return attenuation * centrality * (
            self.criticality[target_asset] / max(self.criticality[source_asset], EPSILON))

    def edge_floor(self, edge_or_pair) -> float:
        override = self.config.planner_edge_floor
        if override is not None:
            return override
        link = self.links[edge_or_pair] if isinstance(edge_or_pair, tuple) else edge_or_pair
        return link.baseline

    def edge_strength(self, edge, available):
        return max(self.edge_floor(edge), available)

    def edge_probability(self, edge, exploit):
        factor = 1.0 if self.config.no_mitigation else edge.mitigation
        return min(1.0, max(EPSILON, edge.access * max(exploit, self.edge_floor(edge)) * factor))

    def edge_exploit(self, pair, patched):
        for key in self.edge_instances[pair]:
            if key not in patched:
                return self.exploit_values[key]
        return 0.0

    def host_risk(self, host, patched):
        keys = [key for key in self.instances_by_host.get(host, ()) if key not in patched]
        vulns = self.scenario.vulnerabilities
        if self.config.local_aggregation == "noisy_or":
            def aggregate(field):
                terms = (self.criticality[vulns[k].asset] * getattr(self.risks[k], field) for k in keys)
                return 1 - math.prod(1 - min(1., max(0., x)) for x in terms)
            return aggregate("direct"), aggregate("indirect")
        return (math.fsum(self.criticality[vulns[key].asset] * self.risks[key].direct for key in keys),
                math.fsum(self.criticality[vulns[key].asset] * self.risks[key].indirect for key in keys))

    def transit_weight(self, pair, terminal_weight):
        """Weight of a link crossed on the way to a farther target."""
        return self.forwarding_weights.get(pair, terminal_weight)

    def _paths_for_weights(self, target, local_weights):
        weights = dict(zip(self.target_edges[target], local_weights, strict=True))
        return yen(self.target_graphs[target], weights, EXT, target, self.config.k)

    def route_weights(self, target, weights, changed=None, transit_weights=None, changed_transit=None):
        """Weight of each link on routes to target: terminal into target, transit elsewhere.

        ``changed`` and ``changed_transit`` override individual links. Without
        ``transit_weights`` every link takes its terminal weight.
        """
        if transit_weights is None:
            transit_weights, changed_transit = weights, changed
        terminal_changes = changed or {}
        transit_changes = changed_transit or {}
        local = {}
        for edge in self.target_edges[target]:
            if edge[1] == target:
                local[edge] = terminal_changes[edge] if edge in terminal_changes else weights[edge]
            else:
                local[edge] = (transit_changes[edge] if edge in transit_changes
                               else transit_weights[edge])
        return local

    def path_scores(self, target, weights, changed=None, transit_weights=None, changed_transit=None):
        """Top-k routes to target; passing ``changed`` memoizes the result per weight vector."""
        local = self.route_weights(target, weights, changed, transit_weights, changed_transit)
        if changed is None:
            return yen(self.target_graphs[target], local, EXT, target, self.config.k)
        return self._cached_paths(target, tuple(local.values()))

    def _state(self, patched, hosts, exploits, weights, paths, exposure, transit_weights):
        direct = math.fsum(value[0] for value in hosts.values())
        indirect = math.fsum(value[1] for value in hosts.values())
        network = math.fsum(self.criticality[a] * exposure[a] for a in self.targets)
        mix = self.config.network_mix
        system = (1 - mix) * math.fsum((direct, indirect)) + mix * self.phi * network
        return RiskState(patched, hosts, exploits, weights, paths, exposure,
                         direct, indirect, network, system, transit_weights)

    def validate_patches(self, patched):
        if not patched <= self.scenario.vulnerabilities.keys():
            raise ValueError(f"Unknown patch instances: {sorted(patched - self.scenario.vulnerabilities.keys())}")

    def evaluate(self, patched=()):
        """Evaluate a set of patched instance IDs from the frozen snapshot."""
        return self.full(patched)

    def full(self, patched):
        patched = frozenset(patched)
        self.validate_patches(patched)
        hosts = {host: self.host_risk(host, patched) for host in self.scenario.hosts}
        exploits = {pair: self.edge_strength(edge, self.edge_exploit(pair, patched))
                    for pair, edge in self.links.items()}
        weights = {pair: -math.log(self.edge_probability(edge, exploits[pair]))
                   for pair, edge in self.links.items()}
        transit_weights = {pair: self.transit_weight(pair, weight) for pair, weight in weights.items()}
        paths = {a: self.path_scores(a, weights, transit_weights=transit_weights)
                 for a in self.targets}
        exposure = {a: noisy_or(paths[a]) for a in self.targets}
        return self._state(patched, hosts, exploits, weights, paths, exposure, transit_weights)

    def reduction(self, before, after):
        mix = self.config.network_mix
        return Reduction((1 - mix) * (before.direct - after.direct),
                         (1 - mix) * (before.indirect - after.indirect),
                         mix * self.phi * (before.network - after.network))

    def levels(self, state):
        components = {c: math.fsum(self.risks[v.id].direct + self.risks[v.id].indirect
                                   for v in self.instances_by_component.get(c, ())
                                   if v.id not in state.patched) for c in self.scenario.components}
        assets = {a: math.fsum(components[c.id] for c in items)
                  for a, items in self.components_by_asset.items()}
        return {"component": components, "asset": assets,
                "host": {h: sum(items) for h, items in state.hosts.items()},
                "system": {"host": state.host_total, "network": state.network,
                           "system": state.system, "phi": self.phi}}

    def explain(self, before, after):
        """Telescope ordered Noisy-OR terms, with explicit replacement paths."""
        reduction = self.reduction(before, after)
        asset_effects, path_effects, cuts, dependency_effects = [], [], [], []
        for target in self.targets:
            old, new = before.paths[target], after.paths[target]
            exposure_delta = before.exposure[target] - after.exposure[target]
            scale = self.config.network_mix * self.phi * self.criticality[target]
            asset_effects.append(dict(asset=target, exposure_before=before.exposure[target],
                                      exposure_after=after.exposure[target],
                                      delta_exposure=exposure_delta, contribution=scale * exposure_delta))
            old_weights = self.route_weights(target, before.weights,
                                             transit_weights=before.transit_weights)
            new_weights = self.route_weights(target, after.weights,
                                             transit_weights=after.transit_weights)
            for path, probability in old:
                edges = tuple(pairwise(path))
                changed = tuple(edge for edge in edges if new_weights[edge] > old_weights[edge])
                if changed:
                    remaining = math.exp(-sum(new_weights[edge] for edge in edges))
                    cuts.append(dict(asset=target, path=path, changed_edges=changed,
                                     probability_before=probability, same_path_probability_after=remaining,
                                     gross_route_drop=scale * (probability - remaining)))
            for index, ((path, previous), (replacement, current)) in enumerate(zip(old, new, strict=True)):
                other_routes = (math.prod(1 - p for _, p in new[:index])
                                * math.prod(1 - p for _, p in old[index + 1:]))
                contribution = scale * (previous - current) * other_routes
                if contribution > 0:
                    changed = tuple(edge for edge in pairwise(path)
                                    if new_weights[edge] > old_weights[edge])
                    path_effects.append(dict(asset=target, path=path, replacement=replacement,
                                             probability_before=previous, replacement_probability=current,
                                             changed_edges=changed, contribution=contribution))
        removed = set(before.patched)
        for key in sorted(after.patched - before.patched):
            risk = self.risks[key]
            asset = self.scenario.vulnerabilities[key].asset
            factor = (1 - self.config.network_mix) * self.criticality[asset] * risk.el * risk.pl * risk.impact
            if self.config.local_aggregation == "noisy_or" and risk.indirect:
                host = self.host_of[key]
                old_indirect = self.host_risk(host, removed)[1]
                removed.add(key)
                drop = old_indirect - self.host_risk(host, removed)[1]
                factor *= drop / (self.criticality[asset] * risk.indirect)
            for path, attenuation, weighted in risk.downstream:
                dependency_effects.append(dict(instance=key, path=path, target=path[-1],
                                                   attenuation=attenuation, contribution=factor * weighted))
        return dict(direct=reduction.direct, indirect=reduction.indirect, network=reduction.network,
                    total=reduction.total, asset_effects=asset_effects,
                    path_witnesses=sorted(path_effects, key=lambda row: (-row["contribution"], row["path"])),
                    cut_witnesses=sorted(cuts, key=lambda row: (-row["gross_route_drop"], row["path"])),
                    dependency_witnesses=sorted(dependency_effects,
                                                key=lambda row: (-row["contribution"], row["path"])))


def _deep_destinations(graph, source, short_hops, full_hops):
    """Collect endpoints of simple paths in (short_hops, full_hops], once per endpoint."""
    if short_hops == full_hops:
        return []
    destinations = set()
    stack = [(source,)]
    while stack:
        path = stack.pop()
        # Appending one vertex gives exactly len(path) edges.
        for target in graph[path[-1]]:
            if target in path:
                continue
            if len(path) > short_hops:
                destinations.add(target)
            if len(path) < full_hops:
                stack.append(path + (target,))
    return sorted(destinations)


def horizon_decomposition(scenario, patched=(), *, short_hops: int = 1, full_hops: int = 3,
                          config: Config = Config()) -> dict:
    """Decompose the change in patch benefit at fixed centrality and criticality.

    Proposition 5 includes both new and previously reachable destinations.
    Enumerating simple paths can be exponential in the requested horizon.
    The legacy shortest-hop bound and its exact improvement correction are
    retained for comparison.
    """
    if (type(short_hops) is not int or type(full_hops) is not int
            or not 1 <= short_hops <= full_hops):
        raise ValueError("Expected 1 <= short_hops <= full_hops")
    mode = config.effective_cascade_mode
    if mode == "legacy_pl" or config.remote_dos_reachability or config.local_aggregation != "sum":
        raise ValueError(
            "Horizon decomposition requires bounded cascades, additive local aggregation, and fixed local multipliers"
        )
    model = RiskModel(scenario, replace(config, max_cascade_hops=full_hops))
    patches = frozenset(patched)
    model.validate_patches(patches)
    graph = model.propagation
    if mode == "none":
        graph = nx.create_empty_copy(graph)
    elif mode == "same_host":
        hosts = {c: scenario.assets[v.asset].host for c, v in scenario.components.items()}
        graph = nx.subgraph_view(graph, filter_edge=lambda u, v: hosts[u] == hosts[v])
    rho = max((edge["rho"] for _, _, edge in graph.edges(data=True)), default=0.)
    cap = rho ** (short_hops + 1)
    deep, tight, coarse = {}, {}, {}
    delta, geometric, bounds, short, full = {}, {}, {}, {}, {}
    max_hops = 0
    for c, component in scenario.components.items():
        hops = nx.single_source_shortest_path_length(graph, c, cutoff=full_hops)
        max_hops = max(max_hops, max(hops.values()))
        near, _ = bounded_hop_paths(graph, c, short_hops)
        far, _ = bounded_hop_paths(graph, c, full_hops)

        def weight(distances):
            return math.fsum(model._cascade_term(mode, component.asset, u, math.exp(-distance))
                             for u, distance in distances.items() if u != c)

        short[c], full[c] = weight(near), weight(far)
        delta[c] = full[c] - short[c]
        deep[c] = _deep_destinations(graph, c, short_hops, full_hops)
        weights = {u: model._cascade_term(mode, component.asset, u, 1.) for u in deep[c]}
        coarse[c] = cap * math.fsum(weights.values())
        tight[c] = math.fsum(w * max(0., cap - math.exp(-near.get(u, math.inf)))
                             for u, w in weights.items())
        if not (0 <= delta[c] <= tight[c] + 1e-12 and tight[c] <= coarse[c] + 1e-12):
            raise ArithmeticError(f"Invalid Proposition 5 bounds for {c}")
        geometric[c] = cap * math.fsum(
            model._cascade_term(mode, component.asset, u, 1.) for u, d in hops.items() if d > short_hops)
        improvement = math.fsum(
            model._cascade_term(mode, component.asset, u, math.exp(-far[u]) - math.exp(-near_dist))
            for u, near_dist in near.items() if far[u] < near_dist)
        bounds[c] = geometric[c] + improvement
        if not 0 <= delta[c] <= bounds[c] + 1e-12:
            raise ArithmeticError(f"Invalid transfer bound for {c}")
    increments = {}
    for key, risk in model.risks.items():
        v = scenario.vulnerabilities[key]
        mult = model.local_multipliers.get(key, 1.0)
        increments[key] = mult * model.criticality[v.asset] * risk.el * risk.pl * risk.impact * delta[v.component]
    total = math.fsum(increments.values())
    if config.phi_mode == "connected":
        incident = {a for edge in model.links for a in edge if a != EXT}
        scale_total = math.fsum(
            val for key, val in increments.items() if scenario.vulnerabilities[key].asset in incident
        )
    elif config.phi_mode == "global":
        scale_total = total
    else:
        scale_total = 0.0
    fixed = (1 - config.network_mix) * math.fsum(increments[key] for key in patches)
    network = model.initial.network
    fraction = (network - model.full(patches).network) / max(network, EPSILON) if network else 0.
    return dict(fixed_scale_diff=fixed, renormalized_diff=fixed + config.network_mix * scale_total * fraction,
                delta_total=total, connected_delta_total=scale_total, per_instance_delta=increments,
                deep_instances=sorted(k for k, value in increments.items() if value > 0),
                max_downstream_hops=max_hops, rho_max=rho, component_delta=delta,
                short_weights=short, full_weights=full, shortest_hop_bound=geometric,
                component_upper_bound=bounds, deep_destinations=deep,
                prop5_tight_bound=tight, prop5_coarse_bound=coarse)
