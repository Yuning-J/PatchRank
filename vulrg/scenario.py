"""Validated disk format for dated scenario fixtures."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import date
from importlib import resources
import json
import math
from pathlib import Path

EXT = "EXT"
TAU = dict(ER=.75, NR=.75, IR=.50, DR=.50, SR=.50, SCR=.50)


@dataclass(frozen=True)
class Asset:
    id: str
    name: str
    host: str
    biz_level: int
    zone: str


@dataclass(frozen=True)
class Component:
    id: str
    asset: str
    product: str
    version: str
    cost: int
    downtime_hours: float


@dataclass(frozen=True)
class Vulnerability:
    id: str
    asset: str
    component: str
    cve: str
    av: str
    cvss: float
    exploitability: float | None
    impact: float
    epss: float | None
    exploit_exists: bool | None
    active_exploitation: bool | None
    kev: bool | None
    scope_changed: bool
    propagating_malware: bool
    signal_date: str
    provenance: str
    cvss_vector: str | None = None
    cvss_vector_date: str | None = None
    reported_products: tuple[str, ...] = ()
    foothold: bool | None = None


FOOTHOLD_MODES = ("annotated", "cvss_ci", "legacy_av", "ssvc")


def is_pure_dos_vector(cvss_vector: str | None) -> bool:
    return bool(cvss_vector and "/C:N/I:N/" in cvss_vector and "/A:N" not in cvss_vector)


def can_gain_foothold(vuln: Vulnerability, mode: str = "annotated") -> bool:
    if mode not in FOOTHOLD_MODES:
        raise ValueError(f"Unknown foothold mode: {mode}")
    if vuln.av not in ("N", "A"):
        return False
    if mode == "ssvc":
        return bool(vuln.foothold)
    if mode == "legacy_av":
        return True
    if is_pure_dos_vector(vuln.cvss_vector):
        return False
    return mode == "cvss_ci" or vuln.foothold is None or vuln.foothold


def can_remotely_disrupt(vuln: Vulnerability) -> bool:
    if vuln.av not in ("N", "A"):
        return False
    # Client or management findings need a compromised host to cause an outage.
    if vuln.foothold is False and not is_pure_dos_vector(vuln.cvss_vector):
        return False
    if vuln.cvss_vector is None:
        return vuln.impact > 0
    return any(metric in ("A:L", "A:H") for metric in vuln.cvss_vector.split("/"))


@dataclass(frozen=True)
class Dependency:
    dependent: str
    prerequisite: str
    rules: tuple[str, ...]
    mitigation: float
    redundancy_group: str | None = None

    @property
    def tau(self):
        return max(TAU[rule] for rule in self.rules)


@dataclass(frozen=True)
class Link:
    source: str
    target: str
    access: float
    mitigation: float
    baseline: float
    forwarding: bool = False
    exposed_components: tuple[str, ...] = ()

    def exposes(self, vuln):
        return vuln.asset == self.target and (
            not self.exposed_components or vuln.component in self.exposed_components)


@dataclass(frozen=True)
class Scenario:
    id: str
    snapshot_date: str
    hosts: tuple[str, ...]
    assets: dict[str, Asset]
    components: dict[str, Component]
    vulnerabilities: dict[str, Vulnerability]
    dependencies: tuple[Dependency, ...]
    links: tuple[Link, ...]
    provenance: str

    @property
    def entries(self):
        return tuple(link.target for link in self.links if link.source == EXT)


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _bounded(value, lower, upper):
    return type(value) in (float, int) and math.isfinite(value) and lower <= value <= upper


def _indexed(rows, model):
    items = {}
    for row in rows:
        item = model(**row)
        _require(isinstance(item.id, str) and item.id and item.id not in items,
                 f"Invalid or duplicate {model.__name__} ID: {item.id}")
        items[item.id] = item
    return dict(sorted(items.items()))


def scenario_from_dict(raw, variant=None):
    """Load a scenario or select a named topology intervention from its base links."""
    snapshot = date.fromisoformat(raw["snapshot_date"])
    hosts = tuple(sorted(raw["hosts"]))
    _require(hosts and len(set(hosts)) == len(hosts) and all(
        isinstance(host, str) and host for host in hosts), "Invalid host inventory")
    assets = _indexed(raw["assets"], Asset)
    components = _indexed(raw["components"], Component)
    vulnerabilities = _indexed(
        (row | {"reported_products": tuple(row.get("reported_products", ()))}
         for row in raw["vulnerabilities"]), Vulnerability)
    _require(assets and EXT not in assets, "Invalid asset inventory")
    for asset in assets.values():
        _require(asset.host in hosts and type(asset.biz_level) is int
                 and 1 <= asset.biz_level <= 6 and asset.name and asset.zone,
                 f"Invalid asset: {asset.id}")
    _require(set(hosts) == {asset.host for asset in assets.values()}, "Host without assets")
    for component in components.values():
        _require(component.asset in assets and type(component.cost) is int and component.cost > 0
                 and _bounded(component.downtime_hours, 0, math.inf)
                 and component.product and component.version, f"Invalid component: {component.id}")
    _require(set(assets) == {component.asset for component in components.values()},
             "Asset without components")
    deployments = set()
    for vuln in vulnerabilities.values():
        deployment = (vuln.component, vuln.cve)
        _require(deployment not in deployments and vuln.cve and vuln.provenance
                 and vuln.component in components and components[vuln.component].asset == vuln.asset
                 and vuln.av in ("N", "A", "L", "P")
                 and _bounded(vuln.cvss, 0, 10) and _bounded(vuln.impact, 0, 6.1)
                 and (vuln.exploitability is None or _bounded(vuln.exploitability, 0, 3.9))
                 and (vuln.epss is None or _bounded(vuln.epss, 0, 1))
                 and date.fromisoformat(vuln.signal_date) <= snapshot
                 and (vuln.cvss_vector_date is None
                      or date.fromisoformat(vuln.cvss_vector_date) <= snapshot)
                 and all(v is None or type(v) is bool for v in
                         (vuln.exploit_exists, vuln.active_exploitation, vuln.kev, vuln.foothold))
                 and (vuln.cvss_vector is None or isinstance(vuln.cvss_vector, str))
                 and not (vuln.foothold and is_pure_dos_vector(vuln.cvss_vector))
                 and all(type(v) is bool for v in (vuln.scope_changed, vuln.propagating_malware)),
                 f"Invalid vulnerability instance: {vuln.id}")
        deployments.add(deployment)
    dependencies = {}
    for row in raw["dependencies"]:
        edge = Dependency(**(row | {"rules": tuple(row["rules"])}))
        pair = edge.dependent, edge.prerequisite
        _require(pair not in dependencies and pair[0] != pair[1]
                 and all(node in components for node in pair) and edge.rules
                 and set(edge.rules) <= TAU.keys() and _bounded(edge.mitigation, 0, 1)
                 and (edge.redundancy_group is None or
                      (isinstance(edge.redundancy_group, str) and edge.redundancy_group))
                 and edge.mitigation > 0, f"Invalid dependency: {pair}")
        dependencies[pair] = edge
    links = {}
    for row in raw["network"]:
        exposed = row.get("exposed_components", [])
        _require(isinstance(exposed, list) and all(
            isinstance(cid, str) and cid in components and components[cid].asset == row["target"]
            for cid in exposed), f"Invalid exposed components: {exposed}")
        edge = Link(**(row | {"exposed_components": tuple(exposed)}))
        pair = edge.source, edge.target
        _require(pair not in links and pair[0] != pair[1]
                 and (edge.source == EXT or edge.source in assets) and edge.target in assets
                 and _bounded(edge.access, 0, 1) and _bounded(edge.mitigation, 0, 1)
                 and _bounded(edge.baseline, .01, .15) and type(edge.forwarding) is bool,
                 f"Invalid network link: {pair}")
        links[pair] = edge
    _require(set(raw["external_entries"]) == {edge.target for edge in links.values()
                                              if edge.source == EXT}, "Inconsistent EXT links")
    variants = raw.get("variants", {})
    for name, intervention in variants.items():
        removed = [tuple(pair) for pair in intervention["remove_links"]]
        _require(len(set(removed)) == len(removed) and set(removed) <= links.keys(),
                 f"Invalid topology intervention: {name}")
    if variant is not None:
        for pair in variants[variant]["remove_links"]:
            del links[tuple(pair)]
    return Scenario(variant or raw["id"], snapshot.isoformat(), hosts, assets, components,
                    vulnerabilities, tuple(dependencies[key] for key in sorted(dependencies)),
                    tuple(links[key] for key in sorted(links)), raw["provenance"])


NAMED_SCENARIOS = {
    "ES": ("es_enterprise.json", None),
    "OpenPLC": ("s1_openplc.json", None),
    "NP-1": ("s2_network_np.json", "NP-1"),
    "NP-1a": ("s2_network_np.json", "NP-1a"),
    "NP-1b": ("s2_network_np.json", "NP-1b"),
    "NP-2": ("s2_network_np.json", "NP-2"),
    "SCADA": ("s3_ics_scada.json", None),
    "Boutique": ("s4_cloud_boutique.json", None),
    "s4_cloud_boutique.json": ("s4_cloud_boutique.json", None),
    "es_enterprise.json": ("es_enterprise.json", None),
    "s1_openplc.json": ("s1_openplc.json", None),
    "s2_network_np.json": ("s2_network_np.json", None),
    "s3_ics_scada.json": ("s3_ics_scada.json", None),
}
REPO_ROOT = Path(__file__).resolve().parents[1]


def load_scenario(path: str | Path, variant=None):
    with Path(path).open(encoding="utf-8") as stream:
        return scenario_from_dict(json.load(stream), variant)


def load_named_scenario(name: str, repo_root: str | Path | None = None):
    """Load a scenario by benchmark label, fixture filename, or explicit JSON path."""
    if name in NAMED_SCENARIOS:
        fixture, variant = NAMED_SCENARIOS[name]
        if repo_root is not None:
            return load_scenario(Path(repo_root) / "data/scenarios" / fixture, variant)
        path = REPO_ROOT / "data/scenarios" / fixture
        if path.is_file():
            return load_scenario(path, variant)
        resource = resources.files("vulrg._scenarios").joinpath(fixture)
        with resource.open(encoding="utf-8") as stream:
            return scenario_from_dict(json.load(stream), variant)
    candidate = Path(name)
    if candidate.is_file():
        return load_scenario(candidate)
    known = sorted(NAMED_SCENARIOS)
    raise ValueError(f"Unknown scenario '{name}'; choose from {known} or pass a scenario JSON file")


def group(values, key):
    groups = defaultdict(list)
    for value in values:
        groups[key(value)].append(value)
    return dict(groups)
