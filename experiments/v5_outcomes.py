"""Sealed inventories and bit-parallel evaluation of common random trials."""
from dataclasses import fields, replace
from experiments.architecture import _matched_scenario
from functools import lru_cache
import json
from pathlib import Path
from random import Random

import numpy as np

from data.scenarios.synthetic_generator import generate, _annotate
from experiments.simulation import Simulator
from vulrg.scenario import Vulnerability, scenario_from_dict

ROOT = Path(__file__).resolve().parents[1]


@lru_cache(1)
def cohorts():
    data = json.loads((ROOT / "data/scenarios/realized_cohorts.json").read_text())
    def decode(index, vector, ep, date, known=False):
        cve, zones, parts, pub = data["cves"][index]
        return dict(data["vectors"][vector], cve=cve, zones=zones, parts=parts, published_date=pub,
                    observation_date=date, epss=ep, kev=known, active_exploitation=known,
                    exploit_exists=known, propagating_malware=False)

    for name in ("snapshot", "prospective"):
        data[name+"_cohorts"] = {
            year: [dict(decode(i, v, ep, date, bool(k)), realized_kev_by_horizon=bool(y),
                        realized_post_t0_only=bool(y and not k)) for i,v,ep,date,k,y in records]
            for year, records in data["legacy_"+name].items()}
    for quarter, records in data["quarters"].items():
        audit = data["selection_audit"][quarter]
        rows = {}
        for i, v, ep, bits, ti in records:
            row = decode(i, v, ep, audit["cutoff_date"])
            for j, name in enumerate(data["flag_bits"]):
                row[name] = None if j >= 4 and audit["nonkev_censored"] else bool(bits & (1 << j))
            row["ssvc_ti_t0"] = data["ssvc_levels"][ti]
            rows[row["cve"]] = row
        data["quarters"][quarter] = rows
    return data


@lru_cache(None)
def _eligible(quarter, part, require_remote, zone, fresh):
    return [v for v in cohorts()["quarters"][quarter].values()
            if part in v["parts"] and (not require_remote or v["foothold"])
            and zone in v["zones"] and v["fresh_12m"] == fresh]


@lru_cache(32)
def _topology(seed, architecture):
    base = scenario_from_dict(generate(120, seed))
    return _matched_scenario(base, seed, architecture, 0 if architecture == "isolated" else 8)


def realized_inventory(seed, quarter, slice_name="M1_snapshot", placement_rep=0, architecture="isolated",
                       outcome="kev_new_365d"):
    if architecture not in ("isolated", "shared_transitive") or placement_rep not in (0, 1, 2):
        raise ValueError("Invalid placement or design")
    if str(quarter).isdigit():
        return _legacy_inventory(seed, quarter, slice_name)
    pool = cohorts()["quarters"][quarter]
    date = cohorts()["selection_audit"][quarter]["cutoff_date"]
    raw = generate(120, seed)
    rng = Random(f"{seed}/{quarter}/{placement_rep}")
    raw.update(id=f"Mixed-{quarter}-{seed}-{placement_rep}", snapshot_date=date, vulnerabilities=[])
    fields_v = {f.name for f in fields(Vulnerability)}
    fleet, labels = {}, {}
    fresh = bool(rng.randrange(2))
    for i, asset in enumerate(raw["assets"]):
        pod, role = divmod(i, 10)
        zone = {"DMZ": "perimeter_devices", "Industrial": "industrial_control"}.get(asset["zone"], "enterprise_it")
        for family, part in (("service", "a"), ("os", "o")):
            cid = asset["id"] + "." + family
            slot = role, family
            if slot not in fleet or pod >= fleet[slot][0]:
                single = part == "o" or role == 0
                preferred = "enterprise_it" if zone != "enterprise_it" and rng.random() < .35 else zone
                image = []
                for young in ([fresh] if single else [False, True]):
                    candidates = (_eligible(quarter, part, role == 2 and part == "a", preferred, young)
                                  or _eligible(quarter, part, role == 2 and part == "a", "enterprise_it", young))
                    image.append(rng.choice(candidates))
                if single:
                    fresh = not fresh
                left = 12 - pod
                length = left if left <= 3 else (2 if left == 4 else rng.choice([2, 3]))
                fleet[slot] = pod + length, image
            for row in fleet[slot][1]:
                cve = row["cve"]
                labels[cve] = pool[cve][outcome]
                if labels[cve] is None:
                    raise ValueError("Censored outcome")
                signal = {k: v for k, v in row.items() if k in fields_v}
                raw["vulnerabilities"].append(dict(signal, id=cid + ":" + cve, component=cid,
                    asset=asset["id"], signal_date=date, provenance="Day-sealed mixed cohort"))
    return replace(scenario_from_dict(raw), dependencies=_topology(seed, architecture).dependencies), labels


def _legacy_inventory(seed, year, slice_name="M1_snapshot"):
    """Return a dated scenario and a separate CVE outcome key."""
    key = {"M1_snapshot": "snapshot_cohorts", "M1_prospective": "prospective_cohorts"}[slice_name]
    rows = cohorts()[key][str(year)]
    raw = generate(120, seed)
    rng = Random(seed + int(year) * 1000 + (100000 if key.startswith("prospective") else 0))
    raw.update(id=f"{slice_name}-{year}-{seed}", snapshot_date=max(v["observation_date"] for v in rows),
               provenance="Dated enterprise inventory on a synthetic topology")
    allowed = {f.name for f in fields(Vulnerability)}
    raw["vulnerabilities"] = []
    outcomes = {}
    fleet = {}
    for i, asset in enumerate(raw["assets"]):
        pod, role = divmod(i, 10)
        zone = {"DMZ": "perimeter_devices", "Industrial": "industrial_control"}.get(asset["zone"], "enterprise_it")
        for family, part in (("service", "a"), ("os", "o")):
            cid = asset["id"] + "." + family
            # Reuse complete role images in groups of two or three pods.
            slot = role, family
            if slot not in fleet or pod >= fleet[slot][0]:
                count = 1 if part == "o" or role == 0 else 2
                eligible = [v for v in rows if part in v["parts"] and
                            (role != 2 or part == "o" or (v["foothold"] and v["av"] in ("A", "N")))]
                local = [v for v in eligible if zone in v["zones"]]
                if len(local) < count or (zone != "enterprise_it" and rng.random() < .35):
                    local = [v for v in eligible if "enterprise_it" in v["zones"]]
                remaining = 12 - pod
                length = remaining if remaining <= 3 else (2 if remaining == 4 else rng.choice([2, 3]))
                fleet[slot] = pod + length, rng.sample(local, count)
            for row in fleet[slot][1]:
                cve = row["cve"]
                outcomes[cve] = row["realized_kev_by_horizon"]
                signal = {k: v for k, v in row.items() if k in allowed}
                raw["vulnerabilities"].append(dict(signal, id=cid + ":" + cve, component=cid,
                    asset=asset["id"], signal_date=row["observation_date"], provenance="Dated cohort"))
    return scenario_from_dict(raw), outcomes


def stress_inventory(seed, three_way=False, *, legacy_cvss=False):
    raw = generate(120, seed, legacy_cvss=legacy_cvss)
    raw["id"] = f"Stress-120-{seed}"
    rng = Random(seed + 2345)
    raw["vulnerabilities"] = [v for v in raw["vulnerabilities"] if int(v["asset"][1:]) % 10 > 2]
    for c in raw["components"]:
        if int(c["asset"][1:]) % 10 > 2 or c["id"].endswith(".runtime"):
            continue
        c["cost"] = rng.randint(2, 6)
        c["downtime_hours"] = c["cost"] / 4
        v = dict(id=c["id"] + ":parallel", asset=c["asset"], component=c["id"],
                 cve="SYN-parallel-" + c["id"].split(".")[1], av="N", cvss=9.8,
                 exploitability=3.9 if legacy_cvss else 3.89, impact=5.9 if legacy_cvss else 5.87,
                 epss=.68, kev=False, active_exploitation=False,
                 exploit_exists=True, scope_changed=False, propagating_malware=False,
                 signal_date=raw["snapshot_date"], provenance="Parallel exposure sensitivity")
        raw["vulnerabilities"].append(_annotate(v))
    for link in raw["network"]:
        if int(link["target"][1:]) % 10 == 2:
            link.pop("exposed_components", None)
    if three_way:
        raw["id"] = f"Stress-3Way-{seed}"
        for i in range(120):
            if i % 10 > 2:
                continue
            asset = f"a{i:04d}"
            template = next(c for c in raw["components"] if c["id"] == asset+".service")
            finding = next(v for v in raw["vulnerabilities"] if v["component"] == template["id"])
            for j in range(rng.randint(1, 2)):
                cid = asset + f".parallel{j}"
                raw["components"].append(dict(template, id=cid))
                raw["vulnerabilities"].append(dict(finding, component=cid, id=cid+":parallel",
                                                    cve=f"SYN-extra-{j}"))
        for link in raw["network"]:
            if int(link["target"][1:]) % 10 <= 2:
                link.pop("exposed_components", None)
    return scenario_from_dict(raw)


def with_isolates(seed, count, connected_local_only=False):
    raw = generate(120, seed)
    local = [v for v in raw["vulnerabilities"] if v["av"] == "L"]
    for i in range(count):
        asset = f"isolated{i:03}"
        cid = asset + ".os"
        if connected_local_only:
            raw["network"].append(dict(source=f"a{(i%12)*10+1:04d}", target=asset, access=.8,
                                       mitigation=.9, baseline=.06, exposed_components=[]))
        raw["hosts"].append(asset)
        raw["assets"].append(dict(id=asset, host=asset, name=asset, biz_level=4, zone="Internal"))
        raw["components"].append(dict(id=cid, asset=asset, product="Local OS", version="1",
                                      cost=3, downtime_hours=.75))
        raw["vulnerabilities"].append(dict(local[i % len(local)], asset=asset, component=cid, id=cid + ":local"))
    return scenario_from_dict(raw)


class RealizedOutcomeSimulator(Simulator):
    def __init__(self, scenario, realized, seed, trials=2000, p_bg=.002, hop_decay=1.):
        if not 0 <= p_bg <= 1:
            raise ValueError("Invalid background rate")
        self.realized = realized
        self.p_bg = p_bg
        super().__init__(scenario, seed, trials=trials, hop_decay=hop_decay)

    def _susceptibility(self, susceptibility_mode):
        cves = sorted({v.cve for v in self.vulns})
        draws = self._draw(np.full(len(cves), self.p_bg))
        self.background_draws = {k: int.from_bytes(d) for k, d in zip(cves, draws)}
        draws[[self.realized[k] for k in cves]] = np.packbits(np.ones(self.trials, dtype=bool))
        self.cve_draws = dict(zip(cves, draws))
        return np.array([self.cve_draws[v.cve] for v in self.vulns])

    def _edge_access(self, scenario, links):
        return np.array([e.access * e.mitigation for e in scenario.links])


def packed_means(sim):
    """Evaluate default trial means using one integer per packed row, without unpacking trials."""
    def packed(rows):
        return list(map(int.from_bytes, rows))

    initial = packed(sim.initial_footholds) if sim.initial_footholds is not None else []
    eligible = np.flatnonzero(sim.foothold_capable | sim.local_vulns).tolist()
    failures = packed(sim.failures) if sim.failures is not None else [0] * len(sim.groups)
    background = packed(sim.background)
    forwarding = sim.forwarding.tolist()
    access = list(map(packed, sim.access))
    targets = sim.targets.tolist()
    n = sim.external
    edges = [[] for _ in range(n + 1)]
    for i, source in enumerate(sim.sources):
        edges[source].append(i)
    footholds = list(zip(*(v.tolist() for v in sim.link_foothold_vulns)))
    remote = list(zip(*(v.tolist() for v in sim.link_disrupt_vulns)))
    dep = list(zip(sim.dep_sources.tolist(), sim.dep_targets.tolist(), packed(sim.cascade)))
    ordinary = dep if not sim.groups else [dep[i] for i in sim.ordinary]
    groups = [(target, [dep[i] for i in indices]) for target, indices in sim.groups]
    draws = packed(sim.vuln_draws)
    disruptions = packed(sim.disrupts)
    assets = sim.instance_assets.tolist()
    components = sim.instance_components.tolist()
    hosts = sim.component_assets.tolist()
    levels = sim.levels.tolist()
    critical = np.flatnonzero(sim.critical).tolist()
    full = (1 << (8 * sim.words)) - 1

    toggles = {}
    if isinstance(sim, RealizedOutcomeSimulator):
        for i, v in enumerate(sim.vulns):
            if sim.realized[v.cve]:
                toggles.setdefault(v.cve, []).append((i, sim.background_draws[v.cve]))

    def mean(patched, without=None):
        remaining = draws.copy()
        if without is not None:
            for i, value in toggles[without]:
                remaining[i] = value
        for k in patched:
            remaining[sim.index[k]] = 0
        vulnerable = background.copy()
        for i, j in footholds:
            vulnerable[i] |= remaining[j]
        compromised = [0] * n
        allowed = [0] * len(background)
        seen = [0] * (n+1)
        frontier = {n: full}
        if initial:
            for j in eligible:
                compromised[assets[j]] |= remaining[j] & initial[assets[j]]
            for u, trials in enumerate(initial):
                if trials:
                    seen[u] = frontier[u] = trials
        # Access sets decrease with hop depth. Only newly reached trials can add outcomes.
        for live in access:
            following = {}
            for u, trials in frontier.items():
                for i in edges[u]:
                    permitted = trials & live[i]
                    if not permitted:
                        continue
                    allowed[i] |= permitted
                    target = targets[i]
                    hit = permitted & vulnerable[i]
                    compromised[target] |= hit
                    new = (permitted if forwarding[i] else hit) & ~seen[target]
                    if new:
                        seen[target] |= new
                        following[target] = following.get(target, 0) | new
            if not following:
                break
            frontier = following
        offline = [0] * len(hosts)
        for j, value in enumerate(remaining):
            if value:
                offline[components[j]] |= value & disruptions[j] & compromised[assets[j]]
        for i, j in remote:
            offline[components[j]] |= remaining[j] & disruptions[j] & allowed[i]
        while True:
            changed = False
            for u, v, mask in ordinary:
                if offline[u]:
                    new = (offline[u] & mask) | offline[v]
                    if new != offline[v]:
                        changed = True
                        offline[v] = new
            for (v, deps), fault in zip(groups, failures, strict=True):
                fail, any_failed = full, 0
                for u, _, mask in deps:
                    failed = offline[u] & mask
                    fail &= failed
                    any_failed |= failed
                fail |= any_failed & fault
                if fail & ~offline[v]:
                    offline[v] |= fail
                    changed = True
            if not changed:
                break
        affected = [0] * n
        for c, value in enumerate(offline):
            affected[hosts[c]] |= value
        return (sum(compromised[a].bit_count() for a in critical) / (sim.trials * max(1, len(critical))),
                sum(w * value.bit_count() for w, value in zip(levels, affected)) / sim.trials)
    return mean
