"""Offline Monte Carlo over an abstract inventory, with common random trials."""
from functools import lru_cache

import numpy as np

from vulrg.scenario import EXT, can_gain_foothold, can_remotely_disrupt, group


RULE_STRENGTHS = dict(ER=.71, NR=.49, IR=.39, DR=.31, SR=.52, SCR=.22)


class Simulator:
    """Independent Bernoulli reachability and service interruption process.

    Each trial draws susceptible vulnerabilities, access, background entry and
    dependency failures. Filtering patches reuses all draws. A geometric decline
    in admissible communication with distance represents cumulative detection.
    Outcomes use the inventory's business levels and exclude graph-derived scores.
    """

    def __init__(self, scenario, seed, trials=5000, max_hops=12, internal_foothold_prob=0.0,
                 link_mitigation_overrides=None, dep_mitigation_overrides=None, *,
                 susceptibility_mode: str = "default", hop_decay: float = .86,
                 failover_failure_prob: float = 0., common_cause_prob: float = 0.,
                 transfer_rates=None):
        if not all(0 <= x <= 1 for x in (hop_decay, failover_failure_prob, common_cause_prob)):
            raise ValueError("Decay and failure probabilities must be in [0, 1]")
        if susceptibility_mode not in ("default", "linear_epss", "kev_heavy"):
            raise ValueError(f"Unknown susceptibility mode: {susceptibility_mode}")
        if not 0 <= internal_foothold_prob <= 1:
            raise ValueError("Foothold probability must be in [0, 1]")
        self.trials = trials
        self.words = (trials + 7) // 8
        self.rng = np.random.default_rng(seed)
        self.max_hops = max_hops
        asset_index = {key: i for i, key in enumerate(scenario.assets)}
        component_index = {key: i for i, key in enumerate(scenario.components)}
        self.vulns = tuple(scenario.vulnerabilities.values())
        self.index = {v.id: row for row, v in enumerate(self.vulns)}
        self.instance_assets = np.array([asset_index[v.asset] for v in self.vulns], dtype=int)
        self.instance_components = np.array([component_index[v.component] for v in self.vulns], dtype=int)
        self.local_vulns = np.array([v.av in ("L", "P") for v in self.vulns], dtype=bool)
        self.foothold_capable = np.array([can_gain_foothold(v) for v in self.vulns], dtype=bool)
        self.remote_disrupt_only = np.array(
            [can_remotely_disrupt(v) for v in self.vulns], dtype=bool) & ~self.foothold_capable
        by_asset = group(range(len(self.vulns)), lambda i: self.vulns[i].asset)

        def exposed(mask):
            links, instances = [], []
            for i, edge in enumerate(scenario.links):
                for j in by_asset.get(edge.target, ()):
                    if mask[j] and edge.exposes(self.vulns[j]):
                        links.append(i)
                        instances.append(j)
            return np.array(links, dtype=int), np.array(instances, dtype=int)

        self.link_foothold_vulns = exposed(self.foothold_capable)
        self.link_disrupt_vulns = exposed(self.remote_disrupt_only)
        self.component_assets = np.array([asset_index[c.asset] for c in scenario.components.values()])
        self.levels = np.array([a.biz_level for a in scenario.assets.values()])
        self.critical = self.levels >= 5
        self.external = len(asset_index)
        self.sources = np.array([self.external if e.source == EXT else asset_index[e.source]
                                 for e in scenario.links], dtype=int)
        self.targets = np.array([asset_index[e.target] for e in scenario.links], dtype=int)
        self.dep_sources = np.array([component_index[e.prerequisite] for e in scenario.dependencies], dtype=int)
        self.dep_targets = np.array([component_index[e.dependent] for e in scenario.dependencies], dtype=int)

        groups = {}
        ordinary = []
        for index, dep in enumerate(scenario.dependencies):
            if dep.redundancy_group is None:
                ordinary.append(index)
            else:
                groups.setdefault((self.dep_targets[index], dep.redundancy_group), []).append(index)
        self.ordinary = np.array(ordinary, dtype=int) if groups else slice(None)
        self.groups = tuple((target, np.array(indices)) for (target, _), indices in groups.items())

        self.vuln_draws = self._susceptibility(susceptibility_mode)
        self.disrupts = self._draw(np.array([min(.98, .10 + .82 * (v.impact / 6) ** 1.35)
                                             for v in self.vulns]))
        links = link_mitigation_overrides or {}
        edge_access = self._edge_access(scenario, links)
        uniforms = self.rng.random((len(scenario.links), trials), dtype=np.float32)
        self.access = tuple(np.packbits(uniforms < (edge_access * hop_decay ** hop)[:, None], axis=1)
                            for hop in range(max_hops))
        self.background = self._draw(np.array([.28 * e.baseline ** .8 for e in scenario.links]))
        self.forwarding = np.array([255 if e.forwarding else 0 for e in scenario.links], dtype=np.uint8)
        # Bernoulli live dependencies, independently parameterized by service type.
        strength = RULE_STRENGTHS
        deps = dep_mitigation_overrides or {}
        self.cascade = self._draw(np.array([
            (max(strength[r] for r in e.rules) if transfer_rates is None else transfer_rates[i])
            * min(e.mitigation, deps.get((e.prerequisite, e.dependent), e.mitigation)) ** .6
            for i, e in enumerate(scenario.dependencies)]))
        self.initial_footholds = None
        if internal_foothold_prob > 0:
            eligible = np.flatnonzero(~self.critical)
            if not len(eligible):
                eligible = np.arange(self.external)
            rate = 1 - (1 - internal_foothold_prob) ** (1 / len(eligible))
            foothold_rng = np.random.default_rng(seed + 7)
            self.initial_footholds = np.zeros((self.external, self.words), dtype=np.uint8)
            self.initial_footholds[eligible] = np.packbits(
                foothold_rng.random((len(eligible), trials)) < rate, axis=1)
        # Freeze failures across portfolios and all rounds of the same trial.
        # A common cause is shared across consumers of the replica pool.
        self.failures = None
        if self.groups and (failover_failure_prob or common_cause_prob):
            alt_rng = np.random.default_rng(seed + 991)
            common = alt_rng.random(trials) < common_cause_prob
            failover = alt_rng.random((len(self.groups), trials)) < failover_failure_prob
            self.failures = np.packbits(failover | common, axis=1)
        self.outcome = lru_cache(maxsize=64)(self._outcome)

    def _susceptibility(self, susceptibility_mode):
        exploit = np.array([(v.exploitability if v.exploitability is not None else 1.5) / 3.9
                            for v in self.vulns])
        active = np.array([bool(v.kev or v.active_exploitation) for v in self.vulns])
        if susceptibility_mode == "default":
            history = np.array([np.sqrt(v.epss or 0) for v in self.vulns])
            exploit_logit = -4.45 + 2.0 * exploit + 3.35 * history + 1.10 * active + .8 * exploit * history
            probability = 1 / (1 + np.exp(-exploit_logit))
        else:
            ep = np.array([v.epss or 0 for v in self.vulns])
            if susceptibility_mode == "linear_epss":
                probability = np.clip(.03 + .55 * ep + .14 * exploit + .22 * active, .005, .98)
            else:
                probability = np.clip(.015 + .30 * ep + .10 * exploit + .50 * active, .005, .98)
        probability *= np.array([.7 if v.av == "A" else .33 if v.av == "P" else 1 for v in self.vulns])
        return self._draw(probability)

    def _edge_access(self, scenario, links):
        return np.array([
            e.access ** .8 * min(e.mitigation, links.get((e.source, e.target), e.mitigation)) ** .7
            for e in scenario.links])

    def _draw(self, probabilities):
        uniforms = self.rng.random((len(probabilities), self.trials), dtype=np.float32)
        return np.packbits(uniforms < probabilities[:, None], axis=1)

    def _outcome(self, patched):
        remaining = self.vuln_draws.copy()
        selected = [self.index[key] for key in patched]
        remaining[selected] = 0
        links, instances = self.link_foothold_vulns
        vulnerable = self.background.copy()
        np.bitwise_or.at(vulnerable, links, remaining[instances])
        allowed = np.zeros_like(vulnerable)
        entry = vulnerable | self.forwarding[:, None]
        reached = np.zeros((self.external + 1, self.words), dtype=np.uint8)
        reached[self.external] = 255
        compromised = np.zeros((self.external, self.words), dtype=np.uint8)
        if self.initial_footholds is not None:
            reached[:self.external] |= self.initial_footholds
            # Local escalation and footholds can compromise an initial session.
            np.bitwise_or.at(compromised, self.instance_assets,
                             remaining & self.initial_footholds[self.instance_assets]
                             & np.where((self.foothold_capable | self.local_vulns)[:, None],
                                        np.uint8(255), np.uint8(0)))
        for accessible in self.access:
            permitted = reached[self.sources] & accessible
            allowed |= permitted
            np.bitwise_or.at(compromised, self.targets, permitted & vulnerable)
            following = reached.copy()
            np.bitwise_or.at(following, self.targets, permitted & entry)
            if np.array_equal(following, reached):
                break
            reached = following
        offline = np.zeros((len(self.component_assets), self.words), dtype=np.uint8)
        seeds = remaining & self.disrupts & compromised[self.instance_assets]
        links, instances = self.link_disrupt_vulns
        np.bitwise_or.at(seeds, instances, remaining[instances] & self.disrupts[instances] & allowed[links])
        np.bitwise_or.at(offline, self.instance_components, seeds)
        for _ in range(len(offline)):
            following = offline.copy()
            failed = offline[self.dep_sources] & self.cascade
            np.bitwise_or.at(following, self.dep_targets[self.ordinary], failed[self.ordinary])
            if self.failures is None:
                for target, indices in self.groups:
                    following[target] |= np.bitwise_and.reduce(failed[indices], axis=0)
            else:
                for (target, indices), mask in zip(self.groups, self.failures, strict=True):
                    group_fail = failed[indices]
                    following[target] |= (np.bitwise_and.reduce(group_fail, axis=0)
                                          | (np.bitwise_or.reduce(group_fail, axis=0) & mask))
            if np.array_equal(following, offline):
                break
            offline = following
        affected = np.zeros((self.external, self.words), dtype=np.uint8)
        np.bitwise_or.at(affected, self.component_assets, offline)
        critical_counts = np.unpackbits(compromised[self.critical], axis=1, count=self.trials).sum(axis=0)
        breached = critical_counts / max(1, np.count_nonzero(self.critical))
        losses = np.einsum("a,at->t", self.levels, np.unpackbits(affected, axis=1, count=self.trials))
        return np.stack((breached, losses)).astype(np.float32)
