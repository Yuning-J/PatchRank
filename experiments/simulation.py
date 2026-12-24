"""Offline Monte Carlo over an abstract inventory, with common random trials."""
from functools import lru_cache

import numpy as np

from vulrg.scenario import EXT


class Simulator:
    """Independent Bernoulli reachability and service interruption process.

    Each trial draws susceptible vulnerabilities, access, background entry and
    dependency failures. Filtering patches reuses all draws. A geometric decline
    in admissible communication with distance represents cumulative detection.
    Outcomes use the inventory's business levels and exclude graph-derived scores.
    """

    def __init__(self, scenario, seed, trials=5000, max_hops=12, internal_foothold_prob=0.0,
                 link_mitigation_overrides=None, dep_mitigation_overrides=None):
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
        self.remote = np.array([v.av in ("N", "A") for v in self.vulns], dtype=bool)
        self.local_vulns = ~self.remote
        self.component_assets = np.array([asset_index[c.asset] for c in scenario.components.values()])
        self.levels = np.array([a.biz_level for a in scenario.assets.values()])
        self.critical = self.levels >= 5
        self.external = len(asset_index)
        self.sources = np.array([self.external if e.source == EXT else asset_index[e.source]
                                 for e in scenario.links], dtype=int)
        self.targets = np.array([asset_index[e.target] for e in scenario.links], dtype=int)
        self.dep_sources = np.array([component_index[e.prerequisite] for e in scenario.dependencies], dtype=int)
        self.dep_targets = np.array([component_index[e.dependent] for e in scenario.dependencies], dtype=int)

        exploit = np.array([(v.exploitability if v.exploitability is not None else 1.5) / 3.9
                            for v in self.vulns])
        history = np.array([np.sqrt(v.epss or 0) for v in self.vulns])
        active = np.array([bool(v.kev or v.active_exploitation) for v in self.vulns])
        exploit_logit = -4.45 + 2.0 * exploit + 3.35 * history + 1.10 * active + .8 * exploit * history
        probability = 1 / (1 + np.exp(-exploit_logit))
        probability *= np.array([.7 if v.av == "A" else .33 if v.av == "P" else 1 for v in self.vulns])
        self.vuln_draws = self._draw(probability)
        self.disrupts = self._draw(np.array([min(.98, .10 + .82 * (v.impact / 6) ** 1.35)
                                             for v in self.vulns]))
        links = link_mitigation_overrides or {}
        edge_access = np.array([
            e.access ** .8 * min(e.mitigation, links.get((e.source, e.target), e.mitigation)) ** .7
            for e in scenario.links])
        uniforms = self.rng.random((len(scenario.links), trials), dtype=np.float32)
        self.access = tuple(np.packbits(uniforms < (edge_access * .86 ** hop)[:, None], axis=1)
                            for hop in range(max_hops))
        self.background = self._draw(np.array([.28 * e.baseline ** .8 for e in scenario.links]))
        self.forwarding = np.array([255 if e.forwarding else 0 for e in scenario.links], dtype=np.uint8)
        # Bernoulli live dependencies, independently parameterized by service type.
        strength = dict(ER=.71, NR=.49, IR=.39, DR=.31, SR=.52, SCR=.22)
        deps = dep_mitigation_overrides or {}
        self.cascade = self._draw(np.array([
            max(strength[r] for r in e.rules)
            * min(e.mitigation, deps.get((e.prerequisite, e.dependent), e.mitigation)) ** .6
            for e in scenario.dependencies]))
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
        self.outcome = lru_cache(maxsize=64)(self._outcome)

    def _draw(self, probabilities):
        uniforms = self.rng.random((len(probabilities), self.trials), dtype=np.float32)
        return np.packbits(uniforms < probabilities[:, None], axis=1)

    def _outcome(self, patched):
        remaining = self.vuln_draws.copy()
        selected = [self.index[key] for key in patched]
        remaining[selected] = 0
        remote_success = np.zeros((self.external, self.words), dtype=np.uint8)
        np.bitwise_or.at(remote_success, self.instance_assets[self.remote], remaining[self.remote])
        vulnerable = remote_success[self.targets] | self.background
        entry = vulnerable | self.forwarding[:, None]
        reached = np.zeros((self.external + 1, self.words), dtype=np.uint8)
        reached[self.external] = 255
        compromised = np.zeros((self.external, self.words), dtype=np.uint8)
        if self.initial_footholds is not None:
            reached[:self.external] |= self.initial_footholds
            # Both local and remote successes can escalate an initial session.
            np.bitwise_or.at(compromised, self.instance_assets,
                             remaining & self.initial_footholds[self.instance_assets])
        for accessible in self.access:
            permitted = reached[self.sources] & accessible
            np.bitwise_or.at(compromised, self.targets, permitted & vulnerable)
            following = reached.copy()
            np.bitwise_or.at(following, self.targets, permitted & entry)
            if np.array_equal(following, reached):
                break
            reached = following
        offline = np.zeros((len(self.component_assets), self.words), dtype=np.uint8)
        seeds = remaining & self.disrupts & compromised[self.instance_assets]
        np.bitwise_or.at(offline, self.instance_components, seeds)
        for _ in range(len(offline)):
            following = offline.copy()
            np.bitwise_or.at(following, self.dep_targets, offline[self.dep_sources] & self.cascade)
            if np.array_equal(following, offline):
                break
            offline = following
        affected = np.zeros((self.external, self.words), dtype=np.uint8)
        np.bitwise_or.at(affected, self.component_assets, offline)
        critical_counts = np.unpackbits(compromised[self.critical], axis=1, count=self.trials).sum(axis=0)
        breached = critical_counts / max(1, np.count_nonzero(self.critical))
        losses = np.einsum("a,at->t", self.levels, np.unpackbits(affected, axis=1, count=self.trials))
        return np.stack((breached, losses)).astype(np.float32)
