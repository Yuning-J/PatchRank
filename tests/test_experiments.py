import hashlib
import json
from pathlib import Path
import unittest

import numpy as np

from data.scenarios.synthetic_generator import generate
from experiments import faithfulness, noise, replay_attribution, scalability, threat_regime
from experiments.evaluation import aggregate, sensitivity_settings, worker
from experiments.policies import _ep_ss_topology
from experiments.simulation import Simulator
from experiments.statistics import (TrialBootstrap, cluster_draws, cluster_mean, curve_record,
                                    paired_difference)
from experiments.walkthrough import np_factorial, walkthrough
from vulrg import RiskModel, load_scenario
from vulrg.scenario import scenario_from_dict

DATA = Path(__file__).resolve().parents[1] / "data/scenarios"


class ExperimentTests(unittest.TestCase):
    def test_repeatable_common_trials_and_monotone_outcomes(self):
        scenario = scenario_from_dict(generate(10, 772))
        first = Simulator(scenario, 31, 512)
        second = Simulator(scenario, 31, 512)
        empty = frozenset()
        np.testing.assert_array_equal(first.outcome(empty), second.outcome(empty))
        ids = list(scenario.vulnerabilities)
        partial = first.outcome(frozenset(ids[::2]))
        all_patched = first.outcome(frozenset(ids))
        self.assertTrue(np.all(first.outcome(empty) >= partial))
        self.assertTrue(np.all(partial >= all_patched))

    def test_bootstrap_pairing_preserves_zero_contrast(self):
        rng = np.random.default_rng(42)
        trials = TrialBootstrap(500, 64, 7)
        before = rng.binomial(1, .8, size=(2, 500))
        records = [curve_record([before * (1 - i / 10) for i in range(7)], trials) for _ in range(3)]
        pairs = [paired_difference(r, r, "aurc") for r in records]
        point, distribution = cluster_mean(pairs, "aurc", 64, cluster_draws(64, 3))
        np.testing.assert_array_equal(point, np.zeros(2))
        np.testing.assert_array_equal(distribution, np.zeros((2, 64)))

    def test_auc_normalizes_to_unpatched_loss_and_budget(self):
        before = np.full((2, 100), 2)
        after = np.full((2, 100), 1)
        result = curve_record([before, before, after, after, after, after, after],
                              TrialBootstrap(100, 40, 5))
        np.testing.assert_allclose(result["reduction20"], [.5, .5], atol=1e-12)
        np.testing.assert_allclose(result["aurc"], [.575, .575], atol=1e-12)

    def test_sensitivity_weights_stay_on_simplex(self):
        settings = list(sensitivity_settings(20))
        self.assertEqual(sum(key == "joint_random" for key, _, _ in settings), 20)
        for _, _, config in settings:
            for simplex in (config.el_weights, config.propagation_weights, config.criticality_weights):
                self.assertAlmostEqual(sum(simplex), 1.)

    def test_factorial_effects_close_on_aligned_scale(self):
        variants = ("NP-1", "NP-1a", "NP-1b", "NP-2")
        ledgers = {variant: walkthrough(RiskModel(load_scenario(DATA / "s2_network_np.json", variant)))
                   for variant in variants}
        contrasts = np_factorial(ledgers)
        effect = contrasts["system_effects"]
        self.assertAlmostEqual(effect["total"],
                               effect["vpn_dc_at_baseline"] + effect["ext_fw2_at_baseline"]
                               + effect["interaction"])
        self.assertEqual(len(contrasts["instances"]), 11)

    def test_zero_footholds_preserve_frozen_trials(self):
        scenario = scenario_from_dict(generate(10, 772))
        default = Simulator(scenario, 31, 513)
        zero = Simulator(scenario, 31, 513, internal_foothold_prob=0.)
        self.assertIsNone(zero.initial_footholds)
        self.assertEqual(hashlib.sha256(default.outcome(()).tobytes()).hexdigest(),
                         "2edcb3fa58a2115e348b1db029f7ebbe689d35e8b904e44a7eb8ad0d7516e7a6")
        for patches in ((), tuple(scenario.vulnerabilities)[::2], tuple(scenario.vulnerabilities)):
            np.testing.assert_array_equal(default.outcome(patches), zero.outcome(patches))
        with self.assertRaises(ValueError):
            Simulator(scenario, 31, 512, internal_foothold_prob=1.01)

    def test_foothold_rate_and_local_escalation(self):
        raw = generate(10, 772)
        true = scenario_from_dict(raw)
        sim = Simulator(true, 17, 12000, internal_foothold_prob=.5)
        trials = np.unpackbits(sim.initial_footholds, axis=1, count=sim.trials)
        self.assertAlmostEqual(trials.any(axis=0).mean(), .5, delta=.02)
        self.assertFalse(trials[sim.critical].any())
        # Only critical compromise is counted. Exercise the all-critical fallback
        # to measure local escalation independently of network access.
        for asset in raw["assets"]:
            asset["biz_level"] = 5
        raw["network"] = []
        raw["external_entries"] = []
        for vuln in raw["vulnerabilities"]:
            vuln.update(av="L", epss=1., kev=True, exploitability=3.9, impact=6.)
        scenario = scenario_from_dict(raw)
        external = Simulator(scenario, 17, 2048)
        internal = Simulator(scenario, 17, 2048, internal_foothold_prob=.5)
        np.testing.assert_array_equal(external.vuln_draws, internal.vuln_draws)
        np.testing.assert_array_equal(external.cascade, internal.cascade)
        baseline = internal.outcome(()).mean(axis=1)
        self.assertTrue(np.all(baseline > external.outcome(()).mean(axis=1)))
        self.assertTrue(np.all(baseline > internal.outcome(tuple(scenario.vulnerabilities)).mean(axis=1)))

    def test_coupled_hardening_is_monotone(self):
        raw = generate(10, 772)
        raw["assets"][0]["biz_level"] = 5
        raw["network"] = raw["network"][:1]
        raw["external_entries"] = ["a0000"]
        raw["dependencies"] = [dict(prerequisite="a0000.os", dependent="a0004.service",
                                    rules=["ER"], mitigation=1.)]
        raw["vulnerabilities"] = raw["vulnerabilities"][:1]
        raw["vulnerabilities"][0].update(av="N", epss=1., impact=6., exploitability=3.9, kev=True)
        scenario = scenario_from_dict(raw)
        baseline = Simulator(scenario, 51, 2049).outcome(())
        link = Simulator(scenario, 51, 2049, link_mitigation_overrides={("EXT", "a0000"): .1})
        dep = Simulator(scenario, 51, 2049, dep_mitigation_overrides={("a0000.os", "a0004.service"): .1})
        for sim in (link, dep):
            self.assertTrue(np.all(baseline >= sim.outcome(())))
            self.assertGreater(baseline[1].sum(), sim.outcome(())[1].sum())
        self.assertGreater(baseline[0].sum(), link.outcome(())[0].sum())
        np.testing.assert_array_equal(baseline[0], dep.outcome(())[0])

    def test_dense_mesh_preserves_inventory(self):
        frozen = json.dumps(generate(10, 772), sort_keys=True).encode()
        self.assertEqual(hashlib.sha256(frozen).hexdigest(),
                         "bd2bc59e704115a30e958f4e09f4075ced4a11749e1eb8c94e1af60e4003e4cd")
        for size in (10, 50, 120):
            raw = generate(size, 123)
            self.assertEqual(generate(size, 123, dense_mesh=False), raw)
            dense = generate(size, 123, dense_mesh=True)
            scenario_from_dict(dense)
            self.assertGreaterEqual(len(dense["network"]), 3 * len(raw["network"]))
            self.assertEqual(dense["network"][:len(raw["network"])], raw["network"])
            self.assertEqual(dense | {"network": raw["network"]}, raw)
            if size > 10:
                pairs = {(e["source"], e["target"]) for e in dense["network"]}
                self.assertTrue({("a0001", "a0012"), ("a0006", "a0023"), ("a0003", "a0034")} <= pairs)

    def test_inventory_noise_does_not_mutate_truth(self):
        raw = generate(120, 13100)
        true = scenario_from_dict(raw)
        for kind in noise.KINDS:
            self.assertEqual(noise.perturb(raw, kind, 0., 15), true)
            for rate in noise.RATES[1:]:
                observed = noise.perturb(raw, kind, rate, 15)
                self.assertNotEqual(observed, true)
                self.assertEqual(observed.entries, true.entries)
                self.assertEqual(observed.vulnerabilities, true.vulnerabilities)
                for old, new in ((true.links, observed.links), (true.dependencies, observed.dependencies)):
                    if kind == "missing_edges":
                        self.assertTrue(set(new) < set(old))
                    elif kind == "spurious_edges":
                        self.assertTrue(set(new) > set(old))
                    elif kind == "mitigation_jitter":
                        self.assertTrue(all(.05 * a.mitigation <= b.mitigation <= a.mitigation
                                            for a, b in zip(old, new, strict=True)))
        self.assertEqual(raw, generate(120, 13100))

    def test_pinned_attribution_and_shift_share(self):
        payload = replay_attribution.OUTPUT.read_bytes()
        self.assertEqual(hashlib.sha256(payload).hexdigest(),
                         "e876e207b4dfb5039f44c73dd3bb34a637999464733a3326524b719a9ad21c6f")
        replay = json.loads(payload)
        for name in ("release", "schedules", "evidence"):
            self.assertEqual(replay[name + "_sha256"], getattr(replay_attribution, name.upper()))
        strata = {r["year"]: r for r in replay["yearly_strata"]}
        self.assertEqual(set(strata), set(range(2021, 2027)))
        self.assertEqual(strata[2023]["pre_kev_x1_share"], 52 / 68)
        self.assertEqual(strata[2026]["pre_kev_x1_share"], 18 / 90)
        shift = replay["shift_share_2023_2026"]
        self.assertEqual(shift, replay_attribution.shift_share(strata[2023], strata[2026]))
        self.assertAlmostEqual(shift["delta_pp"], 100 * (14 / 90 - 38 / 68))
        self.assertAlmostEqual(shift["prevalence_shift_pp"] + shift["within_stratum_pp"],
                               shift["delta_pp"], delta=1e-6)
        rows = replay["counterfactuals"]
        cohorts = {str(y) for y in strata} | {"early", "late", "pooled"}
        self.assertEqual({(r["policy"], r["cohort"]) for r in rows},
                         {(p, c) for p in (*replay_attribution.VARIANTS, "Two-tier") for c in cohorts})
        prior = json.loads((DATA / "dated_replay.json").read_text())
        for r in prior["outcomes"]:
            if r["capacity"] == .15 and r["policy"] in ("Dated-EL", "Two-tier") and r["cohort"].isdigit():
                key = "dated_el_capture" if r["policy"] == "Dated-EL" else "two_tier_capture"
                self.assertEqual(strata[int(r["cohort"])][key], r["coverage"])

    def test_forwarding_transit_and_terminal(self):
        raw = generate(10, 772)
        raw["network"] = [
            dict(source=u, target=v, access=1., mitigation=1., baseline=.1, forwarding=True)
            for u, v in (("EXT", "a0000"), ("a0000", "a0001"))]
        raw["external_entries"] = ["a0000"]
        for v in raw["vulnerabilities"]:
            v.update(epss=.2, av="N")
        model = RiskModel(scenario_from_dict(raw))
        model.targets = ("a0001",)
        influence = _ep_ss_topology(model)
        for asset in ("a0000", "a0001"):
            self.assertAlmostEqual(influence[asset], .2 * model.criticality["a0001"])

    def test_schedules_and_prior_pairing(self):
        result = worker(DATA, "OpenPLC", "s1_openplc.json", None, None, 256, 10, 0, False)
        tables = aggregate([result], 10)
        for mode in ("bundle", "instance"):
            plans = result["schedule_compare"][mode]
            if "Oracle-Index" in plans:
                self.assertIn("Nested-Oracle-Index", plans)
            policies = {r["policy"] for r in tables["e1_schedules"] if r["mode"] == mode}
            self.assertTrue({"VulRG-Seq", "VulRG-Ind", "VulRG-Seq-Unguarded"} <= policies)
            self.assertTrue({"VulRG-Seq (Two-tier)", "VulRG-Seq (EPSS)"} <= result["e1"][mode].keys())
        self.assertEqual({r["variant"] for r in tables["e2_priors"]},
                         {"graph", "prior", "gain", "static_graph", "static_gain"})
        self.assertIs(result["e2"]["Pure-EPSS"]["graph"], result["e1"]["instance"]["VulRG-Seq (EPSS)"])

    def test_external_interventions_use_paired_controls(self):
        model = RiskModel(load_scenario(DATA / "es_enterprise.json"))
        result = faithfulness.evaluate({"ES": model}, {"ES": walkthrough(model)}, quick=True)
        self.assertTrue(result["external_interventions"])
        for row in result["external_interventions"]:
            self.assertEqual(row["trials"], 512)
            self.assertNotIn(row["edge"], row["controls"])
            self.assertGreaterEqual(row["raw_drop"], 0)
            if row["baseline"]:
                self.assertAlmostEqual(row["raw_drop"] / row["baseline"], row["normalized_drop"])
        self.assertEqual(len(result["external_summary"]), 4)
        for row in result["external_restricted_interventions"]:
            self.assertEqual(row["eligible_edges"], len(set(row["controls"])))
            self.assertNotIn(row["edge"], row["controls"])

    def test_forwarding_link_intervention_updates_transit_weight(self):
        model = RiskModel(load_scenario(DATA / "es_enterprise.json"))
        forwarding_edges = [pair for pair, link in model.links.items()
                            if link.forwarding and link.mitigation > faithfulness.HARDENING]
        self.assertTrue(forwarding_edges)
        drop = faithfulness._network_intervention(model, ("EXT", "fw_ext"))
        self.assertGreater(drop, 0.0)

    def test_noise_evaluation_preserves_baselines(self):
        curves = noise.evaluate(generate(10, 772), 31, 512, 12)
        self.assertEqual(len(noise.aggregate([curves], 12)), 4 * 4 * 4 * 2)
        for (kind, rate, policy), curve in curves.items():
            baseline = curves[noise.KINDS[0], 0., policy]
            np.testing.assert_array_equal(curve["raw"][0], baseline["raw"][0])
            if not rate or policy in ("EPSS", "Two-tier (KEV-first)"):
                np.testing.assert_array_equal(curve["raw"], baseline["raw"])

    def test_threat_grid_and_e5_statistics(self):
        scenario = scenario_from_dict(generate(10, 772))
        grid = threat_regime.evaluate(scenario, "test", 3, 256, 10)
        self.assertEqual(len(threat_regime.aggregate([grid], 10)), 4 * (3 + 2 * 5) * 2)
        row = scalability._summarize([dict(full_seconds=n) for n in (1, 2, 3, 4, 10)])
        self.assertEqual(row["full_seconds"], 3.)
        self.assertEqual(row["full_seconds_mean"], 4.)
        self.assertEqual(row["full_seconds_iqr"], 2.)
