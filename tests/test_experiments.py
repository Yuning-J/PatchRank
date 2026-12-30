from dataclasses import replace
import hashlib
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch

import numpy as np

from data.scenarios.synthetic_generator import generate
from experiments import architecture, faithfulness, noise, replay_attribution, scalability, threat_regime
from experiments.evaluation import ABLATIONS, aggregate, sensitivity_settings, worker
from experiments.policies import POLICIES, _ep_ss_topology, order_for
from experiments.simulation import Simulator
from experiments.statistics import (TrialBootstrap, cluster_draws, cluster_mean, curve_record,
                                    paired_difference)
from experiments.walkthrough import es_pair_audit, np_factorial, walkthrough
from vulrg import RiskModel, actions_for, load_scenario
from vulrg.scenario import is_pure_dos_vector, scenario_from_dict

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

    def test_curve_record_custom_grid(self):
        grid = np.array([0., .05, .1, .2, .3, .4, .5, .6, .7, .8, 1.])
        samples = [np.full((2, 100), 1 - fraction) for fraction in grid]
        result = curve_record(samples, TrialBootstrap(100, 40, 5), fractions=grid)
        for suffix in ("", "_draws"):
            np.testing.assert_allclose(result["aurc" + suffix], .5)
            np.testing.assert_allclose(result["reduction20" + suffix], .2)

    def test_curve_record_numpy_126_fallback(self):
        # NumPy 2.4+ has removed trapz. Supply the same integration API without
        # reloading the module used by the rest of the suite.
        integrate = getattr(np, "trapezoid", None) or np.trapz
        legacy = Mock(wraps=integrate)
        with patch.dict(vars(np), trapz=legacy):
            vars(np).pop("trapezoid", None)
            fallback = runpy.run_path(str(DATA.parents[1] / "experiments/statistics.py"))["curve_record"]
            trials = TrialBootstrap(100, 10, 1)
            samples = [np.full((2, 100), 10 - i) for i in range(7)]
            result = fallback(samples, trials)
            self.assertEqual(legacy.call_count, 2)
        expected = curve_record(samples, trials)
        for field in ("aurc", "aurc_draws"):
            np.testing.assert_array_equal(result[field], expected[field])

    def test_sensitivity_weights_stay_on_simplex(self):
        settings = list(sensitivity_settings(20))
        self.assertEqual(sum(key == "joint_random" for key, _, _ in settings), 20)
        for _, _, config in settings:
            for simplex in (config.el_weights, config.propagation_weights, config.criticality_weights):
                self.assertAlmostEqual(sum(simplex), 1.)

    def test_es_pair_audit_exhaustive_and_rolling(self):
        audit = es_pair_audit(trials=512)
        self.assertEqual(json.loads(json.dumps(audit, allow_nan=False)), audit)
        self.assertEqual(audit["action_count"], 55)
        counts = (audit["additive_pairs"], audit["superadditive_pairs"], audit["subadditive_pairs"])
        self.assertEqual(counts, (1469, 6, 10))
        self.assertEqual(sum(counts), audit["total_pairs"])
        self.assertEqual(audit["total_pairs"], 1485)

        best, top2 = audit["best_pair"], audit["top2"]
        self.assertTrue(audit["unique_optimum"])
        self.assertEqual(best["actions"], ["web.tomcat:CVE-2020-1938", "web.http:CVE-2021-41773"])
        self.assertEqual(best["ranks"], [18, 31])
        self.assertAlmostEqual(best["sum_of_singles"], 0.19107977232045772, places=12)
        self.assertAlmostEqual(best["joint"], 3.7310739611230184, places=12)
        self.assertAlmostEqual(best["interaction"], best["joint"] - best["sum_of_singles"])
        self.assertAlmostEqual(top2["joint"], 1.1140635988645657, places=12)
        self.assertGreater(best["joint"], top2["joint"])
        self.assertEqual(top2["ranks"], [1, 2])
        self.assertEqual(audit["rolling_b1_b2"], top2)
        direct = audit["direct_b2"]
        for key in ("actions", "ranks", "joint"):
            self.assertEqual(direct[key], best[key])
        for endpoint in ("critical_compromise", "business_loss"):
            self.assertLess(direct[endpoint], top2[endpoint])
            self.assertLess(top2[endpoint], audit["unpatched"][endpoint])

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
        legacy = scenario_from_dict(generate(10, 772, legacy_cvss=True))
        self.assertEqual(hashlib.sha256(Simulator(legacy, 31, 513).outcome(()).tobytes()).hexdigest(),
                         "eba02de323b3a85df12aa66a99753c47f675d23a8280977fdbe20e59ba3a96a5")
        scenario = scenario_from_dict(generate(10, 772))
        default = Simulator(scenario, 31, 513)
        zero = Simulator(scenario, 31, 513, internal_foothold_prob=0.)
        self.assertIsNone(zero.initial_footholds)
        self.assertEqual(hashlib.sha256(default.outcome(()).tobytes()).hexdigest(),
                         "005fc2ecfae9966e6b15b97bf6ba5ed0037f047495f298ca8063bb6e34193359")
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
        raw["vulnerabilities"][0].update(av="N", foothold=True, cvss_vector=None, epss=1., impact=6., exploitability=3.9, kev=True)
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
        self.assertEqual(hashlib.sha256(json.dumps(generate(10, 772, legacy_cvss=True), sort_keys=True).encode()).hexdigest(),
                         "541a9dafb260b859a094d23a98da7571acb0caf88e9747d91d02032a4fec9bfa")
        frozen = json.dumps(generate(10, 772), sort_keys=True).encode()
        self.assertEqual(hashlib.sha256(frozen).hexdigest(),
                         "5eb7d7fbadca94ab48fe64ea0283f2356ad9f8752029fc5d65b4b5ce076e1fd2")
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
                if kind == "foothold_flips":
                    self.assertEqual(replace(observed, vulnerabilities=true.vulnerabilities), true)
                    eligible = {k for k, v in true.vulnerabilities.items()
                                if v.av in ("N", "A") and not is_pure_dos_vector(v.cvss_vector)}
                    changed = {k for k, v in observed.vulnerabilities.items() if v != true.vulnerabilities[k]}
                    self.assertLessEqual(changed, eligible)
                    self.assertEqual(len(changed), round(rate * len(eligible)))
                    for key in changed:
                        v = true.vulnerabilities[key]
                        self.assertEqual(observed.vulnerabilities[key], replace(v, foothold=not v.foothold))
                    continue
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

    def test_full_flip_inverts_both_labels_but_excludes_pure_dos(self):
        raw = json.loads((DATA / "es_enterprise.json").read_text())
        observed = noise.perturb(raw, "foothold_flips", 1., 42)
        flags = {v.id: v.foothold for v in observed.vulnerabilities.values()}
        self.assertFalse(flags["dns.bind:CVE-2020-8625"])
        self.assertTrue(flags["db.sql:CVE-2023-38169"])
        self.assertFalse(flags["dns.os:CVE-2023-44487"])

    def test_es_foothold_audit_and_paired_regret(self):
        rows = noise.es_advisory_sensitivity(DATA, trials=512, draws=30)
        audit = {r["id"]: r for r in rows if r["statistic"] == "single_finding"}
        es = load_scenario(DATA / "es_enterprise.json")
        self.assertEqual(set(audit), {v.id for v in es.vulnerabilities.values()
                                      if v.foothold and v.av in ("N", "A")})
        dns = audit["dns.bind:CVE-2020-8625"]
        self.assertEqual((dns["rank_before"], dns["rank_after"], dns["rank_drop"]), (1, 35, 34))
        self.assertAlmostEqual(dns["delta_before"], .7674, places=4)
        self.assertAlmostEqual(dns["delta_after"], .0577, places=4)
        self.assertAlmostEqual(dns["delta_before"] - dns["delta_after"], dns["network_before"])
        cells = {(r["prior"], r["truth"], r["planner"], r["endpoint"]): r
                 for r in rows if r["statistic"] == "aurc"}
        summaries = {r["prior"]: r for r in rows if r["statistic"] == "single_finding_remote_dos"}
        self.assertEqual({p: r["rank_after"] for p, r in summaries.items()}, {"VulRG-EL": 3, "Pure-EPSS": 4})
        for r in summaries.values():
            self.assertEqual((r["planner"], r["id"]), ("dos_only_remote_reach", dns["id"]))
            self.assertEqual(r["network_after"], 0.)
            self.assertGreater(r["r_ext"], .7)
            self.assertGreater(r["delta_after"], dns["delta_after"])
        self.assertEqual(len(cells), 24)
        self.assertEqual({k[2] for k in cells}, {"assumed_rce_fh1", "dos_only_fh0", "dos_only_remote_reach"})
        for (prior, truth, planner, endpoint), r in cells.items():
            match = "assumed_rce_fh1" if truth == "truth_rce" else "dos_only_fh0"
            self.assertEqual(r["valid_draws"], 30)
            self.assertAlmostEqual(r["regret"], r["mean"] - cells[prior, truth, match, endpoint]["mean"])
            if planner == match:
                self.assertEqual((r["regret_lower_95"], r["regret_upper_95"]), (0., 0.))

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
            v.update(epss=.2, av="N", foothold=True, cvss_vector=None)
        model = RiskModel(scenario_from_dict(raw))
        model.targets = ("a0001",)
        influence = _ep_ss_topology(model)
        for asset in ("a0000", "a0001"):
            self.assertAlmostEqual(influence[asset], .2 * model.criticality["a0001"])

    def test_epss_topology_ranks_by_weighted_reach_per_cost(self):
        self.assertIn("EPSS-Topology", POLICIES)
        self.assertEqual(architecture.TOPOLOGY, "EPSS-Topology")
        self.assertIn(architecture.TOPOLOGY, threat_regime.COMPARATORS)
        scenario = load_scenario(DATA / "es_enterprise.json")
        model = RiskModel(scenario)
        influence = _ep_ss_topology(model)
        for mode in ("instance", "bundle"):
            actions = actions_for(scenario, mode)

            def score(action):
                findings = [scenario.vulnerabilities[k] for k in action.instances]
                return sum((v.epss or 0) * influence[v.asset] for v in findings) / action.cost

            expected = tuple(sorted(actions, key=lambda a: (-score(a), a.id)))
            self.assertEqual(order_for(model, actions[::-1], architecture.TOPOLOGY), expected)
            self.assertNotEqual(expected, order_for(model, actions, "EPSS"))

    def test_schedules_and_prior_pairing(self):
        result = worker(DATA, "OpenPLC", "s1_openplc.json", None, None, 256, 10, 0, False)
        tables = aggregate([result], 10)
        for mode in ("bundle", "instance"):
            plans = result["schedule_compare"][mode]
            self.assertTrue({"Oracle-Index", "Nested-Oracle-Index"} <= plans.keys())
            self.assertTrue(all(gap >= -1e-12 for gap in plans["VulRG-Seq"]["optimality_gap"]))
            policies = {r["policy"] for r in tables["e1_schedules"] if r["mode"] == mode}
            self.assertTrue({"VulRG-Seq", "VulRG-Ind", "VulRG-Seq-Unguarded"} <= policies)
            self.assertTrue({"VulRG-Seq (Two-tier)", "VulRG-Seq (EPSS)"} <= result["e1"][mode].keys())
        self.assertEqual(len(tables["e1_alignment"]), 8)
        self.assertEqual({r["criticality_threshold"] for r in tables["e1_alignment"]}, {0., .55})
        self.assertEqual({r["prior"] for r in tables["e3_ablation"]}, {"Pure-EPSS", "VulRG-EL"})
        self.assertIn("True-No-Dependency-Graph", ABLATIONS)
        for prior in ("Pure-EPSS", "VulRG-EL"):
            self.assertIs(result["e3"][prior, "Full-VulRG"], result["e2"][prior]["graph"])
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
        self.assertEqual(len(noise.aggregate([curves], 12)), len(noise.KINDS) * 4 * 4 * 2)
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


class ControlledOutageTests(unittest.TestCase):
    def controlled_simulator(self, scenario, drawn):
        sim = Simulator(scenario, 142, 8)
        sim.vuln_draws.fill(0)
        for key in drawn:
            sim.vuln_draws[sim.index[key]] = 255
        sim.background.fill(0)
        sim.disrupts.fill(255)
        sim.cascade.fill(255)
        for hop in sim.access:
            hop.fill(255)
        return sim

    def test_remote_dos_needs_service_access_but_no_compromise(self):
        scenario = load_scenario(DATA / "es_enterprise.json")
        dos = "dns.os:CVE-2023-44487"
        sim = self.controlled_simulator(scenario, [dos])
        self.assertTrue(sim.remote_disrupt_only[sim.index[dos]])
        np.testing.assert_array_equal(sim.outcome(()), 0)
        # Expose the OS only on the DMZ link and count DNS itself as critical.
        scenario = replace(scenario, links=tuple(
            replace(link, exposed_components=("dns.os",))
            if (link.source, link.target) == ("fw_ext", "dns") else link for link in scenario.links))
        sim = self.controlled_simulator(scenario, [dos])
        sim.critical[:] = True
        breached, losses = sim.outcome(())
        np.testing.assert_array_equal(breached, 0)
        np.testing.assert_array_equal(losses, sum(scenario.assets[a].biz_level for a in ("dns", "app", "web")))
        np.testing.assert_array_equal(sim.outcome((dos,)), 0)

    def test_depth_and_centrality_factorial(self):
        settings = architecture.SETTINGS
        full = settings[architecture.FULL]
        for policy, hops, uniform in ((architecture.DIRECT_1HOP, 1, True),
                                      (architecture.HOP1_CENT, 1, False),
                                      (architecture.MULTIHOP_UNIF, 3, True),
                                      (architecture.FULL, 3, False)):
            self.assertEqual(settings[policy], replace(full, max_cascade_hops=hops, uniform_centrality=uniform))
        self.assertFalse({architecture.HOP1_CENT, architecture.MULTIHOP_UNIF}.intersection(architecture.SWEEP))

    def test_fanout_contrast_pairs_before_seed_resampling(self):
        records = []
        for offset in (.1, .2, .3):
            curves = {}
            for policy, value in ((architecture.FULL, offset), (architecture.NO_DEP, offset + .125),
                                  (architecture.DIRECT_1HOP, offset + .25), (architecture.ORACLE, offset - .05),
                                  (architecture.HOP1_CENT, offset + .1), (architecture.MULTIHOP_UNIF, offset + .2)):
                curves["shared_spof", 8, policy] = dict(aurc=np.full(2, value),
                                                      aurc_draws=np.full((2, 30), value))
            records.append(("instance", "Pure-EPSS", curves))
        tables = architecture.aggregate(records, 30)
        paired = [r for r in tables["e7_fanout"] if r["statistic"] == "full_minus_no_dep"]
        expected = {
            "full_minus_no_dep": (architecture.FULL, architecture.NO_DEP, -.125),
            "full_minus_direct_1hop": (architecture.FULL, architecture.DIRECT_1HOP, -.25),
            "full_minus_oracle": (architecture.FULL, architecture.ORACLE, .05),
            "full_minus_hop1_cent": (architecture.FULL, architecture.HOP1_CENT, -.1),
            "multihop_unif_minus_direct_1hop": (architecture.MULTIHOP_UNIF, architecture.DIRECT_1HOP, -.05),
            "full_minus_multihop_unif": (architecture.FULL, architecture.MULTIHOP_UNIF, -.2),
        }
        self.assertCountEqual([r["statistic"] for r in tables["e7_contrasts"]], list(expected) * 2)
        for row in tables["e7_contrasts"]:
            left, right, value = expected[row["statistic"]]
            self.assertEqual((row["policy"], row["comparator"]), (left, right))
            for stat in ("mean", "lower_95", "upper_95"):
                self.assertAlmostEqual(row[stat], value)
        self.assertEqual(len(paired), 2)
        for row in paired:
            self.assertEqual(row["systems"], 3)
            for stat in ("mean", "lower_95", "upper_95"):
                self.assertAlmostEqual(row[stat], -.125)

    def test_depth_contrasts_pair_budgets_and_share_denominators(self):
        # Common offsets cancel only if both trial and inventory draws are paired.
        levels = {architecture.NO_DEP: .5, architecture.DIRECT_1HOP: .3,
                  architecture.HOP2_UNIF: .2, architecture.MULTIHOP_UNIF: .15,
                  architecture.HOP1_CENT: .2, architecture.FULL: .1}
        records = []
        for offset in (0., .1):
            curves = {}
            for design in architecture.DEPTH_DESIGNS:
                for policy, level in levels.items():
                    values = np.full((7, 2), level + offset)
                    values[0], values[-1] = 1., 0.
                    boots = values[:, :, None] + np.linspace(0, .1, 30)
                    curves[design, policy] = dict(aurc=values[1], aurc_draws=boots[1],
                                                  normalized=values, normalized_draws=boots)
            records.append(("Pure-EPSS", curves))
        rows = architecture.aggregate_depth_and_budget(records, 30)
        expected = {"h2_minus_h1": -.1, "h3_minus_h2": -.05, "h3_minus_h1": -.15,
                    "full_minus_direct_1hop": -.2, "full_minus_no_dep": -.4,
                    "budget_diff_full_minus_1hop": -.2, "budget_diff_h2_minus_1hop": -.1,
                    "budget_diff_h3_minus_1hop": -.15,
                    "shapley_depth_share_vs_1hop": .625, "shapley_depth_share_vs_nodep": .3125}
        self.assertEqual({r["statistic"] for r in rows}, set(expected) | {"aurc"})
        self.assertEqual(len(rows), 126)
        for row in rows:
            if row["statistic"] == "aurc":
                continue
            delta = 0. if row.get("budget_fraction") in (0., 1.) else expected[row["statistic"]]
            for key in ("mean", "lower_95", "upper_95"):
                self.assertAlmostEqual(row[key], delta)
            self.assertEqual(row["valid_draws"], 30)

    def test_controlled_inventory_and_dependency_fanout(self):
        base = generate(120, 13100)
        providers = tuple(f"a{index:04}.service" for index in (6, 16, 26, 36))
        for fanout in architecture.FANOUTS:
            order = list(range(4, 12)) + [1, 2, 3]
            reference = generate(120, 13100, architecture="shared_spof", shared_fanout=fanout)
            reference_edges = reference["dependencies"][len(base["dependencies"]):]
            self.assertEqual(generate(120, 13100, shared_fanout=fanout), base)
            for name in ("shared_spof", "shared_transitive", "shared_two_brokers",
                         "shared_redundant", "shared_spof_dos"):
                raw = generate(120, 13100, architecture=name, shared_fanout=fanout)
                scenario_from_dict(raw)
                if name == "shared_spof_dos":
                    changed = [(a, b) for a, b in zip(base["vulnerabilities"], raw["vulnerabilities"],
                                                       strict=True) if a != b]
                    self.assertEqual([a["component"] for a, b in changed], list(providers))
                    for old, new in changed:
                        self.assertEqual(old["cve"], "SYN-provider-RCE")
                        self.assertEqual(new["cve"], "SYN-provider-DoS-C")
                        self.assertEqual(new["component"], old["component"])
                        self.assertTrue(is_pure_dos_vector(new["cvss_vector"]))
                        self.assertFalse(new["foothold"])
                    self.assertEqual(raw | {"vulnerabilities": base["vulnerabilities"]}, reference)
                else:
                    self.assertEqual(raw | {"dependencies": base["dependencies"]}, base)
                extra = raw["dependencies"][len(base["dependencies"]):]
                sources = providers[:1]
                pods = order
                if name in architecture.DEPTH_DESIGNS and fanout:
                    count = 1 if name == "shared_transitive" else 2
                    self.assertEqual(extra[:count], [
                        dict(dependent=providers[i + 1], prerequisite=providers[i], rules=["ER"], mitigation=.95)
                        for i in range(count)])
                    extra, sources = extra[count:], providers[count:count + 1]
                    pods = order[:8] + list(range(count + 1, 4))
                if name == "shared_redundant":
                    sources, pods = providers, order[:8]
                targets = [d["dependent"] for d in extra[::len(sources)]]
                self.assertEqual(set(targets), {f"a{p*10+i:04}.service" for p in pods[:fanout]
                                                for i in (3, 4, 7)})
                if fanout <= 8:
                    self.assertEqual(targets, [d["dependent"] for d in reference_edges])
                expected = [dict(dependent=t, prerequisite=s, rules=["SR", "DR"], mitigation=.90)
                            for t in targets for s in sources]
                if len(sources) == 4:
                    for edge in expected:
                        edge["redundancy_group"] = "rg-" + edge["dependent"]
                self.assertEqual(extra, expected)

    def test_provider_signals_and_proxy_scope(self):
        base = generate(120, 13100)
        providers = tuple(f"a{index:04}.service" for index in (6, 16, 26, 36))
        for provider in providers:
            signals = [v for v in base["vulnerabilities"] if v["component"] == provider]
            self.assertEqual([(v["cve"], v["epss"], v["exploitability"], v["foothold"]) for v in signals],
                             [("SYN-provider-DoS-A", .26, 3.89, False),
                              ("SYN-provider-DoS-B", .22, 2.84, False),
                              ("SYN-provider-RCE", .18, 2.22, True)])
            self.assertTrue(all("/C:N/I:N/A:H" in v["cvss_vector"] for v in signals[:2]))
        links = {(e["source"], e["target"]): e for e in base["network"]}
        for start in range(0, 120, 10):
            proxy = f"a{start:04}"
            self.assertTrue(links["EXT", proxy]["forwarding"])
            self.assertFalse(links["EXT", f"a{start + 1:04}"]["forwarding"])
            for offset in (2, 6):
                target = f"a{start + offset:04}"
                self.assertEqual(links[proxy, target]["exposed_components"], [target + ".service"])
        for link in base["network"]:
            if link["source"] != "EXT":
                self.assertEqual(link["source"][:4], link["target"][:4])

    def test_dos_inventory_allows_only_the_four_provider_substitutions(self):
        import networkx as nx
        from experiments.homer_mulval import HomerEvaluator
        base = scenario_from_dict(generate(120, 13100))
        providers = {"a0006", "a0016", "a0026", "a0036"}
        for arch in ("shared_spof_dos", "shared_transitive_dos", "shared_two_brokers_dos", "shared_redundant_dos"):
            control = scenario_from_dict(generate(120, 13100, architecture=arch))
            architecture._validate_inventory(base, control, arch, 8)
            self.assertLessEqual(max(len(u.edges) for u in HomerEvaluator(control, strict_exact=True).routes.values()), 12)
        for arch in ("shared_spof_leaf", "shared_transitive_leaf", "shared_two_brokers_leaf", "shared_redundant_leaf"):
            leaf = scenario_from_dict(generate(120, 13100, architecture=arch))
            architecture._validate_inventory(base, leaf, arch, 8)
            self.assertFalse(any(e.source in providers for e in leaf.links))
            self.assertTrue(nx.is_directed_acyclic_graph(nx.DiGraph((e.source, e.target) for e in leaf.links)))
            self.assertLessEqual(max(len(u.edges) for u in HomerEvaluator(leaf, strict_exact=True).routes.values()), 12)
            for p in range(4):
                self.assertEqual(leaf.vulnerabilities[f"a{p * 10 + 6:04d}.service:SYN-provider-RCE"].foothold, True)
                self.assertEqual(leaf.assets[f"a{p * 10 + 6:04d}"].biz_level, 2)
        control = scenario_from_dict(generate(120, 13100, architecture="shared_spof_dos"))
        def validate(scenario):
            architecture._validate_inventory(base, scenario, "shared_spof_dos", 8)

        validate(control)
        ordinary = next(v for v in base.vulnerabilities.values() if v.component == "a0043.service")
        provider = control.vulnerabilities["a0016.service:SYN-provider-DoS-C"]
        for finding in (ordinary, provider):
            changed = control.vulnerabilities | {finding.id: replace(finding, epss=.99)}
            with self.subTest(finding=finding.id), self.assertRaises(ValueError):
                validate(replace(control, vulnerabilities=changed))
        partial = control.vulnerabilities.copy()
        del partial[provider.id]
        old_id = "a0016.service:SYN-provider-RCE"
        partial[old_id] = base.vulnerabilities[old_id]
        with self.assertRaises(ValueError):
            validate(replace(control, vulnerabilities=partial))

    def test_dos_control_removes_provider_foothold_from_bundles(self):
        for name, foothold in (("shared_spof", True), ("shared_spof_dos", False)):
            scenario = scenario_from_dict(generate(120, 13100, architecture=name))
            model = RiskModel(scenario)
            actions = actions_for(scenario, "bundle")
            provider = next(a for a in actions if a.id == "a0006.service")
            self.assertEqual(len(provider.instances), 3)
            self.assertEqual(bool(provider.instances.intersection(model.exploit_values)), foothold)
            drawn = next(k for k in provider.instances if k.endswith(("RCE", "DoS-C")))
            sim = self.controlled_simulator(scenario, [drawn])
            sim.critical[:] = True
            compromised, loss = sim.outcome(())
            self.assertEqual(bool(np.any(compromised)), foothold)
            self.assertTrue(np.all(loss > 0))
            np.testing.assert_array_equal(sim.outcome(provider.instances), 0)

    def test_one_hop_stops_at_transitive_broker(self):
        scenario = scenario_from_dict(generate(120, 13100, architecture="shared_transitive"))
        root = "a0006.service:SYN-provider-DoS-A"
        direct = RiskModel(scenario, architecture.SETTINGS[architecture.DIRECT_1HOP])
        full = RiskModel(scenario, architecture.SETTINGS[architecture.FULL])
        paths = {path for path, _, _ in direct.risks[root].downstream}
        self.assertIn(("a0006.service", "a0016.service"), paths)
        self.assertTrue(all(len(path) == 2 for path in paths))
        full_paths = {path for path, _, _ in full.risks[root].downstream}
        self.assertIn(("a0006.service", "a0016.service", "a0043.service"), full_paths)
        self.assertGreater(full.risks[root].indirect, direct.risks[root].indirect)

    def test_broker_depth_reaches_consumers_only_at_three_hops(self):
        for size in (10, 20, 26):
            self.assertEqual(generate(size, 3, architecture="shared_two_brokers"), generate(size, 3))
        scenario = scenario_from_dict(generate(120, 13100, architecture="shared_two_brokers"))
        root = "a0006.service:SYN-provider-DoS-A"
        chain = ("a0006.service", "a0016.service", "a0026.service")
        consumers = {f"a{10 * p + i:04}.service" for p in range(4, 12) for i in (3, 4, 7)}
        previous, indirect = set(), 0.
        for h, policy in enumerate((architecture.DIRECT_1HOP, architecture.HOP2_UNIF,
                                    architecture.MULTIHOP_UNIF), 1):
            model = RiskModel(scenario, architecture.DEPTH_SETTINGS[policy])
            risk = model.risks[root]
            paths = {path for path, _, _ in risk.downstream}
            self.assertTrue(previous < paths)
            self.assertGreater(risk.indirect, indirect)
            self.assertEqual(max(map(len, paths)), h + 1)
            self.assertEqual({p[-1] for p in paths} & consumers, consumers if h == 3 else set())
            if h < 3:
                self.assertIn(chain[:h + 1], paths)
            else:
                self.assertTrue(all(chain + (target,) in paths for target in consumers))
            previous, indirect = paths, risk.indirect

    def test_redundancy_requires_all_providers_and_live_edges(self):
        raw = generate(50, 7, architecture="shared_redundant", shared_fanout=1)
        raw["dependencies"] = [e for e in raw["dependencies"] if e.get("redundancy_group")]
        providers = ("a0006", "a0016", "a0026", "a0036")
        raw["external_entries"] = list(providers)
        raw["network"] = [dict(source="EXT", target=p, access=1., mitigation=1., baseline=.1,
                               exposed_components=[p + ".service"]) for p in providers]
        scenario = scenario_from_dict(raw)
        keys = tuple(p + ".service:SYN-provider-DoS-A" for p in providers)
        sim = self.controlled_simulator(scenario, keys)
        # The first dependency fails to propagate in half the packed trials.
        sim.cascade[0] = 0b11110000
        breached, losses = sim.outcome(())
        np.testing.assert_array_equal(breached, 0)
        np.testing.assert_array_equal(losses, [8 + 16] * 4 + [8 + 11] * 4)
        for patch in keys:
            np.testing.assert_array_equal(sim.outcome((patch,))[1], 6)
        np.testing.assert_array_equal(sim.outcome(keys), 0)


class ExternalValidityTests(unittest.TestCase):
    def test_frozen_simulator_stream(self):
        legacy_s = scenario_from_dict(generate(120, 13100, architecture="shared_redundant", legacy_cvss=True))
        legacy_sim = Simulator(legacy_s, 50231, 512)
        legacy_arrays = (legacy_sim.vuln_draws, legacy_sim.disrupts, *legacy_sim.access,
                         legacy_sim.background, legacy_sim.cascade, legacy_sim.outcome(frozenset()))
        self.assertEqual(hashlib.sha256(b"".join(a.tobytes() for a in legacy_arrays)).hexdigest(),
                         "ba3ea9dec69fcd9d53ce73e4cec8fff42df188b1a9abf8e2ce1117c067426a6f")
        scenario = scenario_from_dict(generate(120, 13100, architecture="shared_redundant"))
        sim = Simulator(scenario, 50231, 512)
        arrays = (sim.vuln_draws, sim.disrupts, *sim.access, sim.background, sim.cascade,
                  sim.outcome(frozenset()))
        digest = hashlib.sha256(b"".join(a.tobytes() for a in arrays)).hexdigest()
        self.assertEqual(digest, "c7530f271e8e046115fa8b3aed1752aece13f297d4acaf5d4065d014618618b6")
        for mode, decay in (("linear_epss", .92), ("kev_heavy", .80)):
            alt = Simulator(scenario, 50231, 512, susceptibility_mode=mode, hop_decay=decay)
            self.assertFalse(np.array_equal(sim.vuln_draws, alt.vuln_draws))
            self.assertFalse(np.array_equal(sim.access[1], alt.access[1]))
            np.testing.assert_array_equal(sim.cascade, alt.cascade)
        alt = Simulator(scenario, 50231, 512, failover_failure_prob=.15, common_cause_prob=.10)
        self.assertEqual(sim.rng.bit_generator.state, alt.rng.bit_generator.state)
        before, after = sim.outcome(frozenset()), alt.outcome(frozenset())
        np.testing.assert_array_equal(before[0], after[0])
        self.assertTrue(np.all(after[1] >= before[1]))
        self.assertTrue(np.any(after[1] > before[1]))

    def test_boutique_checkpoint_sensitivity(self):
        from experiments import external_validity as e8
        rows = e8.evaluate_checkpoint_sensitivity(quick=True)
        self.assertEqual(len(rows), 48)
        self.assertEqual({r["valid_draws"] for r in rows}, {200})
        for prior in ("Pure-EPSS", "VulRG-EL"):
            for mode, count in (("instance", 35), ("bundle", 49)):
                protocols = {"nested_7_quad_7": 7, "nested_11_quad_7": 7, "nested_11_quad_11": 11,
                             "nested_all_quad_all": count, "independent_all_quad_all": count}
                for endpoint in ("critical_compromise", "business_loss"):
                    subset = [r for r in rows if (r["prior"], r["mode"], r["endpoint"]) == (prior, mode, endpoint)]
                    curves = {r["protocol"]: r for r in subset if r["statistic"] == "full_minus_no_dep"}
                    self.assertEqual({p: r["checkpoints"] for p, r in curves.items()}, protocols)
                    for key in ("full_res30", "nodep_res30"):
                        self.assertTrue(np.isfinite(curves["nested_11_quad_11"][key]))
                    if (prior, mode, endpoint) == ("Pure-EPSS", "instance", "critical_compromise"):
                        rolling = curves["nested_all_quad_all"]
                        self.assertEqual(rolling["differing_budgets"], 1)
                        self.assertEqual(rolling["first_diff_budget"], 20)
                    oracle, = (r for r in subset if r["statistic"] == "ind_minus_oracle")
                    self.assertEqual(oracle["protocol"], "independent_all_quad_all")
                    self.assertEqual(oracle["comparator"], architecture.ORACLE)
                    self.assertEqual(oracle["mean"], 0.)
                    self.assertEqual(oracle["exact_action_set_matches"], count)
                    self.assertEqual(oracle["integer_budgets"], count)
        json.dumps(rows, allow_nan=False)

    def test_enterprise_grid_sensitivity_smoke(self):
        from experiments import external_validity as e8
        rows = e8.evaluate_enterprise_grid_sensitivity(quick=True)
        self.assertEqual(len(rows), 56)
        self.assertEqual({r["systems"] for r in rows}, {2})
        self.assertEqual({r["valid_draws"] for r in rows}, {200})
        self.assertEqual({r["prior"] for r in rows}, set(e8.ALL_PRIORS))
        counts = {"nested_7": 7, "nested_11": 11, "nested_21": 21, "fixed21_quad7_plus5": 8, "slice_5pct": 1}
        self.assertEqual({r["protocol"] for r in rows}, set(counts))
        for r in rows:
            self.assertEqual(r["checkpoints"], counts[r["protocol"]])
            for key in ("mean", "lower_95", "upper_95"):
                self.assertTrue(np.isfinite(r[key]))
                if r["protocol"] == "nested_11":
                    self.assertTrue(np.isfinite(r["static_minus_seq_" + key]))
            if r["protocol"] == "slice_5pct":
                self.assertEqual(r["budget_fraction"], .05)
                self.assertTrue(0 <= r["seq_res5"] <= 1)
                self.assertAlmostEqual(r["mean"], r["static_res5"] - r["seq_res5"])
        json.dumps(rows, allow_nan=False)

    def test_external_validity_smoke(self):
        from experiments import external_validity as e8
        rows = e8.evaluate(quick=True)
        self.assertEqual({r["experiment"] for r in rows},
                         {"cloud_boutique", "outcome_misspecification", "correlated_provider_omission"})
        self.assertEqual({r["regime"] for r in rows if "regime" in r}, set(e8.REGIMES))
        self.assertEqual({r["removed_arcs"] for r in rows if r["experiment"] == "correlated_provider_omission"},
                         {1, 24})
        self.assertTrue(all(r["systems"] == 2 for r in rows if "architecture" in r))
        self.assertTrue(all(r["valid_draws"] == 200 for r in rows if "architecture" in r))
        cloud = [r for r in rows if r["experiment"] == "cloud_boutique"]
        self.assertEqual(len(cloud), 100)
        self.assertTrue(all(r["max_downstream_hops"] == 3 for r in cloud))
        self.assertTrue(all("res40" in r for r in cloud if r["statistic"] == "aurc"))
        json.dumps(rows, allow_nan=False)
