"""Independent checks for the fixed-grid empirical audit."""
from dataclasses import replace
from itertools import pairwise
import math
import unittest
from unittest.mock import patch

import networkx as nx
import numpy as np
from scipy.stats import kendalltau

from data.scenarios.synthetic_generator import generate
from experiments.architecture import _matched_scenario
from experiments.evaluation import budgets_for
from experiments.homer_mulval import HomerEvaluator, homer_hardening_schedules, _Union
from experiments.simulation import Simulator
from experiments.v5_outcomes import (RealizedOutcomeSimulator, cohorts, packed_means, realized_inventory,
                                     stress_inventory, with_isolates)
from experiments.v5_planner import Planner, reachability, reachability_schedule
from experiments.v5_statistics import holm, paired, summarize, two_way_draws
from experiments.v5_suite import CONFIG, GRID, LEGACY, factorial, fixed_portfolios, settings
from vulrg import Config, IncrementalEvaluator, RiskModel, actions_for, load_named_scenario
from vulrg.optimizer import _cost, exact_oracle_portfolios, oracle_portfolios, sequential_extend
from vulrg.scenario import (EXT, Asset, Component, Dependency, Link, Scenario,
                            can_gain_foothold, scenario_from_dict)


def brute_force(s, target, patched):
    graph = nx.DiGraph((e.source, e.target) for e in s.links)
    paths = [list(pairwise(p)) for p in nx.all_simple_paths(graph, EXT, target)]
    edges = sorted({e for path in paths for e in path})
    chances = []
    for u, v in edges:
        e = next(e for e in s.links if (e.source, e.target) == (u, v))
        chance = e.access * e.mitigation
        if not e.forwarding or v == target:
            survival = math.prod(1-(finding.epss or 0.) for finding in s.vulnerabilities.values()
                                 if finding.id not in patched and e.exposes(finding) and can_gain_foothold(finding))
            chance *= 1-(1-e.baseline)*survival
        chances.append(chance)
    total = 0.
    for mask in range(1 << len(edges)):
        live = {e for i, e in enumerate(edges) if mask & (1 << i)}
        if any(live.issuperset(p) for p in paths):
            total += math.prod(q if e in live else 1-q for e, q in zip(edges, chances))
    return total


class HomerTests(unittest.TestCase):
    def test_cycles_and_diamonds(self):
        for name in ("ES", "NP-1"):
            s = load_named_scenario(name)
            evaluator = HomerEvaluator(s)
            portfolios = [frozenset(), frozenset(list(s.vulnerabilities)[::2]), frozenset(s.vulnerabilities)]
            batch = evaluator.evaluate_many(portfolios)
            for i, portfolio in enumerate(portfolios):
                self.assertAlmostEqual(batch[i, 0], evaluator.critical_compromise(portfolio), places=13)
                for target, p in evaluator.compromise_probs(portfolio).items():
                    route = evaluator.routes[target]
                    self.assertEqual(route.truth.dtype, np.bool_)
                    self.assertEqual(len(route.truth), 1 << len(route.edges))
                    self.assertAlmostEqual(p, brute_force(s, target, portfolio), places=12)
            self.assertTrue((np.diff(batch, axis=0) <= 1e-12).all())
            self.assertEqual(batch[-1, 1], 0)

    def test_forwarding(self):
        s = load_named_scenario("ES")
        patched = set(s.vulnerabilities)
        a = HomerEvaluator(s).compromise_probs(patched)
        b = HomerEvaluator(s, respect_forwarding=False).compromise_probs(patched)
        self.assertEqual(a["fw_ext"], b["fw_ext"])
        self.assertGreater(a["web"], b["web"])
        self.assertAlmostEqual(a["web"], .94*.95*.95*.9*.04)

    def test_fallback_common_draws(self):
        path = tuple(range(16))
        a, b = (_Union([path], 431) for _ in range(2))
        self.assertIsNone(a.truth)
        self.assertEqual(a.value((.95,)*16), b.value((.95,)*16))
        self.assertGreaterEqual(a.value((.95,)*16), a.value((.9,)*16))
        self.assertEqual(a.value((1.,)*16), 1.)

    def test_hardening_uses_no_dependencies(self):
        s = load_named_scenario("NP-1")
        a = actions_for(s)
        budgets = [0, 1, 2, 5, len(a)]
        plans = homer_hardening_schedules(s, a, budgets)
        self.assertEqual(plans, homer_hardening_schedules(replace(s, dependencies=()), a, budgets))
        for b, p in zip(budgets, plans):
            self.assertEqual(_cost(p), b)
        self.assertTrue(all(set(x) <= set(y) for x, y in pairwise(plans)))

    def test_replica_group_requires_both_prerequisites(self):
        source = next(iter(load_named_scenario("ES").vulnerabilities.values()))
        assets = {k: Asset(k, k, k, 6, "Internal") for k in "abc"}
        components = {k: Component(k, k, k, "1", 1, 0.) for k in assets}
        findings = {k: replace(source, asset=k, id=k, component=k, av="N", foothold=True,
                               epss=1., impact=6., cvss_vector=None) for k in "ab"}
        dependencies = tuple(Dependency("c", k, ("DR",), 1., "replicas") for k in "ab")
        links = tuple(Link(EXT, k, 1., 1., .05) for k in "ab")
        s = Scenario("replicas", "2024-01-01", tuple(assets), assets, components,
                     findings, dependencies, links, "two providers")
        h = HomerEvaluator(s)
        self.assertEqual(h.business_loss(), 6 * (2 + .5**2))
        self.assertEqual(h.business_loss({"a"}), 6.)
        ordinary = tuple(replace(d, redundancy_group=None) for d in dependencies)
        self.assertEqual(HomerEvaluator(replace(s, dependencies=ordinary)).business_loss(), 6 * (2 + .75))


class RealizedTests(unittest.TestCase):
    def test_cve_coupling_and_sealed_inputs(self):
        s, labels = realized_inventory(13100, "2024")
        source = {v["cve"]: v for v in cohorts()["snapshot_cohorts"]["2024"]}
        sim = RealizedOutcomeSimulator(s, labels, 504, trials=256, p_bg=.3)
        counted = set()
        for v, draws in zip(sim.vulns, sim.vuln_draws):
            self.assertEqual(v.kev, source[v.cve]["kev"])
            self.assertFalse(hasattr(v, "realized_kev_by_horizon"))
            np.testing.assert_array_equal(draws, sim.cve_draws[v.cve])
            if labels[v.cve]:
                self.assertTrue((draws == 255).all())
            counted.add(v.cve)
        self.assertLess(len(counted), len(sim.vulns))
        self.assertTrue(any(labels.values()))
        original = source[next(iter(labels))]
        with patch.dict(original, realized_kev_by_horizon=not original["realized_kev_by_horizon"]):
            other, changed = realized_inventory(13100, "2024")
            self.assertEqual(s, other)
            self.assertNotEqual(labels, changed)

    def test_mixed_seals_and_placement(self):
        data = cohorts()
        self.assertEqual(len(data["quarters"]), 12)
        for q, pool in data["quarters"].items():
            self.assertTrue(all((r["union_new_365d"] is None) == (q[:4] != "2023") for r in pool.values()))
            self.assertTrue(all(r["kev_all_365d"] == (r["kev_known_t0"] or r["kev_new_365d"])
                                and not (r["kev_known_t0"] and r["kev_new_365d"]) for r in pool.values()))
            inventories = []
            for rep in range(3):
                s, y = realized_inventory(13100, q, placement_rep=rep)
                broker, other = realized_inventory(13100, q, architecture="shared_transitive", placement_rep=rep)
                self.assertEqual(y, other)
                self.assertEqual(s, replace(broker, dependencies=s.dependencies))
                self.assertNotEqual(s.dependencies, broker.dependencies)
                self.assertEqual({pool[k]["fresh_12m"] for k in y}, {False, True})
                self.assertTrue(all(not v.kev and not v.active_exploitation and not v.exploit_exists
                                    for v in s.vulnerabilities.values()))
                inventories.append(tuple(y))
            self.assertEqual(len(set(inventories)), 3)
        audit = data["ssvc_audit"]
        self.assertEqual([audit[k] for k in ("N", "tp", "fp", "fn", "tn")], [2742, 1397, 693, 6, 646])

    def test_toggle_restores_common_background(self):
        s, y = realized_inventory(13100, "2023-Q1")
        cve = next(k for k,v in y.items() if v)
        for rate in (.002, 0.):
            full, alt = [packed_means(RealizedOutcomeSimulator(s, labels, 90, p_bg=rate))
                         for labels in (y, y | {cve: False})]
            for mask in ((), list(s.vulnerabilities)[::3], list(s.vulnerabilities)):
                self.assertEqual(full(mask, cve), alt(mask))

    def test_means_match_trials(self):
        s, labels = realized_inventory(13100, 2024, "M1_prospective")
        self.assertFalse(any(v.kev for v in s.vulnerabilities.values()))
        for sim in (RealizedOutcomeSimulator(s, labels, 5, 173, .005),
                    Simulator(load_named_scenario("ES"), 30, 219),
                    Simulator(scenario_from_dict(generate(50, 5, architecture="shared_redundant")), 99, 301)):
            means = packed_means(sim)
            for patched in [frozenset(), frozenset(list(sim.index)[::3]), frozenset(sim.index)]:
                np.testing.assert_allclose(means(patched), sim.outcome(patched).mean(axis=1, dtype=float), atol=1e-8)


class PlannerTests(unittest.TestCase):
    def test_cross_entry_parity_all_switches(self):
        base = scenario_from_dict(generate(120, 13100))
        ha = _matched_scenario(base, 13100, "shared_redundant", 8)
        for name, scenario, modes in (("ES", load_named_scenario("ES"), ("instance", "bundle")),
                                      ("Boutique", load_named_scenario("Boutique"), ("instance", "bundle")),
                                      ("4-Replica HA", ha, ("bundle", "instance"))):
            model = RiskModel(scenario, CONFIG)
            for mode in modes:
                actions = actions_for(scenario, mode)
                grid = budgets_for(actions, GRID)
                planner = Planner(model, actions)
                # Symmetric replicas in 4-Replica HA instance mode break a 1.4e-16 ULP tie differently when pair=False, beam=False.
                pairs = (True,) if scenario is ha and mode == "instance" else (False, True)
                for pair in pairs:
                    for beam in (False, True):
                        with self.subTest(name=name, mode=mode, pair=pair, beam=beam):
                            plans = planner.run(grid, pair=pair, beam=beam)
                            evaluator, used = IncrementalEvaluator(model), ()
                            for budget, plan in zip(grid, plans, strict=True):
                                used = sequential_extend(evaluator, actions, budget, used,
                                                         synergy=pair, guard=beam)
                                self.assertEqual(set(used), set(plan), f"budget={budget}")

    def test_parallel_prefixes_and_exact_cut(self):
        from vulrg.optimizer import clearing_prefixes
        active = [(1, .9), (2, .8), (4, .8), (8, .7)]
        self.assertEqual(list(clearing_prefixes(active, None)), [{1, 2, 4}, {1, 2, 4, 8}])
        self.assertEqual(list(clearing_prefixes(active, 2)), [])
        self.assertEqual(list(clearing_prefixes([(1, .9), (None, .8), (4, .7)], None)), [])
        es = load_named_scenario("ES")
        sample = es.vulnerabilities["web.http:CVE-2021-41773"]
        for n in (3, 4):
            extra = {f"web.http:extra{i}": replace(sample, id=f"web.http:extra{i}") for i in range(n-2)}
            s = replace(es, vulnerabilities=es.vulnerabilities | extra)
            actions = actions_for(s)
            for cap in (2, None):
                m = RiskModel(s, replace(CONFIG, edge_bundle_cap=cap))
                planner = Planner(m, actions)
                for guard in (False, True):
                    plan = planner.run([n], beam=guard)[0]
                    self.assertEqual(plan, sequential_extend(IncrementalEvaluator(m), actions, n, guard=guard))
                    if n == 3 and cap is None:
                        self.assertEqual(set(plan), set(exact_oracle_portfolios(m, actions, [3])[3]))
                        self.assertTrue(all(a.id.startswith("web.") for a in plan))

    def test_nonlinear_oracle_matches_subsets(self):
        s = load_named_scenario("NP-1")
        m = RiskModel(s, replace(CONFIG, local_aggregation="noisy_or"))
        actions = actions_for(s, "bundle")
        ceilings = (0, 2, 5, 9)
        self.assertEqual(exact_oracle_portfolios(m, actions, ceilings),
                         oracle_portfolios(m, actions, ceilings))

    def test_connected_score_invariance(self):
        for options in (dict(component_local_centrality=True, uniform_centrality=False, criticality_weights=(.5, .5)),
                        dict(uniform_centrality=True, criticality_weights=(0., 1.))):
            config = replace(CONFIG, phi_mode="connected", **options)
            old, new = [RiskModel(with_isolates(13100, n), config) for n in (0, 60)]
            self.assertAlmostEqual(old.phi, new.phi, places=12)
            a = actions_for(old.scenario)
            ev = [IncrementalEvaluator(m) for m in (old, new)]
            left, right = [[e.marginal(x.instances).total for x in a] for e in ev]
            np.testing.assert_allclose(left, right, rtol=0, atol=1e-12)
            self.assertAlmostEqual(kendalltau(left, right).statistic, 1., places=12)

    def test_incremental_rollup(self):
        s = load_named_scenario("NP-1")
        for mode in ("sum", "noisy_or"):
            m = RiskModel(s, replace(CONFIG, phi_mode="unit", local_aggregation=mode))
            self.assertEqual(m.phi, 1.)
            ev = IncrementalEvaluator(m)
            for a in actions_for(s):
                gain = ev.marginal(a.instances).total
                new = m.full(ev.state.patched | a.instances)
                self.assertAlmostEqual(ev.state.system-new.system, gain, places=12)
                self.assertEqual(ev.apply(a.instances), new)

    def test_shortest_path_refresh(self):
        m = RiskModel(load_named_scenario("NP-1"), CONFIG)
        a = actions_for(m.scenario)
        first = reachability(m)
        after = reachability(m, m.scenario.vulnerabilities)
        self.assertTrue(any(after[k] < first[k] for k in first))
        with patch("experiments.v5_planner.reachability", wraps=reachability) as refresh:
            p = reachability_schedule(m, a, [1, len(a)])
            self.assertGreater(refresh.call_count, 1)
            self.assertEqual(set(p[-1]), set(a))

    def test_factorial_switches(self):
        s = stress_inventory(13100)
        m = RiskModel(s, CONFIG)
        a = actions_for(s, "bundle")
        planner = Planner(m, a)
        with patch.object(planner, "run", wraps=planner.run) as run:
            full = planner.run([8], pair=True, beam=True)
            plans = factorial(planner, [8], [()], full)
            self.assertEqual({(c.kwargs["pair"], c.kwargs["beam"]) for c in run.call_args_list},
                             {(False, False), (True, False), (False, True), (True, True)})
        self.assertEqual(len(plans), 7)
        self.assertTrue(all(_cost(p[0]) <= 8 for p in plans.values()))

    def test_compiled_planner_matches_model(self):
        for name in ("NP-1", "ES"):
            m = RiskModel(load_named_scenario(name), CONFIG)
            a = actions_for(m.scenario, "bundle")
            planner = Planner(m, a)
            bits = 0
            ev = IncrementalEvaluator(m)
            for action in a:
                bit = planner.bits[action]
                self.assertAlmostEqual(planner.gain(bits, bit, .5), ev.marginal(action.instances).total, places=11)
                bits |= bit
                ev.apply(action.instances)
            self.assertEqual(set(planner.run([6])[0]), set(sequential_extend(IncrementalEvaluator(m), a, 6)))

    def test_validation(self):
        for options in (dict(phi_mode="other"), dict(local_aggregation="other"),
                        dict(component_local_centrality=1)):
            with self.assertRaises(ValueError):
                Config(**options)
        for size, allowed in ((2001, False), (10001, True), (9, True)):
            with self.assertRaises(ValueError):
                generate(size, 0, allow_large=allowed)


class StatisticsTests(unittest.TestCase):
    def test_crossed_clusters(self):
        # Two windows share a single CVE. The denominator and every policy
        # must receive one common perturbation, even across topology seeds.
        rows = [dict(seed=s, curves={"m": {"a": [[x,x]]*21}},
                     influence={"m": {"v": [[[1.,1.]]*5]}}) for s,x in ((1,1.), (2,3.), (1,1.))]
        draws, n = two_way_draws(rows, "m", ["a"], draws=200, seed=23)
        self.assertEqual(n, 1)
        weights = np.random.default_rng(25).multinomial(2, [.5,.5], size=200)
        cve = np.random.default_rng(894).poisson(1., 200) - 1
        expected = weights @ [2., 3.] + 3*cve
        np.testing.assert_allclose(draws[:, 0, 0, 0], expected)
        np.testing.assert_allclose(draws[:, 0, -1, 1], expected)
        for row in rows:
            row.update(minimum=1, budgets=list(range(21)))
        result = summarize(rows, "m", ["a"], inference=True)
        self.assertEqual(result["bootstrap_draws"], 10000)
        self.assertEqual(result["points"]["10%"]["business_loss"]["policies"]["a"]["ratio_of_means"], 1.)

    def test_cost_and_holm(self):
        a = actions_for(load_named_scenario("ES"), "bundle")
        subsets = fixed_portfolios(a, 7, 50, 17)
        self.assertEqual({_cost(s) for s in subsets}, {7})
        p = paired(1., np.ones(99))
        self.assertEqual(p["p_raw"], .01)
        family = [p, dict(p_raw=.012), dict(p_raw=.2)]
        holm(family)
        self.assertEqual([x["p_holm"] for x in family], [.03, .03, .2])

    def test_zero_baseline_and_infeasibility(self):
        rows = [dict(seed=i, minimum=2, budgets=list(range(21)),
                     curves={"m": {"A": [[base, 0.]]*21}}) for i, base in enumerate((0., 1.))]
        points = summarize(rows, "m", ["A"])["points"]
        self.assertFalse(points["5%"]["feasible"])
        self.assertIsNone(points["10%"]["business_loss"]["policies"])
        self.assertEqual(points["10%"]["critical_compromise"]["positive_baselines"], 1)
        self.assertAlmostEqual(points["aurc_21pt"]["critical_compromise"]["policies"]["A"]["per_system"], 1.)


class FrozenProtocolTests(unittest.TestCase):
    def test_lock_and_shortcut(self):
        s = load_named_scenario("ES")
        self.assertEqual(CONFIG, Config(prior="Pure-EPSS", phi_mode="connected",
                                        criticality_weights=(0., 1.), uniform_centrality=True,
                                        exposure_conditioned_local=True))
        with patch("vulrg.model._exact_weighted_betweenness", side_effect=AssertionError), \
                patch("networkx.pagerank", side_effect=AssertionError):
            for config in (CONFIG, replace(CONFIG, uniform_centrality=False),
                           replace(LEGACY, uniform_centrality=True)):
                m = RiskModel(s, config)
                self.assertFalse(m.centrality_normalized or m.centrality_raw)
                self.assertEqual(set(m.centrality.values()), {.75})
        self.assertEqual(RiskModel(s, CONFIG).criticality, {a: x.biz_level/6 for a, x in s.assets.items()})
        self.assertEqual(len(RiskModel(s, LEGACY).centrality_raw), 3)
        for name, _, cfg in settings():
            self.assertEqual(cfg.uniform_centrality, name != "criticality_weights")
            if name == "dirichlet":
                self.assertEqual(cfg.criticality_weights, (0., 1.))

    def test_counts_follow_optimizer(self):
        from vulrg import optimizer
        s = load_named_scenario("NP-1")
        m = RiskModel(s, CONFIG)
        original = optimizer._threshold_states
        for mode in ("instance", "bundle"):
            emitted = []
            actions = actions_for(s, mode)
            def counted(*args):
                for state in original(*args):
                    emitted.append(state)
                    yield state
            with patch.object(optimizer, "_threshold_states", counted):
                plans = exact_oracle_portfolios(m, actions, range(7))
            stats = optimizer.oracle_state_stats(m, actions, 6)
            self.assertEqual(stats["enumerated_threshold_states"], len(emitted))
            self.assertEqual(stats["num_blocks"], 1)
            costs = {0}
            for a in actions:
                costs |= {c+a.cost for c in costs if c+a.cost <= 6}
            self.assertEqual(stats["dp_table_entries"], len(costs))
            self.assertEqual(len(plans), 7)

    def test_packed_stress(self):
        from experiments.v5_arch_noise import FAULTS, crossing
        s = scenario_from_dict(generate(120, 13100, architecture="shared_redundant"))
        sim = Simulator(s, 300, 339, internal_foothold_prob=.75, **FAULTS)
        mean = packed_means(sim)
        for step in (1, 3, 5):
            patched = frozenset(list(sim.index)[::step])
            np.testing.assert_allclose(mean(patched), sim.outcome(patched).mean(axis=1, dtype=float), atol=1e-8)
        self.assertAlmostEqual(crossing([-2., -1., 1., 1., 2., 3.]), .075)
        self.assertIsNone(crossing([-1.]*6))

    def test_joined_network_planner(self):
        from experiments.noise import perturb
        from vulrg.optimizer import _patches
        s = perturb(generate(40, 13100), "spurious_edges", .3, 15100)
        m = RiskModel(s, CONFIG)
        self.assertGreater(max(map(len, m.target_graphs.values())), 16)
        planner = Planner(m, actions_for(s))
        for plan in planner.run([1, 7, 18, 41]):
            bits, gain = 0, 0.
            for a in plan:
                bit = planner.bits[a]
                gain += planner.gain(bits, bit, planner.mix)
                bits |= bit
            self.assertAlmostEqual(gain, m.initial.system - m.full(_patches(plan)).system, places=11)

    def test_strict_exact_homer_width_across_benchmarks(self):
        from experiments.homer_mulval import HomerEvaluator, _Union
        for name in ("ES", "NP-1", "NP-1a", "NP-1b", "NP-2", "SCADA", "Boutique"):
            ev = HomerEvaluator(load_named_scenario(name), strict_exact=True)
            self.assertLessEqual(max(len(u.edges) for u in ev.routes.values()), 12)
        ev120 = HomerEvaluator(scenario_from_dict(generate(120, 13100)), strict_exact=True)
        self.assertLessEqual(max(len(u.edges) for u in ev120.routes.values()), 12)
        with self.assertRaisesRegex(ValueError, "exceeds 15"):
            _Union([tuple(range(16))], 1, strict_exact=True)


class ExposureTests(unittest.TestCase):
    def test_config_and_disconnected_assets(self):
        noexp = replace(CONFIG, exposure_conditioned_local=False)
        self.assertRaisesRegex(ValueError, "Invalid model settings", replace, noexp, assumed_breach_pi=.25)
        for invalid in (True, False, -0.1, 1.01, float("nan"), "0"):
            with self.assertRaises(ValueError):
                replace(CONFIG, assumed_breach_pi=invalid)
        with self.assertRaises(ValueError):
            replace(CONFIG, exposure_conditioned_local=1)
        scenario = replace(load_named_scenario("NP-1"), links=())
        cfg = replace(CONFIG, exposure_conditioned_local=True, criticality_threshold=1.)
        model = RiskModel(scenario, cfg)
        self.assertEqual(set(model.enet0.values()), {0.})
        self.assertEqual(model.initial.host_total, 0.)
        self.assertEqual(RiskModel(scenario, replace(cfg, assumed_breach_pi=1)).risks,
                         RiskModel(scenario, noexp).risks)

    def test_frozen_exposure_and_delivery(self):
        from vulrg.scenario import can_remotely_disrupt
        scenario = load_named_scenario("ES")
        base = RiskModel(scenario, replace(CONFIG, exposure_conditioned_local=False))
        cfg = replace(CONFIG, exposure_conditioned_local=True, criticality_threshold=.9, assumed_breach_pi=.25)
        m = RiskModel(scenario, cfg)
        self.assertLess(len(m.targets), len(scenario.assets))
        self.assertEqual(m.enet0, base.initial.exposure)
        self.assertEqual(m.risks, RiskModel(scenario, replace(cfg, remote_dos_reachability=True)).risks)
        delivered = 0
        for k, v in scenario.vulnerabilities.items():
            mult = max(.25, m.enet0[v.asset])
            if k not in m.exploit_values and can_remotely_disrupt(v):
                delivered += m.r_ext[v.component] > mult
                mult = max(mult, m.r_ext[v.component])
            old = base.risks[k]
            self.assertEqual(m.risks[k], replace(old, direct=old.direct*mult, indirect=old.indirect*mult,
                             downstream=tuple((p, a, t*mult) for p, a, t in old.downstream)))
        self.assertGreater(delivered, 0)
        evaluator = IncrementalEvaluator(m)
        for a in actions_for(scenario):
            self.assertEqual(evaluator.apply(a.instances), m.full(evaluator.state.patched))

    def test_prior_equivalence_and_ties(self):
        from experiments.policies import order_for
        scenario = load_named_scenario("ES")
        cvss = RiskModel(scenario, replace(CONFIG, prior="Pure-CVSS"))
        # A sealed EPSS inventory with identical numeric inputs must yield the same decisions.
        clone = replace(scenario, vulnerabilities={k: replace(v, epss=v.cvss/10)
                                                    for k, v in scenario.vulnerabilities.items()})
        epss = RiskModel(clone, CONFIG)
        a = actions_for(scenario)
        budgets = list(range(len(a)+1))
        self.assertEqual(reachability(cvss), reachability(epss))
        self.assertEqual(reachability_schedule(cvss, a, budgets), reachability_schedule(epss, a, budgets))
        self.assertEqual(order_for(cvss, a, "CVSS-Reachability"), order_for(epss, a, "EPSS-Topology"))
        self.assertEqual(Planner(cvss, a).run(budgets, mix=1., attack=True, beam=False),
                         Planner(epss, a).run(budgets, mix=1., attack=True, beam=False))
        self.assertEqual(homer_hardening_schedules(scenario, a, budgets, atomic_mode="pure_cvss"),
                         homer_hardening_schedules(clone, a, budgets))
        self.assertEqual(HomerEvaluator(scenario, atomic_mode="pure_cvss").atomic,
                         {k: v.cvss/10 for k, v in scenario.vulnerabilities.items()})

    def test_frozen_archives(self):
        from experiments.v5_config import Data, ROOT
        from experiments.v5_c1_c3 import verify
        folder = ROOT / "results"
        if (folder / "v5_r1_r2_baselines.json").exists():
            data = Data(folder)
            self.assertEqual(data.grid, GRID)
            if data.c1_c3 is not None:
                self.assertEqual(verify(data.c1_c3, data), data.c1_c3["verification"])


class DependencyFailoverTests(unittest.TestCase):
    def test_dep_failover_helpers(self):
        from experiments import v5_dep_failover as ext
        from experiments.v5_arch_noise import FAULTS
        s = load_named_scenario("ES")
        full = ext.planning_model(s, ext.EPSS, ext.MAIN)
        nodep = ext.planning_model(s, ext.EPSS, ext.EXP_NO_DEP)
        self.assertEqual(nodep.config, replace(full.config, no_dependency=True))
        self.assertTrue(nodep.config.exposure_conditioned_local)
        self.assertTrue(any(r.indirect for r in full.risks.values()))
        self.assertFalse(any(r.indirect for r in nodep.risks.values()))
        self.assertTrue(s.dependencies)
        self.assertEqual(len(Simulator(nodep.scenario, 13100, 10).dep_sources), len(s.dependencies))
        self.assertEqual(HomerEvaluator(nodep.scenario, strict_exact=True).scenario.dependencies, s.dependencies)
        before, phi = nodep.enet0.copy(), nodep.phi
        scaled = ext.with_phi(nodep, full.phi)
        self.assertNotEqual(phi, full.phi)
        self.assertEqual(scaled.phi, full.phi)
        self.assertIs(scaled.risks, nodep.risks)
        self.assertEqual(scaled.enet0, before)
        self.assertEqual(nodep.phi, phi)
        self.assertEqual(ext.fault_rates(0.), dict(failover_failure_prob=0., common_cause_prob=0.))
        self.assertEqual(ext.fault_rates(.5), dict(failover_failure_prob=.075, common_cause_prob=.05))
        self.assertEqual(ext.fault_rates(1.), FAULTS)

    def test_dep_failover_paired_interaction(self):
        from experiments import v5_dep_failover as ext
        from experiments.v5_statistics import weights
        rows = []
        for seed, base, exp, nodep in ((1, 8., 2., 5.), (2, 12., 6., 4.)):
            values = {ext.MAIN: exp, ext.NO_EXP: 4., ext.EXP_NO_DEP: nodep, ext.NO_DEP: 5.,
                      ext.GENERIC: 3., ext.ATTACK: 4., ext.HOMER: 4.}
            curves = {p: [[base, base]] + [[v, v]] * 20 for p, v in values.items()}
            rows.append(dict(seed=seed, minimum=1, budgets=list(range(21)), curves={"m": curves}))
        table = ext.matched_factorial(rows, "m")
        point = table["points"]["10%"]
        w = weights((1, 2))
        expected = paired(1./20, (w @ [-2., 3.]) / (w @ [8., 12.]))
        record = point["business_loss"]["contrasts"]["interaction"]
        self.assertEqual(record | {"p_holm": None}, expected)
        family = [dict(r, p_holm=None) for e in ext.ENDPOINTS for r in point[e]["contrasts"].values()]
        self.assertEqual(len(family), 10)
        holm(family)
        self.assertEqual(family[-1], record)
        self.assertIsNone(table["points"]["40%"]["business_loss"]["contrasts"]["interaction"]["p_holm"])

    def test_dep_failover_small_panel(self):
        import json
        import tempfile
        from pathlib import Path
        from experiments import v5_dep_failover as ext, v5_suite
        from experiments.v5_config import ROOT
        raw = json.loads((ROOT / "data/scenarios/es_enterprise.json").read_text())
        job = ("V53Ext", 13100)
        with tempfile.TemporaryDirectory(dir=ROOT) as directory, \
                patch.object(v5_suite, "CACHE", Path(directory)), \
                patch.object(ext, "SPLITS", {"primary": [13100]}), \
                patch.object(ext, "generate", return_value=raw), \
                patch.object(ext, "_matched_scenario", return_value=scenario_from_dict(raw)), \
                patch.object(ext, "independent_plans", wraps=ext.independent_plans) as independent:
            row = ext.save_seed(job)
            self.assertEqual(independent.call_count, 6)
            ext.checkpoint(job).write_text(json.dumps(row, allow_nan=False))
            payload = ext.assemble(["primary"])
            json.dumps(payload, allow_nan=False)
        self.assertEqual((payload["version"], payload["extension_version"]), ("5.2.0", "5.3-ext"))
        self.assertEqual(len(payload["matched_factorial"]), 16 * 2 * 2)
        self.assertEqual(len(payload["failover_sweep"]), 11 * 2 * 2 * 5)
        self.assertEqual(len(payload["scale_control"]), 2 * 2 * 2 * 5)
        self.assertEqual(len(payload["redundancy_calibration"]), 2 * 2 * 2 * 5)
        self.assertEqual(len(payload["redundancy_budget_interaction"]), 2 * 2 * 2)
        self.assertEqual(len(payload["redundancy_spending"]), 2 * 2)
        for spend in payload["redundancy_spending"]:
            self.assertEqual(set(spend["replica_cost"]), {"1.00", "0.25", "0.00", "nodep", "seq", "nodep_seq"})
        self.assertEqual(len(payload["decomposition"]), 13 * 2 * 2 * 5)
        for entry in payload["decomposition"]:
            self.assertAlmostEqual(sum(entry["channel_shares"].values()), 1.)
            self.assertLessEqual(entry["fh_above_floor"], entry["fh_total"])
        counts = payload["direction_counts"][0]["business_loss"]
        self.assertEqual([counts[k]["dep_under_exp"]["cells"] for k in
                          ("shared", "distinct_planning", "on_path", "off_path", "ha_faults")], [30, 24, 10, 20, 6])
        self.assertEqual(counts["shared"]["vs_best_non_dep"]["cells"], 30)
        for t, design in ((0., ext.HA), (1., ext.HA_FAULTS)):
            tags = dict(prior=ext.EPSS, model="M3")
            matched = ext.one(payload["matched_factorial"], design=design, **tags)
            self.assertEqual(len(matched["trajectories"][ext.MAIN]["business_loss"]), 21)
            self.assertEqual(len(matched["vs_best_non_dep_curves"]["business_loss"]), 21)
            self.assertEqual(set(matched["vs_best_non_dep"]["business_loss"]),
                             {"5%", "10%", "15%", "20%", "aurc_21pt"})
            sweep = ext.one(payload["failover_sweep"], budget="10%", t=t, **tags)
            scale = ext.one(payload["scale_control"], budget="10%", design=design, **tags)
            red = ext.one(payload["redundancy_calibration"], budget="10%", design=design, **tags)
            for endpoint in ext.ENDPOINTS:
                tests = matched["points"]["10%"][endpoint]["contrasts"]
                for key in ext.DEP_PAIRS:
                    self.assertEqual(sweep[endpoint][key], tests[key])
                self.assertEqual(scale[endpoint]["each_own"], tests["dep_under_exp"])
                self.assertEqual(red[endpoint]["dep_g100"]["delta"], tests["dep_under_exp"]["delta"])


class ScalingTests(unittest.TestCase):
    def test_repeat_summary(self):
        import json
        import tempfile
        from pathlib import Path
        from experiments import v5_scaling as scale
        from experiments.v5_suite import write_payload
        jobs = list(scale.jobs())
        self.assertEqual(len(set(jobs)), 150)
        self.assertEqual(len({j[:3] for j in jobs}), 30)
        self.assertTrue(all(j[-1] in range(5) for j in jobs))
        sample = scale.measure(10, "segmented_pods", scale.FAST)
        self.assertEqual(len(sample["scores"]), sample["actions"])
        with tempfile.TemporaryDirectory() as temp, patch.object(scale, "CACHE", Path(temp)), \
                patch.object(scale, "jobs", return_value=jobs[:5]):
            path = scale.sample_path(jobs[0])
            self.assertTrue(path.parent.name.endswith("_r5"))
            path.parent.mkdir()
            for i, job in enumerate(jobs[:5]):
                row = dict(sample, build_s=i+1, ranking_s=5-i, loadavg_1m=i)
                scale.sample_path(job).write_text(json.dumps(row))
            with patch.dict(scale.os.environ, {"OMP_NUM_THREADS": "3"}):
                summary = scale.summary()
            self.assertEqual(summary["median_loadavg_1m"], 2)
            self.assertEqual(summary["max_loadavg_1m"], 4)
            self.assertEqual(summary["blas_threads"], 3)
            row, = summary["measurements"]
            self.assertEqual(row["repeats"], 5)
            self.assertEqual(row["max_error"], 0.)
            self.assertEqual(row["ranking_s_samples"], [5, 4, 3, 2, 1])
            for key in ("build_s", "ranking_s"):
                self.assertEqual([row[key+s] for s in ("", "_q25", "_q75", "_iqr")], [3, 2, 4, 2])
            output = Path(temp) / "custom.json"
            write_payload("r6_scaling", summary, output=output)
            payload = json.loads(output.read_text())
            self.assertEqual(payload["grid"], GRID)
            self.assertEqual(payload["seeds"], [5419])
            self.assertEqual(payload["measurements"], [row])


class ReviewControlsTests(unittest.TestCase):
    def test_consistent_cvss_and_alt_layout_invariants(self):
        from experiments import v5_c1_c3 as c13, v5_review_controls as rc
        raw = generate(120, 13100)
        base = scenario_from_dict(raw)
        self.assertEqual(rc.count_vector_mismatches(base), 0)
        raw_leg = generate(120, 13100, legacy_cvss=True)
        leg = scenario_from_dict(raw_leg)
        self.assertGreater(rc.count_vector_mismatches(leg), 0)
        consistent = rc.apply_consistent_cvss(leg, 13100)
        self.assertEqual(rc.count_vector_mismatches(consistent), 0)
        self.assertEqual(len(consistent.vulnerabilities), len(base.vulnerabilities))
        alt_iso = rc.build_alt_layout(base, 13100, "alt_isolated")
        for arch in rc.ALT_DESIGNS:
            if arch.endswith("_faults"):
                continue
            sc = rc.build_alt_layout(base, 13100, arch)
            self.assertEqual(replace(sc, dependencies=alt_iso.dependencies), alt_iso)
        boutique = rc.evaluate_boutique()
        self.assertEqual(len(boutique), 12)
        self.assertIn(c13.NO_EXP, boutique[0]["points"]["10%"]["business_loss"]["policies"])
        self.assertIn(c13.MAIN, boutique[0]["points"]["10%"]["business_loss"]["policies"])

    def test_factorial_holm_includes_exp_nodep(self):
        from experiments import v5_c1_c3 as c13
        rows = []
        for seed, diff in ((1, 2.), (2, 3.)):
            curves = {p: [[10., 10.]] + [[4., 4.] if p != c13.EXP_NO_DEP else [4. + diff, 4. + diff]] * 20
                      for p in c13.FACTORIAL}
            rows.append(dict(seed=seed, minimum=1, budgets=list(range(21)), curves={"M3": curves}))
        out = c13.comparison(rows, "M3", c13.FACTORIAL, factorial=True)
        st = out["points"]["10%"]["business_loss"]["policies"][c13.EXP_NO_DEP]
        self.assertIsNotNone(st["p_holm"])
        self.assertGreaterEqual(st["p_holm"], st["p_raw"])

    def test_r14_reserved_schedule_and_checkpoint_summary(self):
        from experiments import v5_r14_controls as r14c
        from experiments.v5_config import EXP_NO_DEP, MAIN
        from experiments.v5_dep_failover import planning_model
        from experiments.v5_planner import Planner
        raw = generate(120, 13100)
        base = scenario_from_dict(raw)
        for design, supplier_cid in r14c.SUPPLIER_COMPONENTS.items():
            sc = r14c._scenario_for(base, 13100, design)
            acts = actions_for(sc, "instance")
            budgets = budgets_for(acts, r14c.TIGHT_GRID)
            nodep = Planner(planning_model(sc, "Pure-EPSS", EXP_NO_DEP), acts).run(budgets)
            res_plan, reserved = r14c._reserved_schedule(sc, base, acts, budgets, nodep, supplier_cid)
            self.assertEqual(len(reserved), 3)
            self.assertEqual(_cost(res_plan[2]), budgets[2])
            self.assertTrue(set(reserved).issubset(res_plan[2]))
        # Smoke test _checkpoint_summary schema on two synthetic rows
        sample_rows = []
        for s in (13100, 13101):
            sample_rows.append(dict(
                seed=s, minimum=1, budgets=[0, 17, 35, 52, 70],
                curves={"M3": {
                    MAIN: [[10.0, 10.0], [7.0, 6.0], [5.0, 4.0], [3.5, 3.0], [2.0, 2.0]],
                    EXP_NO_DEP: [[10.0, 10.0], [8.0, 7.0], [6.0, 6.5], [4.5, 4.5], [3.0, 2.5]],
                    r14c.RESERVED_POLICY: [[10.0, 10.0], [7.5, 6.5], [5.5, 5.0], [4.0, 3.5], [2.5, 2.2]],
                }},
            ))
        summary = r14c._checkpoint_summary(
            sample_rows, "M3", (MAIN, EXP_NO_DEP, r14c.RESERVED_POLICY),
            r14c.TIGHT_LABELS, r14c.RESERVED_PAIRS, apply_holm=True,
        )
        self.assertEqual(set(summary["points"]), set(r14c.TIGHT_LABELS))
        con = summary["points"]["10%"]["business_loss"]["contrasts"]
        self.assertLess(con["vulrg_vs_reserved"]["delta"], 0.0)
        self.assertIsNotNone(con["vulrg_vs_reserved"]["p_holm"])

    def test_r15_unit_cost_scaling_invariance_with_scaled_window(self):
        from experiments import v5_r15_controls as r15c
        from experiments.v5_dep_failover import HA, planning_model
        from experiments.v5_planner import Planner
        from vulrg import RiskModel, load_named_scenario
        from vulrg.optimizer import IncrementalEvaluator, exact_oracle_portfolios, sequential_extend
        raw = generate(120, 13100)
        sc = r15c._scenario_for(scenario_from_dict(raw), 13100, HA)
        model = planning_model(sc, "Pure-EPSS", "VulRG", redundancy_factor=1.0)
        acts_b = actions_for(sc, "bundle")
        acts_q = [replace(a, cost=len(a.instances)) for a in acts_b]
        acts_x = [replace(a, cost=3 * a.cost) for a in acts_q]
        b_q = budgets_for(acts_q, (0.0, 0.05, 0.10, 0.15, 0.20))
        b_x = [3 * b for b in b_q]

        p_q = Planner(model, acts_q).run(b_q)
        p_x_sync = Planner(model, acts_x).run(b_x, tail_budget=36, room_threshold=90)
        for q_sel, x_sel in zip(p_q, p_x_sync, strict=True):
            self.assertEqual([a.id for a in q_sel], [a.id for a in x_sel])

        # Exact evaluator and library sequential_extend match under 3x cost scaling with scaled tail_budget
        ev_q = IncrementalEvaluator(model)
        ev_x = IncrementalEvaluator(model)
        lib_q = sequential_extend(ev_q, acts_q, b_q[2])
        lib_x = sequential_extend(ev_x, acts_x, b_x[2], tail_budget=36, room_threshold=90)
        self.assertEqual([a.id for a in lib_q], [a.id for a in lib_x])
        self.assertAlmostEqual(ev_q.marginal(frozenset()).total, ev_x.marginal(frozenset()).total, places=12)

        # Threshold-knapsack exact optimum is invariant to arbitrary positive integer cost scaling on a small scenario
        small = load_named_scenario("Boutique")
        m_small = RiskModel(small, replace(CONFIG, prior="Pure-EPSS"))
        s_acts = actions_for(small, "bundle")
        s_scaled = [replace(a, cost=3 * a.cost) for a in s_acts]
        opt_1 = exact_oracle_portfolios(m_small, s_acts, [12])[12]
        opt_3 = exact_oracle_portfolios(m_small, s_scaled, [36])[36]
        self.assertEqual(sorted(a.id for a in opt_1), sorted(a.id for a in opt_3))

    def test_r16_fixed_consumer_layout_construction_and_overlap(self):
        from experiments import v5_r16_controls as r16c
        base = scenario_from_dict(generate(120, 13100))
        c1 = r16c._consumer_set_1(13100)
        c2 = r16c._consumer_set_2(13100)
        self.assertEqual(len(c1), 24)
        self.assertEqual(len(c2), 24)
        self.assertEqual(len(set(c1)), 24)
        self.assertEqual(len(set(c2)), 24)
        self.assertNotIn("a0084.service", c1)
        self.assertNotIn("a0007.service", c2)
        self.assertEqual(len(set(c1) & set(c2)), 10)
        for consumers in (c1, c2):
            for provider in ("a0006.service", "a0084.service"):
                sc = r16c._scenario_for_consumers_and_provider(base, consumers, provider)
                r16c._validate_matched_graph(sc, consumers, provider)
                self.assertFalse(
                    any(d.dependent == "a0007.service" and d.prerequisite == "a0006.service" for d in sc.dependencies)
                )
        # Only the relocated provider's own finding inventory moves between placements
        sc_orig = r16c._scenario_for_consumers_and_provider(base, c1, "a0006.service")
        sc_alt = r16c._scenario_for_consumers_and_provider(base, c1, "a0084.service")
        changed_cids = {
            v.component for k, v in sc_orig.vulnerabilities.items()
            if k not in sc_alt.vulnerabilities or sc_alt.vulnerabilities[k] != v
        }
        self.assertEqual(changed_cids, {"a0006.service", "a0084.service"})

    def test_r20_controls_schemas_and_rates(self):
        from experiments import v5_r20_controls as r20c
        self.assertEqual(r20c.DECAYS, (0.86, 0.90, 0.95, 1.00))
        self.assertAlmostEqual(r20c.FAILOVER_REGIMES[-1][-1], 1.0)
        bout = r20c._boutique_measured_eval()
        self.assertEqual(len(bout["rows"]), 8)
        self.assertAlmostEqual(bout["measured_rates"]["B_pc_outage"], 0.766, places=4)
        base = scenario_from_dict(generate(120, 13100))
        sc_alt = r20c._scenario_for(base, 13100, "alt_spof")
        hs = r20c._hub_unpatched_stats(sc_alt, r20c.SUPPLIER_COMPONENTS["alt_spof"], 13100)
        self.assertTrue(0.0 < hs["enet"] < 0.2 and 0.0 < hs["m3_off"] < 1.0)

