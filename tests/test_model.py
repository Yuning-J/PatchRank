from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from itertools import combinations, islice, pairwise
import math
from pathlib import Path
import random
from time import perf_counter
import unittest
from unittest.mock import patch

from cvss import CVSS3
import networkx as nx

from data.scenarios.synthetic_generator import generate
from experiments.simulation import Simulator
from vulrg import Config, RiskModel, exact_oracle_portfolios, load_named_scenario, load_scenario
from vulrg.model import EPSILON, horizon_decomposition, availability_impact, bounded_hop_paths, minmax
from vulrg.optimizer import (Action, IncrementalEvaluator, _naive_ratio_extend, _ratio_extend,
                             actions_for, independent_portfolios,
                             largest_edge_synergy, nested_oracle_portfolios, oracle_portfolios,
                             sequential_extend, static_order)
from vulrg.paths import noisy_or, yen
from vulrg.priors import likelihood
from vulrg.scenario import can_gain_foothold, can_remotely_disrupt, is_pure_dos_vector, scenario_from_dict

DATA = Path(__file__).resolve().parents[1] / "data/scenarios"
V2_CONFIG = Config(component_floor=.15, criticality_threshold=.55, foothold_mode="legacy_av")
V1_CONFIG = replace(V2_CONFIG, cascade_mode="legacy_pl", respect_forwarding=False)


def legacy_inventory(scenario):
    return replace(scenario, links=tuple(replace(e, exposed_components=()) for e in scenario.links))


BUDGET_FRACTIONS = (0., .1, .2, .4, .6, .8, 1.)


def fixture(assets=("a",), components=None):
    if components is None:
        components = {a: (a + ".os",) for a in assets}
    return dict(id="test", snapshot_date="2024-08-08", provenance="unit fixture",
                hosts=["h" + a for a in assets], external_entries=[], dependencies=[],
                network=[], vulnerabilities=[],
                assets=[dict(id=a, name=a, host="h" + a, biz_level=6, zone="test") for a in assets],
                components=[dict(id=c, asset=a, product=c, version="1", cost=3, downtime_hours=2)
                            for a, cs in components.items() for c in cs])


def vulnerability(raw, asset, component, name, **fields):
    row = dict(id=name, cve="SYN-" + name, asset=asset, component=component, av="N", cvss=10.,
               exploitability=3.9, impact=6., epss=1., exploit_exists=True, active_exploitation=True,
               kev=True, scope_changed=True, propagating_malware=False, signal_date="2024-08-08",
               provenance="unit fixture")
    raw["vulnerabilities"].append(row | fields)


def network(raw, start, end, **fields):
    if start == "EXT":
        raw["external_entries"].append(end)
    raw["network"].append(dict(source=start, target=end, access=1., mitigation=1., baseline=.1) | fields)


def dependency(raw, dependent, prerequisite, rule="ER", mitigation=1.):
    raw["dependencies"].append(dict(dependent=dependent, prerequisite=prerequisite,
                                    rules=[rule], mitigation=mitigation))


def diamond():
    """s feeds x and y, both feed t on a second asset of the same host; away sits on another host."""
    raw = fixture(("a", "b", "c"), {"a": ("s", "x", "y"), "b": ("t",), "c": ("away",)})
    raw["assets"][1]["host"] = "ha"
    raw["hosts"].remove("hb")
    dependency(raw, "x", "s", "ER", .8)
    dependency(raw, "y", "s", "IR", .8)
    dependency(raw, "t", "x", "ER", .8)
    dependency(raw, "t", "y", "DR", .8)
    dependency(raw, "away", "t")
    vulnerability(raw, "a", "s", "source", epss=.2)
    vulnerability(raw, "b", "t", "sink")
    return raw


def patches_of(actions):
    return frozenset().union(*(action.instances for action in actions))


def budget_ladder(actions):
    total = sum(action.cost for action in actions)
    return tuple(math.floor(total * fraction + 1e-9) for fraction in BUDGET_FRACTIONS)


def nested_portfolios(model, actions, budgets, guard):
    evaluator = IncrementalEvaluator(model)
    selected = ()
    portfolios = []
    for budget in budgets:
        selected = sequential_extend(evaluator, actions, budget, selected, guard=guard)
        portfolios.append(selected)
    return portfolios


def cumulative_reduction(model, portfolios):
    evaluator = IncrementalEvaluator(model)
    return math.fsum(evaluator.marginal(patches_of(portfolio)).total for portfolio in portfolios)


class PriorTests(unittest.TestCase):
    def setUp(self):
        raw = fixture()
        vulnerability(raw, "a", "a.os", "p", exploitability=1.95, epss=.25,
                      exploit_exists=True, active_exploitation=False, kev=False, cvss=8.)
        self.vuln = scenario_from_dict(raw).vulnerabilities["p"]

    def test_subscore_divisor_and_present_false_indicator(self):
        self.assertAlmostEqual(likelihood(self.vuln), .55)
        changed = replace(self.vuln, exploit_exists=False, epss=None)
        self.assertAlmostEqual(likelihood(changed), .25)

    def test_only_one_input_and_fully_missing(self):
        partial = replace(self.vuln, exploitability=None, exploit_exists=None)
        self.assertAlmostEqual(likelihood(partial), .25)
        self.assertEqual(likelihood(replace(partial, epss=None)), 0)
        self.assertEqual(likelihood(partial, weights=(1., 0., 0.)), 0)

    def test_prior_switch_and_active_tier(self):
        self.assertEqual(likelihood(self.vuln, "Pure-EPSS"), .25)
        self.assertEqual(likelihood(self.vuln, "Pure-CVSS"), .8)
        self.assertEqual(likelihood(replace(self.vuln, kev=True), "Two-tier"), 1.)
        self.assertEqual(likelihood(replace(self.vuln, active_exploitation=True), "Two-tier"), 1.)
        self.assertLess(likelihood(replace(self.vuln, cvss=6.9, epss=1), "Two-tier"),
                        likelihood(replace(self.vuln, cvss=7., epss=0), "Two-tier"))
        with self.assertRaises(ValueError):
            likelihood(self.vuln, "invalid")

    def test_planner_floor_consistency(self):
        from experiments.v5_planner import Planner, reachability_schedule
        for option in (dict(planner_edge_floor=-.1), dict(planner_edge_floor=.151),
                       dict(edge_bundle_cap=1), dict(edge_bundle_cap=2.5)):
            with self.assertRaises(ValueError):
                Config(**option)
        s = load_named_scenario("NP-1")
        physical = tuple(e.baseline for e in s.links)
        actions = actions_for(s)
        for floor in (None, .01, .001, 0.):
            model = RiskModel(s, Config(prior="Pure-EPSS", planner_edge_floor=floor))
            planner = Planner(model, actions)
            for e, link in model.links.items():
                self.assertEqual(model.edge_floor(e), model.edge_floor(link))
                self.assertEqual(model.edge_floor(e), link.baseline if floor is None else floor)
                self.assertGreaterEqual(model.edge_probability(link, 0.), 1e-6)
            ev, state = IncrementalEvaluator(model), 0
            for a in actions:
                b = planner.bits[a]
                self.assertAlmostEqual(planner.gain(state, b, .5), ev.marginal(a.instances).total, places=12)
                self.assertEqual(ev.apply(a.instances), model.full(ev.state.patched))
                state |= b
            self.assertEqual(exact_oracle_portfolios(model, actions, [1, 3]),
                             oracle_portfolios(model, actions, [1, 3]))
            self.assertEqual(len(reachability_schedule(model, actions, [3])[0]), 3)
        self.assertEqual(tuple(e.baseline for e in s.links), physical)

    def test_config_rejects_invalid_weights_and_paths(self):
        for parameters in ({"el_weights": (.1, .1, .1)}, {"k": 0}, {"scope_bonus": -1},
                           {"propagation_weights": (.5, float("nan"))},
                           {"cascade_mode": "global"}, {"max_cascade_hops": 0},
                           {"max_cascade_hops": 2.}, {"availability_weight": 1.5},
                           {"intra_asset_cascade_weight": -.1}, {"respect_forwarding": 1}):
            with self.subTest(parameters=parameters), self.assertRaises(ValueError):
                Config(**parameters)


class PropagationTests(unittest.TestCase):
    def test_degenerate_centrality_phi_and_all_zero_risk(self):
        self.assertEqual(minmax({"a": 0, "b": 0}), {"a": .5, "b": .5})
        model = RiskModel(scenario_from_dict(fixture()))
        self.assertEqual(model.config.component_floor, .5)
        self.assertAlmostEqual(model.centrality["a.os"], .75)
        self.assertEqual(model.phi, 1)
        self.assertEqual(model.initial.system, 0)
        self.assertEqual(model.initial.exposure, {"a": 0})
        self.assertEqual(model.initial.paths["a"], ())

    def test_legacy_direction_diamond_host_scope_and_el_multiplier(self):
        model = RiskModel(scenario_from_dict(diamond()), Config(cascade_mode="legacy_pl"))
        self.assertIn(("x", "s"), model.fd.edges)
        self.assertIn(("s", "x"), model.propagation.edges)
        source = model.risks["source"]
        witness = {p[-1]: (p, attenuation) for p, attenuation, _ in source.downstream}
        self.assertEqual(set(witness), {"x", "y", "t"})
        self.assertEqual(witness["t"][0], ("s", "x", "t"))
        self.assertAlmostEqual(witness["t"][1], .36)
        expected = .5 * source.el * (.6 * model.centrality["x"] + .4 * model.centrality["y"]
                                      + .36 * model.centrality["t"])
        self.assertAlmostEqual(source.indirect, expected)
        self.assertEqual(model.risks["sink"].indirect, 0)
        self.assertTrue(all(model.config.component_floor <= score <= 1. for score in model.centrality.values()))

    def test_legacy_gate_and_no_dependency_ablation(self):
        raw = fixture(components={"a": ("base", "service")})
        dependency(raw, "service", "base")
        vulnerability(raw, "a", "base", "p", scope_changed=False, propagating_malware=True)
        scenario = scenario_from_dict(raw)
        legacy = Config(cascade_mode="legacy_pl")
        self.assertGreater(RiskModel(scenario, legacy).risks["p"].indirect, 0)
        self.assertEqual(RiskModel(scenario, replace(legacy, propagation_threshold=.6)).risks["p"].indirect, 0)
        self.assertGreater(RiskModel(scenario, Config(propagation_threshold=.6)).risks["p"].indirect, 0)
        for ablation in (Config(no_dependency=True), replace(legacy, no_dependency=True),
                         Config(cascade_mode="none")):
            with self.subTest(ablation=ablation):
                self.assertEqual(RiskModel(scenario, ablation).risks["p"].indirect, 0)

    def test_global_layers_weight_an_instance_once(self):
        raw = fixture(components={"a": ("base", "service")})
        dependency(raw, "service", "base")
        vulnerability(raw, "a", "base", "p")
        vulnerability(raw, "a", "service", "q", scope_changed=False)
        model = RiskModel(scenario_from_dict(raw))
        state = model.initial
        levels = model.levels(state)
        self.assertAlmostEqual(levels["asset"]["a"], sum(levels["component"].values()))
        self.assertAlmostEqual(levels["host"]["ha"], levels["asset"]["a"] * model.criticality["a"])
        self.assertAlmostEqual(state.host_total, levels["host"]["ha"])
        self.assertAlmostEqual(state.system, .5 * state.host_total)


class NetworkTests(unittest.TestCase):
    def test_target_attribution_scope_clamp_and_zero_access(self):
        raw = fixture(("a", "b"))
        network(raw, "EXT", "a")
        network(raw, "a", "b", access=.8, mitigation=.5)
        network(raw, "EXT", "b", access=0.)
        vulnerability(raw, "a", "a.os", "a-remote")
        vulnerability(raw, "b", "b.os", "b-local", av="L")
        model = RiskModel(scenario_from_dict(raw))
        initial = model.initial
        self.assertEqual(initial.weights["EXT", "a"], 0.0)
        self.assertAlmostEqual(math.exp(-initial.weights["a", "b"]), .04)
        self.assertAlmostEqual(math.exp(-initial.weights["EXT", "b"]), EPSILON)
        self.assertTrue(all(value >= 0 for value in initial.weights.values()))
        self.assertAlmostEqual(initial.exposure["b"], 1 - (1 - .04) * (1 - EPSILON))
        self.assertAlmostEqual(model.phi, initial.host_total / initial.network)
        self.assertAlmostEqual(model.full(("a-remote",)).exploits["a", "b"], .1)

    def test_adjacent_vectors_and_scope_multiplier(self):
        raw = fixture()
        network(raw, "EXT", "a", access=.5, mitigation=.8)
        vulnerability(raw, "a", "a.os", "p", av="A", cvss=4.)
        model = RiskModel(scenario_from_dict(raw), Config(prior="Pure-CVSS"))
        self.assertAlmostEqual(model.initial.exploits["EXT", "a"], .5)
        self.assertAlmostEqual(math.exp(-model.initial.weights["EXT", "a"]), .2)

    def test_yen_zero_cost_tie_order_and_cycles(self):
        adjacency = {"EXT": ("b", "a"), "a": ("b", "t"), "b": ("a", "t")}
        weight = {(u, v): 0. for u, neighbors in adjacency.items() for v in neighbors}
        ranked = yen(adjacency, weight, "EXT", "t", 10)
        self.assertEqual([path for path, _ in ranked],
                         [("EXT", "a", "b", "t"), ("EXT", "a", "t"),
                          ("EXT", "b", "a", "t"), ("EXT", "b", "t")])
        self.assertEqual(noisy_or(ranked), 1)
        self.assertEqual(noisy_or(()), 0)
        self.assertAlmostEqual(noisy_or(((("a", "b"), 1e-15),)), 1e-15, places=24)

    def test_yen_matches_brute_force_on_seeded_graphs(self):
        rng = random.Random(8672)
        for iteration in range(30):
            graph = nx.DiGraph()
            graph.add_nodes_from("abcdefg")
            for source in graph:
                for target in graph:
                    if source != target and rng.random() < .43:
                        graph.add_edge(source, target, cost=rng.choice((0., .5, 1., 2.)))
            adjacency = {node: tuple(graph[node]) for node in graph}
            weights = {edge: graph.edges[edge]["cost"] for edge in graph.edges}
            brute = sorted((sum(weights[edge] for edge in pairwise(path)), tuple(path))
                           for path in nx.all_simple_paths(graph, "a", "g"))[:10]
            with self.subTest(iteration=iteration):
                self.assertEqual(yen(adjacency, weights, "a", "g", 10),
                                 tuple((path, math.exp(-cost)) for cost, path in brute))


class IncrementalAndOptimizerTests(unittest.TestCase):
    def setUp(self):
        raw = fixture(("a", "b", "c"), {"a": ("a.os", "a.service"), "b": ("b.os",), "c": ("c.os",)})
        dependency(raw, "a.service", "a.os")
        network(raw, "EXT", "a")
        network(raw, "a", "b", mitigation=.8)
        network(raw, "EXT", "b", access=.5)
        network(raw, "b", "c", mitigation=.5)
        for name in ("p1", "p2"):
            vulnerability(raw, "a", "a.os", name)
        vulnerability(raw, "b", "b.os", "p3", cvss=8., epss=.3)
        vulnerability(raw, "c", "c.os", "p4", cvss=6., av="L")
        self.model = RiskModel(scenario_from_dict(raw))
        self.evaluator = IncrementalEvaluator(self.model)

    def test_incremental_only_touched_hosts_and_path_certificate(self):
        model = self.model
        with patch.object(model, "host_risk", wraps=model.host_risk) as host, patch.object(
                model, "path_scores", wraps=model.path_scores) as path:
            self.evaluator.apply(("p1",))
            self.assertEqual([item.args[0] for item in host.call_args_list], ["ha"])
            path.assert_not_called()
            self.evaluator.apply(("p2",))
            self.assertGreater(path.call_count, 0)
            self.assertEqual([item.args[0] for item in host.call_args_list], ["ha", "ha"])
        self.assertEqual(self.evaluator.state, model.full(("p1", "p2")))

    def test_all_patch_subsets_monotone_decompose_and_match(self):
        model = self.model
        ids = tuple(model.scenario.vulnerabilities)
        for size in range(len(ids) + 1):
            for keys in combinations(ids, size):
                state = model.full(keys)
                preview = IncrementalEvaluator(model).preview(keys)
                self.assertEqual(state, preview)
                evaluator = IncrementalEvaluator(model, state)
                for key in set(ids) - set(keys):
                    expected = model.full((*keys, key))
                    actual = evaluator.preview((key,))
                    self.assertEqual(expected, actual)
                    delta = evaluator.marginal((key,))
                    self.assertGreaterEqual(delta.total, -1e-12)
                    self.assertLess(abs((state.system - actual.system) - delta.total), 1e-12)
                    card = model.explain(state, actual)
                    self.assertLess(abs(card["total"] - delta.total), 1e-12)
                    self.assertTrue(all(w["changed_edges"] for w in card["cut_witnesses"]))
                    for term, witnesses in (("network", "path_witnesses"),
                                             ("indirect", "dependency_witnesses"),
                                             ("network", "asset_effects")):
                        self.assertLess(abs(sum(r["contribution"] for r in card[witnesses]) -
                                            card[term]), 1e-12)

    def test_patch_idempotence_and_unknown_key(self):
        first = self.evaluator.apply(("p1",))
        self.assertEqual(first, self.evaluator.apply(("p1", "p1")))
        self.assertEqual(self.evaluator.marginal(("p1",)).total, 0)
        with self.assertRaises(ValueError):
            self.evaluator.apply(("unknown",))
        self.assertEqual(first, self.evaluator.state)

    def test_bundles_synergy_budgets_and_oracle(self):
        model = self.model
        bundles = actions_for(model.scenario, "bundle")
        package = next(a for a in bundles if a.id == "a.os")
        self.assertEqual(package.instances, {"p1", "p2"})
        self.assertEqual((package.cost, package.downtime_hours), (3, 2))
        self.assertEqual(sequential_extend(self.evaluator, bundles, 2), ())
        actions = actions_for(model.scenario)
        synergy = largest_edge_synergy(model, actions)
        self.assertGreater(synergy["excess"], 0)
        self.assertEqual(set(synergy["actions"]), {"p1", "p2"})
        order = static_order(model, actions)
        self.assertEqual(set(order), set(actions))
        oracle = oracle_portfolios(model, actions, (0, 1, 2, 4))
        self.assertEqual(oracle[0], ())
        self.assertEqual(set(a.id for a in oracle[2]), {"p1", "p2"})
        chosen = sequential_extend(self.evaluator, actions, 2)
        self.assertEqual(set(a.id for a in chosen), {"p1", "p2"})

    def test_nested_oracle_matches_brute_force_chain_enumeration(self):
        model = self.model
        actions = actions_for(model.scenario)
        budgets = (1, 2, 3)
        subsets = [subset for size in range(len(actions) + 1) for subset in combinations(actions, size)]
        gains = {subset: self.evaluator.marginal(patches_of(subset)).total for subset in subsets}
        best_chain_total = 0.
        for first in subsets:
            for second in subsets:
                for third in subsets:
                    chain = (first, second, third)
                    nested = set(first) <= set(second) <= set(third)
                    affordable = all(len(subset) <= budget for subset, budget in zip(chain, budgets))
                    if nested and affordable:
                        best_chain_total = max(best_chain_total, sum(gains[subset] for subset in chain))

        chain = nested_oracle_portfolios(model, actions, budgets)

        self.assertLess(abs(sum(gains[subset] for subset in chain) - best_chain_total), 1e-12)
        self.assertTrue(set(chain[0]) <= set(chain[1]) <= set(chain[2]))
        self.assertTrue(all(len(subset) <= budget for subset, budget in zip(chain, budgets)))
        for invalid_budgets, limit in (((2, 1), 16), ((-1, 1), 16), ((1, 2), 3)):
            with self.subTest(budgets=invalid_budgets, limit=limit), self.assertRaises(ValueError):
                nested_oracle_portfolios(model, actions, invalid_budgets, limit=limit)

    def test_real_and_seeded_sequential_equality(self):
        for scenario in (load_scenario(DATA / "es_enterprise.json"),
                         scenario_from_dict(generate(20, 551, "ics"))):
            model = RiskModel(scenario)
            evaluator = IncrementalEvaluator(model)
            rng = random.Random(104)
            actions = list(actions_for(scenario, "bundle"))
            rng.shuffle(actions)
            for action in actions[:12]:
                state = evaluator.apply(action.instances)
                self.assertEqual(state, model.full(state.patched))


class ForwardingTests(unittest.TestCase):
    def relay(self):
        """EXT reaches t only through fw, whose inbound rule forwards transit traffic."""
        raw = fixture(("fw", "t"))
        network(raw, "EXT", "fw", forwarding=True)
        network(raw, "fw", "t", access=.8)
        vulnerability(raw, "fw", "fw.os", "fw-remote")
        vulnerability(raw, "t", "t.os", "t-remote")
        return scenario_from_dict(raw)

    def test_patching_a_forwarding_relay_lowers_its_own_exposure_but_keeps_transit_routes(self):
        model = RiskModel(self.relay())
        initial = model.initial

        after = model.full(("fw-remote",))

        self.assertAlmostEqual(initial.exposure["fw"], 1.)
        self.assertAlmostEqual(after.exposure["fw"], .1)
        self.assertAlmostEqual(initial.exposure["t"], .8)
        self.assertEqual(after.exposure["t"], initial.exposure["t"])
        self.assertGreater(after.weights["EXT", "fw"], initial.weights["EXT", "fw"])
        self.assertEqual(after.transit_weights["EXT", "fw"], initial.transit_weights["EXT", "fw"])

    def test_ignoring_forwarding_makes_the_relay_patch_cut_transit_routes(self):
        model = RiskModel(self.relay(), Config(respect_forwarding=False))

        after = model.full(("fw-remote",))

        self.assertAlmostEqual(after.exposure["t"], .08)
        self.assertEqual(after.transit_weights, after.weights)

    def test_explanation_names_only_edges_whose_weight_changed_on_that_target_route(self):
        cut_assets = {}
        for respect_forwarding in (True, False):
            model = RiskModel(self.relay(), Config(respect_forwarding=respect_forwarding))
            card = model.explain(model.initial, model.full(("fw-remote",)))
            cut_assets[respect_forwarding] = {witness["asset"] for witness in card["cut_witnesses"]}
            for witnesses in ("path_witnesses", "asset_effects"):
                with self.subTest(respect_forwarding=respect_forwarding, witnesses=witnesses):
                    self.assertLess(abs(sum(row["contribution"] for row in card[witnesses])
                                        - card["network"]), 1e-12)

        self.assertEqual(cut_assets, {True: {"fw"}, False: {"fw", "t"}})

    def test_firewall_cves_do_not_sever_transit_routes_on_es_and_np1(self):
        for name, file, variant in (("ES", "es_enterprise.json", None),
                                    ("NP-1", "s2_network_np.json", "NP-1")):
            scenario = load_scenario(DATA / file, variant)
            firewall_keys = [key for key, vuln in scenario.vulnerabilities.items()
                             if vuln.asset.startswith("fw")]
            model = RiskModel(scenario)
            ignoring = RiskModel(scenario, Config(respect_forwarding=False))
            forwarding = [pair for pair, link in model.links.items() if link.forwarding]

            after = model.full(firewall_keys)

            with self.subTest(scenario=name):
                self.assertTrue(forwarding)
                for pair in forwarding:
                    self.assertEqual(after.transit_weights[pair], model.initial.transit_weights[pair])
                if name == "ES":
                    self.assertEqual(model.initial.weights, after.weights)
                    self.assertEqual(model.initial.exposure, after.exposure)
                    continue
                self.assertTrue(any(after.weights[pair] > model.initial.weights[pair]
                                    for pair in forwarding))
                respected = model.reduction(model.initial, after).network
                ignored = ignoring.reduction(ignoring.initial, ignoring.full(firewall_keys)).network
                self.assertGreater(respected, 0)
                self.assertLess(respected, ignored)
                for target in model.targets:
                    # NP also contains non-forwarding return links into its firewalls.
                    if all(edge[1] != target and edge in model.forwarding_weights
                           for edge in after.weights if after.weights[edge] != model.initial.weights[edge]
                           and edge in model.target_edges[target]):
                        self.assertEqual(model.initial.exposure[target], after.exposure[target])
        legacy = RiskModel(legacy_inventory(load_named_scenario("ES")), V2_CONFIG)
        patches = [key for key, v in legacy.scenario.vulnerabilities.items() if v.asset.startswith("fw")]
        self.assertEqual(legacy.reduction(legacy.initial, legacy.full(patches)).network, 0)

    def test_incremental_matches_full_on_random_subsets_under_every_switch(self):
        for name, file, variant in (("ES", "es_enterprise.json", None),
                                    ("NP-1", "s2_network_np.json", "NP-1")):
            scenario = load_scenario(DATA / file, variant)
            model = RiskModel(scenario)
            keys = sorted(scenario.vulnerabilities)
            rng = random.Random(4127)
            subsets = [rng.sample(keys, rng.randint(1, len(keys))) for _ in range(60)]
            for use_certificate in (True, False):
                for use_memo in (True, False):
                    with self.subTest(scenario=name, certificate=use_certificate, memo=use_memo):
                        for first, second in pairwise(subsets):
                            evaluator = IncrementalEvaluator(model, use_certificate=use_certificate,
                                                             use_memo=use_memo)
                            expected = model.full(first)
                            delta = evaluator.marginal(first)
                            self.assertEqual(evaluator.apply(first), expected)
                            self.assertLess(abs((model.initial.system - expected.system) - delta.total),
                                            1e-13)
                            self.assertEqual(evaluator.preview(second), model.full((*first, *second)))


class CascadeTests(unittest.TestCase):
    def assert_levels_close(self, model, state):
        levels = model.levels(state)
        for asset, components in model.components_by_asset.items():
            component_sum = math.fsum(levels["component"][c.id] for c in components)
            self.assertLess(abs(levels["asset"][asset] - component_sum), 1e-12)
        for host, assets in model.assets_by_host.items():
            weighted = math.fsum(model.criticality[a.id] * levels["asset"][a.id] for a in assets)
            self.assertLess(abs(levels["host"][host] - weighted), 1e-12)
        system = levels["system"]
        mix = model.config.network_mix
        self.assertLess(abs(system["host"] - math.fsum(levels["host"].values())), 1e-12)
        self.assertLess(abs(system["system"] - ((1 - mix) * system["host"]
                                                + mix * system["phi"] * system["network"])), 1e-12)

    def assert_card_closes(self, card, before, after):
        self.assertLess(abs(card["total"] - (before.system - after.system)), 1e-12)
        for term, witnesses in (("network", "path_witnesses"), ("network", "asset_effects"),
                                ("indirect", "dependency_witnesses")):
            self.assertLess(abs(sum(row["contribution"] for row in card[witnesses]) - card[term]), 1e-12)

    def test_availability_impact_reads_the_vector_and_falls_back_to_the_impact_subscore(self):
        raw = fixture()
        vulnerability(raw, "a", "a.os", "p", impact=3.)
        vuln = scenario_from_dict(raw).vulnerabilities["p"]
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:"
        for label, candidate, expected in (
                ("high", replace(vuln, cvss_vector=vector + "H"), 1.),
                ("low", replace(vuln, cvss_vector=vector + "L"), .5),
                ("none", replace(vuln, cvss_vector=vector + "N"), 0.),
                ("modified metric ignored", replace(vuln, cvss_vector=vector + "N/MA:H"), 0.),
                ("no vector", vuln, .5),
                ("no vector, capped", replace(vuln, impact=6.1), 1.)):
            with self.subTest(case=label):
                self.assertEqual(availability_impact(candidate), expected)
        with self.assertRaises(ValueError):
            availability_impact(replace(vuln, cvss_vector="AV:N/AC:L/Au:N/C:P/I:P/A:P"))

    def test_bounded_hop_paths_prefer_the_best_path_within_the_hop_bound(self):
        graph = nx.DiGraph()
        for start, end, distance in (("s", "a", 1.), ("a", "b", 1.), ("b", "t", 1.),
                                     ("s", "c", 4.), ("c", "t", 4.), ("s", "t", 10.)):
            graph.add_edge(start, end, distance=distance)
        for max_hops, distance, path in ((1, 10., ("s", "t")), (2, 8., ("s", "c", "t")),
                                         (3, 3., ("s", "a", "b", "t"))):
            with self.subTest(max_hops=max_hops):
                distances, paths = bounded_hop_paths(graph, "s", max_hops)
                self.assertEqual((distances["t"], paths["t"]), (distance, path))
                self.assertTrue(all(len(route) - 1 <= max_hops for route in paths.values()))
        self.assertNotIn("b", bounded_hop_paths(graph, "s", 1)[0])

    def test_cross_host_cascade_counts_disrupted_assets_at_their_own_criticality(self):
        model = RiskModel(scenario_from_dict(diamond()))

        source = model.risks["source"]

        witness = {path[-1]: (path, attenuation) for path, attenuation, _ in source.downstream}
        self.assertEqual(set(witness), {"x", "y", "t", "away"})
        self.assertEqual(witness["away"][0], ("s", "x", "t", "away"))
        self.assertAlmostEqual(witness["away"][1], .27)
        self.assertAlmostEqual(source.pl, .75)
        criticality, centrality = model.criticality, model.centrality
        intra_asset = .15 * (.6 * centrality["x"] + .4 * centrality["y"])
        cross_asset = (.36 * centrality["t"] * criticality["b"]
                       + .27 * centrality["away"] * criticality["c"]) / criticality["a"]
        self.assertAlmostEqual(source.indirect, source.el * .75 * (intra_asset + cross_asset))
        self.assertEqual(model.risks["sink"].downstream[0][0], ("t", "away"))

    def test_hop_bound_and_cascade_mode_limit_the_reached_components(self):
        scenario = scenario_from_dict(diamond())
        for config, reached in ((Config(max_cascade_hops=1), {"x", "y"}),
                                (Config(max_cascade_hops=2), {"x", "y", "t"}),
                                (Config(cascade_mode="same_host"), {"x", "y", "t"}),
                                (Config(cascade_mode="none"), set())):
            with self.subTest(config=config):
                source = RiskModel(scenario, config).risks["source"]
                self.assertEqual({path[-1] for path, _, _ in source.downstream}, reached)
                self.assertAlmostEqual(source.pl, .75)
                self.assertEqual(source.indirect > 0, bool(reached))

    def test_availability_impact_alone_activates_the_cascade(self):
        raw = fixture(components={"a": ("base", "service")})
        dependency(raw, "service", "base")
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:"
        vulnerability(raw, "a", "base", "outage", scope_changed=False, cvss_vector=vector + "H")
        vulnerability(raw, "a", "base", "leak", scope_changed=False, cvss_vector=vector + "N")

        risks = RiskModel(scenario_from_dict(raw)).risks

        self.assertAlmostEqual(risks["outage"].pl, .5)
        self.assertGreater(risks["outage"].indirect, 0)
        self.assertEqual((risks["leak"].pl, risks["leak"].indirect, risks["leak"].downstream), (0, 0, ()))

    def test_cross_host_dependencies_add_indirect_risk_on_es_and_enterprise_120(self):
        active_share = {}
        for name, scenario in (("ES", load_scenario(DATA / "es_enterprise.json")),
                               ("Enterprise-120", scenario_from_dict(generate(120, 13100)))):
            model = RiskModel(scenario)
            same_host = RiskModel(scenario, Config(cascade_mode="same_host"))
            legacy = RiskModel(scenario, Config(cascade_mode="legacy_pl"))
            cross_asset_terms = []
            for key, risk in model.risks.items():
                for path, _, term in risk.downstream:
                    if scenario.components[path[-1]].asset != scenario.vulnerabilities[key].asset:
                        cross_asset_terms.append(term)
            active = sum(risk.indirect > 0 for risk in model.risks.values())
            with self.subTest(scenario=name):
                self.assertTrue(cross_asset_terms)
                self.assertTrue(all(term > 0 for term in cross_asset_terms))
                self.assertGreater(model.initial.indirect, same_host.initial.indirect)
                self.assertGreater(active, 2 * sum(risk.indirect > 0 for risk in legacy.risks.values()))
                self.assertTrue(all(risk.indirect >= 0 and len(path) - 1 <= 3
                                    for risk in model.risks.values() for path, _, _ in risk.downstream))
            active_share[name] = active / len(model.risks)
        self.assertGreater(active_share["ES"], .6)

    def test_remote_dos_preserves_scores_by_default(self):
        self.assertIs(Config().remote_dos_reachability, False)
        for value in (0, 1, None, "False"):
            with self.assertRaises(ValueError):
                Config(remote_dos_reachability=value)
        es = load_named_scenario("ES")
        model = RiskModel(es)
        self.assertEqual(model.initial, RiskModel(es, Config(remote_dos_reachability=False)).initial)
        ev = IncrementalEvaluator(model)
        self.assertAlmostEqual(model.initial.system, 9.628529878518858, places=14)
        self.assertAlmostEqual(ev.marginal(["dns.bind:CVE-2020-8625"]).total, 0.7673707860694696, places=14)
        walk_path = DATA.parents[1] / "results/walkthrough.json"
        if walk_path.exists():
            frozen = json.loads(walk_path.read_text())["ES"]
            self.assertEqual(model.levels(model.initial)["system"], frozen["system"])
            for row in frozen["instance_ranking"]:
                delta = model.reduction(model.initial, ev.preview([row["id"]]))
                self.assertEqual((delta.direct, delta.indirect, delta.network, delta.total),
                                 tuple(row["delta_" + k] for k in ("direct", "indirect", "network", "system")))

    def test_remote_dos_delivery_closure_and_incremental_evaluation(self):
        es = load_named_scenario("ES")
        key = "dns.bind:CVE-2020-8625"
        original = es.vulnerabilities[key]
        dos = replace(original, foothold=False, cvss_vector=original.cvss_vector.split("/C:")[0] + "/C:N/I:N/A:H")
        scenario = replace(es, vulnerabilities=es.vulnerabilities | {key: dos})
        config = Config(remote_dos_reachability=True)
        base, model = RiskModel(scenario), RiskModel(scenario, config)
        self.assertGreater(model.r_ext["dns.bind"], .7)
        self.assertEqual(model.r_ext["dns.os"], 0.)
        blocked = RiskModel(scenario, replace(config, respect_forwarding=False))
        self.assertEqual(blocked.r_ext["dns.bind"], 0.)
        legacy = RiskModel(scenario, replace(config, foothold_mode="legacy_av"))
        self.assertEqual(legacy.risks[key], base.risks[key])
        self.assertEqual(model.initial.network, base.initial.network)
        self.assertAlmostEqual(model.phi * model.initial.network, model.initial.host_total, places=13)
        self.assertEqual(IncrementalEvaluator(model).marginal([key]).network, 0.)
        for vid, risk in model.risks.items():
            vuln = scenario.vulnerabilities[vid]
            mult = 1.
            if can_remotely_disrupt(vuln) and not can_gain_foothold(vuln):
                mult += base.phi * model.r_ext[vuln.component]
            old = base.risks[vid]
            self.assertEqual((risk.direct, risk.indirect), (old.direct * mult, old.indirect * mult))
            self.assertEqual(risk.downstream, tuple((p, a, t * mult) for p, a, t in old.downstream))
            total = math.fsum(t for _, _, t in risk.downstream) * risk.el * risk.pl * risk.impact
            self.assertLess(abs(total - risk.indirect), 1e-15)

        rng = random.Random(418)
        self.assert_levels_close(model, model.initial)
        for _ in range(20):
            ev = IncrementalEvaluator(model)
            ids = rng.sample(list(model.risks), rng.randrange(1, len(model.risks)))
            before = ev.apply(ids[::2])
            patches = [key, *ids[1::2]]
            expected = model.full(set(ids) | {key})
            self.assertLess(abs(ev.marginal(patches).total - (before.system - expected.system)), 1e-12)
            self.assertEqual(ev.apply(patches), expected)
            self.assert_levels_close(model, expected)
            self.assert_card_closes(model.explain(model.initial, expected), model.initial, expected)

    def test_remote_delivery_combines_forwarding_paths_and_service_links(self):
        raw = fixture(("a", "b", "c", "d"))
        network(raw, "EXT", "a", access=.8, forwarding=True)
        network(raw, "EXT", "b", access=.6, forwarding=True)
        network(raw, "a", "c", access=.5, forwarding=True)
        network(raw, "b", "c", access=.5, forwarding=True)
        network(raw, "c", "d", access=.9)
        network(raw, "EXT", "d", access=.2)
        scenario = scenario_from_dict(raw)
        for k, reach in ((1, .4), (2, 1 - .6 * .7)):
            model = RiskModel(scenario, Config(k=k, remote_dos_reachability=True))
            self.assertAlmostEqual(model.r_ext["d.os"], 1 - .8 * (1 - .9 * reach))

    def test_levels_and_explanations_close_under_cross_host_cascade(self):
        for name, scenario in (("ES", load_scenario(DATA / "es_enterprise.json")),
                               ("Enterprise-120", scenario_from_dict(generate(120, 13100)))):
            model = RiskModel(scenario)
            evaluator = IncrementalEvaluator(model)
            rng = random.Random(907)
            actions = [*actions_for(scenario, "bundle"), *actions_for(scenario)]
            with self.subTest(scenario=name):
                self.assert_levels_close(model, model.initial)
                for action in rng.sample(actions, 60):
                    after = evaluator.preview(action.instances)
                    self.assert_levels_close(model, after)
                    self.assert_card_closes(model.explain(model.initial, after), model.initial, after)

    def test_legacy_configuration_reproduces_v1_reference_risk(self):
        references = {
            ("es_enterprise.json", None): (3.749547304912299, 0.06721623622485788,
                                           0.37281499418138375, 3.816763541137157, 6),
            ("s2_network_np.json", "NP-1"): (2.183908212024172, 0.22269327340885492,
                                             1.273361700760705, 2.4066014854330273, 2),
        }
        for (file, variant), (direct, indirect, network, system, cascading) in references.items():
            with self.subTest(scenario=file):
                model = RiskModel(legacy_inventory(load_scenario(DATA / file, variant)), V1_CONFIG)
                state = model.initial
                for actual, expected in ((state.direct, direct), (state.indirect, indirect),
                                         (state.network, network), (state.system, system)):
                    self.assertAlmostEqual(actual, expected, places=12)
                self.assertEqual(sum(risk.indirect > 0 for risk in model.risks.values()), cascading)


class CentralityTests(unittest.TestCase):
    def test_componentwise_betweenness_matches_whole_graph_brandes(self):
        for name, scenario in (("ES", load_scenario(DATA / "es_enterprise.json")),
                               ("NP-1", load_scenario(DATA / "s2_network_np.json", "NP-1")),
                               ("Enterprise-120", scenario_from_dict(generate(120, 13100)))):
            with self.subTest(scenario=name):
                model = RiskModel(scenario)
                reference = nx.betweenness_centrality(model.propagation, weight="distance")
                betweenness = model.centrality_raw["betweenness"]
                self.assertGreater(max(reference.values()), 0)
                self.assertLess(max(abs(reference[c] - betweenness[c]) for c in reference), 1e-13)

    def test_two_thousand_asset_model_builds_within_two_seconds(self):
        scenario = scenario_from_dict(generate(2000, 5419, "ics"))

        start = perf_counter()
        model = RiskModel(scenario)
        elapsed = perf_counter() - start

        self.assertEqual(len(model.centrality), 6000)
        self.assertLess(elapsed, 2.0)


class GuardedOptimizerTests(unittest.TestCase):
    def test_complete_budget_skips_beam_and_large_partial_budget_bounds_it(self):
        raw = fixture(tuple(f"a{i}" for i in range(48)))
        for c in raw["components"]:
            c["cost"] = 4
            vulnerability(raw, c["asset"], c["id"], c["id"])
        model = RiskModel(scenario_from_dict(raw))
        actions = actions_for(model.scenario, "bundle")
        ev = IncrementalEvaluator(model)
        with patch("vulrg.optimizer._bucketed_beam_extend", return_value=()) as beam:
            partial = sequential_extend(ev, actions, 168)
            beam.assert_called_once()
            self.assertEqual(beam.call_args.args[2], 12)
            beam.reset_mock()
            complete = sequential_extend(ev, actions, 192, partial)
            beam.assert_not_called()
        self.assertEqual(complete[:len(partial)], partial)
        self.assertEqual(set(complete), set(actions))
        self.assertEqual(ev.state, model.full(patches_of(actions)))

    def test_guard_takes_the_costlier_action_that_ratio_greedy_strands(self):
        raw = fixture(("a", "b"))
        raw["components"][1]["cost"] = 5
        vulnerability(raw, "a", "a.os", "cheap", impact=4.2)
        vulnerability(raw, "b", "b.os", "valuable")
        model = RiskModel(scenario_from_dict(raw))
        bundles = actions_for(model.scenario, "bundle")

        plain = sequential_extend(IncrementalEvaluator(model), bundles, 5, guard=False)
        guarded = sequential_extend(IncrementalEvaluator(model), bundles, 5)

        self.assertEqual([action.id for action in plain], ["a.os"])
        self.assertEqual([action.id for action in guarded], ["b.os"])

    def test_guarded_nested_portfolios_reach_the_nested_oracle_on_np_bundles(self):
        gains_over_plain = {}
        for variant in ("NP-1", "NP-1a", "NP-2"):
            scenario = load_scenario(DATA / "s2_network_np.json", variant)
            actions = actions_for(scenario, "bundle")
            budgets = budget_ladder(actions)
            for label, config in (("v2", V2_CONFIG), ("v1", V1_CONFIG)):
                model = RiskModel(scenario, config)
                guarded = cumulative_reduction(model, nested_portfolios(model, actions, budgets, True))
                plain = cumulative_reduction(model, nested_portfolios(model, actions, budgets, False))
                oracle = cumulative_reduction(model, nested_oracle_portfolios(model, actions, budgets))
                with self.subTest(variant=variant, config=label):
                    self.assertLess(abs(guarded - oracle), 1e-9)
                    self.assertGreaterEqual(guarded, plain)
                gains_over_plain[variant, label] = guarded - plain
        for trapped in (("NP-1", "v2"), ("NP-1", "v1"), ("NP-1a", "v1"), ("NP-2", "v1")):
            with self.subTest(trapped=trapped):
                self.assertGreater(gains_over_plain[trapped], .5)

    def test_guarded_portfolios_beat_ratio_greedy_on_es(self):
        scenario = load_scenario(DATA / "es_enterprise.json")
        model = RiskModel(scenario)
        evaluator = IncrementalEvaluator(model)
        for mode in ("bundle", "instance"):
            actions = actions_for(scenario, mode)
            budgets = budget_ladder(actions)
            with self.subTest(mode=mode):
                guarded = nested_portfolios(model, actions, budgets, True)
                plain = nested_portfolios(model, actions, budgets, False)
                improvement = cumulative_reduction(model, guarded) - cumulative_reduction(model, plain)
                self.assertGreaterEqual(improvement, 0.)
                if mode == "bundle":
                    self.assertGreater(improvement, 0.)
                for budget, with_guard, without_guard in zip(
                        budgets, independent_portfolios(model, actions, budgets),
                        independent_portfolios(model, actions, budgets, guard=False), strict=True):
                    self.assertLessEqual(sum(action.cost for action in with_guard), budget)
                    self.assertGreaterEqual(evaluator.marginal(patches_of(with_guard)).total,
                                            evaluator.marginal(patches_of(without_guard)).total)

    def test_independent_portfolios_match_the_exact_optimum_at_each_budget_on_np1_bundles(self):
        scenario = load_scenario(DATA / "s2_network_np.json", "NP-1")
        model = RiskModel(scenario)
        evaluator = IncrementalEvaluator(model)
        actions = actions_for(scenario, "bundle")
        budgets = budget_ladder(actions)

        portfolios = independent_portfolios(model, actions, budgets)

        oracle = oracle_portfolios(model, actions, budgets)
        for budget, portfolio in zip(budgets, portfolios, strict=True):
            with self.subTest(budget=budget):
                self.assertLessEqual(sum(action.cost for action in portfolio), budget)
                self.assertLess(abs(evaluator.marginal(patches_of(portfolio)).total
                                    - evaluator.marginal(patches_of(oracle[budget])).total), 1e-12)


class SchemaTests(unittest.TestCase):
    def test_frozen_isolated_enterprise_inventory(self):
        legacy = generate(120, 13100, legacy_cvss=True)
        self.assertEqual(legacy, generate(120, 13100, architecture="isolated", shared_fanout=0, legacy_cvss=True))
        self.assertEqual(hashlib.sha256(json.dumps(legacy, sort_keys=True).encode()).hexdigest(),
                         "4f21d98abb94da9e08a7320fe143c81be186fbc17adb335dc28611cbd9ab96c3")
        raw = generate(120, 13100)
        self.assertEqual(raw, generate(120, 13100, architecture="isolated", shared_fanout=0))
        self.assertEqual(hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest(),
                         "91dcd0e6eb29a469e844f64d60bd10bd878cd2e8eace7be318f19dc4a3f21631")
        untied = generate(120, 13100, untied_relays=True)
        relays = {v["id"]: v["epss"] for v in untied["vulnerabilities"] if "bottleneck" in v["cve"]}
        self.assertEqual(relays["a0002.service:SYN-bottleneck-A"], .80)
        self.assertEqual(relays["a0002.service:SYN-bottleneck-B"], .56)

    def test_inventory_counts_and_factual_corrections(self):
        for file, count in (("es_enterprise.json", (9, 24, 55, 50)),
                            ("s1_openplc.json", (1, 5, 5, 5)), ("s2_network_np.json", (6, 13, 11, 11)),
                            ("s3_ics_scada.json", (7, 14, 10, 10))):
            with self.subTest(scenario=file):
                model = RiskModel(load_scenario(DATA / file))
                case = model.scenario
                self.assertEqual(case.snapshot_date, "2024-08-08")
                self.assertEqual((len(case.assets), len(case.components), len(case.vulnerabilities),
                                  len({v.cve for v in case.vulnerabilities.values()})), count)
                self.assertTrue(case.entries)
        es = RiskModel(load_scenario(DATA / "es_enterprise.json"))
        self.assertTrue({"app", "db"} <= set(es.targets))
        self.assertIn("dns.bind:CVE-2021-25215", es.scenario.vulnerabilities)
        self.assertTrue(es.scenario.vulnerabilities["ftp.ftp:CVE-2020-15152"].reported_products)
        plc = load_scenario(DATA / "s1_openplc.json")
        self.assertEqual(plc.components["plc.ssl2"].version, "1.0.1f")
        np_case = load_scenario(DATA / "s2_network_np.json")
        vpn = np_case.vulnerabilities["vpn.platform:CVE-2019-11510"]
        fortios = np_case.vulnerabilities["web.platform:CVE-2018-13379"]
        self.assertEqual((vpn.exploitability, vpn.impact), (3.9, 6.0))
        self.assertEqual((fortios.cvss, fortios.exploitability, fortios.impact), (9.1, 3.9, 5.2))
        self.assertEqual(float(CVSS3(fortios.cvss_vector).base_score), fortios.cvss)
        scada = load_scenario(DATA / "s3_ics_scada.json")
        self.assertIs(scada.vulnerabilities["web.platform:CVE-2017-7269"].exploit_exists, True)

    def test_factorial_links_hold_all_other_data_fixed(self):
        path = DATA / "s2_network_np.json"
        base, cut_a, cut_b, both = [load_scenario(path, name) for name in ("NP-1", "NP-1a", "NP-1b", "NP-2")]
        keys = lambda scenario: {(e.source, e.target) for e in scenario.links}
        a, b, c, d = map(keys, (base, cut_a, cut_b, both))
        self.assertEqual(a - b, {("vpn", "dc"), ("dc", "vpn")})
        self.assertEqual(a - c, {("EXT", "fw2")})
        self.assertEqual(d, b & c)
        for case in (cut_a, cut_b, both):
            self.assertEqual(base.vulnerabilities, case.vulnerabilities)
            self.assertEqual(base.dependencies, case.dependencies)

    def test_schema_rejects_cross_reference_missing_and_future_fields(self):
        raw = fixture()
        vulnerability(raw, "a", "a.os", "p")
        network(raw, "EXT", "a")
        cases = (("vulnerabilities", "component", "unknown"),
                 ("vulnerabilities", "signal_date", "2024-08-09"),
                 ("vulnerabilities", "cvss_vector_date", "2025-04-01"),
                 ("vulnerabilities", "epss", float("nan")),
                 ("vulnerabilities", "av", "remote"),
                 ("network", "baseline", 0.),
                 ("components", "cost", 0),
                 ("assets", "biz_level", 7))
        for collection, key, invalid in cases:
            with self.subTest(collection=collection, key=key):
                broken = deepcopy(raw)
                broken[collection][0][key] = invalid
                with self.assertRaises(ValueError):
                    scenario_from_dict(broken)
        broken = deepcopy(raw)
        broken["external_entries"].clear()
        with self.assertRaises(ValueError):
            scenario_from_dict(broken)

    def test_synthetic_is_reproducible_and_scales(self):
        first = generate(120, 1)
        self.assertEqual(first, generate(120, 1))
        self.assertNotEqual(first, generate(120, 2))
        case = scenario_from_dict(generate(2000, 55, "ics"))
        self.assertEqual((len(case.assets), len(case.components)), (2000, 6000))
        self.assertEqual({a.zone for a in case.assets.values()}, {"DMZ", "Internal", "Core", "Industrial"})
        self.assertGreater(sum(v.cve == "SYN-bottleneck-A" for v in case.vulnerabilities.values()), 1)


class LinkScopeTests(unittest.TestCase):
    def test_dos_and_service_segmentation(self):
        scenario = load_named_scenario("ES")
        model = RiskModel(scenario)
        ev = IncrementalEvaluator(model)
        self.assertEqual(set(model.targets), set(scenario.assets))
        self.assertTrue(all(type(v.foothold) is bool for v in scenario.vulnerabilities.values()))
        dos = scenario.vulnerabilities["dns.os:CVE-2023-44487"]
        self.assertTrue(is_pure_dos_vector(dos.cvss_vector))
        self.assertTrue(can_remotely_disrupt(dos))
        self.assertFalse(can_gain_foothold(dos, "cvss_ci"))
        self.assertTrue(can_gain_foothold(dos, "legacy_av"))
        client = scenario.vulnerabilities["dns.os:CVE-2023-51385"]
        self.assertFalse(can_gain_foothold(client))
        self.assertTrue(can_gain_foothold(client, "cvss_ci"))
        self.assertFalse(can_remotely_disrupt(client))
        self.assertNotIn(dos.id, model.exploit_values)
        delta = ev.marginal([dos.id])
        self.assertEqual(delta.network, 0.)
        self.assertGreater(min(delta.direct, delta.indirect), 0.)
        self.assertTrue(any(path[-1].startswith("web.") for path, _, _ in model.risks[dos.id].downstream))
        for key in ("db.os:CVE-2023-36028", "admin.os:CVE-2023-36028"):
            self.assertIn(key, model.exploit_values)
            self.assertEqual(model.instance_edges[key], ())
            self.assertEqual(ev.marginal([key]).network, 0.)
        sql = "db.sql:CVE-2023-38169"
        self.assertEqual(model.links["app", "db"].exposed_components, ("db.sql",))
        self.assertEqual(model.edge_instances["app", "db"], ())
        for key in (sql, "fw_ext.asa:CVE-2020-3187", "fw_int.pfsense:CVE-2023-48123"):
            self.assertIs(scenario.vulnerabilities[key].foothold, False)
            self.assertEqual(ev.marginal([key]).network, 0.)
        ci = RiskModel(scenario, Config(foothold_mode="cvss_ci"))
        self.assertEqual(ci.edge_instances["app", "db"], (sql,))
        self.assertGreater(IncrementalEvaluator(ci).marginal([sql]).network, 0.)

    def test_exposed_client_finding_requires_host_compromise_to_disrupt(self):
        raw = fixture()
        network(raw, "EXT", "a", exposed_components=["a.os"])
        vulnerability(raw, "a", "a.os", "client", foothold=False,
                      cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H")
        scenario = scenario_from_dict(raw)
        sim = Simulator(scenario, seed=42, trials=8)
        sim.vuln_draws.fill(255)
        sim.disrupts.fill(255)
        sim.access[0].fill(255)
        sim.background.fill(0)
        self.assertFalse(sim.outcome(()).any())
        self.assertFalse(can_remotely_disrupt(scenario.vulnerabilities["client"]))

        # Background entry compromises the host, enabling the same local outage.
        sim.background.fill(255)
        sim.outcome.cache_clear()
        breached, losses = sim.outcome(())
        self.assertTrue((breached == 1).all())
        self.assertTrue((losses == scenario.assets["a"].biz_level).all())

    def test_es_capability_and_placement_ranks(self):
        scenario = load_named_scenario("ES")
        model = RiskModel(scenario)
        ranks = {a.id: i for i, a in enumerate(static_order(model, actions_for(scenario)), 1)}
        bind = "dns.bind:CVE-2020-8625"
        db, admin = "db.os:CVE-2023-36028", "admin.os:CVE-2023-36028"
        self.assertEqual([ranks[k] for k in (bind, db, admin, "dns.os:CVE-2023-44487")], [1, 6, 8, 17])
        card = model.explain(model.initial, model.full([bind]))
        self.assertGreater(min(card[k] for k in ("direct", "indirect", "network")), 0.)
        self.assertEqual({e for w in card["cut_witnesses"] for e in w["changed_edges"]},
                         {("fw_ext", "dns"), ("app", "dns")})
        self.assertIn(("dns.bind", "app.weblogic"), [p for p, _, _ in model.risks[bind].downstream])
        self.assertIn(("db.os", "db.sql", "app.weblogic"), [p for p, _, _ in model.risks[db].downstream])
        self.assertGreater(model.criticality["db"], model.criticality["admin"])

    def test_distinct_incoming_services_and_validation(self):
        raw = fixture(("a", "b", "c"), {"a": ("x", "y"), "b": ("b",), "c": ("c",)})
        network(raw, "EXT", "a", exposed_components=["x"])
        network(raw, "EXT", "b", forwarding=True)
        network(raw, "b", "a", exposed_components=["y"])
        network(raw, "a", "c")
        for name in ("x", "y"):
            vulnerability(raw, "a", name, name)
        model = RiskModel(scenario_from_dict(raw))
        self.assertEqual(model.instance_edges["x"], (("EXT", "a"),))
        after = model.full(["x"])
        self.assertEqual(after.weights["b", "a"], model.initial.weights["b", "a"])
        self.assertLess(after.exposure["c"], model.initial.exposure["c"])
        self.assertIsNone(largest_edge_synergy(model, actions_for(model.scenario)))
        for bad in (["b"], ["unknown"], "x", None):
            raw["network"][0]["exposed_components"] = bad
            with self.assertRaises(ValueError):
                scenario_from_dict(raw)
        raw["network"][0]["exposed_components"] = []
        raw["vulnerabilities"][0].update(foothold=True, cvss_vector="CVSS:3.1/C:N/I:N/A:H")
        with self.assertRaises(ValueError):
            scenario_from_dict(raw)
        with self.assertRaises(ValueError):
            Config(foothold_mode="invalid")

    def test_lazy_ratio_matches_full_rescoring(self):
        for scenario in (load_named_scenario("ES"), load_named_scenario("NP-1"),
                         scenario_from_dict(generate(20, 341))):
            model = RiskModel(scenario, Config(k=1))
            for mode in ("instance", "bundle"):
                actions = actions_for(scenario, mode)
                for synergy in (False, True):
                    with self.subTest(scenario=scenario.id, mode=mode, synergy=synergy):
                        budget = sum(a.cost for a in actions)
                        reference = IncrementalEvaluator(model, use_certificate=False, use_memo=False)
                        expected = _naive_ratio_extend(reference, actions, budget, synergy)
                        actual = _ratio_extend(IncrementalEvaluator(model), actions, budget, synergy)
                        self.assertEqual(actual, expected)


class ThresholdOracleTests(unittest.TestCase):
    def check_oracle(self, model, actions):
        budgets = range(1 + sum(a.cost for a in actions))
        expected = oracle_portfolios(model, actions, budgets)
        actual = exact_oracle_portfolios(model, actions, budgets)
        self.assertEqual(actual, expected)
        ev = IncrementalEvaluator(model)
        for b in budgets:
            reduction = ev.marginal(patches_of(actual[b])).total
            reference = model.initial.system - model.full(patches_of(expected[b])).system
            self.assertLess(abs(reduction - reference), 1e-12)

    def test_remote_dos_threshold_oracle_matches_all_subsets(self):
        raw = diamond()
        network(raw, "EXT", "a")
        vulnerability(raw, "a", "s", "dos", foothold=False, cvss_vector="CVSS:3.1/AV:N/C:N/I:N/A:H")
        scenario = scenario_from_dict(raw)
        model = RiskModel(scenario, Config(remote_dos_reachability=True))
        self.assertGreater(model.risks["dos"].indirect, RiskModel(scenario).risks["dos"].indirect)
        for mode in ("instance", "bundle"):
            self.check_oracle(model, actions_for(scenario, mode))

    def test_named_cases_against_all_subsets(self):
        for name in ("OpenPLC", "NP-1", "NP-1a", "NP-1b", "NP-2", "SCADA"):
            model = RiskModel(load_named_scenario(name))
            for mode in ("instance", "bundle"):
                with self.subTest(name=name, mode=mode):
                    self.check_oracle(model, actions_for(model.scenario, mode))

    def test_fifty_random_two_pod_cases(self):
        for seed in range(50):
            rng = random.Random(seed)
            raw = generate(20, seed, architecture="shared_spof", shared_fanout=1)
            for link in raw["network"]:
                if link["source"] == "EXT" and link["target"].endswith("0"):
                    link["exposed_components"] = [link["target"] + ".service"]
            raw["vulnerabilities"] = rng.sample(raw["vulnerabilities"], 7)
            config = Config(k=rng.choice([1, 3]), criticality_threshold=rng.choice([0., .55, 1.]),
                            network_mix=rng.choice([.5, 1., 0.]))
            model = RiskModel(scenario_from_dict(raw), config)
            for mode in ("instance", "bundle"):
                with self.subTest(seed=seed, mode=mode):
                    self.check_oracle(model, actions_for(model.scenario, mode))

    def test_custom_disjoint_actions_and_tie_break(self):
        raw = fixture(("a", "b"))
        for asset in ("a", "b"):
            network(raw, "EXT", asset)
            for i in range(3):
                vulnerability(raw, asset, asset + ".os", asset + str(i), epss=1. - i / 4)
        model = RiskModel(scenario_from_dict(raw))
        actions = actions_for(model.scenario)
        joined = Action("cross", frozenset(("a0", "b0")), cost=2)
        self.check_oracle(model, (joined, actions[1], actions[2], actions[4], actions[5]))
        self.check_oracle(model, tuple(reversed(actions[1:])))
        with self.assertRaises(ValueError):
            exact_oracle_portfolios(model, (*actions, joined), [1])

    def test_equal_gain_prefers_lower_cost_then_id(self):
        raw = fixture(("a", "b", "c"))
        for asset in ("a", "b", "c"):
            vulnerability(raw, asset, asset + ".os", asset)
        model = RiskModel(scenario_from_dict(raw))
        a, b, c = actions_for(model.scenario)
        actions = (c, b, replace(a, cost=2))
        self.check_oracle(model, actions)
        self.assertEqual(exact_oracle_portfolios(model, actions, (1, 3)), {1: (b,), 3: (b, c)})

    def test_dense_target_and_budget_pruning(self):
        raw = generate(10, 42, dense_mesh=True)
        model = RiskModel(scenario_from_dict(raw))
        actions = tuple(a for a in actions_for(model.scenario) if a.id in model.exploit_values)[:6]
        self.assertTrue(any(len(list(islice(nx.all_simple_paths(model.network_graph, "EXT", t), 65))) == 65
                            for t in model.targets))
        budgets = (0, 1, 3)
        self.assertEqual(exact_oracle_portfolios(model, actions, budgets),
                         oracle_portfolios(model, actions, budgets))

    def test_large_inventory_runtime_and_budget(self):
        for scenario in (load_named_scenario("ES"), scenario_from_dict(generate(120, 13100))):
            model = RiskModel(scenario)
            for mode in ("instance", "bundle"):
                actions = actions_for(scenario, mode)
                budgets = budget_ladder(actions)
                start = perf_counter()
                plans = exact_oracle_portfolios(model, actions, budgets)
                self.assertLess(perf_counter() - start, 2.)
                self.assertEqual(set(plans), set(budgets))
                self.assertEqual(patches_of(plans[budgets[-1]]), set(scenario.vulnerabilities))
                for budget, plan in plans.items():
                    self.assertLessEqual(sum(a.cost for a in plan), budget)


class HorizonTests(unittest.TestCase):
    def test_decomposition_across_topologies(self):
        systems = [load_named_scenario(name) for name in ("ES", "Boutique")]
        systems.extend(scenario_from_dict(generate(120, 13100, architecture=a))
                       for a in ("shared_transitive", "shared_two_brokers"))
        for scenario in systems:
            for uniform in (True, False):
                config = Config(uniform_centrality=uniform)
                patches = tuple(scenario.vulnerabilities)[::3]
                full = RiskModel(scenario, config)
                for h in (1, 2, 3):
                    with self.subTest(scenario=scenario.id, uniform=uniform, h=h):
                        short = RiskModel(scenario, replace(config, max_cascade_hops=h))
                        result = horizon_decomposition(scenario, patches, short_hops=h, config=config)
                        self.assertEqual(full.criticality, short.criticality)
                        self.assertEqual(full.initial.network, short.initial.network)
                        self.assertAlmostEqual(result["delta_total"],
                                               full.initial.host_total - short.initial.host_total, delta=1e-12)
                        deltas = result["per_instance_delta"]
                        self.assertTrue(all(v >= 0 for v in deltas.values()))
                        self.assertEqual(result["deep_instances"], sorted(k for k in deltas if deltas[k]))
                        fixed = .5 * math.fsum(deltas[k] for k in patches)
                        self.assertEqual(result["fixed_scale_diff"], fixed)
                        gains = [m.initial.system - m.evaluate(patches).system for m in (full, short)]
                        self.assertLess(abs(result["renormalized_diff"] - (gains[0] - gains[1])), 1e-12)
                        for c, value in result["component_delta"].items():
                            tight = result["prop5_tight_bound"][c]
                            coarse = result["prop5_coarse_bound"][c]
                            self.assertGreaterEqual(value, 0)
                            self.assertLessEqual(value, tight + 1e-12)
                            self.assertLessEqual(tight, coarse + 1e-12)
                            if h == 3:
                                self.assertEqual((result["deep_destinations"][c], tight, coarse), ([], 0, 0))
                            self.assertLessEqual(value, result["component_upper_bound"][c] + 1e-12)
                        if h == 3:
                            self.assertEqual(result["delta_total"], 0)
                            self.assertEqual(result["deep_instances"], [])

    def test_provider_depth_and_stronger_alternate_routes(self):
        for name, depth in (("shared_transitive", 2), ("shared_two_brokers", 3)):
            scenario = scenario_from_dict(generate(120, 13100, architecture=name))
            result = horizon_decomposition(scenario, short_hops=2)
            # OS findings can reach the service and then traverse the brokers.
            # The service itself saturates one hop earlier in the one-broker design.
            self.assertEqual(result["component_delta"]["a0006.service"] > 0, depth == 3)
            service = replace(scenario, dependencies=tuple(e for e in scenario.dependencies
                              if e.prerequisite.endswith(".service") and e.dependent.endswith(".service")))
            result = horizon_decomposition(service, short_hops=2)
            self.assertEqual(result["max_downstream_hops"], depth)
            self.assertEqual(result["delta_total"] > 0, depth == 3)
            self.assertEqual(result["shortest_hop_bound"], result["component_upper_bound"])
        # A longer path can improve on the single SR edge from OS to service.
        result = horizon_decomposition(scenario)
        self.assertTrue(any(result["component_delta"][c] > bound + 1e-12
                            for c, bound in result["shortest_hop_bound"].items()))

    def test_triangle_longer_transfer_and_simple_path_bounds(self):
        raw = fixture(("a", "b", "c"))
        dependency(raw, "b.os", "a.os", mitigation=.7 / .75)
        dependency(raw, "c.os", "b.os", mitigation=.7 / .75)
        dependency(raw, "c.os", "a.os", "SR", .8)
        # Do not count the return to a, or a repeated vertex on a longer walk.
        dependency(raw, "a.os", "b.os", "SR", .8)
        scenario = scenario_from_dict(raw)
        config = Config(uniform_centrality=True)
        w = RiskModel(scenario, config).centrality["c.os"]  # Equal asset criticalities.
        result = horizon_decomposition(scenario, short_hops=1, full_hops=3, config=config)
        self.assertEqual(result["deep_destinations"]["a.os"], ["c.os"])
        self.assertEqual(result["shortest_hop_bound"]["a.os"], 0)
        self.assertAlmostEqual(result["component_delta"]["a.os"], w * (.49 - .4))
        self.assertAlmostEqual(result["prop5_tight_bound"]["a.os"], w * (.49 - .4))
        self.assertAlmostEqual(result["prop5_coarse_bound"]["a.os"], w * .49)
        # A stronger direct edge makes the tight bound zero, while c remains deep.
        raw["dependencies"][2].update(rules=["ER"], mitigation=.7 / .75)
        result = horizon_decomposition(scenario_from_dict(raw), config=config)
        self.assertEqual(result["deep_destinations"]["a.os"], ["c.os"])
        self.assertEqual(result["prop5_tight_bound"]["a.os"], 0)
        self.assertAlmostEqual(result["prop5_coarse_bound"]["a.os"], w * .49)

    def test_degenerate_horizons(self):
        scenario = replace(load_named_scenario("ES"), links=())
        result = horizon_decomposition(scenario, scenario.vulnerabilities)
        self.assertEqual(result["fixed_scale_diff"], result["renormalized_diff"])
        empty = horizon_decomposition(replace(scenario, dependencies=()))
        self.assertEqual((empty["rho_max"], empty["max_downstream_hops"], empty["delta_total"]), (0, 0, 0))
        for h in (True, 0, 4):
            with self.assertRaises(ValueError):
                horizon_decomposition(scenario, short_hops=h)
        with self.assertRaises(ValueError):
            horizon_decomposition(scenario, config=Config(local_aggregation="noisy_or"))

    def test_exposure_connected_and_unit_horizons(self):
        raw = fixture(("entry", "mid", "d0", "d1", "d2"))
        network(raw, "EXT", "entry")
        network(raw, "entry", "mid")
        dependency(raw, "d1.os", "d0.os")
        dependency(raw, "d2.os", "d1.os")
        dependency(raw, "mid.os", "entry.os")
        vulnerability(raw, "entry", "entry.os", "ve")
        vulnerability(raw, "d0", "d0.os", "vd")
        scenario = scenario_from_dict(raw)
        chain = scenario_from_dict(generate(120, 13100, architecture="shared_two_brokers"))
        checks = (
            (scenario, ("ve", "vd")),
            (chain, tuple(chain.vulnerabilities)[::4]),
            (load_named_scenario("ES"), tuple(load_named_scenario("ES").vulnerabilities)[::3]),
        )
        for case, patches in checks:
            for phi_mode in ("global", "connected", "unit"):
                for uniform in (True, False):
                    for exp, pi in ((False, 0.0), (True, 0.0), (True, 0.25)):
                        cfg = Config(phi_mode=phi_mode, uniform_centrality=uniform,
                                     criticality_weights=(0., 1.) if uniform else (.5, .5),
                                     exposure_conditioned_local=exp, assumed_breach_pi=pi)
                        full = RiskModel(case, cfg)
                        short = RiskModel(case, replace(cfg, max_cascade_hops=1))
                        result = horizon_decomposition(case, patches, short_hops=1, full_hops=3, config=cfg)
                        actual = ((full.initial.system - full.evaluate(patches).system)
                                  - (short.initial.system - short.evaluate(patches).system))
                        self.assertAlmostEqual(result["renormalized_diff"], actual, delta=1e-13)

    def test_proposition3_knapsack_reduction_with_floor_arc(self):
        weights = (2, 3, 4, 5)
        values = (3, 4, 5, 7)
        capacity = 7
        max_v = max(values)
        raw = fixture(("b0", "b1", "b2", "b3"))
        for i, (w_i, v_i) in enumerate(zip(weights, values, strict=True)):
            asset = f"b{i}"
            comp = raw["components"][i]
            comp["cost"] = w_i
            vulnerability(raw, asset, asset + ".os", f"k{i}", av="L", foothold=False,
                          epss=v_i / max_v, impact=6.0)
        cfg = Config(phi_mode="connected", uniform_centrality=True, criticality_weights=(0.0, 1.0),
                     prior="Pure-EPSS", exposure_conditioned_local=True, assumed_breach_pi=0.0)
        # Empty E_N zeroes frozen local multipliers and collapses all action reductions.
        degenerate = RiskModel(scenario_from_dict(raw), cfg)
        self.assertEqual(degenerate.initial.system - degenerate.evaluate(("k0", "k3")).system, 0.0)

        # Adding a finding-free entry arc EXT -> b_i with floor b=0.1 restores the exact Knapsack modular objective.
        b = 0.1
        for i in range(len(weights)):
            network(raw, "EXT", f"b{i}", access=1.0, mitigation=1.0, baseline=b,
                    forwarding=False, exposed_components=[])
        sc = scenario_from_dict(raw)
        model = RiskModel(sc, cfg)
        c0 = model.centrality["b0.os"]
        scale = (1.0 - cfg.network_mix) * c0 * b / max_v
        for subset in ((0,), (1, 2), (0, 3), (0, 1, 2, 3)):
            patches = tuple(f"k{i}" for i in subset)
            gain = model.initial.system - model.evaluate(patches).system
            self.assertAlmostEqual(gain, scale * sum(values[i] for i in subset), delta=1e-13)
        oracle = exact_oracle_portfolios(model, actions_for(sc, "bundle"), (0, capacity))[capacity]
        self.assertEqual(sum(a.cost for a in oracle), capacity)
        self.assertEqual({a.id for a in oracle}, {"b0.os", "b3.os"})

