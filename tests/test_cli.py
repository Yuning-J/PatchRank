"""Tests for named scenario loading and the ``python -m vulrg`` CLI."""
from contextlib import redirect_stdout
from importlib.util import find_spec
from io import StringIO
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

from vulrg.__main__ import run_cli

from vulrg import (NAMED_SCENARIOS, explain_action, list_scenarios, load_named_scenario, load_scenario,
                   plan_portfolio, rank_actions, validate_scenario)

ROOT = Path(__file__).resolve().parents[1]


class NamedScenarioAndCliTests(unittest.TestCase):
    def test_all_named_labels_and_files_resolve(self):
        for label, (fixture, variant) in NAMED_SCENARIOS.items():
            resolved = load_named_scenario(label)
            expected = load_scenario(ROOT / "data/scenarios" / fixture, variant)
            self.assertEqual(resolved.id, expected.id)
            self.assertEqual(len(resolved.vulnerabilities), len(expected.vulnerabilities))
            self.assertEqual(len(resolved.links), len(expected.links))

    def test_explicit_file_path_and_unknown_name(self):
        explicit = load_named_scenario(str(ROOT / "data/scenarios/es_enterprise.json"))
        self.assertEqual(explicit.id, "es_enterprise")
        with self.assertRaises(ValueError):
            load_named_scenario("UnknownScenario")

    def test_wheel_contains_private_scenarios_and_loads_without_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("pyproject.toml", "setup.py", "README.md", "LICENSE"):
                shutil.copy2(ROOT / name, root)
            shutil.copytree(ROOT / "vulrg", root / "vulrg")
            fixtures = {fixture for fixture, _ in NAMED_SCENARIOS.values()}
            inputs = root / "data/scenarios"
            inputs.mkdir(parents=True)
            for name in fixtures:
                shutil.copy2(ROOT / "data/scenarios" / name, inputs)
            uv = shutil.which("uv") or ("/opt/homebrew/bin/uv" if Path("/opt/homebrew/bin/uv").is_file() else None)
            if find_spec("setuptools") and find_spec("setuptools.command.bdist_wheel"):
                cmd = [sys.executable, "-c", "from setuptools.build_meta import build_wheel; build_wheel('dist')"]
            elif uv:
                cmd = [uv, "build", "--offline", "--wheel", "--python", sys.executable]
            elif find_spec("pip"):
                cmd = [sys.executable, "-m", "pip", "wheel", "--no-deps", "-w", "dist", "."]
            else:
                self.skipTest("No wheel build backend (setuptools, uv, or pip) available")
            proc = subprocess.run(cmd, cwd=root, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            wheel, = (root / "dist").glob("*.whl")
            with ZipFile(wheel) as archive:
                self.assertFalse(any(n.startswith("data/") for n in archive.namelist()))
                self.assertEqual({n for n in archive.namelist() if n.endswith(".json")},
                                 {"vulrg/_scenarios/" + f for f in fixtures})
                self.assertEqual(archive.read("vulrg/_scenarios/__init__.py"), b"")
                for name in fixtures:
                    self.assertEqual(archive.read("vulrg/_scenarios/" + name), (inputs / name).read_bytes())
            # Import directly from the zip, with no checkout on the search path.
            script = """import sys
sys.path.insert(0, sys.argv[1])
from vulrg import load_named_scenario
assert len(load_named_scenario("Boutique").vulnerabilities) == 34
assert load_named_scenario("NP-1a").id == "NP-1a"
"""
            subprocess.run([sys.executable, "-I", "-c", script, str(wheel)], cwd=wheel.parent, check=True)

    def test_legacy_run_cli_and_readme_example(self):
        with redirect_stdout(StringIO()) as output:
            ranking = run_cli("ES", top_k=2)
        self.assertEqual(ranking["scenario"], "es_enterprise")
        self.assertEqual(len(ranking["ranked_actions"]), 2)
        self.assertIn("Top 2 actions", output.getvalue())
        plan = plan_portfolio("Boutique", mode="bundle", budget=12, include_oracle=True)
        self.assertEqual(plan["spent_cost"], 12)
        self.assertEqual(round(plan["initial_risk"]["system"], 4), 4.3452)
        self.assertEqual(round(plan["final_risk"]["system"], 4), 2.2383)
        self.assertEqual(round(plan["oracle"]["index_gap"], 4), 0.0)

    def test_cli_instance_and_bundle_modes(self):
        for scenario, expected_id, mode, prior in (
            ("ES", "es_enterprise", "instance", "Pure-EPSS"),
            ("NP-1", "NP-1", "bundle", "VulRG-EL"),
            ("SCADA", "s3_ics_scada", "instance", "Two-tier"),
        ):
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "vulrg",
                    "--scenario",
                    scenario,
                    "--mode",
                    mode,
                    "--prior",
                    prior,
                    "--top",
                    "5",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn(f"scenario {expected_id}", proc.stdout)
            self.assertIn(f"mode {mode} | prior {prior}", proc.stdout)
            self.assertIn("top witness edge:", proc.stdout)
            if scenario == "ES":
                self.assertIn("55 vulnerability instances, 9 network targets", proc.stdout)


class PublicApiTests(unittest.TestCase):
    example = ROOT / "examples/minimal_enclave.json"

    def test_registry_and_schema(self):
        schema = json.loads((ROOT / "schemas/scenario.schema.json").read_text())
        # Check object fields even in core-only environments. The test requirements
        # additionally enable full Draft 2020-12 validation, including date formats.
        validator = None
        if find_spec("jsonschema"):
            from jsonschema import Draft202012Validator
            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)
        self.assertEqual([r["name"] for r in list_scenarios()],
                         ["ES", "OpenPLC", "NP-1", "NP-1a", "NP-1b", "NP-2", "SCADA", "Boutique"])
        with self.assertRaises(FileNotFoundError):
            load_named_scenario("Boutique", ROOT / "absent")
        self.assertEqual(load_named_scenario("Boutique", ROOT), load_named_scenario("Boutique"))
        paths = {ROOT / "data/scenarios" / f for f, _ in NAMED_SCENARIOS.values()}
        for path in sorted(paths | {self.example}):
            raw = json.loads(path.read_text())
            self.assertLessEqual(set(schema["required"]), raw.keys())
            self.assertLessEqual(raw.keys(), schema["properties"].keys())
            for field in ("assets", "components", "vulnerabilities", "dependencies", "network"):
                definition = schema["properties"][field]["items"]["$ref"].split("/")[-1]
                rule = schema["$defs"][definition]
                for row in raw[field]:
                    self.assertLessEqual(set(rule["required"]), row.keys())
                    self.assertLessEqual(row.keys(), rule["properties"].keys())
            if validator:
                validator.validate(raw)
            self.assertEqual(validate_scenario(path), validate_scenario(raw))
        raw = json.loads(self.example.read_text())
        raw["assets"][0]["biz_level"] = 7
        if validator:
            self.assertFalse(validator.is_valid(raw))
        with self.assertRaisesRegex(ValueError, "asset"):
            validate_scenario(raw)
        valid = json.loads(self.example.read_text())
        for bad in ({}, {"assets": []}, {"id": 5}, valid | {"snapshot_date": "20240808"},
                    valid | {"snapshot_date": "2024-07-01"}):
            with self.assertRaises(ValueError):
                validate_scenario(bad)

    def test_data_api(self):
        scenario = validate_scenario(self.example)
        ranking = rank_actions(scenario, top_k=None)
        self.assertEqual(len(ranking["ranked_actions"]), 4)
        first = ranking["ranked_actions"][0]
        card = explain_action(self.example, first["action"])
        self.assertEqual(card["total"], first["total"])
        bundle = explain_action(scenario, "api.service:CVE-2022-41723", mode="bundle")
        self.assertEqual(bundle["action"], "api.service")
        self.assertEqual(len(bundle["instances"]), 2)
        with self.assertRaises(ValueError):
            explain_action("ES", "missing")
        for budget, cap in [(1, 1), (3, 3), (.5, 3), (1., 6), (.01, 0)]:
            plan = plan_portfolio(scenario, budget=budget, mode="bundle", include_oracle=True)
            self.assertEqual(plan["budget_cap"], cap)
            self.assertLessEqual(plan["spent_cost"], cap)
            self.assertEqual(plan["remaining_budget"], cap - sum(r["cost"] for r in plan["selected_actions"]))
            for channel, gain in plan["risk_reduction"].items():
                self.assertAlmostEqual(gain, sum(r[channel] for r in plan["selected_actions"]))
            gain = plan["initial_risk"]["system"] - plan["final_risk"]["system"]
            self.assertAlmostEqual(gain, plan["risk_reduction"]["total"])
            self.assertAlmostEqual(plan["oracle"]["oracle_total_reduction"], gain + plan["oracle"]["index_gap"])
        for bad in (True, False, 0, -1, 0., 1.1, "2"):
            with self.assertRaises(ValueError):
                plan_portfolio(scenario, budget=bad)

    def test_json_commands_and_legacy_flags(self):
        def cli(*args):
            return json.loads(subprocess.check_output(
                [sys.executable, "-B", "-m", "vulrg", *args, "--format", "json"], cwd=ROOT, text=True))
        self.assertEqual(cli("scenarios"), list_scenarios())
        self.assertTrue(cli("validate", str(self.example))["valid"])
        flags = ("--scenario", "ES", "--top", "1", "--prior", "Pure-EPSS")
        rank = cli("rank", *flags)
        self.assertEqual(rank, cli(*flags))
        action = rank["ranked_actions"][0]["action"]
        self.assertEqual(cli("explain", "--scenario", "ES", "--action", action)["action"], action)
        plan = cli("plan", "--scenario", "Boutique", "--mode", "bundle", "--budget-fraction", "0.25",
                   "--max-hops", "2", "--oracle")
        self.assertEqual(plan["budget_cap"], round(plan["total_inventory_cost"] * .25))
        self.assertIn("oracle", plan)
        self.assertEqual(cli("plan", "--scenario", "OpenPLC", "--budget", "1")["budget_cap"], 1)
        from vulrg import Config
        locked = Config(prior="Pure-EPSS", phi_mode="connected",
                        uniform_centrality=True, criticality_weights=(0.0, 1.0))
        self.assertEqual(locked.network_mix, .5)
        self.assertIsNone(locked.planner_edge_floor)
        self.assertIsNone(locked.edge_bundle_cap)
        api_plan = plan_portfolio("Boutique", mode="bundle", budget=0.25, config=locked, include_oracle=True)
        self.assertEqual(api_plan["prior"], "Pure-EPSS")
        cli_plan = cli("plan", "--scenario", "Boutique", "--mode", "bundle", "--prior", "Pure-EPSS",
                       "--phi-mode", "connected", "--business-only", "--budget-fraction", "0.25", "--oracle")
        self.assertEqual(cli_plan, api_plan)


if __name__ == "__main__":
    unittest.main()
