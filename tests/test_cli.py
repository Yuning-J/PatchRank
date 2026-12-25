"""Tests for named scenario loading and the ``python -m vulrg`` CLI."""
from pathlib import Path
import subprocess
import sys
import unittest

from vulrg import NAMED_SCENARIOS, load_named_scenario, load_scenario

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


if __name__ == "__main__":
    unittest.main()
