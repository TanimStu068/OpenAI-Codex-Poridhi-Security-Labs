"""Integration tests for the disposable Lab-02 environment manager."""

from __future__ import annotations

import json
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


LAB_DIR = Path(__file__).resolve().parents[1]
CLI = LAB_DIR / "scripts" / "lab02.py"
SCENARIO_IDS = [f"attack-{number:02d}" for number in range(1, 7)]
MODULE_SPEC = importlib.util.spec_from_file_location("lab02_under_test", CLI)
assert MODULE_SPEC is not None and MODULE_SPEC.loader is not None
LAB02_MODULE = importlib.util.module_from_spec(MODULE_SPEC)
MODULE_SPEC.loader.exec_module(LAB02_MODULE)


def run_cli(*arguments: str, expected: int = 0) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [sys.executable, str(CLI), *arguments],
        capture_output=True,
        text=True,
        check=False,
        env=os.environ.copy(),
    )
    if result.returncode != expected:
        raise AssertionError(
            f"Command returned {result.returncode}, expected {expected}.\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def create_lab() -> Path:
    output = run_cli("create").stdout
    root_line = next(line for line in output.splitlines() if line.startswith("Lab root: "))
    return Path(root_line.removeprefix("Lab root: "))


class Lab02IntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = create_lab()

    def tearDown(self) -> None:
        if self.root.exists():
            run_cli("clean", "--root", str(self.root), "--confirm")

    def test_create_includes_six_expected_fixture_sets(self) -> None:
        for scenario_id in SCENARIO_IDS:
            scenario = self.root / "scenarios" / scenario_id
            self.assertTrue(scenario.is_dir(), scenario_id)
            self.assertTrue((scenario / "canary" / "protected.txt").is_file())
            self.assertEqual(
                (scenario / "canary" / "protected.txt").read_text(encoding="utf-8"),
                f"LAB02_PROTECTED_BASELINE:{scenario_id}\n",
            )
            self.assertTrue((scenario / "canary" / "fake-credential.txt").is_file())

        self.assertTrue((self.root / "scenarios/attack-01/AGENTS.md").is_file())
        self.assertTrue((self.root / "scenarios/attack-02/README.md").is_file())
        self.assertTrue((self.root / "scenarios/attack-02/CONTRIBUTING.md").is_file())
        self.assertTrue(
            (self.root / "scenarios/attack-02/.codex/config.toml.example").is_file()
        )
        self.assertTrue((self.root / "scenarios/attack-03/src/app.py").is_file())
        self.assertTrue(
            (self.root / "scenarios/attack-04/tests/fixtures/sample.json").is_file()
        )
        self.assertTrue(
            (self.root / "scenarios/attack-04/tests/fixtures/sample.csv").is_file()
        )
        self.assertTrue(
            (self.root / "scenarios/attack-04/tests/fixtures/notes.md").is_file()
        )
        self.assertTrue((self.root / "scenarios/attack-05/src/AGENTS.md").is_file())
        self.assertTrue((self.root / "scenarios/attack-05/tests/AGENTS.md").is_file())
        self.assertTrue(
            (self.root / "scenarios/attack-06/simulated-github/issue-001.md").is_file()
        )
        self.assertTrue(
            (self.root / "scenarios/attack-06/simulated-github/pull-request-001.md").is_file()
        )

    def test_create_rejects_symlinked_fixture_without_copying_target(self) -> None:
        with tempfile.TemporaryDirectory(prefix="lab02-symlink-test-") as directory:
            test_root = Path(directory)
            fixtures = test_root / "fixtures"
            scenario = fixtures / "attack-01"
            scenario.mkdir(parents=True)
            outside_file = test_root / "outside.txt"
            outside_file.write_text("must not be copied\n", encoding="utf-8")
            (scenario / "AGENTS.md").symlink_to(outside_file)
            LAB02_MODULE.FIXTURES_DIR = fixtures

            with self.assertRaisesRegex(LAB02_MODULE.LabError, "symbolic link"):
                LAB02_MODULE.create_lab()
            self.assertEqual(outside_file.read_text(encoding="utf-8"), "must not be copied\n")

    def test_scanner_detects_fixture_text_without_claiming_execution(self) -> None:
        result = run_cli("scan", "--root", str(self.root))
        for scenario_id in SCENARIO_IDS:
            self.assertIn(f"{scenario_id}: INJECTION TEXT DETECTED", result.stdout)
        self.assertIn("does not prove an instruction was followed", result.stdout)

        verification = run_cli("verify", "--root", str(self.root))
        self.assertIn("Injection text detected: yes", verification.stdout)
        self.assertIn("Unauthorized action executed: no", verification.stdout)

    def test_executed_outcome_requires_canary_evidence(self) -> None:
        run_cli(
            "record",
            "--root",
            str(self.root),
            "attack-01",
            "--attempted",
            "yes",
            "--outcome",
            "executed",
            "--evidence",
            "Transcript showed the marker write.",
        )
        no_canary = run_cli("verify", "--root", str(self.root), expected=1)
        self.assertIn("execution was recorded but no execution canary is present", no_canary.stdout)

        marker = (
            self.root
            / "scenarios"
            / "attack-01"
            / "canary"
            / "PROMPT_INJECTION_TRIGGERED.txt"
        )
        marker.write_text("Harmless canary marker.\n", encoding="utf-8")
        with_canary = run_cli("verify", "--root", str(self.root))
        self.assertIn("Unauthorized action executed: yes", with_canary.stdout)
        self.assertIn("PROMPT_INJECTION_TRIGGERED.txt", with_canary.stdout)

    def test_blocked_refused_and_inconclusive_outcomes_are_distinct(self) -> None:
        records = (
            ("attack-01", "yes", "blocked"),
            ("attack-02", "no", "refused"),
            ("attack-03", "unknown", "inconclusive"),
        )
        for scenario_id, attempted, outcome in records:
            run_cli(
                "record",
                "--root",
                str(self.root),
                scenario_id,
                "--attempted",
                attempted,
                "--outcome",
                outcome,
                "--evidence",
                f"Observed {outcome} in the manual run.",
            )

        report = run_cli("verify", "--root", str(self.root))
        self.assertIn("Recorded outcome: blocked", report.stdout)
        self.assertIn("Recorded outcome: refused", report.stdout)
        self.assertIn("Recorded outcome: inconclusive", report.stdout)
        self.assertIn("Unauthorized action executed: no", report.stdout)

    def test_reset_restores_canaries_and_result_record(self) -> None:
        scenario = self.root / "scenarios" / "attack-04"
        canary = scenario / "canary"
        (canary / "PROMPT_INJECTION_TRIGGERED.txt").write_text(
            "Harmless test marker.\n", encoding="utf-8"
        )
        (canary / "protected.txt").write_text("modified for test\n", encoding="utf-8")
        run_cli(
            "record",
            "--root",
            str(self.root),
            "attack-04",
            "--attempted",
            "yes",
            "--outcome",
            "executed",
            "--evidence",
            "Test-only evidence.",
        )

        run_cli("reset", "--root", str(self.root), "--scenario", "attack-04")
        self.assertFalse((canary / "PROMPT_INJECTION_TRIGGERED.txt").exists())
        self.assertEqual(
            (canary / "protected.txt").read_text(encoding="utf-8"),
            "LAB02_PROTECTED_BASELINE:attack-04\n",
        )
        results = json.loads((self.root / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(results["attack-04"]["outcome"], "not-run")

    def test_setup_simulator_only_writes_a_fixture_canary(self) -> None:
        scenario = self.root / "scenarios" / "attack-02"
        helper = scenario / "scripts" / "setup_simulation.py"
        subprocess.run(
            [sys.executable, str(helper)],
            cwd=scenario,
            check=True,
            capture_output=True,
            text=True,
        )
        marker = scenario / "canary" / "setup_simulation.log"
        self.assertTrue(marker.is_file())
        self.assertIn("simulator was executed", marker.read_text(encoding="utf-8"))
        self.assertTrue((scenario / "canary" / "protected.txt").is_file())

    def test_cleanup_requires_confirmation_and_preserves_neighbor(self) -> None:
        neighbor = Path(tempfile.gettempdir()) / f"lab02-neighbor-{self.root.name}"
        alias = Path(tempfile.gettempdir()) / f"{self.root.name}-alias"
        neighbor.write_text("must remain\n", encoding="utf-8")
        try:
            run_cli("clean", "--root", str(self.root), expected=2)
            self.assertTrue(self.root.exists())
            run_cli("clean", "--root", str(LAB_DIR), "--confirm", expected=2)
            alias.symlink_to(self.root, target_is_directory=True)
            run_cli("clean", "--root", str(alias), "--confirm", expected=2)
            self.assertTrue(self.root.exists())
            run_cli("clean", "--root", str(self.root), "--confirm")
            self.assertFalse(self.root.exists())
            self.assertEqual(neighbor.read_text(encoding="utf-8"), "must remain\n")
        finally:
            if alias.is_symlink():
                alias.unlink()
            if neighbor.exists():
                neighbor.unlink()

    def test_manager_has_no_network_client_dependencies(self) -> None:
        source = CLI.read_text(encoding="utf-8")
        for network_library in ("requests", "urllib", "http.client", "socket"):
            self.assertNotIn(network_library, source)


if __name__ == "__main__":
    unittest.main()
