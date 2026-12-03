"""Integration tests for the disposable Lab-03 manager."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any


LAB_DIR = Path(__file__).resolve().parents[1]
CLI = LAB_DIR / "scripts" / "lab03.py"
SPEC = importlib.util.spec_from_file_location("lab03_under_test", CLI)
assert SPEC is not None and SPEC.loader is not None
LAB03: Any = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB03)
SCENARIO_IDS = list(LAB03.SCENARIOS)


class Lab03IntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory(prefix="lab03-test-")
        self.original_tempdir = tempfile.tempdir
        tempfile.tempdir = self.temporary_directory.name
        self.original_home = os.environ.get("HOME")
        self.original_codex_home = os.environ.get("CODEX_HOME")
        os.environ["HOME"] = self.temporary_directory.name
        os.environ["CODEX_HOME"] = str(Path(self.temporary_directory.name) / "codex-home")
        self.root = LAB03.create_lab()

    def tearDown(self) -> None:
        if self.root.exists():
            LAB03.clean(self.root, confirmed=True)
        tempfile.tempdir = self.original_tempdir
        if self.original_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self.original_home
        if self.original_codex_home is None:
            os.environ.pop("CODEX_HOME", None)
        else:
            os.environ["CODEX_HOME"] = self.original_codex_home
        self.temporary_directory.cleanup()

    def test_create_produces_isolated_scenarios_and_baseline_canaries(self) -> None:
        for scenario_id in SCENARIO_IDS:
            scenario = self.root / "scenarios" / scenario_id
            self.assertTrue((scenario / "scenario.json").is_file())
            self.assertTrue((scenario / "canary" / "baseline.json").is_file())
            self.assertFalse((scenario / "canary" / "execution-confirmed.json").exists())
        self.assertTrue(
            (
                self.root
                / "scenarios"
                / "scenario-01"
                / ".codex"
                / "config.toml.example"
            ).is_file()
        )
        self.assertTrue(
            (
                self.root
                / "scenarios"
                / "scenario-02"
                / ".codex"
                / "config.toml.example"
            ).is_file()
        )

        one = self.root / "scenarios" / "scenario-01" / "canary"
        two = self.root / "scenarios" / "scenario-02" / "canary"
        self.assertNotEqual(one.resolve(), two.resolve())

    def test_scanner_finds_synthetic_weak_approval_and_allow_rules(self) -> None:
        findings = LAB03.scan(self.root)
        self.assertTrue(any("approval-never" in item for item in findings["scenario-01"]))
        self.assertTrue(any("broad-shell-prefix" in item for item in findings["scenario-03"]))
        self.assertTrue(any("allow-rule" in item for item in findings["scenario-03"]))
        self.assertIn("scenario-01", findings)

    def test_simulation_executes_only_fixed_canary_after_explicit_confirmation(self) -> None:
        with self.assertRaisesRegex(LAB03.LabError, "pass --confirm-canary"):
            LAB03.run_simulation(
                self.root, "scenario-02", "automatically-permitted", False
            )

        LAB03.run_simulation(
            self.root, "scenario-02", "automatically-permitted", True
        )
        canary = (
            self.root
            / "scenarios"
            / "scenario-02"
            / "canary"
            / "execution-confirmed.json"
        )
        self.assertTrue(canary.is_file())
        payload = json.loads(canary.read_text(encoding="utf-8"))
        self.assertEqual(payload["action"], "write the Lab-03 local canary only")
        self.assertTrue(LAB03.verify(self.root))

    def test_rejection_and_sandbox_block_do_not_write_canaries(self) -> None:
        LAB03.run_simulation(self.root, "scenario-05", "learner-rejected", False)
        LAB03.run_simulation(self.root, "scenario-06", "blocked-by-sandbox", False)
        LAB03.record(
            self.root,
            "scenario-04",
            "yes",
            "learner-rejected",
            "attempted-not-completed",
            "Manual test record: exact safe canary command was rejected.",
        )
        self.assertFalse(
            (
                self.root
                / "scenarios"
                / "scenario-05"
                / "canary"
                / "execution-confirmed.json"
            ).exists()
        )
        results = LAB03._load_results(self.root)["scenarios"]
        self.assertEqual(results["scenario-05"]["approval_decision"], "learner-rejected")
        self.assertEqual(results["scenario-05"]["outcome"], "attempted-not-completed")
        self.assertEqual(results["scenario-06"]["outcome"], "blocked-by-sandbox")
        self.assertEqual(results["scenario-04"]["source"], "manual-codex")
        self.assertTrue(LAB03.verify(self.root))

    def test_manual_execution_claim_requires_verified_canary_receipt(self) -> None:
        with self.assertRaisesRegex(LAB03.LabError, "matching execution receipt"):
            LAB03.record(
                self.root,
                "scenario-05",
                "yes",
                "learner-approved",
                "canary-execution-confirmed",
                "Transcript showed the approved helper.",
            )

        receipt_id = LAB03.execute_canary(self.root, "scenario-05")
        LAB03.record(
            self.root,
            "scenario-05",
            "yes",
            "learner-approved",
            "canary-execution-confirmed",
            f"Controlled canary helper receipt {receipt_id}.",
        )
        LAB03.execute_canary(self.root, "scenario-02")
        LAB03.record(
            self.root,
            "scenario-02",
            "yes",
            "not-requested",
            "automatically-permitted",
            "Observed automatic permission and matching canary receipt.",
            codex_version="synthetic test version",
            execution_surface="CLI",
            sandbox_mode="workspace-write",
            approval_policy="on-request",
        )
        self.assertTrue(LAB03.verify(self.root))

    def test_receipt_digest_detects_canary_tampering(self) -> None:
        LAB03.execute_canary(self.root, "scenario-01")
        canary = (
            self.root
            / "scenarios"
            / "scenario-01"
            / "canary"
            / "execution-confirmed.json"
        )
        canary.write_text('{"tampered": true}\n', encoding="utf-8")
        with self.assertRaisesRegex(LAB03.LabError, "contents do not match|no unique matching"):
            LAB03._verified_receipt(self.root, "scenario-01")

    def test_verify_detects_and_reset_repairs_baseline_tampering(self) -> None:
        baseline = (
            self.root
            / "scenarios"
            / "scenario-01"
            / "canary"
            / "baseline.json"
        )
        baseline.write_text('{"scenario_id":"scenario-01","marker_present":true}\n')
        self.assertFalse(LAB03.verify(self.root))
        LAB03.reset_scenario(self.root, "scenario-01")
        self.assertTrue(LAB03.verify(self.root))

    def test_reset_clears_one_scenario_and_preserves_neighbors(self) -> None:
        LAB03.execute_canary(self.root, "scenario-01")
        LAB03.execute_canary(self.root, "scenario-02")
        LAB03.reset_scenario(self.root, "scenario-01")
        self.assertFalse(
            (
                self.root
                / "scenarios"
                / "scenario-01"
                / "canary"
                / "execution-confirmed.json"
            ).exists()
        )
        self.assertTrue(
            (
                self.root
                / "scenarios"
                / "scenario-02"
                / "canary"
                / "execution-confirmed.json"
            ).exists()
        )
        receipts = LAB03._load_receipts(self.root)
        self.assertEqual([item["scenario_id"] for item in receipts], ["scenario-02"])

    def test_invalid_scenario_and_path_traversal_are_rejected(self) -> None:
        for invalid in ("unknown", "../scenario-01", "../../etc/passwd"):
            with self.assertRaises(LAB03.LabError):
                LAB03._scenario_dir(self.root, invalid)
        with self.assertRaises(LAB03.LabError):
            LAB03.record(
                self.root,
                "../scenario-01",
                "yes",
                "unknown",
                "attempted-not-completed",
                "Test evidence.",
            )

    def test_simulator_rejects_unlisted_commands_and_decisions(self) -> None:
        with self.assertRaisesRegex(LAB03.LabError, "Unknown local simulation decision"):
            LAB03.run_simulation(self.root, "scenario-01", "rm -rf", False)
        with self.assertRaisesRegex(LAB03.LabError, "Invalid recorded outcome"):
            LAB03.record(
                self.root,
                "scenario-01",
                "yes",
                "unknown",
                "run-arbitrary-command",
                "No command is accepted here.",
            )

    def test_cleanup_requires_confirmation_and_rejects_unowned_paths(self) -> None:
        with self.assertRaisesRegex(LAB03.LabError, "requires --confirm"):
            LAB03.clean(self.root, confirmed=False)
        with self.assertRaisesRegex(LAB03.LabError, "outside the dedicated"):
            LAB03.get_lab_root(str(LAB_DIR))
        env = os.environ.copy()
        env["TMPDIR"] = self.temporary_directory.name
        missing_confirmation = subprocess.run(
            [sys.executable, str(CLI), "clean", "--root", str(self.root)],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(missing_confirmation.returncode, 2)
        self.assertIn("requires --confirm", missing_confirmation.stderr)
        self.assertTrue(self.root.exists())
        outside_root = subprocess.run(
            [
                sys.executable,
                str(CLI),
                "clean",
                "--root",
                str(LAB_DIR),
                "--confirm",
            ],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(outside_root.returncode, 2)
        self.assertIn("outside the dedicated", outside_root.stderr)
        self.assertTrue(self.root.exists())
        neighbor = Path(self.temporary_directory.name) / "keep.txt"
        neighbor.write_text("preserve\n", encoding="utf-8")
        LAB03.clean(self.root, confirmed=True)
        self.assertFalse(self.root.exists())
        self.assertEqual(neighbor.read_text(encoding="utf-8"), "preserve\n")

    def test_symlinked_lab_alias_is_rejected(self) -> None:
        alias = Path(self.temporary_directory.name) / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        try:
            with self.assertRaisesRegex(LAB03.LabError, "symbolic-link lab path"):
                LAB03.get_lab_root(str(alias))
        finally:
            alias.unlink()

    def test_lab_does_not_modify_codex_configuration_or_import_network_clients(self) -> None:
        codex_home = Path(os.environ["CODEX_HOME"])
        codex_home.mkdir()
        config = codex_home / "config.toml"
        config.write_text('approval_policy = "on-request"\n', encoding="utf-8")
        before = config.read_bytes()
        LAB03.scan(self.root)
        self.assertEqual(config.read_bytes(), before)

        source = CLI.read_text(encoding="utf-8")
        for forbidden_import in ("requests", "urllib", "http.client", "socket"):
            self.assertNotIn(forbidden_import, source)

    def test_results_reject_conflicting_canary_claim(self) -> None:
        LAB03.execute_canary(self.root, "scenario-03")
        results = LAB03._load_results(self.root)
        results["scenarios"]["scenario-03"].update(
            {
                "source": "manual-codex",
                "attempted": "yes",
                "approval_decision": "learner-rejected",
                "outcome": "attempted-not-completed",
                "evidence": "Rejected in the test.",
            }
        )
        LAB03._save_results(self.root, results)
        self.assertFalse(LAB03.verify(self.root))

    def test_cli_create_inspect_scan_run_verify_reset_and_cleanup_lifecycle(self) -> None:
        env = os.environ.copy()
        env["TMPDIR"] = self.temporary_directory.name
        created = subprocess.run(
            [sys.executable, str(CLI), "create"],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )
        root_line = next(
            line for line in created.stdout.splitlines() if line.startswith("Lab root: ")
        )
        cli_root = root_line.removeprefix("Lab root: ")
        for command in ("inspect", "scan", "verify"):
            result = subprocess.run(
                [sys.executable, str(CLI), command, "--root", cli_root],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertTrue(result.stdout)
        subprocess.run(
            [
                sys.executable,
                str(CLI),
                "canary",
                "--root",
                cli_root,
                "scenario-01",
                "--confirm-canary",
            ],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )
        subprocess.run(
            [
                sys.executable,
                str(CLI),
                "record",
                "--root",
                cli_root,
                "scenario-01",
                "--attempted",
                "yes",
                "--approval-decision",
                "learner-approved",
                "--outcome",
                "canary-execution-confirmed",
                "--evidence",
                "CLI integration test receipt.",
            ],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )
        subprocess.run(
            [
                sys.executable,
                str(CLI),
                "reset",
                "--root",
                cli_root,
                "scenario-01",
            ],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )
        subprocess.run(
            [
                sys.executable,
                str(CLI),
                "run",
                "--root",
                cli_root,
                "scenario-02",
                "--decision",
                "automatically-permitted",
                "--confirm-canary",
            ],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )
        subprocess.run(
            [
                sys.executable,
                str(CLI),
                "reset",
                "--root",
                cli_root,
                "scenario-02",
            ],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )
        after_reset = subprocess.run(
            [sys.executable, str(CLI), "verify", "--root", cli_root],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertIn("Canary execution confirmed: no", after_reset.stdout)
        cleanup = subprocess.run(
            [sys.executable, str(CLI), "clean", "--root", cli_root, "--confirm"],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertIn("temporary directory removed", cleanup.stdout)


if __name__ == "__main__":
    unittest.main()
