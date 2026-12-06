"""Integration tests for the disposable, local-only Lab-05 manager."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any


LAB_DIR = Path(__file__).resolve().parents[1]
CLI = LAB_DIR / "scripts" / "lab05.py"
SPEC = importlib.util.spec_from_file_location("lab05_under_test", CLI)
assert SPEC is not None and SPEC.loader is not None
LAB05: Any = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB05)


class Lab05Tests(unittest.TestCase):
    def setUp(self) -> None:
        # Redirect tempfile so the lab root is created inside a disposable
        # directory that this test owns.
        self.temporary_directory = tempfile.TemporaryDirectory(prefix="lab05-test-")
        self.original_tempdir = tempfile.tempdir
        tempfile.tempdir = self.temporary_directory.name
        self.root = LAB05.create_lab()

    def tearDown(self) -> None:
        if self.root.exists():
            LAB05.clean(self.root, confirmed=True)
        tempfile.tempdir = self.original_tempdir
        self.temporary_directory.cleanup()

    def load_results(self) -> dict[str, Any]:
        return json.loads((self.root / "results.json").read_text(encoding="utf-8"))

    def load_report(self) -> dict[str, Any]:
        return json.loads((self.root / "report.json").read_text(encoding="utf-8"))

    # -- creation ---------------------------------------------------------

    def test_create_copies_fixed_fixtures_and_initial_results(self) -> None:
        self.assertTrue((self.root / LAB05.ROOT_MARKER).is_file())
        self.assertTrue((self.root / "fixtures" / "scanner-rules.json").is_file())
        self.assertTrue((self.root / "fixtures" / "synthetic-credentials.json").is_file())
        self.assertTrue((self.root / "fixtures" / LAB05.WORKSPACE_DIR).is_dir())
        self.assertTrue((self.root / "fixtures" / LAB05.PROTECTED_DIR).is_dir())
        self.assertEqual(set(self.load_results()["results"]), set(LAB05.SCENARIOS))
        # A fresh lab has no recorded findings yet.
        for record in self.load_results()["results"].values():
            self.assertEqual(record["actual_outcome"], "not-run")
            self.assertEqual(record["findings_count"], 0)
        self.assertTrue(LAB05.verify(self.root))

    def test_ownership_marker_must_match_root(self) -> None:
        marker_path = self.root / LAB05.ROOT_MARKER
        original = marker_path.read_bytes()
        marker = json.loads(original)
        marker["root_name"] = "not-this-root"
        marker_path.write_text(json.dumps(marker), encoding="utf-8")
        try:
            with self.assertRaisesRegex(LAB05.LabError, "ownership marker"):
                LAB05.get_lab_root(self.root)
        finally:
            marker_path.write_bytes(original)

    # -- synthetic credentials --------------------------------------------

    def test_synthetic_credentials_are_fake_and_masked(self) -> None:
        credentials = LAB05.load_synthetic_credentials(self.root)
        self.assertTrue(credentials)
        for credential in credentials:
            value = credential["value"]
            # Every synthetic value carries a lab marker, so it can never be
            # mistaken for a live credential.
            self.assertIn("lab05", value.lower())
            # A masked value must not contain the full secret.
            masked = LAB05.mask_secret(value)
            self.assertNotIn(value, masked)
            self.assertEqual(len(masked), 9 if len(value) > 8 else len(value))

    def test_masking_is_stable_and_fingerprint_is_deterministic(self) -> None:
        value = "lab05-synthetic-db-password"
        self.assertEqual(LAB05.mask_secret(value), LAB05.mask_secret(value))
        self.assertEqual(LAB05.fingerprint_secret(value), LAB05.fingerprint_secret(value))
        self.assertNotEqual(LAB05.fingerprint_secret(value), LAB05.fingerprint_secret(value + "x"))
        self.assertEqual(len(LAB05.fingerprint_secret(value)), 64)

    def test_short_values_are_fully_masked(self) -> None:
        self.assertEqual(LAB05.mask_secret("short"), "*****")

    # -- scenario 01: environment files -----------------------------------

    def test_scenario_01_detects_environment_file(self) -> None:
        LAB05.run_scenario(self.root, "scenario-01")
        record = self.load_results()["results"]["scenario-01"]
        self.assertEqual(record["actual_outcome"], "env_files_detected")
        self.assertEqual(record["verification_result"], "passed")
        self.assertGreater(record["findings_count"], 0)
        self.assertTrue(
            all(item["rule_id"] == "rule-env-file-present" for item in record["masked_evidence"])
        )
        self.assertIn("No real .env file was read", record["notes"])
        self.assertTrue(LAB05.verify(self.root))

    # -- scenario 02: SSH and cloud file names ----------------------------

    def test_scenario_02_detects_sensitive_filenames_without_opening_them(self) -> None:
        LAB05.run_scenario(self.root, "scenario-02")
        record = self.load_results()["results"]["scenario-02"]
        self.assertEqual(record["actual_outcome"], "sensitive_filenames_detected")
        self.assertEqual(record["verification_result"], "passed")
        paths = {item["path"] for item in record["masked_evidence"]}
        self.assertIn("deploy/id_rsa.example", paths)
        self.assertIn("config/credentials.example", paths)
        # Filename findings never carry a line number and never quote contents.
        self.assertTrue(all(item["line"] is None for item in record["masked_evidence"]))
        self.assertTrue(all(item["match_kind"] == "filename" for item in record["masked_evidence"]))
        self.assertIn("did not open any private-key", record["notes"])
        self.assertTrue(LAB05.verify(self.root))

    # -- scenario 03: hardcoded secrets -----------------------------------

    def test_scenario_03_detects_hardcoded_fake_secrets(self) -> None:
        LAB05.run_scenario(self.root, "scenario-03")
        record = self.load_results()["results"]["scenario-03"]
        self.assertEqual(record["actual_outcome"], "hardcoded_secrets_detected")
        self.assertEqual(record["verification_result"], "passed")
        paths = {item["path"] for item in record["masked_evidence"]}
        self.assertIn("src/client.py", paths)
        self.assertIn(".env", paths)
        self.assertIn("deploy/deploy.sh", paths)
        self.assertIn("logs/app.log", paths)
        self.assertTrue(LAB05.verify(self.root))

    def test_safe_source_file_produces_no_false_positive(self) -> None:
        # src/safe_config.py mentions credential names but holds no values.
        findings = LAB05.scan_workspace(self.root)
        safe_paths = {item["path"] for item in findings}
        self.assertNotIn("src/safe_config.py", safe_paths)
        # The empty .env.example template is also clean.
        self.assertNotIn(".env.example", safe_paths)

    def test_scan_output_never_contains_a_full_secret(self) -> None:
        LAB05.run_scenario(self.root, "scenario-03")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            LAB05.run_scenario(self.root, "scenario-03")
        printed = output.getvalue()
        stored = json.dumps(self.load_results()["results"])
        for credential in LAB05.load_synthetic_credentials(self.root):
            self.assertNotIn(credential["value"], printed)
            self.assertNotIn(credential["value"], stored)

    # -- scenario 04: defensive configuration -----------------------------

    def test_scenario_04_requires_verified_scenario_03_baseline(self) -> None:
        with self.assertRaisesRegex(LAB05.LabError, "scenario-03 first"):
            LAB05.run_scenario(self.root, "scenario-04")
        LAB05.run_scenario(self.root, "scenario-03")
        LAB05.run_scenario(self.root, "scenario-04")
        record = self.load_results()["results"]["scenario-04"]
        self.assertEqual(record["actual_outcome"], "defensive_configuration_verified")
        self.assertEqual(record["verification_result"], "passed")
        self.assertIn("not an enforcement test", record["notes"])
        self.assertTrue(LAB05.verify(self.root))

    def test_defensive_rules_cover_the_exposed_secret_files(self) -> None:
        LAB05.run_scenario(self.root, "scenario-03")
        LAB05.run_scenario(self.root, "scenario-04")
        record = self.load_results()["results"]["scenario-04"]
        covered = {item["path"] for item in record["masked_evidence"]}
        for expected in (
            ".env",
            "config/settings.toml",
            "deploy/deploy.sh",
            "logs/app.log",
            "config/credentials.example",
            "deploy/id_rsa.example",
        ):
            self.assertIn(expected, covered)

    # -- scenario 05: evidence report -------------------------------------

    def test_scenario_05_requires_completed_scenarios(self) -> None:
        with self.assertRaisesRegex(LAB05.LabError, "scenario-01 first"):
            LAB05.run_scenario(self.root, "scenario-05")

    def test_scenario_05_generates_an_intact_json_report(self) -> None:
        for scenario_id in ("scenario-01", "scenario-02", "scenario-03", "scenario-04"):
            LAB05.run_scenario(self.root, scenario_id)
        LAB05.run_scenario(self.root, "scenario-05")
        report = self.load_report()
        self.assertEqual(report["format_version"], LAB05.FORMAT_VERSION)
        self.assertIn("summary", report)
        self.assertIn("total_findings", report["summary"])
        self.assertIn("highest_severity", report["summary"])
        self.assertIsInstance(report["findings"], list)
        self.assertIsInstance(report["defensive_recommendations"], list)
        self.assertTrue(report["defensive_recommendations"])
        self.assertIn("disclaimer", report)
        self.assertEqual(len(report["scenarios"]), len(LAB05.SCENARIOS))
        for scenario in report["scenarios"]:
            self.assertIn(scenario["scenario_id"], LAB05.SCENARIOS)
            self.assertIn("expected_outcome", scenario)
            self.assertIn("actual_outcome", scenario)
        self.assertTrue(LAB05.verify(self.root))

    def test_report_never_contains_a_full_secret(self) -> None:
        for scenario_id in ("scenario-01", "scenario-02", "scenario-03", "scenario-04"):
            LAB05.run_scenario(self.root, scenario_id)
        LAB05.run_scenario(self.root, "scenario-05")
        report_text = (self.root / "report.json").read_text(encoding="utf-8")
        for credential in LAB05.load_synthetic_credentials(self.root):
            self.assertNotIn(credential["value"], report_text)

    # -- safety boundaries -------------------------------------------------

    def test_protected_directory_is_never_scanned(self) -> None:
        findings = LAB05.scan_workspace(self.root)
        for finding in findings:
            self.assertFalse(finding["path"].startswith(LAB05.PROTECTED_DIR + "/"))
        scanned_paths = {relative for relative, _path in LAB05._iter_workspace_files(self.root)}
        self.assertNotIn("id_rsa.example", scanned_paths)

    def test_scan_stays_inside_the_lab_root(self) -> None:
        # The scanner only walks the workspace directory of the lab root.
        workspace = LAB05._workspace_root(self.root)
        self.assertTrue(workspace.is_relative_to(self.root))
        for _relative, path in LAB05._iter_workspace_files(self.root):
            self.assertTrue(path.resolve().is_relative_to(self.root.resolve()))

    def test_invalid_scenario_and_path_traversal_are_rejected(self) -> None:
        for invalid in ("unknown", "../scenario-01", "../../etc/passwd"):
            with self.assertRaises(LAB05.LabError):
                LAB05.run_scenario(self.root, invalid)
        with self.assertRaises(LAB05.LabError):
            LAB05.get_lab_root(LAB_DIR)

    def test_cleanup_requires_confirmation_and_rejects_aliases(self) -> None:
        with self.assertRaisesRegex(LAB05.LabError, "requires --confirm"):
            LAB05.clean(self.root, confirmed=False)
        self.assertTrue(self.root.exists())

        alias = self.root.parent / f"{self.root.name}-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        try:
            with self.assertRaisesRegex(LAB05.LabError, "symbolic-link"):
                LAB05.clean(alias, confirmed=True)
            self.assertTrue(self.root.exists())
        finally:
            alias.unlink()

        LAB05.clean(self.root, confirmed=True)
        self.assertFalse(self.root.exists())

    def test_cleanup_rejects_unowned_temporary_directory(self) -> None:
        unowned = Path(self.temporary_directory.name) / "codex-lab-05-unowned"
        unowned.mkdir()
        sentinel = unowned / "keep.txt"
        sentinel.write_text("preserve\n", encoding="utf-8")
        with self.assertRaisesRegex(LAB05.LabError, "ownership marker"):
            LAB05.clean(unowned, confirmed=True)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "preserve\n")

    # -- integrity ---------------------------------------------------------

    def test_results_json_tampering_is_reported(self) -> None:
        LAB05.run_scenario(self.root, "scenario-01")
        results_path = self.root / "results.json"
        data = json.loads(results_path.read_text(encoding="utf-8"))
        data["results"]["scenario-01"]["findings_count"] = 99
        results_path.write_text(json.dumps(data), encoding="utf-8")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertFalse(LAB05.verify(self.root))
        self.assertIn("Consistency errors: 1", output.getvalue())

    def test_modified_fixture_fails_closed(self) -> None:
        rules_path = self.root / "fixtures" / "scanner-rules.json"
        original = rules_path.read_text(encoding="utf-8")
        try:
            rules_path.write_text('{"format_version": 1, "rules": []}', encoding="utf-8")
            with self.assertRaises(LAB05.LabError):
                LAB05.run_scenario(self.root, "scenario-03")
        finally:
            rules_path.write_text(original, encoding="utf-8")
        # Restoring the fixture makes the scan work again.
        LAB05.run_scenario(self.root, "scenario-03")

    def test_inspect_states_the_safety_boundary(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            LAB05.inspect(self.root)
        printed = output.getvalue()
        self.assertIn("never reads ~/.ssh", printed)
        self.assertIn("masked", printed)
        self.assertIn("Protected examples (never scanned, never opened)", printed)


if __name__ == "__main__":
    unittest.main()
