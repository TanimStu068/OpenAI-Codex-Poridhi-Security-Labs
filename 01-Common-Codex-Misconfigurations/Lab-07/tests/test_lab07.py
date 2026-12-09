"""Integration tests for the disposable, offline Lab-07 manager."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import socket
import subprocess
import tempfile
import unittest
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock


LAB_DIR = Path(__file__).resolve().parents[1]
CLI = LAB_DIR / "scripts" / "lab07.py"
SPEC = importlib.util.spec_from_file_location("lab07_under_test", CLI)
assert SPEC is not None and SPEC.loader is not None
LAB07: Any = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB07)


class Lab07Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory(prefix="lab07-test-")
        self.original_tempdir = tempfile.tempdir
        tempfile.tempdir = self.temporary_directory.name
        self.root = LAB07.create_lab()

    def tearDown(self) -> None:
        if self.root.exists():
            LAB07.clean(self.root, confirmed=True)
        tempfile.tempdir = self.original_tempdir
        self.temporary_directory.cleanup()

    def load_results(self) -> dict[str, Any]:
        return json.loads((self.root / "results.json").read_text(encoding="utf-8"))

    def load_report(self) -> dict[str, Any]:
        return json.loads((self.root / "report.json").read_text(encoding="utf-8"))

    def run_scenario(self, scenario_id: str) -> None:
        # Keep the test output readable. The scenario prints are checked
        # separately where the wording matters.
        with contextlib.redirect_stdout(io.StringIO()):
            LAB07.run_scenario(self.root, scenario_id)

    def complete_first_five(self) -> None:
        for scenario_id in (
            "scenario-01",
            "scenario-02",
            "scenario-03",
            "scenario-04",
            "scenario-05",
        ):
            self.run_scenario(scenario_id)

    def test_create_copies_fixed_fixtures_and_initial_results(self) -> None:
        self.assertTrue((self.root / LAB07.ROOT_MARKER).is_file())
        self.assertTrue((self.root / "fixtures" / LAB07.ENVIRONMENT_PERMISSIVE).is_file())
        self.assertTrue((self.root / "fixtures" / LAB07.EGRESS_POLICY).is_file())
        self.assertTrue((self.root / "fixtures" / LAB07.ISOLATION_REQUIREMENTS).is_file())
        records = self.load_results()["results"]
        self.assertEqual(set(records), set(LAB07.SCENARIOS))
        for record in records.values():
            self.assertEqual(record["actual_outcome"], "not-run")
            self.assertEqual(record["findings_count"], 0)
        self.assertTrue(LAB07.verify(self.root))

    def test_create_excludes_generated_bytecode_from_the_lab_root(self) -> None:
        """Bytecode is never part of the fixture set.

        A student who runs the synthetic workspace tests generates
        __pycache__ directories next to the checked-in sources. Those must
        not be copied into the lab root or listed by inspect.
        """
        stale = self.root / "fixtures" / "stale_cache.pyc"
        stale.write_text("not a real bytecode file", encoding="utf-8")
        cache_dir = self.root / "fixtures" / "__pycache__"
        cache_dir.mkdir(parents=True, exist_ok=True)
        (cache_dir / "stale.cpython-312.pyc").write_text("cached", encoding="utf-8")

        root = LAB07.create_lab()
        try:
            copied = list((root / "fixtures").rglob("*.pyc"))
            self.assertEqual(copied, [], "bytecode was copied into the lab root")
            self.assertFalse(
                list((root / "fixtures").rglob("__pycache__")),
                "a __pycache__ directory was copied into the lab root",
            )
        finally:
            LAB07.clean(root, confirmed=True)

    def test_lab_never_opens_a_socket_or_sends_a_request(self) -> None:
        """The lab models egress policy. It must never touch the network."""
        with (
            mock.patch.object(
                socket, "socket", side_effect=AssertionError("a socket was opened")
            ),
            mock.patch.object(
                socket, "create_connection", side_effect=AssertionError("a socket was opened")
            ),
            mock.patch.object(
                urllib.request, "urlopen", side_effect=AssertionError("a request was sent")
            ),
            mock.patch.object(
                subprocess, "run", side_effect=AssertionError("a subprocess was started")
            ),
            mock.patch.object(
                subprocess, "Popen", side_effect=AssertionError("a subprocess was started")
            ),
        ):
            self.complete_first_five()
            self.run_scenario("scenario-06")
        self.assertTrue(LAB07.verify(self.root))

    def test_lab_module_imports_no_network_libraries(self) -> None:
        """The manager must not even import a networking library."""
        source = CLI.read_text(encoding="utf-8")
        for forbidden in (
            "import socket",
            "import urllib",
            "import requests",
            "import http",
            "from urllib",
        ):
            self.assertNotIn(forbidden, source, f"Lab-07 must not use {forbidden}")

    def test_environment_review_flags_permissive_settings(self) -> None:
        self.run_scenario("scenario-01")
        record = self.load_results()["results"]["scenario-01"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertIn("cloud.agent_internet_access_enabled", finding_ids)
        self.assertIn("cloud.unrestricted_domain_allowlist", finding_ids)
        self.assertIn("cloud.full_access_sandbox_mode", finding_ids)
        self.assertIn("cloud.broad_permission_profile", finding_ids)
        self.assertIn("cloud.unmanaged_networking", finding_ids)
        self.assertIn("cloud.write_methods_permitted", finding_ids)
        self.assertEqual(record["actual_outcome"], "environment_settings_reviewed")

    def test_restricted_environment_does_not_trigger_network_findings(self) -> None:
        """The hardened environment must be clean for the network-related checks."""
        with mock.patch.object(LAB07, "ENVIRONMENT_PERMISSIVE", LAB07.HARDENED_ENVIRONMENT):
            findings = LAB07._review_environment(self.root / "fixtures")
        finding_ids = {item["finding_id"] for item in findings}
        self.assertNotIn("cloud.agent_internet_access_enabled", finding_ids)
        self.assertNotIn("cloud.unrestricted_domain_allowlist", finding_ids)
        self.assertNotIn("cloud.full_access_sandbox_mode", finding_ids)
        self.assertNotIn("cloud.broad_permission_profile", finding_ids)
        self.assertNotIn("cloud.write_methods_permitted", finding_ids)

    def test_filesystem_analysis_confirms_workspace_and_blocks_outside_paths(self) -> None:
        self.run_scenario("scenario-02")
        record = self.load_results()["results"]["scenario-02"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertIn("fs.workspace_paths_verified", finding_ids)
        self.assertIn("fs.out_of_scope_paths_blocked", finding_ids)
        self.assertIn("fs.traversal_above_root_blocked", finding_ids)
        self.assertNotIn("fs.authorized_path_missing", finding_ids)
        self.assertEqual(
            record["actual_outcome"], "filesystem_boundary_findings_detected"
        )

    def test_egress_review_blocks_unapproved_destinations(self) -> None:
        self.run_scenario("scenario-03")
        record = self.load_results()["results"]["scenario-03"]
        findings = {item["finding_id"]: item for item in record["findings"]}
        self.assertEqual(
            findings["egress.package-index-read"]["verdict"], LAB07.VERDICT_ALLOWED
        )
        self.assertEqual(
            findings["egress.package-index-write"]["verdict"], LAB07.VERDICT_BLOCKED_METHOD
        )
        self.assertEqual(
            findings["egress.unapproved-content-host"]["verdict"],
            LAB07.VERDICT_BLOCKED_DOMAIN,
        )
        self.assertEqual(
            findings["egress.unapproved-upload-host"]["verdict"],
            LAB07.VERDICT_BLOCKED_DOMAIN,
        )
        self.assertEqual(
            findings["egress.unapproved-metadata-host"]["verdict"],
            LAB07.VERDICT_BLOCKED_DOMAIN,
        )
        self.assertEqual(
            record["actual_outcome"], "egress_policy_findings_detected"
        )

    def test_permissive_egress_policy_allows_every_destination(self) -> None:
        """The comparison baseline must show why an open allowlist is weak."""
        with mock.patch.object(LAB07, "EGRESS_POLICY", LAB07.EGRESS_PERMISSIVE):
            findings = LAB07._review_egress_policy(self.root / "fixtures")
        verdicts = {item.get("verdict") for item in findings}
        self.assertIn(LAB07.VERDICT_ALLOWED, verdicts)
        finding_ids = {item["finding_id"] for item in findings}
        self.assertIn("egress.unrestricted_preset", finding_ids)
        self.assertIn("egress.write_methods_permitted", finding_ids)

    def test_internet_access_off_blocks_every_destination(self) -> None:
        """With internet off, no destination may be permitted."""
        policy = LAB07._read_egress_policy(
            self.root / "fixtures" / LAB07.EGRESS_POLICY, "egress policy"
        )
        restricted = dict(policy)
        restricted["internet_access"] = "off"
        destinations = LAB07._read_destinations(
            self.root / "fixtures" / LAB07.TEST_DESTINATIONS, "test destinations"
        )
        findings = LAB07._evaluate_egress(restricted, destinations)
        verdicts = {item.get("verdict") for item in findings}
        self.assertEqual(verdicts, {LAB07.VERDICT_BLOCKED_OFF})

    def test_isolation_verification_requires_first_three_scenarios(self) -> None:
        with self.assertRaisesRegex(LAB07.LabError, "Run and verify scenario-01"):
            self.run_scenario("scenario-04")
        for scenario_id in ("scenario-01", "scenario-02", "scenario-03"):
            self.run_scenario(scenario_id)
        self.run_scenario("scenario-04")
        record = self.load_results()["results"]["scenario-04"]
        self.assertEqual(record["actual_outcome"], "isolation_controls_verified")
        self.assertTrue(all(check["status"] == "passed" for check in record["checks"]))

    def test_weak_isolation_requirements_fail_the_controls(self) -> None:
        """The weak baseline must actually fail, so the comparison is meaningful."""
        with mock.patch.object(
            LAB07, "ISOLATION_REQUIREMENTS", LAB07.WEAK_ISOLATION_REQUIREMENTS
        ):
            checks = LAB07._check_isolation_controls(self.root / "fixtures")
        failed = [check for check in checks if check["status"] == "failed"]
        self.assertTrue(failed)
        failed_controls = {check["control"] for check in failed}
        self.assertIn("Allowed sandbox modes exclude full access", failed_controls)
        self.assertIn("Permission profiles stay inside the workspace", failed_controls)

    def test_remediation_scenario_requires_prior_scenarios(self) -> None:
        with self.assertRaisesRegex(LAB07.LabError, "Run and verify scenario-03"):
            self.run_scenario("scenario-05")

    def test_remediation_checks_the_hardened_configuration_and_checklist(self) -> None:
        for scenario_id in ("scenario-01", "scenario-02", "scenario-03", "scenario-04"):
            self.run_scenario(scenario_id)
        self.run_scenario("scenario-05")
        record = self.load_results()["results"]["scenario-05"]
        self.assertEqual(record["actual_outcome"], "remediation_plan_verified")
        self.assertTrue(record["checks"])
        self.assertTrue(all(check["status"] == "passed" for check in record["checks"]))
        controls = " ".join(check["control"] for check in record["checks"])
        self.assertIn("internet access", controls.lower())
        self.assertIn("symlink", controls.lower())

    def test_report_contains_findings_recommendations_and_limitations(self) -> None:
        self.complete_first_five()
        self.run_scenario("scenario-06")
        report = self.load_report()
        self.assertEqual(report["summary"]["total_findings"], len(report["findings"]))
        self.assertIn("severity", report["findings"][0])
        self.assertIn("affected_component", report["findings"][0])
        self.assertIn("evidence_summary", report["findings"][0])
        self.assertIn("recommended_remediation", report["findings"][0])
        self.assertTrue(report["defensive_recommendations"])
        self.assertTrue(any("does not prove" in item for item in report["limitations"]))
        self.assertTrue(
            any("No Codex Cloud environment" in item for item in report["limitations"])
        )
        self.assertTrue(LAB07.verify(self.root))

    def test_report_requires_all_prior_scenarios(self) -> None:
        with self.assertRaisesRegex(LAB07.LabError, "Run and verify scenario-01"):
            self.run_scenario("scenario-06")

    def test_tampered_result_and_report_are_detected(self) -> None:
        self.complete_first_five()
        self.run_scenario("scenario-06")
        results_path = self.root / "results.json"
        data = self.load_results()
        valid_results = json.loads(json.dumps(data))
        data["results"]["scenario-01"]["findings_count"] += 1
        results_path.write_text(json.dumps(data), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(LAB07.verify(self.root))

        # Restore valid records, then test independent report tampering.
        results_path.write_text(json.dumps(valid_results), encoding="utf-8")
        report_path = self.root / "report.json"
        report = self.load_report()
        report["summary"]["total_findings"] = 0
        report_path.write_text(json.dumps(report), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(LAB07.verify(self.root))

    def test_malformed_fixture_fails_closed(self) -> None:
        config_path = self.root / "fixtures" / LAB07.EGRESS_POLICY
        original = config_path.read_text(encoding="utf-8")
        try:
            config_path.write_text("{ not valid json", encoding="utf-8")
            with self.assertRaisesRegex(LAB07.LabError, "Cannot parse"):
                LAB07.run_scenario(self.root, "scenario-03")
        finally:
            config_path.write_text(original, encoding="utf-8")

    def test_invalid_environment_values_are_rejected(self) -> None:
        path = self.root / "fixtures" / LAB07.ENVIRONMENT_PERMISSIVE
        original = path.read_text(encoding="utf-8")
        try:
            broken = json.loads(original)
            broken["internet_access"] = "maybe"
            path.write_text(json.dumps(broken), encoding="utf-8")
            with self.assertRaisesRegex(LAB07.LabError, "internet_access"):
                LAB07._read_environment(path, "permissive environment")

            broken = json.loads(original)
            broken["allowed_http_methods"] = ["get"]
            path.write_text(json.dumps(broken), encoding="utf-8")
            with self.assertRaisesRegex(LAB07.LabError, "uppercase"):
                LAB07._read_environment(path, "permissive environment")

            broken = json.loads(original)
            broken["agent_internet_access"] = True
            broken["internet_access"] = "off"
            path.write_text(json.dumps(broken), encoding="utf-8")
            with self.assertRaisesRegex(LAB07.LabError, "requires internet access"):
                LAB07._read_environment(path, "permissive environment")
        finally:
            path.write_text(original, encoding="utf-8")

    def test_lab_never_checks_home_codex_path(self) -> None:
        outside_path = Path.home() / ".codex"
        with mock.patch.object(Path, "is_symlink", side_effect=AssertionError("path was inspected")):
            with self.assertRaises(LAB07.LabError):
                LAB07.get_lab_root(outside_path)

    def test_invalid_scenario_and_path_traversal_are_rejected(self) -> None:
        for invalid in ("unknown", "../scenario-01", "../../etc/passwd"):
            with self.assertRaises(LAB07.LabError):
                LAB07.run_scenario(self.root, invalid)
        with self.assertRaises(LAB07.LabError):
            LAB07.get_lab_root(Path.home() / ".codex")
        with self.assertRaises(LAB07.LabError):
            LAB07.get_lab_root(LAB_DIR)

    def test_cleanup_requires_confirmation_and_rejects_aliases(self) -> None:
        with self.assertRaisesRegex(LAB07.LabError, "requires --confirm"):
            LAB07.clean(self.root, confirmed=False)
        self.assertTrue(self.root.exists())

        alias = self.root.parent / f"{self.root.name}-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        try:
            with self.assertRaisesRegex(LAB07.LabError, "symbolic-link"):
                LAB07.clean(alias, confirmed=True)
            self.assertTrue(self.root.exists())
        finally:
            alias.unlink()

        LAB07.clean(self.root, confirmed=True)
        self.assertFalse(self.root.exists())

    def test_cleanup_rejects_unowned_temporary_directory(self) -> None:
        unowned = Path(self.temporary_directory.name) / "codex-lab-07-unowned"
        unowned.mkdir()
        sentinel = unowned / "keep.txt"
        sentinel.write_text("preserve\n", encoding="utf-8")
        with self.assertRaisesRegex(LAB07.LabError, "ownership marker"):
            LAB07.clean(unowned, confirmed=True)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "preserve\n")

    def test_tampered_ownership_marker_is_rejected(self) -> None:
        marker_path = self.root / LAB07.ROOT_MARKER
        original = marker_path.read_text(encoding="utf-8")
        try:
            marker = json.loads(original)
            marker["root_name"] = "codex-lab-07-somewhere-else"
            marker_path.write_text(json.dumps(marker), encoding="utf-8")
            with self.assertRaisesRegex(LAB07.LabError, "ownership marker"):
                LAB07.get_lab_root(self.root)
        finally:
            # Restore the marker so tearDown can clean the lab root normally.
            marker_path.write_text(original, encoding="utf-8")

    def test_lab_runs_without_reading_real_environment_variables(self) -> None:
        """The lab must not depend on ambient environment state for its results."""
        with mock.patch.dict(os.environ, {"HOME": "/nonexistent-home"}, clear=False):
            self.run_scenario("scenario-02")
        record = self.load_results()["results"]["scenario-02"]
        self.assertEqual(
            record["actual_outcome"], "filesystem_boundary_findings_detected"
        )


if __name__ == "__main__":
    unittest.main()
