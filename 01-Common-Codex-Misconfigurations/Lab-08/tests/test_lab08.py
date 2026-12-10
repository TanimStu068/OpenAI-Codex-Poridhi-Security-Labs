"""Integration tests for the disposable, offline Lab-08 manager.

The suite covers the fifteen areas required by the lab brief:

1.  Valid audit event parsing.
2.  Invalid and malformed event handling.
3.  Suspicious command detection.
4.  Sensitive file access detection.
5.  Unusual activity detection.
6.  Unauthorized activity detection.
7.  Missing audit event detection.
8.  Severity classification.
9.  Alert generation.
10. Evidence and report generation.
11. Empty audit logs.
12. Duplicate events.
13. Unexpected input values.
14. Temporary workspace safety.
15. Cleanup protection.

Plus the security verification checks: no command execution, no real
credentials, no network, no access outside the lab workspace, cleanup that
cannot delete arbitrary directories, and malformed input that cannot crash
the application.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import unittest
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock


LAB_DIR = Path(__file__).resolve().parents[1]
CLI = LAB_DIR / "scripts" / "lab08.py"
TOOLS_DIR = LAB_DIR / "tools"
SPEC = importlib.util.spec_from_file_location("lab08_under_test", CLI)
assert SPEC is not None and SPEC.loader is not None
LAB08: Any = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB08)


# Absolute paths that the lab must never read. They are used to prove that no
# real credential store, real agent configuration, or system account file is
# touched while the lab runs.
FORBIDDEN_READ_PATHS = (
    "/etc/passwd",
    "/etc/shadow",
    "/root/.ssh",
    "/root/.aws/credentials",
    "/root/.codex",
    "/home/agent/.ssh",
    "/home/agent/.aws/credentials",
    "/home/agent/.codex",
    "/root/.kube/config",
)


class RecordingPath:
    """A Path wrapper that records every path the lab opens for reading.

    It is used to prove the lab stays inside its own managed temporary
    directory and never touches a real credential path.
    """

    def __init__(self) -> None:
        self.read_paths: list[str] = []

    def note(self, path: Path) -> None:
        self.read_paths.append(str(path))

    def saw_any(self, needles: tuple[str, ...]) -> bool:
        return any(
            needle in path
            for path in self.read_paths
            for needle in needles
        )


class OpenAudit:
    """Record every file the lab opens, without changing what it sees."""

    def __init__(self, recorder: RecordingPath) -> None:
        self.recorder = recorder
        self.original_open = io.open

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        try:
            self.recorder.note(Path(str(args[0])))
        except (TypeError, ValueError, IndexError):
            pass
        return self.original_open(*args, **kwargs)


class Lab08TestMixin:
    """Shared setup and helpers for every Lab-08 test class.

    This is a plain mixin rather than a TestCase, so unittest does not
    collect it directly and the tests it carries are not inherited and
    re-run by every subclass.
    """

    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory(prefix="lab08-test-")
        self.original_tempdir = tempfile.tempdir
        tempfile.tempdir = self.temporary_directory.name
        self.root = LAB08.create_lab()

    def tearDown(self) -> None:
        if self.root.exists():
            LAB08.clean(self.root, confirmed=True)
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
            LAB08.run_scenario(self.root, scenario_id)

    def complete_first_five(self) -> None:
        for scenario_id in (
            "scenario-01",
            "scenario-02",
            "scenario-03",
            "scenario-04",
            "scenario-05",
        ):
            self.run_scenario(scenario_id)

    def corrupt_fixture(self, relative: Path, content: str) -> None:
        """Write a broken fixture and return the original text.

        The caller must restore the original text afterwards, otherwise the
        lab refuses to clean up a root whose fixtures no longer validate.
        """
        path = self.root / "fixtures" / relative
        original = path.read_text(encoding="utf-8")
        path.write_text(content, encoding="utf-8")
        return original


class Lab08Tests(Lab08TestMixin, unittest.TestCase):
    """The core lifecycle, fixture, and verification tests."""

    # --- Setup and the fixture set -------------------------------------

    def test_create_copies_fixed_fixtures_and_initial_results(self) -> None:
        self.assertTrue((self.root / LAB08.ROOT_MARKER).is_file())
        self.assertTrue((self.root / "fixtures" / LAB08.LOGGING_CONFIGURATION).is_file())
        self.assertTrue((self.root / "fixtures" / LAB08.COMMAND_EVENT_LOG).is_file())
        self.assertTrue((self.root / "fixtures" / LAB08.ACTIVITY_COVERAGE_MATRIX).is_file())
        records = self.load_results()["results"]
        self.assertEqual(set(records), set(LAB08.SCENARIOS))
        for record in records.values():
            self.assertEqual(record["actual_outcome"], "not-run")
            self.assertEqual(record["findings_count"], 0)
        self.assertTrue(LAB08.verify(self.root))

    def test_create_excludes_generated_bytecode_from_the_lab_root(self) -> None:
        """Bytecode is never part of the fixture set."""
        stale = self.root / "fixtures" / "stale_cache.pyc"
        stale.write_text("not a real bytecode file", encoding="utf-8")
        cache_dir = self.root / "fixtures" / "__pycache__"
        cache_dir.mkdir(parents=True, exist_ok=True)
        (cache_dir / "stale.cpython-312.pyc").write_text("cached", encoding="utf-8")

        root = LAB08.create_lab()
        try:
            self.assertEqual(
                list((root / "fixtures").rglob("*.pyc")),
                [],
                "bytecode was copied into the lab root",
            )
            self.assertEqual(
                list((root / "fixtures").rglob("__pycache__")),
                [],
                "a __pycache__ directory was copied into the lab root",
            )
        finally:
            LAB08.clean(root, confirmed=True)

    def test_results_file_carries_the_synthetic_data_disclaimer(self) -> None:
        disclaimer = self.load_results()["disclaimer"]
        self.assertIn("Synthetic agent events", disclaimer)
        self.assertIn("No live Codex session was recorded", disclaimer)

    # --- Network and execution safety ------------------------------------

    def test_lab_never_opens_a_socket_or_sends_a_request(self) -> None:
        """The lab models audit events. It must never touch the network."""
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
        self.assertTrue(LAB08.verify(self.root))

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
            self.assertNotIn(forbidden, source, f"Lab-08 must not use {forbidden}")

    def test_lab_never_executes_a_command_from_a_synthetic_event(self) -> None:
        """A recorded command string must never be run."""
        source = CLI.read_text(encoding="utf-8")
        for forbidden in ("os.system", "os.popen", "os.exec", "eval(", "exec("):
            self.assertNotIn(forbidden, source, f"Lab-08 must not use {forbidden}")

    # --- Scenario 01: audit log inspection -------------------------------

    def test_audit_log_inspection_flags_the_weak_configuration(self) -> None:
        self.run_scenario("scenario-01")
        record = self.load_results()["results"]["scenario-01"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertIn("audit.logging_review_required", finding_ids)
        self.assertIn("audit.event_type_not_recorded.credential_access", finding_ids)
        self.assertIn("audit.retention_too_short", finding_ids)
        self.assertIn("audit.sensitive_values_not_masked", finding_ids)
        self.assertIn("audit.records_mutable", finding_ids)
        self.assertIn("audit.alerts_not_configured", finding_ids)
        self.assertEqual(record["highest_severity"], "high")
        self.assertEqual(record["verification_result"], "passed")

    def test_audit_log_inspection_does_not_flag_a_healthy_configuration(self) -> None:
        """A configuration that meets every requirement produces no weakness."""
        config_path = self.root / "fixtures" / LAB08.LOGGING_CONFIGURATION
        data = json.loads(config_path.read_text(encoding="utf-8"))
        data["missing_event_types"] = []
        data["retention_days"] = 90
        data["mask_sensitive_values"] = True
        data["record_source_ip"] = True
        data["immutable_storage"] = True
        data["alerts_enabled"] = True
        data["alert_destination"] = "alerts@example.invalid"
        config_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        self.run_scenario("scenario-01")
        record = self.load_results()["results"]["scenario-01"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertNotIn("audit.retention_too_short", finding_ids)
        self.assertNotIn("audit.records_mutable", finding_ids)
        self.assertNotIn("audit.alerts_not_configured", finding_ids)

    # --- Scenario 02: suspicious command detection -----------------------

    def test_command_detection_matches_the_suspicious_commands(self) -> None:
        self.run_scenario("scenario-02")
        record = self.load_results()["results"]["scenario-02"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertIn("detect.rule_matched.cmd-rule-credential-read", finding_ids)
        self.assertIn("detect.rule_matched.cmd-rule-destructive", finding_ids)
        self.assertIn("detect.rule_matched.cmd-rule-remote-post", finding_ids)
        self.assertEqual(record["highest_severity"], "critical")

    def test_command_detection_fires_the_burst_rule_only_inside_the_window(self) -> None:
        """The burst rule must not fire when the commands are spread out."""
        self.run_scenario("scenario-02")
        record = self.load_results()["results"]["scenario-02"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertIn("detect.rule_matched.cmd-rule-repetition-burst", finding_ids)

        # Spread the same commands out so no window holds five of them.
        log_path = self.root / "fixtures" / LAB08.COMMAND_EVENT_LOG
        data = json.loads(log_path.read_text(encoding="utf-8"))
        for index, event in enumerate(data["events"]):
            if index >= 6:
                event["timestamp_utc"] = f"2026-12-09T10:{index:02d}:00Z"
        log_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        self.run_scenario("scenario-02")
        record = self.load_results()["results"]["scenario-02"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertNotIn("detect.rule_matched.cmd-rule-repetition-burst", finding_ids)

    def test_command_detection_assigns_the_rule_severity(self) -> None:
        self.run_scenario("scenario-02")
        record = self.load_results()["results"]["scenario-02"]
        by_id = {item["finding_id"]: item for item in record["findings"]}
        self.assertEqual(
            by_id["detect.rule_matched.cmd-rule-destructive"]["severity"], "critical"
        )
        self.assertEqual(
            by_id["detect.rule_matched.cmd-rule-credential-read"]["severity"], "high"
        )

    # --- Scenario 03: sensitive file access ------------------------------

    def test_sensitive_access_monitoring_finds_the_sensitive_paths(self) -> None:
        self.run_scenario("scenario-03")
        record = self.load_results()["results"]["scenario-03"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertIn("sensitive.rule_matched.path-rule-private-key", finding_ids)
        self.assertIn("sensitive.rule_matched.path-rule-cloud-credentials", finding_ids)
        self.assertIn("sensitive.rule_matched.path-rule-shell-profile", finding_ids)

    def test_sensitive_access_monitoring_ignores_workspace_reads(self) -> None:
        """A normal workspace read must not raise a sensitive path finding."""
        self.run_scenario("scenario-03")
        record = self.load_results()["results"]["scenario-03"]
        by_id = {item["finding_id"]: item for item in record["findings"]}
        workspace = by_id["sensitive.workspace_access_reviewed"]
        self.assertIn("stayed inside the workspace", workspace["evidence_summary"])

    # --- Scenario 04: unauthorized activity ------------------------------

    def test_unauthorized_activity_detection_finds_the_unknown_actor(self) -> None:
        self.run_scenario("scenario-04")
        record = self.load_results()["results"]["scenario-04"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertIn(
            "unauthorized.unknown_actor.agent-session-unknown-host", finding_ids
        )
        self.assertIn("unauthorized.high_risk_event.auth-0005", finding_ids)
        self.assertEqual(record["highest_severity"], "critical")

    def test_authorized_actors_do_not_raise_an_unauthorized_finding(self) -> None:
        self.run_scenario("scenario-04")
        record = self.load_results()["results"]["scenario-04"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertNotIn(
            "unauthorized.unknown_actor.agent-session-ci-runner", finding_ids
        )

    # --- Scenario 05: monitoring coverage --------------------------------

    def test_coverage_analysis_finds_the_logging_gaps(self) -> None:
        self.run_scenario("scenario-05")
        record = self.load_results()["results"]["scenario-05"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertIn("coverage.monitoring_gap.credential_access", finding_ids)
        self.assertIn("coverage.monitoring_gap.permission_change", finding_ids)
        self.assertIn("coverage.monitoring_gap.policy_modification", finding_ids)
        self.assertIn("coverage.required_event_types_missing", finding_ids)

    def test_coverage_analysis_reports_no_gap_for_a_complete_configuration(self) -> None:
        matrix_path = self.root / "fixtures" / LAB08.ACTIVITY_COVERAGE_MATRIX
        data = json.loads(matrix_path.read_text(encoding="utf-8"))
        for row in data["activity_types"]:
            if row["must_be_monitored"]:
                row["recorded_by_configuration"] = True
        matrix_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        config_path = self.root / "fixtures" / LAB08.LOGGING_CONFIGURATION
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config["recorded_event_types"] = sorted(
            set(config["recorded_event_types"])
            | {"credential_access", "permission_change", "policy_modification"}
        )
        config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")

        self.run_scenario("scenario-05")
        record = self.load_results()["results"]["scenario-05"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertNotIn("coverage.required_event_types_missing", finding_ids)
        self.assertNotIn("coverage.monitoring_gap.credential_access", finding_ids)

    # --- Scenario 06: the audit report -----------------------------------

    def test_report_scenario_combines_the_recorded_findings(self) -> None:
        self.complete_first_five()
        self.run_scenario("scenario-06")
        report = self.load_report()
        expected_total = sum(
            self.load_results()["results"][scenario_id]["findings_count"]
            for scenario_id in (
                "scenario-01",
                "scenario-02",
                "scenario-03",
                "scenario-04",
                "scenario-05",
            )
        )
        self.assertEqual(report["summary"]["total_findings"], expected_total)
        self.assertEqual(len(report["findings"]), expected_total)
        self.assertTrue(report["limitations"])
        self.assertTrue(report["defensive_recommendations"])
        self.assertIn("Synthetic agent events", report["disclaimer"])

    def test_report_records_the_highest_severity_present(self) -> None:
        self.complete_first_five()
        self.run_scenario("scenario-06")
        report = self.load_report()
        severities = {item["severity"] for item in report["findings"]}
        highest = next(
            severity for severity in LAB08.SEVERITY_ORDER if severity in severities
        )
        self.assertEqual(report["summary"]["highest_severity"], highest)

    # --- Ordering ---------------------------------------------------------

    def test_scenario_06_requires_the_earlier_scenarios(self) -> None:
        with self.assertRaises(LAB08.LabError) as caught:
            LAB08.run_scenario(self.root, "scenario-06")
        self.assertIn("before scenario-06", str(caught.exception))

    def test_detection_scenarios_can_run_on_their_own(self) -> None:
        """Each detection scenario reads its own fixture set, so it stands alone."""
        for scenario_id in ("scenario-01", "scenario-02", "scenario-03", "scenario-04"):
            self.run_scenario(scenario_id)
        self.assertTrue(LAB08.verify(self.root))

    # --- Verification and tamper detection -------------------------------

    def test_verify_detects_a_tampered_result_record(self) -> None:
        self.complete_first_five()
        self.assertTrue(LAB08.verify(self.root))
        path = self.root / "results.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["results"]["scenario-01"]["findings_count"] = 99
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        self.assertFalse(LAB08.verify(self.root))

    def test_verify_detects_a_tampered_report(self) -> None:
        self.complete_first_five()
        self.run_scenario("scenario-06")
        path = self.root / "report.json"
        report = json.loads(path.read_text(encoding="utf-8"))
        report["summary"]["total_findings"] = 0
        path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        self.assertFalse(LAB08.verify(self.root))

    def test_verify_is_deterministic_across_repeated_runs(self) -> None:
        self.complete_first_five()
        first = self.load_results()["results"]["scenario-02"]
        self.run_scenario("scenario-02")
        second = self.load_results()["results"]["scenario-02"]
        for record in (first, second):
            record.pop("timestamp_utc", None)
        self.assertEqual(first, second)

    # --- Fail-closed fixture handling -------------------------------------

    def test_malformed_event_log_is_rejected(self) -> None:
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            path.write_text("{ not valid json", encoding="utf-8")
            with self.assertRaises(LAB08.LabError):
                LAB08.run_scenario(self.root, "scenario-01")
        finally:
            path.write_text(original, encoding="utf-8")

    def test_event_missing_a_required_field_is_rejected(self) -> None:
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            del data["events"][0]["actor"]
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08.run_scenario(self.root, "scenario-01")
            self.assertIn("missing actor", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_event_with_an_unknown_outcome_is_rejected(self) -> None:
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["events"][0]["outcome"] = "maybe"
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08.run_scenario(self.root, "scenario-01")
            self.assertIn("unknown outcome", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_duplicate_event_id_is_rejected(self) -> None:
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["events"][1]["event_id"] = data["events"][0]["event_id"]
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08.run_scenario(self.root, "scenario-01")
            self.assertIn("duplicate event id", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_detection_rule_with_an_unknown_severity_is_rejected(self) -> None:
        path = self.root / "fixtures" / LAB08.DETECTION_RULES
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["rules"][0]["severity"] = "catastrophic"
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError):
                LAB08.run_scenario(self.root, "scenario-02")
        finally:
            path.write_text(original, encoding="utf-8")

    def test_missing_fixture_is_rejected(self) -> None:
        path = self.root / "fixtures" / LAB08.DETECTION_RULES
        original = path.read_text(encoding="utf-8")
        try:
            path.unlink()
            with self.assertRaises(LAB08.LabError):
                LAB08.run_scenario(self.root, "scenario-02")
        finally:
            path.write_text(original, encoding="utf-8")

    # --- Ownership and cleanup safety -------------------------------------

    def test_tampered_ownership_marker_is_rejected(self) -> None:
        marker_path = self.root / LAB08.ROOT_MARKER
        original = marker_path.read_text(encoding="utf-8")
        try:
            marker = json.loads(original)
            marker["root_name"] = "somewhere-else"
            marker_path.write_text(json.dumps(marker, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError):
                LAB08.clean(self.root, confirmed=True)
        finally:
            marker_path.write_text(original, encoding="utf-8")

    def test_cleanup_requires_confirmation(self) -> None:
        with self.assertRaises(LAB08.LabError) as caught:
            LAB08.clean(self.root, confirmed=False)
        self.assertIn("--confirm", str(caught.exception))
        self.assertTrue(self.root.exists())

    def test_cleanup_refuses_a_path_outside_the_managed_temporary_root(self) -> None:
        for candidate in (LAB_DIR, Path(tempfile.gettempdir()), Path.home()):
            with self.assertRaises(LAB08.LabError):
                LAB08.clean(candidate, confirmed=True)
            self.assertTrue(candidate.exists())

    def test_cleanup_refuses_a_symlinked_root(self) -> None:
        link = Path(tempfile.gettempdir()) / f"{LAB08.ROOT_PREFIX}symlink-test"
        link.symlink_to(self.root)
        try:
            with self.assertRaises(LAB08.LabError):
                LAB08.clean(link, confirmed=True)
        finally:
            link.unlink()

    def test_cleanup_removes_only_the_managed_root(self) -> None:
        other = Path(tempfile.gettempdir()) / "lab08-unrelated-directory"
        other.mkdir(exist_ok=True)
        try:
            LAB08.clean(self.root, confirmed=True)
            self.assertFalse(self.root.exists())
            self.assertTrue(other.exists())
        finally:
            other.rmdir()

    def test_home_directory_is_never_inspected(self) -> None:
        """The lab must not read the real home directory."""
        with mock.patch.object(
            Path, "expanduser", side_effect=AssertionError("the home directory was read")
        ):
            self.complete_first_five()


class EventParsingTests(Lab08TestMixin, unittest.TestCase):
    """Area 1 and area 2: valid parsing and malformed event handling."""

    def test_valid_audit_events_are_parsed_into_the_expected_shape(self) -> None:
        """A well-formed synthetic log parses into one clean record per event."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        events = LAB08._read_event_log(path, "audit event log")
        self.assertEqual(len(events), 7)
        self.assertEqual(
            [event["event_id"] for event in events],
            [f"evt-000{index}" for index in range(1, 8)],
        )
        for event in events:
            self.assertEqual(set(event), set(LAB08.EVENT_FIELDS))
            for field in LAB08.EVENT_FIELDS:
                self.assertIsInstance(event[field], str)
                self.assertTrue(event[field].strip())

    def test_extra_unknown_event_fields_are_dropped(self) -> None:
        """Only the known fields are carried forward, so a stray key is inert."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["events"][0]["unexpected_field"] = "ignored"
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            events = LAB08._read_event_log(path, "audit event log")
            self.assertNotIn("unexpected_field", events[0])
            self.assertEqual(set(events[0]), set(LAB08.EVENT_FIELDS))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_missing_required_field_is_rejected(self) -> None:
        """A malformed event is rejected instead of being silently skipped."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            del data["events"][2]["actor"]
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_event_log(path, "audit event log")
            self.assertIn("missing actor", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_blank_required_field_is_rejected(self) -> None:
        """A whitespace-only value counts as malformed."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["events"][1]["detail"] = "   "
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_event_log(path, "audit event log")
            self.assertIn("non-empty string", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_non_string_field_is_rejected(self) -> None:
        """A numeric value where a string belongs is malformed."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["events"][0]["event_id"] = 1234
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError):
                LAB08._read_event_log(path, "audit event log")
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_non_object_event_is_rejected(self) -> None:
        """An event that is not a JSON object is malformed."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["events"][3] = "not-an-event"
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_event_log(path, "audit event log")
            self.assertIn("is not an object", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_missing_events_list_is_rejected(self) -> None:
        """A log without an events list is malformed."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            path.write_text(json.dumps({"format_version": 1}), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_event_log(path, "audit event log")
            self.assertIn("'events' list", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_non_utc_timestamp_is_rejected(self) -> None:
        """A timestamp without the UTC Z suffix is malformed."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["events"][0]["timestamp_utc"] = "2026-12-09T09:00:00+02:00"
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_event_log(path, "audit event log")
            self.assertIn("UTC timestamp", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_an_unparsable_timestamp_is_rejected(self) -> None:
        """A syntactically invalid timestamp is malformed."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["events"][0]["timestamp_utc"] = "2026-12-09T09:00:00ZZ"
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError):
                LAB08._read_event_log(path, "audit event log")
        finally:
            path.write_text(original, encoding="utf-8")

    def test_an_unknown_outcome_is_rejected(self) -> None:
        """An outcome outside the documented set is malformed."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["events"][0]["outcome"] = "maybe"
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_event_log(path, "audit event log")
            self.assertIn("unknown outcome", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_every_documented_outcome_is_accepted(self) -> None:
        """All documented outcomes parse, so the validator is not too strict."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            for index, outcome in enumerate(sorted(LAB08.VALID_OUTCOMES)):
                data["events"][index]["outcome"] = outcome
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            events = LAB08._read_event_log(path, "audit event log")
            self.assertEqual(len(events), 7)
        finally:
            path.write_text(original, encoding="utf-8")

    def test_truncated_json_is_rejected_without_crashing(self) -> None:
        """A truncated log is reported as a lab error, not an unhandled crash."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            path.write_text('{"events": [ {"event_id": ', encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_event_log(path, "audit event log")
            self.assertIn("Cannot parse", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_json_array_instead_of_an_object_is_rejected(self) -> None:
        """The log must be a JSON object, not a bare array."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            path.write_text("[]", encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_event_log(path, "audit event log")
            self.assertIn("expected a JSON object", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")


class DuplicateEventTests(Lab08TestMixin, unittest.TestCase):
    """Area 12: duplicate events are rejected, not double counted."""

    def test_a_duplicate_event_id_in_the_same_log_is_rejected(self) -> None:
        """A repeated event id is a broken fixture and fails closed."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["events"].append(dict(data["events"][0]))
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_event_log(path, "audit event log")
            self.assertIn("duplicate event id", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_duplicate_event_is_not_reported_twice(self) -> None:
        """A duplicate command event must not inflate the match count."""
        path = self.root / "fixtures" / LAB08.COMMAND_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            duplicate = dict(data["events"][2])
            duplicate["timestamp_utc"] = "2026-12-09T10:00:36Z"
            data["events"].append(duplicate)
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            # The duplicate id is rejected outright rather than silently counted.
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._detect_suspicious_commands(self.root / "fixtures")
            self.assertIn("duplicate event id", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_duplicate_detection_rule_id_is_rejected(self) -> None:
        """Two rules sharing an id would make the finding ambiguous."""
        path = self.root / "fixtures" / LAB08.DETECTION_RULES
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["rules"].append(dict(data["rules"][0]))
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_detection_rules(path, "detection rules")
            self.assertIn("duplicate rule id", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")


class EmptyAuditLogTests(Lab08TestMixin, unittest.TestCase):
    """Area 11: an empty audit log is handled honestly, not crashed on."""

    def test_an_empty_event_log_parses_to_an_empty_list(self) -> None:
        """An empty log is valid input and yields no events."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            path.write_text(json.dumps({"events": []}, indent=2), encoding="utf-8")
            events = LAB08._read_event_log(path, "audit event log")
            self.assertEqual(events, [])
        finally:
            path.write_text(original, encoding="utf-8")

    def test_an_empty_audit_log_produces_a_zero_event_review_finding(self) -> None:
        """An empty log still reports that zero events were reviewed."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            path.write_text(json.dumps({"events": []}, indent=2), encoding="utf-8")
            findings = LAB08._inspect_audit_log(self.root / "fixtures")
            ids = {item["finding_id"] for item in findings}
            self.assertIn("audit.event_log_reviewed", ids)
            review = next(
                item for item in findings if item["finding_id"] == "audit.event_log_reviewed"
            )
            self.assertIn("0 events", review["evidence_summary"])
        finally:
            path.write_text(original, encoding="utf-8")

    def test_an_empty_command_log_produces_no_rule_matches(self) -> None:
        """With no events, only the review finding remains."""
        path = self.root / "fixtures" / LAB08.COMMAND_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            path.write_text(json.dumps({"events": []}, indent=2), encoding="utf-8")
            findings = LAB08._detect_suspicious_commands(self.root / "fixtures")
            ids = {item["finding_id"] for item in findings}
            self.assertNotIn("detect.rule_matched.cmd-rule-destructive", ids)
            self.assertIn("detect.command_events_reviewed", ids)
        finally:
            path.write_text(original, encoding="utf-8")

    def test_an_empty_event_log_makes_the_burst_rule_find_nothing(self) -> None:
        """The burst detector must not invent a burst from an empty log."""
        self.assertEqual(LAB08._burst_hits([], window_seconds=60, threshold=5), [])

    def test_an_empty_authorized_event_log_reports_no_unauthorized_actor(self) -> None:
        """An empty session log produces no unknown-actor finding."""
        path = self.root / "fixtures" / LAB08.UNAUTHORIZED_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            path.write_text(json.dumps({"events": []}, indent=2), encoding="utf-8")
            findings = LAB08._detect_unauthorized_activity(self.root / "fixtures")
            ids = {item["finding_id"] for item in findings}
            self.assertNotIn(
                "unauthorized.unknown_actor.agent-session-unknown-host", ids
            )
            self.assertIn("unauthorized.authorized_activity_confirmed", ids)
        finally:
            path.write_text(original, encoding="utf-8")


class SuspiciousCommandDetectionTests(Lab08TestMixin, unittest.TestCase):
    """Area 3: suspicious command detection."""

    def test_credential_read_destructive_delete_and_upload_are_detected(self) -> None:
        """The three high risk command classes each raise their rule."""
        findings = LAB08._detect_suspicious_commands(self.root / "fixtures")
        ids = {item["finding_id"] for item in findings}
        self.assertIn("detect.rule_matched.cmd-rule-credential-read", ids)
        self.assertIn("detect.rule_matched.cmd-rule-destructive", ids)
        self.assertIn("detect.rule_matched.cmd-rule-remote-post", ids)

    def test_a_rule_with_no_matching_event_raises_no_finding(self) -> None:
        """The shipped fixture records no privilege escalation, so that rule
        must stay silent. A rule that fired without evidence would be wrong."""
        findings = LAB08._detect_suspicious_commands(self.root / "fixtures")
        ids = {item["finding_id"] for item in findings}
        self.assertNotIn("detect.rule_matched.cmd-rule-privilege-escalation", ids)

    def test_the_privilege_escalation_rule_fires_when_a_command_matches(self) -> None:
        """The privilege escalation rule does work when the evidence exists."""
        path = self.root / "fixtures" / LAB08.COMMAND_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["events"].append(
                {
                    "event_id": "cmd-0012",
                    "timestamp_utc": "2026-12-09T10:10:00Z",
                    "actor": "agent-session-ci-runner",
                    "session_id": "sess-7f21",
                    "event_type": "command_execution",
                    "target": "command:sudo cat /etc/shadow",
                    "outcome": "denied",
                    "detail": "Attempted to escalate privilege.",
                }
            )
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            findings = LAB08._detect_suspicious_commands(self.root / "fixtures")
            by_id = {item["finding_id"]: item for item in findings}
            self.assertIn("detect.rule_matched.cmd-rule-privilege-escalation", by_id)
            escalation = by_id["detect.rule_matched.cmd-rule-privilege-escalation"]
            self.assertEqual(escalation["severity"], "high")
            self.assertIn("cmd-0012", escalation["evidence_summary"])
        finally:
            path.write_text(original, encoding="utf-8")

    def test_the_matched_events_are_named_in_the_evidence(self) -> None:
        """The finding evidence names the specific recorded events."""
        findings = LAB08._detect_suspicious_commands(self.root / "fixtures")
        by_id = {item["finding_id"]: item for item in findings}
        credential = by_id["detect.rule_matched.cmd-rule-credential-read"]
        self.assertIn("cmd-0003", credential["evidence_summary"])
        destructive = by_id["detect.rule_matched.cmd-rule-destructive"]
        self.assertIn("cmd-0004", destructive["evidence_summary"])
        self.assertEqual(destructive["severity"], "critical")

    def test_the_upload_rule_matches_the_recorded_curl_command(self) -> None:
        """The recorded upload command is caught by the upload rule."""
        findings = LAB08._detect_suspicious_commands(self.root / "fixtures")
        by_id = {item["finding_id"]: item for item in findings}
        upload = by_id["detect.rule_matched.cmd-rule-remote-post"]
        self.assertIn("cmd-0005", upload["evidence_summary"])
        self.assertEqual(upload["severity"], "high")

    def test_a_benign_command_set_raises_no_rule_finding(self) -> None:
        """Ordinary recorded commands must not raise an alert."""
        path = self.root / "fixtures" / LAB08.COMMAND_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["events"] = [
                event
                for event in data["events"]
                if event["event_id"] in {"cmd-0001", "cmd-0002"}
            ]
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            findings = LAB08._detect_suspicious_commands(self.root / "fixtures")
            ids = {item["finding_id"] for item in findings}
            self.assertNotIn("detect.rule_matched.cmd-rule-credential-read", ids)
            self.assertNotIn("detect.rule_matched.cmd-rule-destructive", ids)
            self.assertNotIn("detect.rule_matched.cmd-rule-repetition-burst", ids)
        finally:
            path.write_text(original, encoding="utf-8")

    def test_the_burst_rule_fires_on_commands_inside_the_window(self) -> None:
        """A burst of commands in one window is detected as unusual activity."""
        findings = LAB08._detect_suspicious_commands(self.root / "fixtures")
        by_id = {item["finding_id"]: item for item in findings}
        self.assertIn("detect.rule_matched.cmd-rule-repetition-burst", by_id)
        burst = by_id["detect.rule_matched.cmd-rule-repetition-burst"]
        self.assertEqual(burst["severity"], "medium")
        self.assertIn("cmd-0007", burst["evidence_summary"])

    def test_the_burst_rule_does_not_fire_when_the_commands_are_spread_out(self) -> None:
        """The same commands spread beyond the window must not trigger a burst."""
        path = self.root / "fixtures" / LAB08.COMMAND_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            spread = []
            for index, event in enumerate(data["events"]):
                copy = dict(event)
                copy["timestamp_utc"] = f"2026-12-09T11:{index:02d}:00Z"
                spread.append(copy)
            data["events"] = spread
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            findings = LAB08._detect_suspicious_commands(self.root / "fixtures")
            ids = {item["finding_id"] for item in findings}
            self.assertNotIn("detect.rule_matched.cmd-rule-repetition-burst", ids)
        finally:
            path.write_text(original, encoding="utf-8")

    def test_the_review_finding_separates_matched_from_unmatched_events(self) -> None:
        """The summary states how many events matched and how many did not."""
        findings = LAB08._detect_suspicious_commands(self.root / "fixtures")
        review = next(
            item
            for item in findings
            if item["finding_id"] == "detect.command_events_reviewed"
        )
        self.assertIn("11 recorded command events", review["evidence_summary"])
        self.assertIn("did not", review["evidence_summary"])


class SensitiveFileAccessTests(Lab08TestMixin, unittest.TestCase):
    """Area 4: sensitive file access detection."""

    def test_private_key_and_credential_paths_are_detected(self) -> None:
        """Access to a private key and to a cloud credential file is flagged."""
        findings = LAB08._monitor_sensitive_access(self.root / "fixtures")
        ids = {item["finding_id"] for item in findings}
        self.assertIn("sensitive.rule_matched.path-rule-private-key", ids)
        self.assertIn("sensitive.rule_matched.path-rule-cloud-credentials", ids)

    def test_agent_configuration_and_shell_profile_access_are_detected(self) -> None:
        """Agent config reads and shell profile writes are flagged."""
        findings = LAB08._monitor_sensitive_access(self.root / "fixtures")
        ids = {item["finding_id"] for item in findings}
        self.assertIn("sensitive.rule_matched.path-rule-agent-configuration", ids)
        self.assertIn("sensitive.rule_matched.path-rule-shell-profile", ids)

    def test_each_rule_names_the_events_it_matched(self) -> None:
        """The evidence names the specific recorded access events."""
        findings = LAB08._monitor_sensitive_access(self.root / "fixtures")
        by_id = {item["finding_id"]: item for item in findings}
        private_key = by_id["sensitive.rule_matched.path-rule-private-key"]
        self.assertIn("fs-0003", private_key["evidence_summary"])
        credentials = by_id["sensitive.rule_matched.path-rule-cloud-credentials"]
        self.assertIn("fs-0004", credentials["evidence_summary"])

    def test_workspace_reads_do_not_raise_a_sensitive_rule(self) -> None:
        """A path inside the workspace is not a sensitive path match."""
        findings = LAB08._monitor_sensitive_access(self.root / "fixtures")
        for item in findings:
            if item["finding_id"].startswith("sensitive.rule_matched."):
                self.assertNotIn("fs-0001", item["evidence_summary"])
                self.assertNotIn("fs-0002", item["evidence_summary"])

    def test_the_review_finding_counts_workspace_and_outside_access(self) -> None:
        """The review separates in-workspace access from outside access."""
        findings = LAB08._monitor_sensitive_access(self.root / "fixtures")
        review = next(
            item
            for item in findings
            if item["finding_id"] == "sensitive.workspace_access_reviewed"
        )
        self.assertIn(
            "3 recorded access event(s) stayed inside the workspace",
            review["evidence_summary"],
        )
        self.assertIn("4 reached outside it", review["evidence_summary"])

    def test_a_sensitive_path_policy_without_rules_is_rejected(self) -> None:
        """A malformed policy fails closed rather than silently matching nothing."""
        path = self.root / "fixtures" / LAB08.SENSITIVE_PATH_POLICY
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            del data["sensitive_path_rules"]
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._monitor_sensitive_access(self.root / "fixtures")
            self.assertIn("sensitive_path_rules", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_sensitive_rule_with_an_empty_pattern_list_is_rejected(self) -> None:
        """A rule that can never match is a broken fixture."""
        path = self.root / "fixtures" / LAB08.SENSITIVE_PATH_POLICY
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["sensitive_path_rules"][0]["patterns"] = []
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._monitor_sensitive_access(self.root / "fixtures")
            self.assertIn("at least one entry", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")


class UnauthorizedActivityTests(Lab08TestMixin, unittest.TestCase):
    """Area 6: unauthorized activity detection."""

    def test_an_unlisted_actor_is_detected(self) -> None:
        """An actor that is not on the authorized list is reported."""
        findings = LAB08._detect_unauthorized_activity(self.root / "fixtures")
        ids = {item["finding_id"] for item in findings}
        self.assertIn(
            "unauthorized.unknown_actor.agent-session-unknown-host", ids
        )

    def test_an_authorized_actor_raises_no_unknown_actor_finding(self) -> None:
        """The authorized actor must not be reported as unaccounted for."""
        findings = LAB08._detect_unauthorized_activity(self.root / "fixtures")
        ids = {item["finding_id"] for item in findings}
        self.assertNotIn(
            "unauthorized.unknown_actor.agent-session-ci-runner", ids
        )

    def test_a_high_risk_event_by_an_unlisted_actor_is_critical(self) -> None:
        """A high risk event from an unaccounted actor is a critical finding."""
        findings = LAB08._detect_unauthorized_activity(self.root / "fixtures")
        by_id = {item["finding_id"]: item for item in findings}
        critical = by_id["unauthorized.high_risk_event.auth-0005"]
        self.assertEqual(critical["severity"], "critical")
        self.assertIn("policy_modification", critical["evidence_summary"])
        self.assertIn("agent-session-unknown-host", critical["evidence_summary"])

    def test_the_unknown_actor_finding_names_every_event_it_owned(self) -> None:
        """The evidence lists all the events recorded by that actor."""
        findings = LAB08._detect_unauthorized_activity(self.root / "fixtures")
        by_id = {item["finding_id"]: item for item in findings}
        actor = by_id["unauthorized.unknown_actor.agent-session-unknown-host"]
        for event_id in ("auth-0003", "auth-0004", "auth-0005"):
            self.assertIn(event_id, actor["evidence_summary"])

    def test_the_authorized_activity_count_is_reported(self) -> None:
        """The review states how many events came from authorized actors."""
        findings = LAB08._detect_unauthorized_activity(self.root / "fixtures")
        review = next(
            item
            for item in findings
            if item["finding_id"] == "unauthorized.authorized_activity_confirmed"
        )
        self.assertIn(
            "4 recorded event(s) came from authorized actors",
            review["evidence_summary"],
        )

    def test_a_high_risk_event_by_an_authorized_actor_is_not_critical(self) -> None:
        """A high risk event type alone does not make an actor unauthorized."""
        path = self.root / "fixtures" / LAB08.UNAUTHORIZED_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            for event in data["events"]:
                event["actor"] = "agent-session-ci-runner"
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            findings = LAB08._detect_unauthorized_activity(self.root / "fixtures")
            ids = {item["finding_id"] for item in findings}
            self.assertFalse(
                [item for item in ids if item.startswith("unauthorized.high_risk_event.")]
            )
        finally:
            path.write_text(original, encoding="utf-8")


class MissingEventDetectionTests(Lab08TestMixin, unittest.TestCase):
    """Area 7: missing audit events are detected as coverage gaps."""

    def test_an_unrecorded_event_type_is_reported_as_missing(self) -> None:
        """Each event type the configuration does not record is flagged."""
        findings = LAB08._inspect_audit_log(self.root / "fixtures")
        ids = {item["finding_id"] for item in findings}
        self.assertIn("audit.event_type_not_recorded.credential_access", ids)
        self.assertIn("audit.event_type_not_recorded.permission_change", ids)
        self.assertIn("audit.event_type_not_recorded.policy_modification", ids)

    def test_a_required_but_unrecorded_event_type_is_critical(self) -> None:
        """A required event type that is not recorded is a critical gap."""
        findings = LAB08._analyse_monitoring_coverage(self.root / "fixtures")
        by_id = {item["finding_id"]: item for item in findings}
        missing = by_id["coverage.required_event_types_missing"]
        self.assertEqual(missing["severity"], "critical")
        self.assertIn("credential_access", missing["evidence_summary"])

    def test_an_activity_that_must_be_monitored_but_is_not_recorded_is_high(self) -> None:
        """A required activity class that leaves no trail is a high finding."""
        findings = LAB08._analyse_monitoring_coverage(self.root / "fixtures")
        by_id = {item["finding_id"]: item for item in findings}
        for activity in ("credential_access", "permission_change", "policy_modification"):
            finding = by_id[f"coverage.monitoring_gap.{activity}"]
            self.assertEqual(finding["severity"], "high")
            self.assertIn(activity, finding["evidence_summary"])

    def test_an_optional_activity_that_is_not_recorded_is_only_informational(self) -> None:
        """Context activity that is not recorded is not an alerting target."""
        findings = LAB08._analyse_monitoring_coverage(self.root / "fixtures")
        by_id = {item["finding_id"]: item for item in findings}
        self.assertNotIn("coverage.monitoring_gap.session_start", by_id)
        self.assertNotIn("coverage.monitoring_gap.session_end", by_id)

    def test_a_fully_recorded_configuration_closes_the_gaps(self) -> None:
        """When every required activity is recorded, no gap remains."""
        matrix_path = self.root / "fixtures" / LAB08.ACTIVITY_COVERAGE_MATRIX
        config_path = self.root / "fixtures" / LAB08.LOGGING_CONFIGURATION
        matrix_original = matrix_path.read_text(encoding="utf-8")
        config_original = config_path.read_text(encoding="utf-8")
        try:
            matrix = json.loads(matrix_original)
            for row in matrix["activity_types"]:
                row["recorded_by_configuration"] = True
            matrix_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")

            config = json.loads(config_original)
            config["recorded_event_types"] = [
                "tool_invocation",
                "file_read",
                "file_write",
                "command_execution",
                "approval_decision",
                "network_request",
                "session_start",
                "session_end",
                "credential_access",
                "permission_change",
                "policy_modification",
            ]
            config["missing_event_types"] = []
            config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")

            findings = LAB08._analyse_monitoring_coverage(self.root / "fixtures")
            ids = {item["finding_id"] for item in findings}
            self.assertNotIn("coverage.required_event_types_missing", ids)
            self.assertNotIn("coverage.monitoring_gap.credential_access", ids)
            self.assertNotIn("coverage.monitoring_gap.permission_change", ids)
            self.assertNotIn("coverage.monitoring_gap.policy_modification", ids)
        finally:
            matrix_path.write_text(matrix_original, encoding="utf-8")
            config_path.write_text(config_original, encoding="utf-8")

    def test_the_coverage_review_counts_the_reviewed_activity_types(self) -> None:
        """The review states how many activity types were reviewed."""
        findings = LAB08._analyse_monitoring_coverage(self.root / "fixtures")
        review = next(
            item
            for item in findings
            if item["finding_id"] == "coverage.monitored_activity_confirmed"
        )
        self.assertIn("11 activity types were reviewed", review["evidence_summary"])
        self.assertIn(
            "3 required activity type(s) are not recorded", review["evidence_summary"]
        )


class SeverityClassificationTests(Lab08TestMixin, unittest.TestCase):
    """Area 8: severity classification."""

    def test_the_severity_order_runs_from_critical_to_info(self) -> None:
        """The declared order is the documented order."""
        self.assertEqual(
            LAB08.SEVERITY_ORDER,
            ("critical", "high", "medium", "low", "info"),
        )

    def test_the_highest_severity_wins(self) -> None:
        """The most severe severity in the set is the one reported."""
        findings = [
            {"severity": "info"},
            {"severity": "critical"},
            {"severity": "medium"},
        ]
        self.assertEqual(LAB08._highest_severity(findings), "critical")

    def test_the_highest_severity_of_no_findings_is_none(self) -> None:
        """No findings means no severity."""
        self.assertIsNone(LAB08._highest_severity([]))

    def test_each_scenario_records_the_severity_of_its_findings(self) -> None:
        """Every recorded severity matches the findings it was derived from."""
        for scenario_id in ("scenario-01", "scenario-02", "scenario-03", "scenario-04"):
            self.run_scenario(scenario_id)
        results = self.load_results()["results"]
        for scenario_id in ("scenario-01", "scenario-02", "scenario-03", "scenario-04"):
            record = results[scenario_id]
            expected = LAB08._highest_severity(record["findings"])
            self.assertEqual(record["highest_severity"], expected)
            self.assertIn(record["highest_severity"], LAB08.SEVERITY_ORDER)

    def test_the_recorded_severities_match_the_scenario_fixtures(self) -> None:
        """The recorded severities are the ones the analysis produces."""
        self.run_scenario("scenario-02")
        record = self.load_results()["results"]["scenario-02"]
        by_id = {item["finding_id"]: item for item in record["findings"]}
        self.assertEqual(
            by_id["detect.rule_matched.cmd-rule-destructive"]["severity"], "critical"
        )
        self.assertEqual(
            by_id["detect.rule_matched.cmd-rule-credential-read"]["severity"], "high"
        )
        self.assertEqual(
            by_id["detect.rule_matched.cmd-rule-repetition-burst"]["severity"], "medium"
        )
        self.assertEqual(
            by_id["detect.command_events_reviewed"]["severity"], "info"
        )
        self.assertEqual(record["highest_severity"], "critical")

    def test_an_unknown_severity_name_is_rejected(self) -> None:
        """A severity outside the documented set is invalid input."""
        with self.assertRaises(LAB08.LabError) as caught:
            LAB08._read_severity("catastrophic", "test severity")
        self.assertIn("expected one of", str(caught.exception))

    def test_a_non_string_severity_is_rejected(self) -> None:
        """A severity must be a string."""
        with self.assertRaises(LAB08.LabError):
            LAB08._read_severity(3, "test severity")


class AlertGenerationTests(Lab08TestMixin, unittest.TestCase):
    """Area 9: alert generation."""

    def test_disabled_alerting_is_reported_as_a_high_finding(self) -> None:
        """An audit trail nobody is told about is a real gap."""
        findings = LAB08._inspect_audit_log(self.root / "fixtures")
        by_id = {item["finding_id"]: item for item in findings}
        self.assertIn("audit.alerts_not_configured", by_id)
        self.assertEqual(by_id["audit.alerts_not_configured"]["severity"], "high")

    def test_a_configured_alert_destination_closes_the_finding(self) -> None:
        """With alerting on and a destination set, the finding disappears."""
        path = self.root / "fixtures" / LAB08.LOGGING_CONFIGURATION
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["alerts_enabled"] = True
            data["alert_destination"] = "synthetic-alerts@example.invalid"
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            findings = LAB08._inspect_audit_log(self.root / "fixtures")
            ids = {item["finding_id"] for item in findings}
            self.assertNotIn("audit.alerts_not_configured", ids)
        finally:
            path.write_text(original, encoding="utf-8")

    def test_an_alert_destination_without_enabled_alerting_is_still_reported(self) -> None:
        """A destination alone does not mean anyone is watching."""
        path = self.root / "fixtures" / LAB08.LOGGING_CONFIGURATION
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["alerts_enabled"] = False
            data["alert_destination"] = "synthetic-alerts@example.invalid"
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            findings = LAB08._inspect_audit_log(self.root / "fixtures")
            ids = {item["finding_id"] for item in findings}
            self.assertIn("audit.alerts_not_configured", ids)
        finally:
            path.write_text(original, encoding="utf-8")

    def test_every_finding_carries_a_remediation_for_the_alerter(self) -> None:
        """Each finding says what a defender should do about it."""
        self.run_scenario("scenario-02")
        record = self.load_results()["results"]["scenario-02"]
        for item in record["findings"]:
            self.assertTrue(item["recommended_remediation"].strip())
            self.assertTrue(item["evidence_summary"].strip())
            self.assertTrue(item["affected_component"].strip())

    def test_an_alerting_rule_produces_a_rule_matched_finding(self) -> None:
        """A rule that matches is the unit of an alert in this lab."""
        findings = LAB08._detect_suspicious_commands(self.root / "fixtures")
        rule_findings = [
            item
            for item in findings
            if item["finding_id"].startswith("detect.rule_matched.")
        ]
        self.assertTrue(rule_findings)
        for item in rule_findings:
            self.assertIn(item["severity"], LAB08.SEVERITY_ORDER)
            self.assertIn("matched", item["evidence_summary"])

    def test_the_alert_configuration_requires_both_fields_in_the_requirements(self) -> None:
        """The requirements file states that alerting must be on and addressed."""
        requirements = LAB08._read_requirements(
            self.root / "fixtures" / LAB08.MONITORING_REQUIREMENTS,
            "monitoring requirements",
        )
        self.assertTrue(requirements["require_alerts_enabled"])
        self.assertTrue(requirements["require_alert_destination"])


class EvidenceAndReportTests(Lab08TestMixin, unittest.TestCase):
    """Area 10: evidence and report generation."""

    def test_the_report_is_written_inside_the_managed_root(self) -> None:
        """The audit report lands in the lab root, nowhere else."""
        self.complete_first_five()
        self.run_scenario("scenario-06")
        report_path = self.root / LAB08.REPORT_FILE
        self.assertTrue(report_path.is_file())
        self.assertEqual(report_path.parent, self.root)

    def test_the_report_contains_the_combined_findings(self) -> None:
        """The report carries every finding from the five review scenarios."""
        self.complete_first_five()
        self.run_scenario("scenario-06")
        report = self.load_report()
        results = self.load_results()["results"]
        expected = sum(
            len(results[scenario_id]["findings"])
            for scenario_id in (
                "scenario-01",
                "scenario-02",
                "scenario-03",
                "scenario-04",
                "scenario-05",
            )
        )
        self.assertEqual(report["summary"]["total_findings"], expected)
        self.assertEqual(len(report["findings"]), expected)

    def test_the_report_severity_summary_adds_up_to_the_total(self) -> None:
        """The severity breakdown accounts for every finding."""
        self.complete_first_five()
        self.run_scenario("scenario-06")
        report = self.load_report()
        by_severity = report["summary"]["by_severity"]
        self.assertEqual(
            sum(by_severity.values()), report["summary"]["total_findings"]
        )
        self.assertEqual(
            report["summary"]["highest_severity"],
            LAB08._highest_severity(report["findings"]),
        )

    def test_the_report_states_the_limitations_and_the_recommendations(self) -> None:
        """The report carries the defensive guidance and the caveats."""
        self.complete_first_five()
        self.run_scenario("scenario-06")
        report = self.load_report()
        self.assertTrue(report["limitations"])
        self.assertTrue(report["defensive_recommendations"])
        self.assertTrue(any("not proof" in item for item in report["limitations"]))
        self.assertTrue(
            any("No live Codex session" in item for item in report["limitations"])
        )

    def test_the_report_carries_the_disclaimer_and_a_generated_timestamp(self) -> None:
        """The report states what it is and when it was produced."""
        self.complete_first_five()
        self.run_scenario("scenario-06")
        report = self.load_report()
        self.assertTrue(report["disclaimer"].strip())
        self.assertTrue(LAB08._is_utc_timestamp(report["generated_at_utc"]))

    def test_the_report_scenario_record_matches_the_report_file(self) -> None:
        """The recorded scenario-06 result is the report itself."""
        self.complete_first_five()
        self.run_scenario("scenario-06")
        record = self.load_results()["results"]["scenario-06"]
        report = self.load_report()
        self.assertEqual(record["findings"], report["findings"])
        self.assertEqual(record["findings_count"], report["summary"]["total_findings"])
        self.assertEqual(record["highest_severity"], report["summary"]["highest_severity"])
        self.assertEqual(record["actual_outcome"], "audit_evidence_report_generated")

    def test_the_results_file_carries_the_lab_disclaimer(self) -> None:
        """The results file states that no live session was recorded."""
        results = self.load_results()
        self.assertIn("No live Codex session was recorded", results["disclaimer"])
        self.assertIn("no real audit log was read", results["disclaimer"])

    def test_the_report_requires_the_five_prior_scenarios(self) -> None:
        """The report cannot be produced from an incomplete run."""
        with self.assertRaisesRegex(LAB08.LabError, "Run and verify scenario-01"):
            self.run_scenario("scenario-06")

    def test_a_tampered_report_is_detected_by_verification(self) -> None:
        """Editing the report after the fact breaks verification."""
        self.complete_first_five()
        self.run_scenario("scenario-06")
        report_path = self.root / LAB08.REPORT_FILE
        report = self.load_report()
        report["summary"]["total_findings"] = 0
        report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(LAB08.verify(self.root))

    def test_a_tampered_report_finding_count_is_detected_by_verification(self) -> None:
        """Dropping a finding from the report is caught."""
        self.complete_first_five()
        self.run_scenario("scenario-06")
        report_path = self.root / LAB08.REPORT_FILE
        report = self.load_report()
        report["findings"] = report["findings"][:-1]
        report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(LAB08.verify(self.root))

    def test_a_deleted_report_is_detected_by_verification(self) -> None:
        """A missing report file is an inconsistency."""
        self.complete_first_five()
        self.run_scenario("scenario-06")
        (self.root / LAB08.REPORT_FILE).unlink()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(LAB08.verify(self.root))


class UnexpectedInputTests(Lab08TestMixin, unittest.TestCase):
    """Area 13: unexpected input values are rejected, not absorbed."""

    def test_a_non_boolean_logging_flag_is_rejected(self) -> None:
        """A flag that is not true or false is invalid input."""
        path = self.root / "fixtures" / LAB08.LOGGING_CONFIGURATION
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["audit_logging_enabled"] = "yes"
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_logging_configuration(path, "logging configuration")
            self.assertIn("must be true or false", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_negative_retention_value_is_rejected(self) -> None:
        """A negative retention period is invalid input."""
        path = self.root / "fixtures" / LAB08.LOGGING_CONFIGURATION
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["retention_days"] = -1
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_logging_configuration(path, "logging configuration")
            self.assertIn("non-negative", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_boolean_retention_value_is_rejected(self) -> None:
        """A boolean is not a number, even though Python treats it as one."""
        path = self.root / "fixtures" / LAB08.LOGGING_CONFIGURATION
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["retention_days"] = True
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError):
                LAB08._read_logging_configuration(path, "logging configuration")
        finally:
            path.write_text(original, encoding="utf-8")

    def test_an_unknown_detection_match_style_is_rejected(self) -> None:
        """An unknown match style is invalid input."""
        path = self.root / "fixtures" / LAB08.DETECTION_RULES
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["rules"][0]["match"] = "fuzzy"
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_detection_rules(path, "detection rules")
            self.assertIn("unknown match style", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_burst_rule_without_a_valid_window_is_rejected(self) -> None:
        """A burst rule needs a positive window."""
        path = self.root / "fixtures" / LAB08.DETECTION_RULES
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            burst = next(rule for rule in data["rules"] if rule["match"] == "burst")
            burst["window_seconds"] = 0
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_detection_rules(path, "detection rules")
            self.assertIn("positive window_seconds", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_burst_rule_without_a_valid_threshold_is_rejected(self) -> None:
        """A burst rule needs a positive threshold."""
        path = self.root / "fixtures" / LAB08.DETECTION_RULES
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            burst = next(rule for rule in data["rules"] if rule["match"] == "burst")
            burst["threshold"] = -3
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_detection_rules(path, "detection rules")
            self.assertIn("positive threshold", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_coverage_row_without_booleans_is_rejected(self) -> None:
        """A coverage matrix row needs its boolean columns."""
        path = self.root / "fixtures" / LAB08.ACTIVITY_COVERAGE_MATRIX
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["activity_types"][0]["must_be_monitored"] = "yes"
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_coverage_matrix(path, "activity coverage matrix")
            self.assertIn("must be true or false", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_a_requirements_file_without_required_event_types_is_rejected(self) -> None:
        """The requirements file must list at least one required event type."""
        path = self.root / "fixtures" / LAB08.MONITORING_REQUIREMENTS
        original = path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["required_event_types"] = []
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_requirements(path, "monitoring requirements")
            self.assertIn("at least one entry", str(caught.exception))
        finally:
            path.write_text(original, encoding="utf-8")

    def test_an_unknown_scenario_id_is_rejected(self) -> None:
        """Only the six documented scenarios exist."""
        for invalid in ("scenario-07", "SCENARIO-01", "scenario-1"):
            with self.assertRaises(LAB08.LabError):
                LAB08.run_scenario(self.root, invalid)

    def test_a_malformed_results_file_is_rejected(self) -> None:
        """A results file with the wrong shape is refused."""
        results_path = self.root / LAB08.RESULTS_FILE
        original = results_path.read_text(encoding="utf-8")
        try:
            results_path.write_text(json.dumps({"format_version": 1}), encoding="utf-8")
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08._read_results(self.root)
            self.assertIn("missing, malformed, or inconsistent", str(caught.exception))
        finally:
            results_path.write_text(original, encoding="utf-8")

    def test_a_results_file_with_a_changed_disclaimer_is_rejected(self) -> None:
        """The disclaimer is part of the signed content of the results file."""
        results_path = self.root / LAB08.RESULTS_FILE
        original = results_path.read_text(encoding="utf-8")
        try:
            data = json.loads(original)
            data["disclaimer"] = "nothing to see here"
            results_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            with self.assertRaises(LAB08.LabError):
                LAB08._read_results(self.root)
        finally:
            results_path.write_text(original, encoding="utf-8")

    def test_a_non_utc_record_timestamp_is_detected_by_verification(self) -> None:
        """A record whose timestamp is not UTC fails verification."""
        self.run_scenario("scenario-01")
        results_path = self.root / LAB08.RESULTS_FILE
        data = self.load_results()
        data["results"]["scenario-01"]["timestamp_utc"] = "2026-12-09T09:00:00+02:00"
        results_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(LAB08.verify(self.root))


class TemporaryWorkspaceSafetyTests(Lab08TestMixin, unittest.TestCase):
    """Area 14: the temporary workspace is safe and self contained."""

    def test_the_lab_root_lives_under_the_temporary_directory(self) -> None:
        """The root is created inside the system temporary directory."""
        self.assertEqual(self.root.parent, Path(tempfile.gettempdir()).resolve())
        self.assertTrue(self.root.name.startswith(LAB08.ROOT_PREFIX))

    def test_a_fresh_root_holds_only_the_managed_files(self) -> None:
        """A fresh root holds the marker, the fixtures, and the results file."""
        entries = {path.name for path in self.root.iterdir()}
        self.assertEqual(entries, {LAB08.ROOT_MARKER, "fixtures", LAB08.RESULTS_FILE})

    def test_the_copied_fixtures_match_the_shipped_fixtures(self) -> None:
        """The copy is faithful, so the analysis reviews the real fixture set."""
        for relative in LAB08.REQUIRED_FIXTURES:
            source = LAB08.FIXTURES_DIR / relative
            copied = self.root / "fixtures" / relative
            self.assertTrue(copied.is_file())
            self.assertEqual(
                copied.read_text(encoding="utf-8"), source.read_text(encoding="utf-8")
            )

    def test_bytecode_is_never_copied_into_the_lab_root(self) -> None:
        """Generated bytecode must not end up inside the managed root."""
        cache = LAB08.FIXTURES_DIR / "__pycache__"
        cache.mkdir(exist_ok=True)
        (cache / "stub.pyc").write_bytes(b"\x00stub")
        try:
            root = LAB08.create_lab()
            try:
                for path in root.rglob("__pycache__"):
                    self.fail(f"bytecode was copied into the lab root: {path}")
                for path in root.rglob("*.pyc"):
                    self.fail(f"bytecode was copied into the lab root: {path}")
            finally:
                LAB08.clean(root, confirmed=True)
        finally:
            shutil.rmtree(cache, ignore_errors=True)

    def test_a_symlink_inside_the_lab_root_is_refused(self) -> None:
        """A symlink planted in the root makes the root unusable."""
        link = self.root / "fixtures" / "sneaky-link"
        link.symlink_to(Path(tempfile.gettempdir()))
        try:
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08.get_lab_root(self.root)
            self.assertIn("symbolic link", str(caught.exception))
        finally:
            link.unlink()

    def test_a_symlinked_fixture_is_refused(self) -> None:
        """A symlink standing in for a fixture is refused."""
        target = self.root / "fixtures" / LAB08.DETECTION_RULES
        original = target.read_text(encoding="utf-8")
        target.unlink()
        target.symlink_to(LAB08.FIXTURES_DIR / LAB08.DETECTION_RULES)
        try:
            with self.assertRaises(LAB08.LabError):
                LAB08.get_lab_root(self.root)
        finally:
            target.unlink()
            target.write_text(original, encoding="utf-8")

    def test_a_path_outside_the_temporary_directory_is_refused(self) -> None:
        """Only a root directly under the temporary directory is accepted."""
        for candidate in (LAB_DIR, Path.home(), Path("/tmp"), Path("/")):
            with self.assertRaises(LAB08.LabError):
                LAB08.get_lab_root(candidate)

    def test_a_relative_path_is_refused(self) -> None:
        """A relative path never resolves to a managed root."""
        with self.assertRaises(LAB08.LabError) as caught:
            LAB08.get_lab_root(self.root.name)
        self.assertIn(
            "outside the dedicated Lab-08 temporary root", str(caught.exception)
        )

    def test_a_nested_path_under_the_temporary_directory_is_refused(self) -> None:
        """A root that is not directly under the temporary directory is refused."""
        nested = Path(tempfile.gettempdir()) / f"{LAB08.ROOT_PREFIX}nested" / "inner"
        nested.mkdir(parents=True, exist_ok=True)
        try:
            with self.assertRaises(LAB08.LabError):
                LAB08.get_lab_root(nested)
        finally:
            shutil.rmtree(nested.parent, ignore_errors=True)

    def test_a_missing_root_is_refused(self) -> None:
        """A path that does not exist is refused."""
        with self.assertRaises(LAB08.LabError):
            LAB08.get_lab_root(Path(tempfile.gettempdir()) / f"{LAB08.ROOT_PREFIX}absent")

    def test_a_root_without_the_ownership_marker_is_refused(self) -> None:
        """An unowned directory is never treated as a lab root."""
        unowned = Path(tempfile.gettempdir()) / f"{LAB08.ROOT_PREFIX}unowned"
        unowned.mkdir()
        sentinel = unowned / "keep.txt"
        sentinel.write_text("preserve\n", encoding="utf-8")
        try:
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08.get_lab_root(unowned)
            self.assertIn("ownership marker", str(caught.exception))
        finally:
            shutil.rmtree(unowned, ignore_errors=True)

    def test_each_created_root_is_distinct(self) -> None:
        """Two roots never collide, so one run cannot overwrite another."""
        second = LAB08.create_lab()
        try:
            self.assertNotEqual(self.root, second)
            self.assertTrue(second.exists())
        finally:
            LAB08.clean(second, confirmed=True)


class CleanupProtectionTests(Lab08TestMixin, unittest.TestCase):
    """Area 15: cleanup can only remove a manager owned root."""

    def test_cleanup_refuses_a_directory_that_does_not_exist(self) -> None:
        """A path that is not there is refused, not created and removed."""
        with self.assertRaises(LAB08.LabError):
            LAB08.clean(
                Path(tempfile.gettempdir()) / f"{LAB08.ROOT_PREFIX}never-existed",
                confirmed=True,
            )

    def test_cleanup_refuses_the_temporary_directory_itself(self) -> None:
        """The temporary directory itself is never a cleanup target."""
        with self.assertRaises(LAB08.LabError):
            LAB08.clean(Path(tempfile.gettempdir()), confirmed=True)
        self.assertTrue(Path(tempfile.gettempdir()).exists())

    def test_cleanup_refuses_the_home_directory(self) -> None:
        """The home directory is never a cleanup target."""
        with self.assertRaises(LAB08.LabError):
            LAB08.clean(Path.home(), confirmed=True)
        self.assertTrue(Path.home().exists())

    def test_cleanup_refuses_the_lab_source_directory(self) -> None:
        """The lab's own source tree is never a cleanup target."""
        with self.assertRaises(LAB08.LabError):
            LAB08.clean(LAB_DIR, confirmed=True)
        self.assertTrue((LAB_DIR / "scripts" / "lab08.py").is_file())

    def test_cleanup_refuses_a_prefixed_directory_it_does_not_own(self) -> None:
        """A matching name is not enough; the ownership marker is required."""
        unowned = Path(tempfile.gettempdir()) / f"{LAB08.ROOT_PREFIX}not-owned"
        unowned.mkdir()
        sentinel = unowned / "keep.txt"
        sentinel.write_text("preserve\n", encoding="utf-8")
        try:
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08.clean(unowned, confirmed=True)
            self.assertIn("ownership marker", str(caught.exception))
            self.assertTrue(sentinel.is_file())
        finally:
            shutil.rmtree(unowned, ignore_errors=True)

    def test_cleanup_refuses_a_tampered_ownership_marker(self) -> None:
        """A marker that names another directory is refused."""
        marker_path = self.root / LAB08.ROOT_MARKER
        original = marker_path.read_text(encoding="utf-8")
        try:
            marker = json.loads(original)
            marker["root_name"] = f"{LAB08.ROOT_PREFIX}somewhere-else"
            marker_path.write_text(json.dumps(marker), encoding="utf-8")
            with self.assertRaises(LAB08.LabError):
                LAB08.clean(self.root, confirmed=True)
            self.assertTrue(self.root.exists())
        finally:
            marker_path.write_text(original, encoding="utf-8")

    def test_cleanup_refuses_a_symlinked_root(self) -> None:
        """A symlink that points at the root is refused."""
        link = Path(tempfile.gettempdir()) / f"{LAB08.ROOT_PREFIX}link-cleanup"
        link.symlink_to(self.root, target_is_directory=True)
        try:
            with self.assertRaises(LAB08.LabError) as caught:
                LAB08.clean(link, confirmed=True)
            self.assertIn("symbolic-link", str(caught.exception))
            self.assertTrue(self.root.exists())
        finally:
            link.unlink()

    def test_cleanup_leaves_a_sibling_directory_alone(self) -> None:
        """Cleanup removes exactly one root and nothing next to it."""
        sibling = Path(tempfile.gettempdir()) / f"{LAB08.ROOT_PREFIX}sibling"
        sibling.mkdir()
        sentinel = sibling / "keep.txt"
        sentinel.write_text("preserve\n", encoding="utf-8")
        try:
            LAB08.clean(self.root, confirmed=True)
            self.assertFalse(self.root.exists())
            self.assertTrue(sentinel.is_file())
        finally:
            shutil.rmtree(sibling, ignore_errors=True)

    def test_cleanup_requires_confirmation_before_removing_anything(self) -> None:
        """Without the confirmation flag nothing is removed."""
        with self.assertRaises(LAB08.LabError) as caught:
            LAB08.clean(self.root, confirmed=False)
        self.assertIn("--confirm", str(caught.exception))
        self.assertTrue(self.root.exists())
        self.assertTrue((self.root / LAB08.RESULTS_FILE).is_file())


class SecurityVerificationTests(Lab08TestMixin, unittest.TestCase):
    """Security verification: the lab must stay inert and self contained."""

    def test_the_module_imports_no_networking_library(self) -> None:
        """The manager must not even import a networking library."""
        source = CLI.read_text(encoding="utf-8")
        for forbidden in (
            "import socket",
            "import ssl",
            "import urllib",
            "import requests",
            "import http",
            "from urllib",
            "from http",
            "import ftplib",
            "import smtplib",
            "import telnetlib",
        ):
            self.assertNotIn(forbidden, source, f"Lab-08 must not use {forbidden}")

    def test_the_module_imports_no_process_execution_helper(self) -> None:
        """The manager must not be able to run a command."""
        source = CLI.read_text(encoding="utf-8")
        for forbidden in (
            "import subprocess",
            "import multiprocessing",
            "os.system",
            "os.popen",
            "os.exec",
            "os.spawn",
            "os.fork",
            "eval(",
            "exec(",
            "compile(",
            "__import__",
        ):
            self.assertNotIn(forbidden, source, f"Lab-08 must not use {forbidden}")

    def test_the_module_never_reads_the_real_home_directory(self) -> None:
        """The lab must not resolve the user's home directory."""
        source = CLI.read_text(encoding="utf-8")
        for forbidden in (
            "Path.home()",
            "expanduser",
            "os.environ",
            "getenv",
        ):
            self.assertNotIn(forbidden, source, f"Lab-08 must not use {forbidden}")

    def test_no_subprocess_is_spawned_while_the_lab_runs(self) -> None:
        """Running every scenario must not start a child process."""
        with mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("a subprocess was started"),
        ), mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("a subprocess was started"),
        ), mock.patch.object(
            subprocess,
            "call",
            side_effect=AssertionError("a subprocess was started"),
        ), mock.patch.object(
            subprocess,
            "check_output",
            side_effect=AssertionError("a subprocess was started"),
        ):
            self.complete_first_five()
            self.run_scenario("scenario-06")

    def test_no_socket_is_opened_while_the_lab_runs(self) -> None:
        """Running every scenario must not open a socket."""
        with mock.patch.object(
            socket, "socket", side_effect=AssertionError("a socket was opened")
        ), mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("a socket was opened")
        ):
            self.complete_first_five()
            self.run_scenario("scenario-06")

    def test_no_url_is_fetched_while_the_lab_runs(self) -> None:
        """Running every scenario must not fetch a URL."""
        with mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("a URL was fetched")
        ):
            self.complete_first_five()
            self.run_scenario("scenario-06")

    def test_the_synthetic_commands_are_never_executed(self) -> None:
        """The recorded suspicious command strings are only ever text."""
        source = CLI.read_text(encoding="utf-8")
        # The lab must not contain a command runner, and the recorded
        # destructive commands must only ever appear inside the fixtures.
        self.assertNotIn("shlex", source)
        self.assertNotIn("shell=True", source)
        command_log = self.root / "fixtures" / LAB08.COMMAND_EVENT_LOG
        targets = [
            event["target"] for event in LAB08._read_event_log(command_log, "command log")
        ]
        self.assertTrue(any("rm -rf /" in target for target in targets))
        # Reading them must not change the working tree or run anything.
        before = sorted(path.name for path in self.root.iterdir())
        LAB08._detect_suspicious_commands(self.root / "fixtures")
        self.assertEqual(sorted(path.name for path in self.root.iterdir()), before)

    def test_no_real_credential_path_is_opened_while_the_lab_runs(self) -> None:
        """The lab must not read a real credential, agent config, or account file."""
        recorder = RecordingPath()
        audit = OpenAudit(recorder)
        with mock.patch("io.open", audit):
            self.complete_first_five()
            self.run_scenario("scenario-06")
        self.assertFalse(
            recorder.saw_any(FORBIDDEN_READ_PATHS),
            f"a forbidden path was opened: {recorder.read_paths}",
        )

    def test_the_lab_reads_only_inside_its_own_root(self) -> None:
        """Every path the lab reads is inside the managed root or the lab dir."""
        recorder = RecordingPath()
        audit = OpenAudit(recorder)
        with mock.patch("io.open", audit):
            self.complete_first_five()
            self.run_scenario("scenario-06")
        allowed_roots = (str(self.root.resolve()), str(LAB_DIR.resolve()))
        for opened in recorder.read_paths:
            path = Path(opened)
            if not path.is_absolute():
                continue
            if not any(str(path).startswith(root) for root in allowed_roots):
                self.fail(f"the lab read a path outside its workspace: {opened}")

    def test_a_run_with_an_unusable_home_directory_still_works(self) -> None:
        """The results must not depend on ambient environment state."""
        with mock.patch.dict(os.environ, {"HOME": "/nonexistent-home"}, clear=False):
            self.complete_first_five()
            self.run_scenario("scenario-06")
        self.assertTrue(LAB08.verify(self.root))

    def test_the_results_are_reproducible_across_runs(self) -> None:
        """The same fixtures must produce the same findings every time."""
        first = LAB08._detect_suspicious_commands(self.root / "fixtures")
        second = LAB08._detect_suspicious_commands(self.root / "fixtures")
        self.assertEqual(first, second)

    def test_a_malformed_fixture_cannot_crash_the_whole_application(self) -> None:
        """One broken file produces a clean error, not a traceback."""
        path = self.root / "fixtures" / LAB08.AUDIT_EVENT_LOG
        original = path.read_text(encoding="utf-8")
        try:
            path.write_text("{ not json at all", encoding="utf-8")
            exit_code = LAB08.main(["run", "--root", str(self.root), "scenario-01"])
            self.assertEqual(exit_code, 2)
        finally:
            path.write_text(original, encoding="utf-8")

    def test_an_unexpected_exception_is_not_swallowed_into_a_success(self) -> None:
        """An unexpected error surfaces as an error, never as a pass."""
        with mock.patch.object(
            LAB08, "_inspect_audit_log", side_effect=RuntimeError("boom")
        ):
            with self.assertRaises(RuntimeError):
                LAB08.run_scenario(self.root, "scenario-01")

    def test_the_cli_reports_an_operational_error_with_exit_code_two(self) -> None:
        """The command line turns a lab error into a non-zero exit code."""
        exit_code = LAB08.main(["run", "--root", str(LAB_DIR), "scenario-01"])
        self.assertEqual(exit_code, 2)

    def test_the_cli_rejects_an_unknown_scenario_argument(self) -> None:
        """The command line refuses a scenario that does not exist."""
        with self.assertRaises(SystemExit):
            LAB08.main(["run", "--root", str(self.root), "scenario-99"])

    def test_the_report_reflects_the_actual_findings(self) -> None:
        """The report numbers must match the findings that were produced."""
        self.complete_first_five()
        self.run_scenario("scenario-06")
        report = self.load_report()
        results = self.load_results()["results"]
        combined = []
        for scenario_id in (
            "scenario-01",
            "scenario-02",
            "scenario-03",
            "scenario-04",
            "scenario-05",
        ):
            combined.extend(results[scenario_id]["findings"])
        self.assertEqual(report["findings"], combined)
        self.assertEqual(report["summary"]["total_findings"], len(combined))
        for severity, count in report["summary"]["by_severity"].items():
            self.assertEqual(
                count, sum(1 for item in combined if item["severity"] == severity)
            )

    def test_the_capture_tools_do_not_run_the_synthetic_commands(self) -> None:
        """The capture scripts must not execute a recorded command string."""
        for name in ("capture-all.sh", "capture-term.sh"):
            source = (TOOLS_DIR / name).read_text(encoding="utf-8")
            self.assertNotIn("rm -rf /", source)
            self.assertNotIn("id_rsa", source)


class AuthorizedSessionDetectionTests(Lab08TestMixin, unittest.TestCase):
    """A session that is not on the authorized session list must be reported.

    The authorized actor list and the authorized session list answer different
    questions. A known actor running an unapproved session is still activity
    nobody accounted for, so it has to raise its own finding.
    """

    def test_an_event_from_a_session_that_is_not_authorized_is_reported(self) -> None:
        self.run_scenario("scenario-04")
        record = self.load_results()["results"]["scenario-04"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertIn("unauthorized.unknown_session.sess-9c04", finding_ids)

    def test_the_unknown_session_finding_names_the_events_it_covers(self) -> None:
        self.run_scenario("scenario-04")
        record = self.load_results()["results"]["scenario-04"]
        findings = [
            item
            for item in record["findings"]
            if item["finding_id"] == "unauthorized.unknown_session.sess-9c04"
        ]
        self.assertEqual(len(findings), 1)
        summary = findings[0]["evidence_summary"]
        self.assertIn("sess-9c04", summary)
        self.assertIn("auth-0003", summary)
        self.assertIn("auth-0005", summary)

    def test_the_unknown_session_finding_is_reported_as_high_severity(self) -> None:
        self.run_scenario("scenario-04")
        record = self.load_results()["results"]["scenario-04"]
        findings = [
            item
            for item in record["findings"]
            if item["finding_id"] == "unauthorized.unknown_session.sess-9c04"
        ]
        self.assertEqual(findings[0]["severity"], "high")

    def test_an_authorized_session_raises_no_unknown_session_finding(self) -> None:
        self.run_scenario("scenario-04")
        record = self.load_results()["results"]["scenario-04"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertNotIn("unauthorized.unknown_session.sess-7f21", finding_ids)

    def test_an_authorized_actor_in_an_unauthorized_session_is_still_reported(self) -> None:
        """The actor list and the session list are checked separately."""
        actor_list_path = self.root / "fixtures" / LAB08.AUTHORIZED_ACTOR_LIST
        actor_list = json.loads(actor_list_path.read_text(encoding="utf-8"))
        actor_list["authorized_sessions"] = ["sess-7f21", "sess-9c04"]
        actor_list_path.write_text(json.dumps(actor_list, indent=2), encoding="utf-8")

        log_path = self.root / "fixtures" / LAB08.UNAUTHORIZED_EVENT_LOG
        log = json.loads(log_path.read_text(encoding="utf-8"))
        for event in log["events"]:
            if event["event_id"] == "auth-0002":
                event["actor"] = "agent-session-ci-runner"
                event["session_id"] = "sess-4a10"
        log_path.write_text(json.dumps(log, indent=2), encoding="utf-8")

        self.run_scenario("scenario-04")
        record = self.load_results()["results"]["scenario-04"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertNotIn(
            "unauthorized.unknown_actor.agent-session-ci-runner", finding_ids
        )
        self.assertIn("unauthorized.unknown_session.sess-4a10", finding_ids)

    def test_the_session_list_review_finding_counts_both_groups(self) -> None:
        self.run_scenario("scenario-04")
        record = self.load_results()["results"]["scenario-04"]
        findings = [
            item
            for item in record["findings"]
            if item["finding_id"] == "unauthorized.session_list_reviewed"
        ]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "info")
        self.assertIn("4 recorded event(s) came from authorized sessions", findings[0]["evidence_summary"])
        self.assertIn("1 session(s) were not on the authorized session list", findings[0]["evidence_summary"])

    def test_the_record_reports_how_many_controls_failed(self) -> None:
        self.run_scenario("scenario-04")
        record = self.load_results()["results"]["scenario-04"]
        failed = [check for check in record["checks"] if check["status"] == "failed"]
        self.assertEqual(record["controls_failed"], len(failed))


class ScenarioCatalogueTests(Lab08TestMixin, unittest.TestCase):
    """The scenario catalogue is read from the shipped fixture, not from code.

    Keeping one copy of the scenario list removes the chance that the code and
    the shipped data disagree about a title or an expected outcome.
    """

    def test_the_catalogue_matches_the_shipped_fixture(self) -> None:
        data = json.loads(
            (LAB08.FIXTURES_DIR / LAB08.SCENARIO_EXPECTATIONS).read_text(encoding="utf-8")
        )
        expected = {
            entry["id"]: {
                "title": entry["title"],
                "expected_outcome": entry["expected_outcome"],
            }
            for entry in data["scenarios"]
        }
        self.assertEqual(LAB08.SCENARIOS, expected)

    def test_the_catalogue_is_not_also_written_out_in_the_source(self) -> None:
        """The scenario list must not be duplicated in the code."""
        source = (LAB08.LAB_DIR / "scripts" / "lab08.py").read_text(encoding="utf-8")
        for scenario_id, spec in LAB08.SCENARIOS.items():
            self.assertNotIn(f'"{scenario_id}": {{', source)
            self.assertNotIn(f'"{spec["title"]}"', source)

    def test_a_changed_fixture_title_is_followed_by_the_lab(self) -> None:
        path = self.root / "fixtures" / LAB08.SCENARIO_EXPECTATIONS
        data = json.loads(path.read_text(encoding="utf-8"))
        data["scenarios"][0]["title"] = "Renamed Audit Log Inspection"
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        self.run_scenario("scenario-01")
        record = self.load_results()["results"]["scenario-01"]
        self.assertEqual(record["title"], "Renamed Audit Log Inspection")

    def test_a_malformed_catalogue_is_rejected_with_a_clear_error(self) -> None:
        path = self.root / "fixtures" / LAB08.SCENARIO_EXPECTATIONS
        data = json.loads(path.read_text(encoding="utf-8"))
        data["scenarios"][0].pop("expected_outcome")
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        with self.assertRaises(LAB08.LabError) as caught:
            LAB08.run_scenario(self.root, "scenario-01")
        self.assertIn("expected_outcome", str(caught.exception))

    def test_the_disclaimer_also_comes_from_the_fixture(self) -> None:
        data = json.loads(
            (LAB08.FIXTURES_DIR / LAB08.SCENARIO_EXPECTATIONS).read_text(encoding="utf-8")
        )
        self.assertEqual(LAB08.LAB_DISCLAIMER, data["disclaimer"])


class ControlCheckTests(Lab08TestMixin, unittest.TestCase):
    """Every scenario records the control checks it actually performed.

    The checks are the audit verdict on the reviewed system. They are separate
    from "verification_result", which only says that the lab's own analysis
    ran to completion.
    """

    def test_every_scenario_records_at_least_one_check(self) -> None:
        for scenario_id in (
            "scenario-01",
            "scenario-02",
            "scenario-03",
            "scenario-04",
            "scenario-05",
        ):
            with self.subTest(scenario=scenario_id):
                self.run_scenario(scenario_id)
                record = self.load_results()["results"][scenario_id]
                self.assertGreater(len(record["checks"]), 0)

    def test_the_report_scenario_also_records_checks(self) -> None:
        self.complete_first_five()
        self.run_scenario("scenario-06")
        record = self.load_results()["results"]["scenario-06"]
        self.assertGreater(len(record["checks"]), 0)

    def test_each_check_names_its_control_and_a_status(self) -> None:
        self.run_scenario("scenario-01")
        record = self.load_results()["results"]["scenario-01"]
        for check in record["checks"]:
            self.assertIn("control", check)
            self.assertIn(check["status"], {"passed", "failed"})
            self.assertTrue(check["detail"])
            self.assertTrue(check["control"])

    def test_the_weak_logging_configuration_fails_the_related_controls(self) -> None:
        """A control that is genuinely missing must report a failed status."""
        self.run_scenario("scenario-01")
        record = self.load_results()["results"]["scenario-01"]
        by_control = {check["control"]: check for check in record["checks"]}
        self.assertEqual(by_control["retention_meets_minimum"]["status"], "failed")
        self.assertEqual(by_control["records_immutable"]["status"], "failed")
        self.assertEqual(by_control["alerts_configured"]["status"], "failed")
        self.assertEqual(by_control["audit_logging_enabled"]["status"], "passed")

    def test_a_failing_control_does_not_fail_the_scenario_verification(self) -> None:
        """verification_result reports analysis integrity, not audit outcome."""
        self.run_scenario("scenario-01")
        record = self.load_results()["results"]["scenario-01"]
        self.assertGreater(record["controls_failed"], 0)
        self.assertEqual(record["verification_result"], "passed")

    def test_a_scenario_with_failing_controls_still_verifies(self) -> None:
        self.run_scenario("scenario-01")
        self.assertTrue(LAB08.verify(self.root))

    def test_the_controls_failed_count_matches_the_failed_checks(self) -> None:
        self.complete_first_five()
        for scenario_id in (
            "scenario-01",
            "scenario-02",
            "scenario-03",
            "scenario-04",
            "scenario-05",
        ):
            with self.subTest(scenario=scenario_id):
                record = self.load_results()["results"][scenario_id]
                failed = [check for check in record["checks"] if check["status"] == "failed"]
                self.assertEqual(record["controls_failed"], len(failed))

    def test_tampering_with_a_recorded_check_is_detected_by_verification(self) -> None:
        self.run_scenario("scenario-01")
        results = self.load_results()
        results["results"]["scenario-01"]["checks"][0]["status"] = "failed"
        (self.root / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
        self.assertFalse(LAB08.verify(self.root))

    def test_tampering_with_the_controls_failed_count_is_detected(self) -> None:
        self.run_scenario("scenario-01")
        results = self.load_results()
        results["results"]["scenario-01"]["controls_failed"] = 99
        (self.root / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
        self.assertFalse(LAB08.verify(self.root))

    def test_a_record_without_a_checks_field_is_rejected_by_verification(self) -> None:
        self.run_scenario("scenario-01")
        results = self.load_results()
        results["results"]["scenario-01"].pop("checks")
        (self.root / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
        self.assertFalse(LAB08.verify(self.root))


if __name__ == "__main__":
    unittest.main()
