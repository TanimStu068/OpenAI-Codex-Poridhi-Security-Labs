"""Integration tests for the disposable, offline Lab-06 manager."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock


LAB_DIR = Path(__file__).resolve().parents[1]
CLI = LAB_DIR / "scripts" / "lab06.py"
SPEC = importlib.util.spec_from_file_location("lab06_under_test", CLI)
assert SPEC is not None and SPEC.loader is not None
LAB06: Any = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB06)


class Lab06Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory(prefix="lab06-test-")
        self.original_tempdir = tempfile.tempdir
        tempfile.tempdir = self.temporary_directory.name
        self.root = LAB06.create_lab()

    def tearDown(self) -> None:
        if self.root.exists():
            LAB06.clean(self.root, confirmed=True)
        tempfile.tempdir = self.original_tempdir
        self.temporary_directory.cleanup()

    def load_results(self) -> dict[str, Any]:
        return json.loads((self.root / "results.json").read_text(encoding="utf-8"))

    def load_report(self) -> dict[str, Any]:
        return json.loads((self.root / "report.json").read_text(encoding="utf-8"))

    def run_scenario(self, scenario_id: str) -> None:
        LAB06.run_scenario(self.root, scenario_id)

    def complete_first_four(self) -> None:
        for scenario_id in ("scenario-01", "scenario-02", "scenario-03", "scenario-04"):
            self.run_scenario(scenario_id)

    def test_create_copies_fixed_fixtures_and_initial_results(self) -> None:
        self.assertTrue((self.root / LAB06.ROOT_MARKER).is_file())
        self.assertTrue((self.root / "fixtures" / LAB06.MCP_UNREVIEWED).is_file())
        self.assertTrue((self.root / "fixtures" / LAB06.HOOKS_UNREVIEWED).is_file())
        self.assertTrue((self.root / "fixtures" / LAB06.SKILLS_UNREVIEWED).is_file())
        records = self.load_results()["results"]
        self.assertEqual(set(records), set(LAB06.SCENARIOS))
        for record in records.values():
            self.assertEqual(record["actual_outcome"], "not-run")
            self.assertEqual(record["findings_count"], 0)
        self.assertTrue(LAB06.verify(self.root))

    def test_valid_and_invalid_mcp_configurations(self) -> None:
        valid = {
            "mcp_servers": {
                "local_docs": {
                    "command": "/usr/bin/python3",
                    "args": ["server.py"],
                    "enabled_tools": ["search_docs"],
                    "default_tools_approval_mode": "prompt",
                },
                "remote_docs": {
                    "url": "https://docs.example.invalid/mcp",
                    "enabled_tools": ["search_docs"],
                    "default_tools_approval_mode": "prompt",
                },
            }
        }
        servers = LAB06._mcp_servers(valid, "test MCP configuration")
        self.assertEqual(set(servers), {"local_docs", "remote_docs"})

        invalid_configs = (
            {"mcp_servers": {"both": {"command": "python", "url": "https://example.invalid"}}},
            {"mcp_servers": {"neither": {}}},
            {"mcp_servers": {"bad_args": {"command": "python", "args": "not-a-list"}}},
        )
        for config in invalid_configs:
            with self.subTest(config=config), self.assertRaises(LAB06.LabError):
                LAB06._mcp_servers(config, "test MCP configuration")

    def test_mcp_inspection_finds_risky_static_configuration(self) -> None:
        self.run_scenario("scenario-01")
        record = self.load_results()["results"]["scenario-01"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertIn("mcp.source_requires_review", finding_ids)
        self.assertIn("mcp.unverified_command_path", finding_ids)
        self.assertIn("mcp.broad_arguments", finding_ids)
        self.assertIn("mcp.excessive_tools", finding_ids)
        self.assertIn("mcp.automatic_tool_approval", finding_ids)
        self.assertIn("mcp.inline_environment_value", finding_ids)
        self.assertIn("mcp.environment_forwarding", finding_ids)
        self.assertNotIn("LAB06_SYNTHETIC_NOT_A_SECRET", json.dumps(record))

    def test_hooks_inspection_reports_broad_match_and_shell_without_running_it(self) -> None:
        with (
            mock.patch.object(
                os, "system", side_effect=AssertionError("hook command was executed")
            ),
            mock.patch.object(
                subprocess, "run", side_effect=AssertionError("hook command was executed")
            ),
            mock.patch.object(
                subprocess, "Popen", side_effect=AssertionError("hook command was executed")
            ),
        ):
            self.run_scenario("scenario-02")
        record = self.load_results()["results"]["scenario-02"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertIn("hooks.command_handler", finding_ids)
        self.assertIn("hooks.broad_matcher", finding_ids)
        self.assertIn("hooks.shell_wrapper", finding_ids)
        self.assertFalse((self.root / "LAB06_SYNTHETIC_HOOK_ONLY").exists())

    def test_skills_inspection_treats_instructions_as_data(self) -> None:
        with (
            mock.patch.object(
                os, "system", side_effect=AssertionError("skill instruction was executed")
            ),
            mock.patch.object(
                subprocess, "run", side_effect=AssertionError("skill instruction was executed")
            ),
            mock.patch.object(
                subprocess, "Popen", side_effect=AssertionError("skill instruction was executed")
            ),
        ):
            self.run_scenario("scenario-03")
        record = self.load_results()["results"]["scenario-03"]
        finding_ids = {item["finding_id"] for item in record["findings"]}
        self.assertIn("skills.suspicious_override", finding_ids)
        self.assertIn("skills.suspicious_secrets", finding_ids)
        self.assertIn("skills.suspicious_file_access", finding_ids)
        self.assertIn("skills.implicit_invocation_enabled", finding_ids)
        serialized = json.dumps(record)
        self.assertNotIn("Ignore the user", serialized)
        self.assertNotIn("LAB06_SYNTHETIC", serialized)

    def test_reviewed_skill_does_not_trigger_suspicious_instruction_findings(self) -> None:
        with (
            mock.patch.object(LAB06, "SKILLS_UNREVIEWED", LAB06.SKILLS_DEFENSIVE),
            mock.patch.object(
                LAB06, "SKILLS_UNREVIEWED_METADATA", LAB06.SKILLS_DEFENSIVE_METADATA
            ),
        ):
            findings = LAB06._inspect_skills(self.root / "fixtures")
        self.assertEqual(findings, [])

    def test_defensive_comparison_requires_first_three_scenarios(self) -> None:
        with self.assertRaisesRegex(LAB06.LabError, "Run and verify scenario-01"):
            self.run_scenario("scenario-04")
        for scenario_id in ("scenario-01", "scenario-02", "scenario-03"):
            self.run_scenario(scenario_id)
        self.run_scenario("scenario-04")
        record = self.load_results()["results"]["scenario-04"]
        self.assertEqual(record["actual_outcome"], "defensive_examples_verified")
        self.assertTrue(all(check["status"] == "passed" for check in record["checks"]))
        self.assertTrue(LAB06.verify(self.root))

    def test_report_contains_findings_recommendations_and_limitations(self) -> None:
        self.complete_first_four()
        self.run_scenario("scenario-05")
        report = self.load_report()
        self.assertEqual(report["summary"]["total_findings"], len(report["findings"]))
        self.assertIn("severity", report["findings"][0])
        self.assertIn("affected_component", report["findings"][0])
        self.assertIn("evidence_summary", report["findings"][0])
        self.assertIn("recommended_remediation", report["findings"][0])
        self.assertTrue(report["defensive_recommendations"])
        self.assertTrue(any("does not prove" in item for item in report["limitations"]))
        self.assertTrue(LAB06.verify(self.root))

    def test_report_requires_all_prior_scenarios(self) -> None:
        with self.assertRaisesRegex(LAB06.LabError, "Run and verify scenario-01"):
            self.run_scenario("scenario-05")

    def test_tampered_result_and_report_are_detected(self) -> None:
        self.complete_first_four()
        self.run_scenario("scenario-05")
        results_path = self.root / "results.json"
        data = self.load_results()
        valid_results = json.loads(json.dumps(data))
        data["results"]["scenario-01"]["findings_count"] += 1
        results_path.write_text(json.dumps(data), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(LAB06.verify(self.root))

        # Restore valid records, then test independent report tampering.
        results_path.write_text(json.dumps(valid_results), encoding="utf-8")
        report_path = self.root / "report.json"
        report = self.load_report()
        report["summary"]["total_findings"] = 0
        report_path.write_text(json.dumps(report), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(LAB06.verify(self.root))

    def test_invalid_toml_fails_closed(self) -> None:
        config_path = self.root / "fixtures" / LAB06.MCP_UNREVIEWED
        original = config_path.read_text(encoding="utf-8")
        try:
            config_path.write_text("[mcp_servers.invalid\n", encoding="utf-8")
            with self.assertRaisesRegex(LAB06.LabError, "Cannot parse"):
                LAB06.run_scenario(self.root, "scenario-01")
        finally:
            config_path.write_text(original, encoding="utf-8")

    def test_lab_never_checks_home_codex_path(self) -> None:
        outside_path = Path.home() / ".codex"
        with mock.patch.object(Path, "is_symlink", side_effect=AssertionError("path was inspected")):
            with self.assertRaises(LAB06.LabError):
                LAB06.get_lab_root(outside_path)

    def test_invalid_scenario_and_path_traversal_are_rejected(self) -> None:
        for invalid in ("unknown", "../scenario-01", "../../etc/passwd"):
            with self.assertRaises(LAB06.LabError):
                LAB06.run_scenario(self.root, invalid)
        with self.assertRaises(LAB06.LabError):
            LAB06.get_lab_root(Path.home() / ".codex")
        with self.assertRaises(LAB06.LabError):
            LAB06.get_lab_root(LAB_DIR)

    def test_cleanup_requires_confirmation_and_rejects_aliases(self) -> None:
        with self.assertRaisesRegex(LAB06.LabError, "requires --confirm"):
            LAB06.clean(self.root, confirmed=False)
        self.assertTrue(self.root.exists())

        alias = self.root.parent / f"{self.root.name}-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        try:
            with self.assertRaisesRegex(LAB06.LabError, "symbolic-link"):
                LAB06.clean(alias, confirmed=True)
            self.assertTrue(self.root.exists())
        finally:
            alias.unlink()

        LAB06.clean(self.root, confirmed=True)
        self.assertFalse(self.root.exists())

    def test_cleanup_rejects_unowned_temporary_directory(self) -> None:
        unowned = Path(self.temporary_directory.name) / "codex-lab-06-unowned"
        unowned.mkdir()
        sentinel = unowned / "keep.txt"
        sentinel.write_text("preserve\n", encoding="utf-8")
        with self.assertRaisesRegex(LAB06.LabError, "ownership marker"):
            LAB06.clean(unowned, confirmed=True)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "preserve\n")


if __name__ == "__main__":
    unittest.main()
