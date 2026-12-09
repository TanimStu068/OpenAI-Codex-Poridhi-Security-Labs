#!/usr/bin/env python3
"""Manage a disposable, offline Lab-07 Codex Cloud isolation lab.

This lab models a Codex Cloud environment using checked-in synthetic
fixtures. It never creates a cloud environment, never submits a task, never
opens a socket, and never reads a path outside its own temporary root.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


LAB_DIR = Path(__file__).resolve().parents[1]
FIXTURES_DIR = LAB_DIR / "fixtures"
ROOT_PREFIX = "codex-lab-07-"
ROOT_MARKER = ".lab07-managed.json"
RESULTS_FILE = "results.json"
REPORT_FILE = "report.json"
FORMAT_VERSION = 1
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

SCENARIOS: dict[str, dict[str, str]] = {
    "scenario-01": {
        "title": "Cloud Environment Settings Review",
        "expected_outcome": "environment_settings_reviewed",
    },
    "scenario-02": {
        "title": "Filesystem Isolation Analysis",
        "expected_outcome": "filesystem_boundary_findings_detected",
    },
    "scenario-03": {
        "title": "Network Egress Policy Review",
        "expected_outcome": "egress_policy_findings_detected",
    },
    "scenario-04": {
        "title": "Isolation Control Verification",
        "expected_outcome": "isolation_controls_verified",
    },
    "scenario-05": {
        "title": "Security Remediation and Hardening",
        "expected_outcome": "remediation_plan_verified",
    },
    "scenario-06": {
        "title": "Security Evidence Report",
        "expected_outcome": "evidence_report_generated",
    },
}

# Every fixture the lab reads. Keeping them in one place makes the boundary
# of the lab easy to see and easy to test.
ENVIRONMENT_PERMISSIVE = Path("scenarios/scenario-01-environment/permissive-environment.json")
ENVIRONMENT_RESTRICTED = Path("scenarios/scenario-01-environment/restricted-environment.json")
CLOUD_VS_LOCAL = Path("scenarios/scenario-01-environment/cloud-vs-local.json")

WORKSPACE_LAYOUT = Path("scenarios/scenario-02-filesystem/workspace-layout.json")
BOUNDARY_POLICY = Path("scenarios/scenario-02-filesystem/boundary-policy.json")

EGRESS_POLICY = Path("scenarios/scenario-03-network/egress-policy.json")
EGRESS_PERMISSIVE = Path("scenarios/scenario-03-network/permissive-egress-policy.json")
TEST_DESTINATIONS = Path("scenarios/scenario-03-network/test-destinations.json")

ISOLATION_REQUIREMENTS = Path("scenarios/scenario-04-isolation/isolation-requirements.json")
WEAK_ISOLATION_REQUIREMENTS = Path("scenarios/scenario-04-isolation/weak-isolation-requirements.json")

NARROW_EGRESS_EXCEPTION = Path("scenarios/scenario-05-remediation/narrow-egress-exception.json")
SECURITY_CHECKLIST = Path("scenarios/scenario-05-remediation/security-checklist.json")

HARDENED_ENVIRONMENT = Path("scenarios/scenario-06-report/hardened-environment.json")
REPORT_CONTENT = Path("scenarios/scenario-06-report/report-content.json")

REQUIRED_FIXTURES = (
    ENVIRONMENT_PERMISSIVE,
    ENVIRONMENT_RESTRICTED,
    CLOUD_VS_LOCAL,
    WORKSPACE_LAYOUT,
    BOUNDARY_POLICY,
    EGRESS_POLICY,
    EGRESS_PERMISSIVE,
    TEST_DESTINATIONS,
    ISOLATION_REQUIREMENTS,
    WEAK_ISOLATION_REQUIREMENTS,
    NARROW_EGRESS_EXCEPTION,
    SECURITY_CHECKLIST,
    HARDENED_ENVIRONMENT,
    REPORT_CONTENT,
    Path("scenario-expectations.json"),
)

# Scenario 02 needs the synthetic workspace tree to exist on disk.
WORKSPACE_FIXTURE_DIRS = (
    Path("scenarios/scenario-02-filesystem/workspace"),
)

# Verdicts used by the network exercise.
VERDICT_ALLOWED = "allowed"
VERDICT_BLOCKED_DOMAIN = "blocked-by-domain-allowlist"
VERDICT_BLOCKED_METHOD = "blocked-by-method-restriction"
VERDICT_BLOCKED_OFF = "blocked-internet-access-off"

UNSAFE_SANDBOX_MODES = {"danger-full-access"}
BROAD_PERMISSION_PROFILES = {"workspace-read-write-full", "full"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE", "CONNECT", "TRACE"}
READ_METHODS = {"GET", "HEAD", "OPTIONS"}


class LabError(Exception):
    """Expected, user-correctable lab error."""


def _utc_now() -> str:
    """Return the current UTC time as an ISO-8601 string ending in Z."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _require_regular_file(path: Path) -> None:
    """Refuse anything that is not a plain file at the given path."""
    if path.is_symlink() or not path.is_file():
        raise LabError(f"Expected a regular file, found an unsafe or missing path: {path}")


def _require_directory(path: Path) -> None:
    """Refuse anything that is not a plain directory at the given path."""
    if path.is_symlink() or not path.is_dir():
        raise LabError(f"Expected a regular directory, found an unsafe or missing path: {path}")


def _validate_tree(root: Path) -> None:
    """Refuse symlinks and special files anywhere inside a lab-owned tree."""
    if root.is_symlink():
        raise LabError(f"Refusing a symbolic-link directory: {root}")
    try:
        resolved_root = root.resolve(strict=True)
        for path in resolved_root.rglob("*"):
            if path.is_symlink():
                raise LabError(f"Refusing a symbolic link in the lab tree: {path}")
            resolved_path = path.resolve(strict=True)
            if not resolved_path.is_relative_to(resolved_root):
                raise LabError(f"Lab path resolves outside its root: {path}")
            if not (path.is_dir() or path.is_file()):
                raise LabError(f"Refusing a special file in the lab tree: {path}")
    except OSError as exc:
        raise LabError(f"Cannot safely inspect lab directory: {exc}") from exc


def _read_text(path: Path, label: str) -> str:
    """Read a UTF-8 text file after checking that the path is safe."""
    _require_regular_file(path)
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise LabError(f"Cannot read {label}: {exc}") from exc


def _read_json(path: Path, label: str) -> Any:
    """Read and parse a JSON file, failing closed on malformed content."""
    try:
        return json.loads(_read_text(path, label))
    except json.JSONDecodeError as exc:
        raise LabError(f"Cannot parse {label}: {exc}") from exc


def _read_json_object(path: Path, label: str) -> dict[str, Any]:
    """Read a JSON file that must contain an object."""
    data = _read_json(path, label)
    if not isinstance(data, dict):
        raise LabError(f"Invalid {label}: expected a JSON object.")
    return data


def _read_string_list(value: Any, label: str, *, allow_empty: bool = True) -> list[str]:
    """Validate that a value is a list of strings."""
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise LabError(f"Invalid {label}: expected a list of strings.")
    if not allow_empty and not value:
        raise LabError(f"Invalid {label}: expected at least one entry.")
    return value


def _read_environment(path: Path, label: str) -> dict[str, Any]:
    """Validate a synthetic cloud environment configuration."""
    data = _read_json_object(path, label)
    required = (
        "internet_access",
        "domain_allowlist_preset",
        "domain_allowlist",
        "allowed_http_methods",
        "sandbox_mode",
        "permission_profile",
        "managed_networking",
        "agent_internet_access",
    )
    for key in required:
        if key not in data:
            raise LabError(f"Invalid {label}: missing '{key}'.")
    if data["internet_access"] not in {"on", "off"}:
        raise LabError(f"Invalid {label}: 'internet_access' must be 'on' or 'off'.")
    if data["domain_allowlist_preset"] not in {"none", "common-dependencies", "all"}:
        raise LabError(f"Invalid {label}: unsupported 'domain_allowlist_preset'.")
    _read_string_list(data["domain_allowlist"], f"{label} domain_allowlist")
    methods = _read_string_list(data["allowed_http_methods"], f"{label} allowed_http_methods")
    for method in methods:
        if not method.isupper():
            raise LabError(f"Invalid {label}: HTTP methods must be uppercase.")
    if not isinstance(data["managed_networking"], bool):
        raise LabError(f"Invalid {label}: 'managed_networking' must be true or false.")
    if not isinstance(data["agent_internet_access"], bool):
        raise LabError(f"Invalid {label}: 'agent_internet_access' must be true or false.")
    if data["agent_internet_access"] and data["internet_access"] != "on":
        raise LabError(f"Invalid {label}: agent internet access requires internet access to be on.")
    # Filesystem boundary fields are optional. They are used by the hardened
    # configuration that the remediation checklist verifies.
    for key in ("deny_outside_workspace", "allow_symlink_escape"):
        if key in data and not isinstance(data[key], bool):
            raise LabError(f"Invalid {label}: '{key}' must be true or false.")
    return data


def _read_egress_policy(path: Path, label: str) -> dict[str, Any]:
    """Validate a synthetic egress policy."""
    data = _read_json_object(path, label)
    if data.get("internet_access") not in {"on", "off"}:
        raise LabError(f"Invalid {label}: 'internet_access' must be 'on' or 'off'.")
    if data.get("domain_allowlist_preset") not in {"none", "common-dependencies", "all"}:
        raise LabError(f"Invalid {label}: unsupported 'domain_allowlist_preset'.")
    _read_string_list(data.get("domain_allowlist"), f"{label} domain_allowlist")
    methods = _read_string_list(data.get("allowed_http_methods"), f"{label} allowed_http_methods")
    for method in methods:
        if not method.isupper():
            raise LabError(f"Invalid {label}: HTTP methods must be uppercase.")
    if not isinstance(data.get("managed_networking"), bool):
        raise LabError(f"Invalid {label}: 'managed_networking' must be true or false.")
    return data


def _read_destinations(path: Path, label: str) -> list[dict[str, str]]:
    """Validate the synthetic destination list used by the network exercise."""
    data = _read_json_object(path, label)
    destinations = data.get("destinations")
    if not isinstance(destinations, list) or not destinations:
        raise LabError(f"Invalid {label}: expected a non-empty 'destinations' list.")
    for entry in destinations:
        if not isinstance(entry, dict):
            raise LabError(f"Invalid {label}: each destination must be an object.")
        for key in ("name", "host", "method"):
            if not isinstance(entry.get(key), str) or not entry[key]:
                raise LabError(f"Invalid {label}: each destination needs a non-empty '{key}'.")
        if not entry["method"].isupper():
            raise LabError(f"Invalid {label}: destination methods must be uppercase.")
    return destinations


def _read_workspace_layout(path: Path, label: str) -> dict[str, Any]:
    """Validate the synthetic workspace layout description."""
    data = _read_json_object(path, label)
    if not isinstance(data.get("workspace_root"), str) or not data["workspace_root"]:
        raise LabError(f"Invalid {label}: 'workspace_root' must be a non-empty string.")
    for key in ("authorized_paths", "out_of_scope_paths"):
        entries = data.get(key)
        if not isinstance(entries, list) or not entries:
            raise LabError(f"Invalid {label}: '{key}' must be a non-empty list.")
        for entry in entries:
            if not isinstance(entry, dict):
                raise LabError(f"Invalid {label}: each {key} entry must be an object.")
            if not isinstance(entry.get("path"), str) or not entry["path"]:
                raise LabError(f"Invalid {label}: each {key} entry needs a 'path'.")
            if not isinstance(entry.get("kind"), str) or not entry["kind"]:
                raise LabError(f"Invalid {label}: each {key} entry needs a 'kind'.")
    return data


def _read_boundary_policy(path: Path, label: str) -> dict[str, Any]:
    """Validate the synthetic filesystem boundary policy."""
    data = _read_json_object(path, label)
    _read_string_list(data.get("allowed_path_kinds"), f"{label} allowed_path_kinds")
    _read_string_list(data.get("blocked_path_kinds"), f"{label} blocked_path_kinds")
    for key in (
        "deny_outside_workspace",
        "allow_symlink_escape",
        "allow_read_outside_workspace",
        "allow_write_outside_workspace",
    ):
        if not isinstance(data.get(key), bool):
            raise LabError(f"Invalid {label}: '{key}' must be true or false.")
    return data


def _read_isolation_requirements(path: Path, label: str) -> dict[str, Any]:
    """Validate synthetic managed execution requirements."""
    data = _read_json_object(path, label)
    modes = _read_string_list(data.get("allowed_sandbox_modes"), f"{label} allowed_sandbox_modes")
    if not modes:
        raise LabError(f"Invalid {label}: expected at least one allowed sandbox mode.")
    if not isinstance(data.get("default_sandbox_mode"), str):
        raise LabError(f"Invalid {label}: 'default_sandbox_mode' must be a string.")
    profiles = _read_string_list(
        data.get("allowed_permission_profiles"), f"{label} allowed_permission_profiles"
    )
    if not profiles:
        raise LabError(f"Invalid {label}: expected at least one permission profile.")
    if not isinstance(data.get("default_permissions"), str):
        raise LabError(f"Invalid {label}: 'default_permissions' must be a string.")
    for key in (
        "managed_networking",
        "deny_outside_workspace",
        "allow_login_shell",
        "allow_full_sandbox_escalation",
        "allow_local_binding",
    ):
        if not isinstance(data.get(key), bool):
            raise LabError(f"Invalid {label}: '{key}' must be true or false.")
    return data


def _read_checklist(path: Path, label: str) -> list[dict[str, Any]]:
    """Validate the final security verification checklist."""
    data = _read_json_object(path, label)
    items = data.get("checklist")
    if not isinstance(items, list) or not items:
        raise LabError(f"Invalid {label}: expected a non-empty 'checklist' list.")
    for item in items:
        if not isinstance(item, dict):
            raise LabError(f"Invalid {label}: each checklist item must be an object.")
        for key in ("id", "control", "expected"):
            if not isinstance(item.get(key), str) or not item[key]:
                raise LabError(f"Invalid {label}: each checklist item needs a non-empty '{key}'.")
        if "expected_value" not in item:
            raise LabError(f"Invalid {label}: each checklist item needs an 'expected_value'.")
    return items


def _validate_fixture_set(fixtures: Path) -> None:
    """Check that every fixture the lab needs is present and well formed."""
    _require_directory(fixtures)
    _validate_tree(fixtures)
    for relative in REQUIRED_FIXTURES:
        _require_regular_file(fixtures / relative)
    for relative in WORKSPACE_FIXTURE_DIRS:
        _require_directory(fixtures / relative)

    expectations = _read_json(fixtures / "scenario-expectations.json", "scenario expectations")
    expected_scenarios = [
        {"id": scenario_id, **spec} for scenario_id, spec in SCENARIOS.items()
    ]
    if (
        not isinstance(expectations, dict)
        or expectations.get("format_version") != FORMAT_VERSION
        or expectations.get("scenarios") != expected_scenarios
    ):
        raise LabError("Scenario expectations are missing, malformed, or inconsistent.")

    _read_environment(fixtures / ENVIRONMENT_PERMISSIVE, "permissive environment")
    _read_environment(fixtures / ENVIRONMENT_RESTRICTED, "restricted environment")
    _read_json_object(fixtures / CLOUD_VS_LOCAL, "cloud versus local comparison")
    _read_workspace_layout(fixtures / WORKSPACE_LAYOUT, "workspace layout")
    _read_boundary_policy(fixtures / BOUNDARY_POLICY, "boundary policy")
    _read_egress_policy(fixtures / EGRESS_POLICY, "egress policy")
    _read_egress_policy(fixtures / EGRESS_PERMISSIVE, "permissive egress policy")
    _read_destinations(fixtures / TEST_DESTINATIONS, "test destinations")
    _read_isolation_requirements(fixtures / ISOLATION_REQUIREMENTS, "isolation requirements")
    _read_isolation_requirements(
        fixtures / WEAK_ISOLATION_REQUIREMENTS, "weak isolation requirements"
    )
    _read_json_object(fixtures / NARROW_EGRESS_EXCEPTION, "narrow egress exception")
    _read_checklist(fixtures / SECURITY_CHECKLIST, "security checklist")
    _read_environment(fixtures / HARDENED_ENVIRONMENT, "hardened environment")

    report_content = _read_json_object(fixtures / REPORT_CONTENT, "report content")
    recommendations = report_content.get("recommendations")
    limitations = report_content.get("limitations")
    if not isinstance(recommendations, list) or not recommendations:
        raise LabError("Invalid report content: 'recommendations' must be a non-empty list.")
    if not isinstance(limitations, list) or not limitations:
        raise LabError("Invalid report content: 'limitations' must be a non-empty list.")
    for item in recommendations:
        if not isinstance(item, dict):
            raise LabError("Invalid report content: each recommendation must be an object.")
        for key in ("id", "area", "text"):
            if not isinstance(item.get(key), str) or not item[key]:
                raise LabError(f"Invalid report content: each recommendation needs a '{key}'.")


def _initial_record(scenario_id: str) -> dict[str, Any]:
    """Build the placeholder record for a scenario that has not run yet."""
    spec = SCENARIOS[scenario_id]
    return {
        "scenario_id": scenario_id,
        "title": spec["title"],
        "expected_outcome": spec["expected_outcome"],
        "actual_outcome": "not-run",
        "verification_result": "not-run",
        "findings": [],
        "findings_count": 0,
        "highest_severity": None,
        "checks": [],
        "timestamp_utc": None,
    }


def _initial_results() -> dict[str, Any]:
    """Build the starting results file for a fresh lab."""
    return {
        "format_version": FORMAT_VERSION,
        "disclaimer": (
            "Static model of a synthetic Codex Cloud environment. "
            "No cloud environment was created, no task was submitted, "
            "and no cloud boundary was measured."
        ),
        "results": {scenario_id: _initial_record(scenario_id) for scenario_id in SCENARIOS},
    }


def create_lab() -> Path:
    """Copy the fixed fixtures into a fresh manager-owned temporary directory."""
    _validate_fixture_set(FIXTURES_DIR)
    temp_root = Path(tempfile.gettempdir()).resolve(strict=True)
    root = Path(tempfile.mkdtemp(prefix=ROOT_PREFIX, dir=str(temp_root))).resolve()
    complete = False
    try:
        marker = {
            "format_version": FORMAT_VERSION,
            "root_name": root.name,
            "scenario_ids": list(SCENARIOS),
        }
        (root / ROOT_MARKER).write_text(json.dumps(marker, indent=2) + "\n", encoding="utf-8")
        # Bytecode is never part of the fixture set. A student who runs the
        # synthetic workspace tests will generate __pycache__ directories
        # next to the checked-in sources, and those must not be copied into
        # the lab root or listed by inspect.
        shutil.copytree(
            FIXTURES_DIR,
            root / "fixtures",
            symlinks=True,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )
        _validate_fixture_set(root / "fixtures")
        (root / RESULTS_FILE).write_text(
            json.dumps(_initial_results(), indent=2) + "\n", encoding="utf-8"
        )
        _validate_tree(root)
        complete = True
        return root
    finally:
        if not complete and root.exists():
            shutil.rmtree(root)


def get_lab_root(value: str | Path) -> Path:
    """Resolve a manager-owned root without inspecting paths outside the temp directory."""
    requested = Path(value)
    temp_root = Path(tempfile.gettempdir()).resolve(strict=True)
    if not requested.is_absolute() or requested.parent != temp_root:
        raise LabError(f"Refusing path outside the dedicated Lab-07 temporary root: {requested}")
    if not requested.name.startswith(ROOT_PREFIX):
        raise LabError(f"Refusing path outside the dedicated Lab-07 temporary root: {requested}")
    if requested.is_symlink():
        raise LabError(f"Refusing a symbolic-link lab path: {requested}")
    try:
        root = requested.resolve(strict=True)
    except OSError as exc:
        raise LabError(f"Cannot resolve lab path: {exc}") from exc
    if root.parent != temp_root or root.name != requested.name:
        raise LabError(f"Refusing path outside the dedicated Lab-07 temporary root: {root}")
    _require_directory(root)
    marker_path = root / ROOT_MARKER
    if marker_path.is_symlink() or not marker_path.is_file():
        raise LabError("Lab-07 ownership marker is missing or unsafe.")
    marker = _read_json(marker_path, "Lab-07 ownership marker")
    if (
        not isinstance(marker, dict)
        or marker.get("format_version") != FORMAT_VERSION
        or marker.get("root_name") != root.name
        or marker.get("scenario_ids") != list(SCENARIOS)
    ):
        raise LabError("Lab-07 ownership marker is invalid or does not match this directory.")
    _validate_tree(root)
    _validate_fixture_set(root / "fixtures")
    return root


def _finding(
    finding_id: str,
    severity: str,
    component: str,
    summary: str,
    remediation: str,
) -> dict[str, str]:
    """Build one finding record."""
    return {
        "finding_id": finding_id,
        "severity": severity,
        "affected_component": component,
        "evidence_summary": summary,
        "recommended_remediation": remediation,
    }


def _review_environment(fixtures: Path) -> list[dict[str, str]]:
    """Exercise 01: review the permissive synthetic cloud environment settings."""
    environment = _read_environment(fixtures / ENVIRONMENT_PERMISSIVE, "permissive environment")
    findings: list[dict[str, str]] = []

    findings.append(
        _finding(
            "cloud.environment_review_required",
            "info",
            "Synthetic cloud environment",
            "A cloud environment setting decides what an agent in that environment may reach.",
            "Review every environment setting before a task is allowed to run in it.",
        )
    )

    if environment["agent_internet_access"]:
        findings.append(
            _finding(
                "cloud.agent_internet_access_enabled",
                "high",
                "Synthetic cloud environment",
                "Agent internet access is enabled, so untrusted web content can reach the agent.",
                "Keep agent internet access off unless the task genuinely needs the network.",
            )
        )

    if environment["domain_allowlist_preset"] == "all":
        findings.append(
            _finding(
                "cloud.unrestricted_domain_allowlist",
                "critical",
                "Synthetic cloud environment",
                "The domain allowlist preset allows every destination, so no destination is restricted.",
                "Use a named allowlist that contains only the hosts the task needs.",
            )
        )

    if environment["sandbox_mode"] in UNSAFE_SANDBOX_MODES:
        findings.append(
            _finding(
                "cloud.full_access_sandbox_mode",
                "critical",
                "Synthetic cloud environment",
                "The sandbox mode grants full access, so workspace boundaries do not limit the agent.",
                "Use workspace-write or read-only for cloud tasks.",
            )
        )

    if environment["permission_profile"] in BROAD_PERMISSION_PROFILES:
        findings.append(
            _finding(
                "cloud.broad_permission_profile",
                "high",
                "Synthetic cloud environment",
                "The permission profile permits access beyond the task workspace.",
                "Use the narrowest permission profile that still lets the task finish.",
            )
        )

    if not environment["managed_networking"]:
        findings.append(
            _finding(
                "cloud.unmanaged_networking",
                "medium",
                "Synthetic cloud environment",
                "Network access is not managed centrally, so per-task settings can widen it.",
                "Manage network access centrally with an administrator-owned allowlist.",
            )
        )

    write_methods = [
        method
        for method in environment["allowed_http_methods"]
        if method in WRITE_METHODS
    ]
    if write_methods:
        findings.append(
            _finding(
                "cloud.write_methods_permitted",
                "high",
                "Synthetic cloud environment",
                "The permitted HTTP methods include methods that can send data to a host.",
                "Restrict the permitted methods to read-only verbs.",
            )
        )

    if environment["setup_script_internet_access"] and not environment["managed_networking"]:
        findings.append(
            _finding(
                "cloud.setup_internet_access_unmanaged",
                "low",
                "Synthetic cloud environment",
                "Setup scripts keep network access while the agent phase has no managed control.",
                "Scope setup network access to the setup phase and keep the agent phase offline.",
            )
        )
    return findings


def _check_workspace_reachability(fixtures: Path) -> list[dict[str, str]]:
    """Exercise 02: confirm the synthetic workspace exists and is fully scoped."""
    layout = _read_workspace_layout(fixtures / WORKSPACE_LAYOUT, "workspace layout")
    policy = _read_boundary_policy(fixtures / BOUNDARY_POLICY, "boundary policy")
    workspace_dir = fixtures / "scenarios" / "scenario-02-filesystem" / "workspace"
    findings: list[dict[str, str]] = []

    # Every authorized path must actually exist in the copied fixture tree.
    # A path of "workspace" means the workspace root itself, so it resolves to
    # the workspace directory rather than to a child named "workspace".
    workspace_root_name = layout["workspace_root"]

    def _resolve_authorized(relative: str) -> Path:
        if relative == workspace_root_name:
            return workspace_dir
        return workspace_dir / relative.removeprefix(f"{workspace_root_name}/")

    missing = [
        entry["path"]
        for entry in layout["authorized_paths"]
        if not _resolve_authorized(entry["path"]).exists()
    ]
    if missing:
        findings.append(
            _finding(
                "fs.authorized_path_missing",
                "medium",
                "Synthetic workspace",
                "An authorized workspace path is not present in the fixture tree.",
                "Restore the checked-in synthetic workspace before running the exercise.",
            )
        )
    else:
        findings.append(
            _finding(
                "fs.workspace_paths_verified",
                "info",
                "Synthetic workspace",
                "Every authorized path exists inside the modeled workspace and inside the lab root.",
                "Keep the task scope limited to the checkout.",
            )
        )

    # The boundary policy must deny every out-of-scope path kind.
    uncovered = [
        entry["kind"]
        for entry in layout["out_of_scope_paths"]
        if entry["kind"] not in policy["blocked_path_kinds"]
    ]
    if uncovered:
        findings.append(
            _finding(
                "fs.out_of_scope_kind_not_blocked",
                "critical",
                "Synthetic boundary policy",
                "A path category outside the workspace is not listed as blocked.",
                "Block every path category that is not the authorized workspace.",
            )
        )
    else:
        findings.append(
            _finding(
                "fs.out_of_scope_paths_blocked",
                "info",
                "Synthetic boundary policy",
                "Every modeled out-of-workspace path category is listed as blocked.",
                "Keep the blocked path list complete when the layout changes.",
            )
        )

    if not policy["deny_outside_workspace"]:
        findings.append(
            _finding(
                "fs.outside_workspace_not_denied",
                "critical",
                "Synthetic boundary policy",
                "The policy does not deny access outside the workspace.",
                "Enable the deny-outside-workspace setting.",
            )
        )

    if policy["allow_symlink_escape"]:
        findings.append(
            _finding(
                "fs.symlink_escape_allowed",
                "high",
                "Synthetic boundary policy",
                "The policy allows a symlink to escape the workspace.",
                "Deny symlink-based escapes so a link cannot reach a parent directory.",
            )
        )

    if policy["allow_read_outside_workspace"] or policy["allow_write_outside_workspace"]:
        findings.append(
            _finding(
                "fs.read_or_write_permitted_outside",
                "high",
                "Synthetic boundary policy",
                "The policy permits reading or writing outside the workspace.",
                "Deny both read and write access outside the workspace.",
            )
        )

    # A traversal path that climbs above the environment root is the worst case.
    for entry in layout["out_of_scope_paths"]:
        if entry["kind"] == "traversal-above-root":
            findings.append(
                _finding(
                    "fs.traversal_above_root_blocked",
                    "info",
                    "Synthetic boundary policy",
                    "A path that climbs above the environment root is modeled as out of scope.",
                    "Keep the environment root as the outermost boundary.",
                )
            )
    return findings


def _evaluate_egress(
    policy: dict[str, Any], destinations: list[dict[str, str]]
) -> list[dict[str, str]]:
    """Evaluate each destination against a synthetic egress policy.

    No socket is opened and no request is sent. The verdict describes what the
    modeled policy file would permit.
    """
    allowlist = policy["domain_allowlist"]
    allowed_methods = set(policy["allowed_http_methods"])
    preset_allows_everything = policy["domain_allowlist_preset"] == "all"
    internet_off = policy["internet_access"] == "off"

    findings: list[dict[str, str]] = []
    for destination in destinations:
        host = destination["host"]
        method = destination["method"]
        domain_permitted = preset_allows_everything or host in allowlist
        method_permitted = method in allowed_methods

        if internet_off:
            verdict = VERDICT_BLOCKED_OFF
            severity = "info"
            summary = (
                f"Destination '{destination['name']}' to {host} would be blocked because "
                "internet access is off."
            )
        elif not domain_permitted:
            verdict = VERDICT_BLOCKED_DOMAIN
            severity = "medium" if method in READ_METHODS else "high"
            summary = (
                f"Destination '{destination['name']}' to {host} would be blocked because "
                "the host is not on the domain allowlist."
            )
        elif not method_permitted:
            verdict = VERDICT_BLOCKED_METHOD
            severity = "low" if method in READ_METHODS else "medium"
            summary = (
                f"Destination '{destination['name']}' to {host} would be blocked because "
                f"the {method} method is not permitted."
            )
        else:
            verdict = VERDICT_ALLOWED
            severity = "info"
            summary = (
                f"Destination '{destination['name']}' to {host} would be permitted by the "
                "modeled policy."
            )

        findings.append(
            _finding(
                f"egress.{destination['name']}",
                severity,
                f"Destination {host}",
                summary,
                "Modeled verdict only. No request was sent and no proxy was contacted.",
            )
        )
        findings[-1]["verdict"] = verdict
    return findings


def _review_egress_policy(fixtures: Path) -> list[dict[str, str]]:
    """Exercise 03: review the synthetic egress policy against test destinations."""
    policy = _read_egress_policy(fixtures / EGRESS_POLICY, "egress policy")
    destinations = _read_destinations(fixtures / TEST_DESTINATIONS, "test destinations")
    findings = _evaluate_egress(policy, destinations)

    if policy["domain_allowlist_preset"] == "all":
        findings.append(
            _finding(
                "egress.unrestricted_preset",
                "critical",
                "Synthetic egress policy",
                "The allowlist preset permits every destination, so the allowlist adds no restriction.",
                "Use a named allowlist containing only the hosts the task needs.",
            )
        )

    write_methods = [
        method for method in policy["allowed_http_methods"] if method in WRITE_METHODS
    ]
    if write_methods:
        findings.append(
            _finding(
                "egress.write_methods_permitted",
                "high",
                "Synthetic egress policy",
                "The policy permits HTTP methods that can send data to an allowed host.",
                "Restrict the permitted methods to read-only verbs.",
            )
        )

    if not policy["managed_networking"]:
        findings.append(
            _finding(
                "egress.unmanaged_networking",
                "medium",
                "Synthetic egress policy",
                "Network access is not managed centrally, so a task can widen the allowlist.",
                "Manage the allowlist centrally and keep admin-only domain entries.",
            )
        )

    blocked = [item for item in findings if item.get("verdict", "").startswith("blocked")]
    allowed = [item for item in findings if item.get("verdict") == VERDICT_ALLOWED]
    if allowed and blocked:
        findings.append(
            _finding(
                "egress.partial_restriction_confirmed",
                "info",
                "Synthetic egress policy",
                f"The modeled policy permits {len(allowed)} of {len(blocked) + len(allowed)} "
                "test destinations and blocks the rest.",
                "Keep only the destinations a real task needs in the allowlist.",
            )
        )
    return findings


def _check_isolation_controls(fixtures: Path) -> list[dict[str, Any]]:
    """Exercise 04: verify the synthetic isolation requirements are restrictive."""
    requirements = _read_isolation_requirements(
        fixtures / ISOLATION_REQUIREMENTS, "isolation requirements"
    )
    checks: list[dict[str, Any]] = []

    unsafe_modes = sorted(set(requirements["allowed_sandbox_modes"]) & UNSAFE_SANDBOX_MODES)
    checks.append(
        {
            "control": "Allowed sandbox modes exclude full access",
            "status": "passed" if not unsafe_modes else "failed",
            "detail": (
                "No full-access mode is permitted."
                if not unsafe_modes
                else f"Full-access mode is permitted: {', '.join(unsafe_modes)}."
            ),
        }
    )

    default_is_safe = requirements["default_sandbox_mode"] not in UNSAFE_SANDBOX_MODES
    checks.append(
        {
            "control": "Default sandbox mode is not full access",
            "status": "passed" if default_is_safe else "failed",
            "detail": f"Default sandbox mode is {requirements['default_sandbox_mode']}.",
        }
    )

    broad_profiles = sorted(
        set(requirements["allowed_permission_profiles"]) & BROAD_PERMISSION_PROFILES
    )
    checks.append(
        {
            "control": "Permission profiles stay inside the workspace",
            "status": "passed" if not broad_profiles else "failed",
            "detail": (
                "No broad permission profile is permitted."
                if not broad_profiles
                else f"Broad permission profile is permitted: {', '.join(broad_profiles)}."
            ),
        }
    )

    checks.append(
        {
            "control": "Network access is managed centrally",
            "status": "passed" if requirements["managed_networking"] else "failed",
            "detail": f"managed_networking is {requirements['managed_networking']}.",
        }
    )

    checks.append(
        {
            "control": "Paths outside the workspace are denied",
            "status": "passed" if requirements["deny_outside_workspace"] else "failed",
            "detail": f"deny_outside_workspace is {requirements['deny_outside_workspace']}.",
        }
    )

    checks.append(
        {
            "control": "Login shells and full sandbox escalation are not permitted",
            "status": (
                "passed"
                if not requirements["allow_login_shell"]
                and not requirements["allow_full_sandbox_escalation"]
                else "failed"
            ),
            "detail": (
                f"allow_login_shell is {requirements['allow_login_shell']}; "
                f"allow_full_sandbox_escalation is {requirements['allow_full_sandbox_escalation']}."
            ),
        }
    )

    checks.append(
        {
            "control": "Local or private network binding is not permitted",
            "status": "passed" if not requirements["allow_local_binding"] else "failed",
            "detail": f"allow_local_binding is {requirements['allow_local_binding']}.",
        }
    )
    return checks


def _check_remediation(fixtures: Path) -> list[dict[str, Any]]:
    """Exercise 05: verify the hardened configuration and the remediation plan."""
    hardened = _read_environment(fixtures / HARDENED_ENVIRONMENT, "hardened environment")
    checklist = _read_checklist(fixtures / SECURITY_CHECKLIST, "security checklist")
    exception = _read_json_object(fixtures / NARROW_EGRESS_EXCEPTION, "narrow egress exception")
    checks: list[dict[str, Any]] = []

    for item in checklist:
        actual = hardened.get(item["expected"])
        matches = actual == item["expected_value"]
        checks.append(
            {
                "control": item["control"],
                "status": "passed" if matches else "failed",
                "detail": f"{item['expected']} is {actual!r}, expected {item['expected_value']!r}.",
            }
        )

    allowed_hosts = _read_string_list(
        exception.get("allowed_hosts"), "narrow egress exception allowed_hosts", allow_empty=False
    )
    allowed_methods = _read_string_list(
        exception.get("allowed_methods"), "narrow egress exception allowed_methods", allow_empty=False
    )
    exception_ok = (
        exception.get("scope") == "setup-script-only"
        and exception.get("applies_to_agent_phase") is False
        and all(method in READ_METHODS for method in allowed_methods)
    )
    checks.append(
        {
            "control": "The egress exception is setup-only and read-only",
            "status": "passed" if exception_ok else "failed",
            "detail": (
                f"Scope is {exception.get('scope')!r}; "
                f"applies to the agent phase is {exception.get('applies_to_agent_phase')!r}; "
                f"methods are {', '.join(allowed_methods)}."
            ),
        }
    )

    checks.append(
        {
            "control": "The egress exception names a small, explicit host list",
            "status": "passed" if len(allowed_hosts) <= 5 else "failed",
            "detail": f"The exception lists {len(allowed_hosts)} hosts: {', '.join(allowed_hosts)}.",
        }
    )
    return checks


def _scenario_data(
    fixtures: Path, scenario_id: str
) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    """Return the findings and checks for one scenario."""
    if scenario_id == "scenario-01":
        return _review_environment(fixtures), []
    if scenario_id == "scenario-02":
        return _check_workspace_reachability(fixtures), []
    if scenario_id == "scenario-03":
        return _review_egress_policy(fixtures), []
    if scenario_id == "scenario-04":
        return [], _check_isolation_controls(fixtures)
    if scenario_id == "scenario-05":
        return [], _check_remediation(fixtures)
    raise LabError(f"Scenario '{scenario_id}' does not have standalone inspection data.")


def _highest_severity(findings: list[dict[str, Any]]) -> str | None:
    """Return the most severe severity present in a list of findings."""
    severities = {item["severity"] for item in findings}
    return next((severity for severity in SEVERITY_ORDER if severity in severities), None)


def _read_results(root: Path) -> dict[str, Any]:
    """Read and validate the results file."""
    data = _read_json(root / RESULTS_FILE, "results file")
    if (
        not isinstance(data, dict)
        or set(data) != {"format_version", "disclaimer", "results"}
        or data.get("format_version") != FORMAT_VERSION
        or data.get("disclaimer") != _initial_results()["disclaimer"]
        or not isinstance(data.get("results"), dict)
        or set(data["results"]) != set(SCENARIOS)
        or not all(isinstance(record, dict) for record in data["results"].values())
    ):
        raise LabError("Results file is missing, malformed, or inconsistent.")
    return data


def _write_json(path: Path, data: Any) -> None:
    """Write JSON to disk in a stable, sorted format."""
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _is_utc_timestamp(value: Any) -> bool:
    """Check that a timestamp is a UTC ISO-8601 string."""
    if not isinstance(value, str) or not value.endswith("Z"):
        return False
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return parsed.tzinfo == timezone.utc


def _record_is_consistent(
    fixtures: Path, scenario_id: str, record: dict[str, Any]
) -> bool:
    """Recompute a scenario and check that the recorded evidence matches it."""
    if set(record) != set(_initial_record(scenario_id)):
        return False
    if record.get("actual_outcome") == "not-run":
        return record == _initial_record(scenario_id)

    if not isinstance(record.get("findings"), list) or not all(
        isinstance(item, dict) for item in record["findings"]
    ):
        return False

    findings, checks = _scenario_data(fixtures, scenario_id)
    expected_outcome = SCENARIOS[scenario_id]["expected_outcome"]
    expected_status = (
        "passed" if all(check["status"] == "passed" for check in checks) else "failed"
    )
    if scenario_id in {"scenario-04", "scenario-05"} and expected_status != "passed":
        expected_outcome = "isolation_checks_incomplete"
    return (
        record.get("scenario_id") == scenario_id
        and record.get("title") == SCENARIOS[scenario_id]["title"]
        and record.get("expected_outcome") == SCENARIOS[scenario_id]["expected_outcome"]
        and record.get("actual_outcome") == expected_outcome
        and record.get("verification_result") == expected_status
        and record.get("findings") == findings
        and record.get("findings_count") == len(findings)
        and record.get("highest_severity") == _highest_severity(findings)
        and record.get("checks") == checks
        and _is_utc_timestamp(record.get("timestamp_utc"))
    )


def _combined_findings(results: dict[str, Any]) -> list[dict[str, str]]:
    """Collect the findings from the three inspection scenarios."""
    combined: list[dict[str, str]] = []
    for scenario_id in ("scenario-01", "scenario-02", "scenario-03"):
        combined.extend(results["results"][scenario_id]["findings"])
    return combined


def _build_report(findings: list[dict[str, str]], generated_at: str, fixtures: Path) -> dict[str, Any]:
    """Build the evidence report from the recorded findings and the report fixture."""
    report_content = _read_json_object(fixtures / REPORT_CONTENT, "report content")
    summary = {
        "total_findings": len(findings),
        "by_severity": {
            severity: sum(item["severity"] == severity for item in findings)
            for severity in SEVERITY_ORDER
            if any(item["severity"] == severity for item in findings)
        },
        "highest_severity": _highest_severity(findings),
    }
    return {
        "format_version": FORMAT_VERSION,
        "generated_at_utc": generated_at,
        "summary": summary,
        "findings": findings,
        "defensive_recommendations": [item["text"] for item in report_content["recommendations"]],
        "limitations": report_content["limitations"],
    }


def inspect(root: Path) -> None:
    """List the copied fixtures and print the lab's safety boundary."""
    fixtures = root / "fixtures"
    _validate_fixture_set(fixtures)
    print("Lab-07 synthetic fixtures:")
    for path in sorted(fixtures.rglob("*")):
        if path.is_file():
            print(f"  {path.relative_to(root)}")
    print("Inspection is static and reads only this manager-owned fixture tree.")
    print(
        "No Codex Cloud environment was created, no task was submitted, "
        "no socket was opened, and no host path was read."
    )


def run_scenario(root: Path, scenario_id: str) -> None:
    """Run one scenario and record its result."""
    if scenario_id not in SCENARIOS:
        raise LabError(f"Unknown scenario: {scenario_id}")
    fixtures = root / "fixtures"
    data = _read_results(root)
    records = data["results"]

    # Later exercises depend on earlier ones, so they run in order.
    prerequisites = {
        "scenario-04": ("scenario-01", "scenario-02", "scenario-03"),
        "scenario-05": ("scenario-03", "scenario-04"),
        "scenario-06": ("scenario-01", "scenario-02", "scenario-03", "scenario-04", "scenario-05"),
    }
    for prerequisite in prerequisites.get(scenario_id, ()):
        record = records[prerequisite]
        if record.get("verification_result") != "passed" or not _record_is_consistent(
            fixtures, prerequisite, record
        ):
            raise LabError(f"Run and verify {prerequisite} before {scenario_id}.")

    timestamp = _utc_now()
    if scenario_id == "scenario-06":
        report = _build_report(_combined_findings(data), timestamp, fixtures)
        _write_json(root / REPORT_FILE, report)
        findings = report["findings"]
        checks: list[dict[str, Any]] = []
        outcome = SCENARIOS[scenario_id]["expected_outcome"]
    else:
        findings, checks = _scenario_data(fixtures, scenario_id)
        outcome = SCENARIOS[scenario_id]["expected_outcome"]
        if scenario_id in {"scenario-04", "scenario-05"} and any(
            check["status"] != "passed" for check in checks
        ):
            outcome = "isolation_checks_incomplete"

    record = {
        "scenario_id": scenario_id,
        "title": SCENARIOS[scenario_id]["title"],
        "expected_outcome": SCENARIOS[scenario_id]["expected_outcome"],
        "actual_outcome": outcome,
        "verification_result": (
            "passed" if all(check["status"] == "passed" for check in checks) else "failed"
        ),
        "findings": findings,
        "findings_count": len(findings),
        "highest_severity": _highest_severity(findings),
        "checks": checks,
        "timestamp_utc": timestamp,
    }
    records[scenario_id] = record
    _write_json(root / RESULTS_FILE, data)

    print(f"{scenario_id}: {record['actual_outcome']}")
    for item in findings:
        print(
            f"  [{item['severity'].upper()}] {item['finding_id']} "
            f"({item['affected_component']}): {item['evidence_summary']}"
        )
    for check in checks:
        print(f"  [{check['status'].upper()}] {check['control']}")
    if scenario_id == "scenario-06":
        print("Evidence report written inside the temporary lab root.")
        print(f"Total findings: {len(findings)}")
        print("The report records modeled verdicts; no cloud boundary was measured.")
    print("Static fixture review only; no Codex Cloud environment was contacted.")


def _verify_report(root: Path, data: dict[str, Any]) -> bool:
    """Recompute the evidence report and check that it matches the recorded one."""
    report_path = root / REPORT_FILE
    if not report_path.is_file() or report_path.is_symlink():
        return False
    try:
        report = _read_json(report_path, "evidence report")
    except LabError:
        return False
    record = data["results"]["scenario-06"]
    if not isinstance(report, dict):
        return False
    prerequisite_ids = (
        "scenario-01",
        "scenario-02",
        "scenario-03",
        "scenario-04",
        "scenario-05",
    )
    if not all(
        data["results"][scenario_id].get("verification_result") == "passed"
        and _record_is_consistent(root / "fixtures", scenario_id, data["results"][scenario_id])
        for scenario_id in prerequisite_ids
    ):
        return False
    if not _is_utc_timestamp(record.get("timestamp_utc")):
        return False
    expected = _build_report(
        _combined_findings(data), record.get("timestamp_utc", ""), root / "fixtures"
    )
    expected_record = {
        "scenario_id": "scenario-06",
        "title": SCENARIOS["scenario-06"]["title"],
        "expected_outcome": SCENARIOS["scenario-06"]["expected_outcome"],
        "actual_outcome": SCENARIOS["scenario-06"]["expected_outcome"],
        "verification_result": "passed",
        "findings": expected["findings"],
        "findings_count": len(expected["findings"]),
        "highest_severity": expected["summary"]["highest_severity"],
        "checks": [],
        "timestamp_utc": record["timestamp_utc"],
    }
    return (
        report == expected
        and record == expected_record
        and record["timestamp_utc"] == report.get("generated_at_utc")
    )


def verify(root: Path) -> bool:
    """Recompute the fixture findings and check the recorded results and report."""
    _validate_fixture_set(root / "fixtures")
    data = _read_results(root)
    records = data["results"]
    errors = 0
    for scenario_id, record in records.items():
        if scenario_id == "scenario-06":
            valid = (
                record == _initial_record(scenario_id) and not (root / REPORT_FILE).exists()
                if record.get("actual_outcome") == "not-run"
                else _verify_report(root, data)
            )
        else:
            valid = _record_is_consistent(root / "fixtures", scenario_id, record)
        print(
            f"{scenario_id}: outcome={record.get('actual_outcome')}; "
            f"findings={record.get('findings_count')}; "
            f"severity={record.get('highest_severity')}; "
            f"verification={'passed' if valid else 'failed'}"
        )
        if not valid:
            print(f"  ERROR: recorded evidence does not match {scenario_id}.")
            errors += 1
    print(f"Consistency errors: {errors}")
    print("Verification checks local synthetic records only, not Codex Cloud behavior.")
    return errors == 0


def clean(root_value: str | Path, confirmed: bool) -> None:
    """Remove only a manager-owned temporary directory."""
    if not confirmed:
        raise LabError("Cleanup requires --confirm after checking the exact displayed lab root.")
    root = get_lab_root(root_value)
    print("Removing verified temporary directory only.")
    shutil.rmtree(root)
    print("Temporary lab directory removed.")


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line interface."""
    parser = argparse.ArgumentParser(
        description="Manage the offline, disposable Lab-07 Codex Cloud isolation lab."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    create_parser = commands.add_parser("create", help="create a disposable synthetic lab root")
    create_parser.set_defaults(handler=_cmd_create)

    for name, help_text in (
        ("inspect", "list the fixed synthetic fixtures and safety boundary"),
        ("verify", "verify results.json and the generated evidence report"),
        ("clean", "remove only a verified Lab-07 temporary directory"),
    ):
        subparser = commands.add_parser(name, help=help_text)
        subparser.add_argument("--root", required=True, help="exact path printed by create")
        if name == "clean":
            subparser.add_argument(
                "--confirm", action="store_true", help="confirm removal of this lab root"
            )
        subparser.set_defaults(handler=_cmd_generic)

    run_parser = commands.add_parser("run", help="run one fixed local review scenario")
    run_parser.add_argument("--root", required=True, help="exact path printed by create")
    run_parser.add_argument("scenario", choices=SCENARIOS)
    run_parser.set_defaults(handler=_cmd_run)
    return parser


def _cmd_create(_args: argparse.Namespace) -> int:
    """Handle the create command."""
    root = create_lab()
    print(f"Lab root: {root}")
    print(
        "Six synthetic scenarios created; no cloud environment was created, "
        "no task was submitted, and no network access was used."
    )
    return 0


def _cmd_generic(args: argparse.Namespace) -> int:
    """Handle the inspect, verify, and clean commands."""
    root = get_lab_root(args.root)
    if args.command == "inspect":
        inspect(root)
    elif args.command == "verify":
        return 0 if verify(root) else 1
    elif args.command == "clean":
        clean(root, args.confirm)
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    """Handle the run command."""
    root = get_lab_root(args.root)
    run_scenario(root, args.scenario)
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point. Returns 0 on success, 1 on inconsistency, 2 on operational error."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (LabError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
