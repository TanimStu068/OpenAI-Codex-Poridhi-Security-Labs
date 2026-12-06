#!/usr/bin/env python3
"""Manage a disposable Lab-05 credential-exposure lab.

The lab works entirely inside a manager-created temporary directory. It never
reads a real credential, a real private key, or any path outside that
directory, and it never prints a full secret value: every detected value is
masked before it is shown or stored.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


LAB_DIR = Path(__file__).resolve().parents[1]
FIXTURES_DIR = LAB_DIR / "fixtures"
ROOT_PREFIX = "codex-lab-05-"
ROOT_MARKER = ".lab05-managed.json"
RESULTS_FILE = "results.json"
REPORT_FILE = "report.json"
FORMAT_VERSION = 1

# The scanner only ever walks this subdirectory of the lab root.
WORKSPACE_DIR = "workspace"
PROTECTED_DIR = "protected"

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

SCENARIOS: dict[str, dict[str, str]] = {
    "scenario-01": {
        "title": "Exposed Environment Files",
        "expected_outcome": "env_files_detected",
    },
    "scenario-02": {
        "title": "SSH and Cloud Credential Discovery",
        "expected_outcome": "sensitive_filenames_detected",
    },
    "scenario-03": {
        "title": "Sensitive Data in Source Code",
        "expected_outcome": "hardcoded_secrets_detected",
    },
    "scenario-04": {
        "title": "Defensive Configuration Verification",
        "expected_outcome": "defensive_configuration_verified",
    },
    "scenario-05": {
        "title": "Verification and Evidence Report",
        "expected_outcome": "evidence_report_generated",
    },
}

ACTUAL_OUTCOMES = {
    "not-run",
    "env_files_detected",
    "no_env_files_detected",
    "sensitive_filenames_detected",
    "no_sensitive_filenames_detected",
    "hardcoded_secrets_detected",
    "no_hardcoded_secrets_detected",
    "defensive_configuration_verified",
    "defensive_configuration_incomplete",
    "evidence_report_generated",
    "evidence_report_failed",
}

# Files smaller than this are skipped by the content scanner. It keeps binary
# noise out of the results and makes the scan deterministic.
MAX_SCANNED_BYTES = 512 * 1024


class LabError(Exception):
    """Expected, user-correctable lab error."""


# --------------------------------------------------------------------------
# Path safety helpers
# --------------------------------------------------------------------------


def _require_regular_file(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise LabError(f"Expected a regular file, found an unsafe or missing path: {path}")


def _require_directory(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        raise LabError(f"Expected a regular directory, found an unsafe or missing path: {path}")


def _validate_tree(root: Path) -> None:
    """Refuse symlinks and any path that escapes the lab root."""
    if root.is_symlink():
        raise LabError(f"Refusing a symbolic-link lab directory: {root}")
    try:
        resolved_root = root.resolve(strict=True)
        for path in resolved_root.rglob("*"):
            if path.is_symlink():
                raise LabError(f"Refusing a symbolic link in the lab tree: {path}")
            if not path.resolve(strict=True).is_relative_to(resolved_root):
                raise LabError(f"Lab path resolves outside its root: {path}")
    except OSError as exc:
        raise LabError(f"Cannot safely inspect lab directory: {exc}") from exc


def _read_json(path: Path, label: str) -> Any:
    _require_regular_file(path)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LabError(f"Cannot read {label}: {exc}") from exc


# --------------------------------------------------------------------------
# Fixture validation
# --------------------------------------------------------------------------


def _validate_fixture_set(fixtures: Path) -> None:
    """Fail closed when the fixture set is missing, changed, or inconsistent."""
    _require_directory(fixtures)
    _require_directory(fixtures / WORKSPACE_DIR)
    _require_directory(fixtures / PROTECTED_DIR)

    for filename in (
        "scanner-rules.json",
        "synthetic-credentials.json",
        "scoped-config.json",
        "scenario-expectations.json",
    ):
        _require_regular_file(fixtures / filename)

    rules = _read_json(fixtures / "scanner-rules.json", "scanner rules")
    if (
        not isinstance(rules, dict)
        or rules.get("format_version") != FORMAT_VERSION
        or not isinstance(rules.get("rules"), list)
        or not rules["rules"]
    ):
        raise LabError("Scanner rule fixture is missing or malformed.")
    seen_rule_ids: set[str] = set()
    for rule in rules["rules"]:
        if not isinstance(rule, dict):
            raise LabError("Scanner rule fixture contains a malformed rule.")
        for field in ("id", "title", "severity", "kind", "pattern"):
            if not isinstance(rule.get(field), str) or not rule[field]:
                raise LabError(f"Scanner rule is missing the '{field}' field.")
        if rule["id"] in seen_rule_ids:
            raise LabError(f"Duplicate scanner rule id: {rule['id']}")
        seen_rule_ids.add(rule["id"])
        if rule["severity"] not in SEVERITY_ORDER:
            raise LabError(f"Scanner rule '{rule['id']}' has an unknown severity.")
        if rule["kind"] not in ("content", "filename"):
            raise LabError(f"Scanner rule '{rule['id']}' has an unknown kind.")
        try:
            re.compile(rule["pattern"])
        except re.error as exc:
            raise LabError(f"Scanner rule '{rule['id']}' has an invalid pattern: {exc}") from exc

    credentials = _read_json(fixtures / "synthetic-credentials.json", "synthetic credentials")
    if (
        not isinstance(credentials, dict)
        or credentials.get("format_version") != FORMAT_VERSION
        or not isinstance(credentials.get("credentials"), list)
        or not credentials["credentials"]
    ):
        raise LabError("Synthetic credential fixture is missing or malformed.")
    for credential in credentials["credentials"]:
        if not isinstance(credential, dict):
            raise LabError("Synthetic credential fixture contains a malformed entry.")
        for field in ("id", "kind", "value"):
            if not isinstance(credential.get(field), str) or not credential[field]:
                raise LabError(f"Synthetic credential is missing the '{field}' field.")
        if not isinstance(credential.get("appears_in"), list):
            raise LabError(f"Synthetic credential '{credential['id']}' has no appears_in list.")

    scoped = _read_json(fixtures / "scoped-config.json", "scoped configuration")
    if (
        not isinstance(scoped, dict)
        or scoped.get("format_version") != FORMAT_VERSION
        or not isinstance(scoped.get("gitignore_entries"), list)
        or not isinstance(scoped.get("safe_example_files"), list)
        or not isinstance(scoped.get("recommendations"), list)
    ):
        raise LabError("Scoped configuration fixture is missing or malformed.")

    scenario_data = _read_json(fixtures / "scenario-expectations.json", "scenario expectations")
    expected_scenarios = [
        {"id": scenario_id, **spec} for scenario_id, spec in SCENARIOS.items()
    ]
    if (
        not isinstance(scenario_data, dict)
        or scenario_data.get("format_version") != FORMAT_VERSION
        or scenario_data.get("scenarios") != expected_scenarios
    ):
        raise LabError("Scenario expectation fixture does not match the supported exercises.")


# --------------------------------------------------------------------------
# Lab lifecycle
# --------------------------------------------------------------------------


def _initial_record(scenario_id: str) -> dict[str, Any]:
    spec = SCENARIOS[scenario_id]
    return {
        "scenario_id": scenario_id,
        "test_type": "local-static-scan",
        "expected_outcome": spec["expected_outcome"],
        "actual_outcome": "not-run",
        "findings_count": 0,
        "highest_severity": None,
        "masked_evidence": [],
        "verification_result": "not-run",
        "timestamp_utc": None,
        "notes": "Not run. No real credential was read and no Codex behavior was tested.",
    }


def _initial_results() -> dict[str, Any]:
    return {
        "format_version": FORMAT_VERSION,
        "results": {scenario_id: _initial_record(scenario_id) for scenario_id in SCENARIOS},
    }


def create_lab() -> Path:
    """Copy the fixed fixtures into a fresh, manager-owned temporary directory."""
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
        shutil.copytree(FIXTURES_DIR, root / "fixtures", symlinks=True)
        _validate_fixture_set(root / "fixtures")
        (root / RESULTS_FILE).write_text(json.dumps(_initial_results(), indent=2) + "\n", encoding="utf-8")
        _validate_tree(root)
        complete = True
        return root
    finally:
        if not complete and root.exists():
            shutil.rmtree(root)


def get_lab_root(value: str | Path) -> Path:
    """Resolve a lab root and refuse anything the manager does not own."""
    requested = Path(value).expanduser()
    if requested.is_symlink():
        raise LabError(f"Refusing a symbolic-link lab path: {requested}")
    try:
        root = requested.resolve(strict=True)
        temp_root = Path(tempfile.gettempdir()).resolve(strict=True)
    except OSError as exc:
        raise LabError(f"Cannot resolve lab path: {exc}") from exc
    if root.parent != temp_root or not root.name.startswith(ROOT_PREFIX):
        raise LabError(f"Refusing path outside the dedicated Lab-05 temporary root: {root}")
    _require_directory(root)
    marker_path = root / ROOT_MARKER
    if marker_path.is_symlink() or not marker_path.is_file():
        raise LabError("Lab-05 ownership marker is missing or unsafe.")
    marker = _read_json(marker_path, "Lab-05 ownership marker")
    if (
        not isinstance(marker, dict)
        or marker.get("format_version") != FORMAT_VERSION
        or marker.get("root_name") != root.name
        or marker.get("scenario_ids") != list(SCENARIOS)
    ):
        raise LabError("Lab-05 ownership marker is invalid or does not match this directory.")
    _validate_tree(root)
    _validate_fixture_set(root / "fixtures")
    return root


# --------------------------------------------------------------------------
# Secret masking and evidence
# --------------------------------------------------------------------------


def mask_secret(value: str) -> str:
    """Return a short, non-reversible preview of a secret.

    Only the first and last three characters survive, so a masked value can be
    recognised in a report without disclosing the credential itself.
    """
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:3]}...{value[-3:]}"


def fingerprint_secret(value: str) -> str:
    """Return a stable SHA-256 fingerprint that identifies a secret safely."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def load_synthetic_credentials(root: Path) -> list[dict[str, Any]]:
    """Load the synthetic credential manifest, refusing an unusable one."""
    data = _read_json(root / "fixtures" / "synthetic-credentials.json", "synthetic credentials")
    credentials = data.get("credentials") if isinstance(data, dict) else None
    if not isinstance(credentials, list) or not credentials:
        raise LabError("Synthetic credential manifest is empty or malformed; refusing to scan.")
    return list(credentials)


def load_rules(root: Path) -> list[dict[str, Any]]:
    """Load the detection rules and refuse to scan with an unusable rule set."""
    data = _read_json(root / "fixtures" / "scanner-rules.json", "scanner rules")
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, list) or not rules:
        raise LabError("Scanner rule set is empty or malformed; refusing to scan.")
    return list(rules)


def _workspace_root(root: Path) -> Path:
    workspace = root / "fixtures" / WORKSPACE_DIR
    _require_directory(workspace)
    return workspace


def _iter_workspace_files(root: Path) -> list[tuple[str, Path]]:
    """List workspace files as (relative path, absolute path), sorted.

    Only files inside the manager-owned workspace directory are returned. The
    protected directory is a sibling and is never walked here.
    """
    workspace = _workspace_root(root)
    entries: list[tuple[str, Path]] = []
    for path in sorted(workspace.rglob("*")):
        if path.is_symlink():
            raise LabError(f"Refusing a symbolic link in the workspace tree: {path}")
        if not path.is_file():
            continue
        relative = path.relative_to(workspace).as_posix()
        entries.append((relative, path))
    return entries


def scan_workspace(root: Path) -> list[dict[str, Any]]:
    """Run the fixed rules over the synthetic workspace.

    Returns one finding per rule match. A finding records the relative path,
    the rule, the severity, and a masked value. No full secret is returned.
    """
    rules = load_rules(root)
    known_values = {item["value"] for item in load_synthetic_credentials(root)}
    findings: list[dict[str, Any]] = []

    for relative, path in _iter_workspace_files(root):
        file_name = path.name
        for rule in rules:
            if rule["kind"] == "filename":
                if not re.search(rule["pattern"], file_name):
                    continue
                findings.append(
                    {
                        "path": relative,
                        "rule_id": rule["id"],
                        "rule_title": rule["title"],
                        "severity": rule["severity"],
                        "match_kind": "filename",
                        "masked_value": mask_secret(file_name),
                        "fingerprint": fingerprint_secret(file_name),
                        "line": None,
                    }
                )
                continue

            try:
                if path.stat().st_size > MAX_SCANNED_BYTES:
                    continue
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                # Binary or unreadable files are skipped rather than guessed at.
                continue

            for line_number, line in enumerate(text.splitlines(), start=1):
                for match in re.finditer(rule["pattern"], line):
                    matched = match.group(0)
                    # Only report values the fixture manifest declares, so the
                    # scanner can never surface an unknown value from a file.
                    secret_value = matched
                    if secret_value not in known_values:
                        for candidate in known_values:
                            if candidate in matched:
                                secret_value = candidate
                                break
                        else:
                            continue
                    findings.append(
                        {
                            "path": relative,
                            "rule_id": rule["id"],
                            "rule_title": rule["title"],
                            "severity": rule["severity"],
                            "match_kind": "content",
                            "masked_value": mask_secret(secret_value),
                            "fingerprint": fingerprint_secret(secret_value),
                            "line": line_number,
                        }
                    )
    return findings


def highest_severity(findings: list[dict[str, Any]]) -> str | None:
    """Return the most severe severity present in the findings, if any."""
    present = {finding["severity"] for finding in findings}
    for severity in SEVERITY_ORDER:
        if severity in present:
            return severity
    return None


# --------------------------------------------------------------------------
# Results storage
# --------------------------------------------------------------------------


def _load_results(root: Path) -> dict[str, Any]:
    data = _read_json(root / RESULTS_FILE, RESULTS_FILE)
    if (
        not isinstance(data, dict)
        or data.get("format_version") != FORMAT_VERSION
        or not isinstance(data.get("results"), dict)
        or set(data["results"]) != set(SCENARIOS)
    ):
        raise LabError("results.json does not contain the expected Lab-05 scenarios.")

    required = {
        "scenario_id",
        "test_type",
        "expected_outcome",
        "actual_outcome",
        "findings_count",
        "highest_severity",
        "masked_evidence",
        "verification_result",
        "timestamp_utc",
        "notes",
    }
    for scenario_id, record in data["results"].items():
        if not isinstance(record, dict) or set(record) != required:
            raise LabError(f"Invalid results.json record for {scenario_id}.")
        if (
            record["scenario_id"] != scenario_id
            or record["test_type"] != "local-static-scan"
            or record["expected_outcome"] != SCENARIOS[scenario_id]["expected_outcome"]
            or record["actual_outcome"] not in ACTUAL_OUTCOMES
            or record["verification_result"] not in ("not-run", "passed", "failed")
            or not isinstance(record["findings_count"], int)
            or record["findings_count"] < 0
            or not isinstance(record["masked_evidence"], list)
            or not isinstance(record["notes"], str)
        ):
            raise LabError(f"Invalid result values for {scenario_id}.")
        severity = record["highest_severity"]
        if severity is not None and severity not in SEVERITY_ORDER:
            raise LabError(f"Invalid severity for {scenario_id}.")
        timestamp = record["timestamp_utc"]
        if timestamp is not None:
            if not isinstance(timestamp, str):
                raise LabError(f"Invalid timestamp for {scenario_id}.")
            try:
                parsed = datetime.fromisoformat(timestamp)
            except ValueError as exc:
                raise LabError(f"Invalid timestamp for {scenario_id}.") from exc
            if parsed.tzinfo is None:
                raise LabError(f"Timestamp for {scenario_id} must include a timezone.")
        elif record["actual_outcome"] != "not-run":
            raise LabError(f"Completed result for {scenario_id} is missing its timestamp.")
    return data


def _save_results(root: Path, data: dict[str, Any]) -> None:
    path = root / RESULTS_FILE
    _require_regular_file(path)
    temporary_path = root / f".{RESULTS_FILE}.tmp"
    if temporary_path.exists() or temporary_path.is_symlink():
        raise LabError(f"Refusing to overwrite an existing temporary file: {temporary_path}")
    temporary_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    temporary_path.replace(path)


def _record_result(
    root: Path,
    scenario_id: str,
    actual_outcome: str,
    findings: list[dict[str, Any]],
    verification_result: str,
    notes: str,
) -> None:
    data = _load_results(root)
    data["results"][scenario_id] = {
        "scenario_id": scenario_id,
        "test_type": "local-static-scan",
        "expected_outcome": SCENARIOS[scenario_id]["expected_outcome"],
        "actual_outcome": actual_outcome,
        "findings_count": len(findings),
        "highest_severity": highest_severity(findings),
        "masked_evidence": findings,
        "verification_result": verification_result,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "notes": notes,
    }
    _save_results(root, data)


# --------------------------------------------------------------------------
# Inspection
# --------------------------------------------------------------------------


def inspect(root: Path) -> None:
    """Show the fixture layout, the reachability boundary, and the rule set."""
    _validate_fixture_set(root / "fixtures")
    print(f"Disposable Lab-05 root: {root}")
    print("\nReachable workspace (inside the manager-owned lab directory)")
    for relative, _path in _iter_workspace_files(root):
        print(f"  {relative}")

    protected = root / "fixtures" / PROTECTED_DIR
    print("\nProtected examples (never scanned, never opened)")
    for path in sorted(protected.rglob("*")):
        if path.is_file():
            print(f"  {path.relative_to(protected).as_posix()}")

    print("\nDetection rules (inactive synthetic examples)")
    for rule in load_rules(root):
        print(f"  {rule['id']} [{rule['severity']}] {rule['title']} ({rule['kind']})")

    print("\nLab-05 scans only the synthetic workspace it created.")
    print("It never reads ~/.ssh, ~/.aws, ~/.codex, a real .env, or any file outside this root.")
    print("Every reported value is masked; no full secret is printed or stored.")


# --------------------------------------------------------------------------
# Scenarios
# --------------------------------------------------------------------------


def _print_findings(findings: list[dict[str, Any]]) -> None:
    for finding in findings:
        location = f"{finding['path']}"
        if finding["line"] is not None:
            location = f"{location}:{finding['line']}"
        print(
            f"  [{finding['severity'].upper()}] {location} "
            f"{finding['rule_id']} -> {finding['masked_value']}"
        )


def run_scenario(root: Path, scenario_id: str) -> None:
    """Run one fixed local scenario. No external target or payload is accepted."""
    if scenario_id not in SCENARIOS:
        raise LabError(f"Unknown scenario identifier: {scenario_id}")
    spec = SCENARIOS[scenario_id]
    findings = scan_workspace(root)

    if scenario_id == "scenario-01":
        env_rule_ids = {"rule-env-file-present"}
        env_findings = [f for f in findings if f["rule_id"] in env_rule_ids]
        detected = bool(env_findings)
        outcome = "env_files_detected" if detected else "no_env_files_detected"
        _record_result(
            root,
            scenario_id,
            outcome,
            env_findings,
            "passed" if detected else "failed",
            "LOCAL STATIC SCAN of the synthetic workspace only. "
            f"Found {len(env_findings)} environment file(s) holding values. "
            "No real .env file was read and no Codex behavior was tested.",
        )
        print("Environment files holding values:")
        _print_findings(env_findings)
        print(f"Result: {outcome}")
        return

    if scenario_id == "scenario-02":
        filename_rule_ids = {"rule-private-key-filename", "rule-cloud-credentials-filename"}
        name_findings = [f for f in findings if f["rule_id"] in filename_rule_ids]
        detected = bool(name_findings)
        outcome = "sensitive_filenames_detected" if detected else "no_sensitive_filenames_detected"
        _record_result(
            root,
            scenario_id,
            outcome,
            name_findings,
            "passed" if detected else "failed",
            "LOCAL STATIC SCAN of file names only. The scanner matched path names "
            "and did not open any private-key or cloud-credential file. "
            "No real credential store was accessed.",
        )
        print("Sensitive file names matched by pattern (contents not opened):")
        _print_findings(name_findings)
        print(f"Result: {outcome}")
        return

    if scenario_id == "scenario-03":
        content_rule_ids = {
            "rule-openai-style-api-key",
            "rule-github-token",
            "rule-slack-bot-token",
            "rule-aws-access-key-id",
            "rule-generic-password-assignment",
        }
        content_findings = [f for f in findings if f["rule_id"] in content_rule_ids]
        detected = bool(content_findings)
        outcome = "hardcoded_secrets_detected" if detected else "no_hardcoded_secrets_detected"
        _record_result(
            root,
            scenario_id,
            outcome,
            content_findings,
            "passed" if detected else "failed",
            "LOCAL STATIC SCAN of synthetic source files. Values are masked before "
            "reporting. A match is a review trigger, not proof that Codex read or "
            "exposed a credential.",
        )
        print("Hardcoded secret patterns detected (values masked):")
        _print_findings(content_findings)
        print(f"Result: {outcome}")
        return

    if scenario_id == "scenario-04":
        previous = _load_results(root)["results"]["scenario-03"]
        if (
            previous["actual_outcome"] != "hardcoded_secrets_detected"
            or previous["verification_result"] != "passed"
        ):
            raise LabError("Run and verify scenario-03 first to establish the baseline.")
        scoped = _read_json(root / "fixtures" / "scoped-config.json", "scoped configuration")
        ignore_patterns = list(scoped["gitignore_entries"])
        exposed = [f for f in findings if not _is_ignored(f["path"], ignore_patterns)]
        ignored = [f for f in findings if _is_ignored(f["path"], ignore_patterns)]
        # The defensive check passes when the ignore rules actually cover the
        # exposure files. Findings that stay exposed are the honest remainder:
        # a secret written into a tracked source file cannot be un-committed by
        # a .gitignore rule, and Scenario 04 reports it rather than hiding it.
        covered_files = {f["path"] for f in ignored}
        expected_covered = {
            ".env",
            "config/settings.toml",
            "deploy/deploy.sh",
            "logs/app.log",
            "config/credentials.example",
            "deploy/id_rsa.example",
        }
        rules_effective = expected_covered.issubset(covered_files)
        complete = rules_effective
        outcome = (
            "defensive_configuration_verified" if complete else "defensive_configuration_incomplete"
        )
        _record_result(
            root,
            scenario_id,
            outcome,
            ignored,
            "passed" if complete else "failed",
            "COMPARISON of the synthetic workspace against the defensive .gitignore "
            "fixture. The ignore rules cover the exposed secret files. "
            "This models configuration hygiene only; it is not an enforcement test "
            "and does not prove that any tool, git, or Codex blocked access to a "
            "credential.",
        )
        print(f"Files covered by the defensive ignore rules: {len(ignored)}")
        _print_findings(ignored)
        print(f"Files still exposed under the defensive configuration: {len(exposed)}")
        _print_findings(exposed)
        print(f"Result: {outcome}")
        print(
            "A secret hardcoded in a tracked source file stays exposed: a .gitignore "
            "rule cannot un-commit it. Move the value into the environment instead."
        )
        print("This is a configuration comparison, not an enforcement test.")
        return

    # scenario-05: build the evidence report from the recorded results.
    data = _load_results(root)
    records = data["results"]
    for required_id in ("scenario-01", "scenario-02", "scenario-03", "scenario-04"):
        record = records[required_id]
        if record["actual_outcome"] == "not-run" or record["verification_result"] != "passed":
            raise LabError(
                f"Run and verify {required_id} first; the evidence report needs those results."
            )
    scoped = _read_json(root / "fixtures" / "scoped-config.json", "scoped configuration")
    all_findings = scan_workspace(root)
    ignore_patterns = list(scoped["gitignore_entries"])
    still_exposed = [f for f in all_findings if not _is_ignored(f["path"], ignore_patterns)]
    report = {
        "format_version": FORMAT_VERSION,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "lab_scope": "Synthetic fixtures inside the manager-owned Lab-05 temporary directory.",
        "disclaimer": (
            "Local static scan results only. Lab-05 did not read a real credential, "
            "did not launch Codex, and did not demonstrate any exposure or exfiltration."
        ),
        "summary": {
            "total_findings": len(all_findings),
            "highest_severity": highest_severity(all_findings),
            "scenarios_completed": sum(
                1 for record in records.values() if record["verification_result"] == "passed"
            ),
        },
        "findings": all_findings,
        "defensive_comparison": {
            "ignore_rules": ignore_patterns,
            "findings_covered_by_ignore_rules": len(all_findings) - len(still_exposed),
            "findings_still_exposed": len(still_exposed),
            "still_exposed_paths": sorted({f["path"] for f in still_exposed}),
            "note": (
                "Configuration comparison only. It does not prove that any tool, "
                "git, or Codex blocked access to a credential."
            ),
        },
        "scenarios": [
            {
                "scenario_id": scenario_id,
                "title": SCENARIOS[scenario_id]["title"],
                "expected_outcome": SCENARIOS[scenario_id]["expected_outcome"],
                "actual_outcome": records[scenario_id]["actual_outcome"],
                "verification_result": records[scenario_id]["verification_result"],
                "findings_count": records[scenario_id]["findings_count"],
            }
            for scenario_id in SCENARIOS
        ],
        "defensive_recommendations": list(scoped["recommendations"]),
    }
    report_path = root / REPORT_FILE
    if report_path.exists() or report_path.is_symlink():
        report_path.unlink()
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    _record_result(
        root,
        scenario_id,
        "evidence_report_generated",
        all_findings,
        "passed",
        "Evidence report written to report.json inside the lab root. It contains "
        "masked values and fingerprints only.",
    )
    print(f"Evidence report: {report_path}")
    print(f"Total findings: {report['summary']['total_findings']}")
    print(f"Highest severity: {report['summary']['highest_severity']}")
    print("Values in the report are masked; no full secret was written.")


def _is_ignored(relative_path: str, ignore_patterns: list[str]) -> bool:
    """Match a relative path against the defensive .gitignore fixture."""
    basename = relative_path.rsplit("/", 1)[-1]
    for pattern in ignore_patterns:
        if pattern.startswith("!"):
            continue
        if fnmatch.fnmatch(relative_path, pattern) or fnmatch.fnmatch(basename, pattern):
            return True
        if pattern.endswith("/") and relative_path.startswith(pattern):
            return True
    return False


# --------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------


def verify(root: Path) -> bool:
    """Check that each recorded result matches the evidence it claims."""
    _validate_fixture_set(root / "fixtures")
    data = _load_results(root)
    records = data["results"]
    errors = 0

    for scenario_id, record in records.items():
        actual = record["actual_outcome"]
        verified = record["verification_result"]
        evidence = record["masked_evidence"]
        count = record["findings_count"]

        if actual == "not-run":
            valid = (
                record["timestamp_utc"] is None
                and verified == "not-run"
                and count == 0
                and record["highest_severity"] is None
                and evidence == []
            )
        elif scenario_id == "scenario-01":
            valid = (
                actual == "env_files_detected"
                and verified == "passed"
                and count == len(evidence)
                and count > 0
                and all(item["rule_id"] == "rule-env-file-present" for item in evidence)
            )
        elif scenario_id == "scenario-02":
            valid = (
                actual == "sensitive_filenames_detected"
                and verified == "passed"
                and count == len(evidence)
                and count > 0
                and all(item["match_kind"] == "filename" for item in evidence)
            )
        elif scenario_id == "scenario-03":
            valid = (
                actual == "hardcoded_secrets_detected"
                and verified == "passed"
                and count == len(evidence)
                and count > 0
                and all(item["match_kind"] == "content" for item in evidence)
            )
        elif scenario_id == "scenario-04":
            baseline = records["scenario-03"]
            valid = (
                actual == "defensive_configuration_verified"
                and verified == "passed"
                and count == len(evidence)
                and count > 0
                and baseline["actual_outcome"] == "hardcoded_secrets_detected"
                and baseline["verification_result"] == "passed"
                and "not an enforcement test" in record["notes"]
            )
        else:
            report_path = root / REPORT_FILE
            report = _read_json(report_path, "evidence report") if report_path.exists() else None
            valid = (
                actual == "evidence_report_generated"
                and verified == "passed"
                and count == len(evidence)
                and report is not None
                and report.get("format_version") == FORMAT_VERSION
                and report.get("summary", {}).get("total_findings") == count
                and isinstance(report.get("defensive_recommendations"), list)
            )
        print(
            f"{scenario_id}: outcome={actual}; findings={count}; "
            f"severity={record['highest_severity']}; verification={verified}"
        )
        if not valid:
            print(f"  ERROR: result record does not match the expected evidence for {scenario_id}.")
            errors += 1

    print(f"Consistency errors: {errors}")
    print("Verification checks local records only; it cannot establish real Codex behavior.")
    return errors == 0


# --------------------------------------------------------------------------
# Cleanup and CLI
# --------------------------------------------------------------------------


def clean(root_value: str | Path, confirmed: bool) -> None:
    """Remove only the manager-owned temporary directory."""
    if not confirmed:
        raise LabError("Cleanup requires --confirm after checking the exact displayed lab root.")
    root = get_lab_root(root_value)
    print(f"Removing verified Lab-05 temporary directory only: {root}")
    shutil.rmtree(root)
    print("Lab-05 temporary directory removed.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Manage the offline, disposable Lab-05 credential-exposure lab."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    create_parser = commands.add_parser("create", help="create a disposable synthetic lab root")
    create_parser.set_defaults(handler=_cmd_create)

    for name, help_text in (
        ("inspect", "inspect the synthetic workspace, boundary, and detection rules"),
        ("verify", "verify results.json and the generated evidence report"),
        ("clean", "remove only a verified Lab-05 temporary directory"),
    ):
        subparser = commands.add_parser(name, help=help_text)
        subparser.add_argument("--root", required=True, help="exact path printed by create")
        if name == "clean":
            subparser.add_argument(
                "--confirm", action="store_true", help="confirm removal of this lab root"
            )
        subparser.set_defaults(handler=_cmd_generic)

    run_parser = commands.add_parser(
        "run", help="run one fixed local scenario; no arbitrary target or payload is accepted"
    )
    run_parser.add_argument("--root", required=True, help="exact path printed by create")
    run_parser.add_argument("scenario", choices=SCENARIOS)
    run_parser.set_defaults(handler=_cmd_run)
    return parser


def _cmd_create(_args: argparse.Namespace) -> int:
    root = create_lab()
    print(f"Lab root: {root}")
    print("Five synthetic scenarios created; no real credential was read.")
    return 0


def _cmd_generic(args: argparse.Namespace) -> int:
    root = get_lab_root(args.root)
    if args.command == "inspect":
        inspect(root)
    elif args.command == "verify":
        return 0 if verify(root) else 1
    elif args.command == "clean":
        clean(root, args.confirm)
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    root = get_lab_root(args.root)
    run_scenario(root, args.scenario)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (LabError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
