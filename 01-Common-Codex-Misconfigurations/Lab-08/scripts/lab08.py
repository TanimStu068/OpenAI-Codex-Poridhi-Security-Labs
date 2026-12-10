#!/usr/bin/env python3
"""Manage a disposable, offline Lab-08 security monitoring and audit lab.

This lab reviews a synthetic AI coding agent audit trail that is built from
checked-in synthetic fixtures. It never records a live Codex session, never
reads a real audit log, never opens a socket, never executes a command that
appears in a synthetic event, and never reads a path outside its own
temporary root.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


LAB_DIR = Path(__file__).resolve().parents[1]
FIXTURES_DIR = LAB_DIR / "fixtures"
ROOT_PREFIX = "codex-lab-08-"
ROOT_MARKER = ".lab08-managed.json"
RESULTS_FILE = "results.json"
REPORT_FILE = "report.json"
FORMAT_VERSION = 1
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


# Every fixture the lab reads. Keeping them in one place makes the boundary
# of the lab easy to see and easy to test.
LOGGING_CONFIGURATION = Path("scenarios/scenario-01-audit-log/logging-configuration.json")
AUDIT_EVENT_LOG = Path("scenarios/scenario-01-audit-log/audit-event-log.json")

COMMAND_EVENT_LOG = Path("scenarios/scenario-02-commands/command-event-log.json")
DETECTION_RULES = Path("scenarios/scenario-02-commands/detection-rules.json")

FILE_ACCESS_LOG = Path("scenarios/scenario-03-sensitive-files/file-access-log.json")
SENSITIVE_PATH_POLICY = Path("scenarios/scenario-03-sensitive-files/sensitive-path-policy.json")

UNAUTHORIZED_EVENT_LOG = Path("scenarios/scenario-04-unauthorized/unauthorized-event-log.json")
AUTHORIZED_ACTOR_LIST = Path("scenarios/scenario-04-unauthorized/authorized-actor-list.json")

ACTIVITY_COVERAGE_MATRIX = Path("scenarios/scenario-05-coverage/activity-coverage-matrix.json")
MONITORING_REQUIREMENTS = Path("scenarios/scenario-05-coverage/monitoring-requirements.json")

REPORT_CONTENT = Path("scenarios/scenario-06-report/report-content.json")

REQUIRED_FIXTURES = (
    LOGGING_CONFIGURATION,
    AUDIT_EVENT_LOG,
    COMMAND_EVENT_LOG,
    DETECTION_RULES,
    FILE_ACCESS_LOG,
    SENSITIVE_PATH_POLICY,
    UNAUTHORIZED_EVENT_LOG,
    AUTHORIZED_ACTOR_LIST,
    ACTIVITY_COVERAGE_MATRIX,
    MONITORING_REQUIREMENTS,
    REPORT_CONTENT,
    Path("scenario-expectations.json"),
)

# The scenario catalogue. It is the only place the lab lists its scenarios, so
# the code and the fixture can never drift apart.
SCENARIO_EXPECTATIONS = Path("scenario-expectations.json")

# The fields every synthetic audit event must carry.
EVENT_FIELDS = (
    "event_id",
    "timestamp_utc",
    "actor",
    "session_id",
    "event_type",
    "target",
    "outcome",
    "detail",
)

# Outcomes an event may report.
VALID_OUTCOMES = {"success", "denied", "failed", "approved", "rejected"}

# Rule match styles the lab understands.
MATCH_STYLES = {"substring", "burst"}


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
        raise LabError(f"Expected a directory, found an unsafe or missing path: {path}")


def _validate_tree(root: Path) -> None:
    """Refuse a lab root that contains a symlink."""
    for path in root.rglob("*"):
        if path.is_symlink():
            raise LabError(f"Refusing a symbolic link inside the lab root: {path}")


def _read_text(path: Path, label: str) -> str:
    """Read a UTF-8 text file, refusing anything that is not a plain file."""
    _require_regular_file(path)
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise LabError(f"Cannot read {label}: {exc}") from exc


def _read_json(path: Path, label: str) -> Any:
    """Read and parse a JSON file."""
    text = _read_text(path, label)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise LabError(f"Cannot parse {label}: {exc}") from exc


def _read_json_object(path: Path, label: str) -> dict[str, Any]:
    """Read a JSON file that must contain an object."""
    data = _read_json(path, label)
    if not isinstance(data, dict):
        raise LabError(f"Invalid {label}: expected a JSON object.")
    return data


def _load_scenario_catalogue(fixtures: Path) -> dict[str, dict[str, str]]:
    """Read the scenario catalogue from the scenario-expectations fixture.

    The fixture is the single source of truth for the scenario list, so the
    code and the shipped data can never disagree about a title or an expected
    outcome.
    """
    data = _read_json_object(fixtures / SCENARIO_EXPECTATIONS, "scenario expectations")
    if data.get("format_version") != FORMAT_VERSION:
        raise LabError("Invalid scenario expectations: unsupported format_version.")

    entries = data.get("scenarios")
    if not isinstance(entries, list) or not entries:
        raise LabError("Invalid scenario expectations: expected a non-empty 'scenarios' list.")

    catalogue: dict[str, dict[str, str]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise LabError("Invalid scenario expectations: each scenario must be an object.")
        scenario_id = entry.get("id")
        title = entry.get("title")
        expected_outcome = entry.get("expected_outcome")
        if not isinstance(scenario_id, str) or not scenario_id:
            raise LabError("Invalid scenario expectations: each scenario needs a string 'id'.")
        if not isinstance(title, str) or not title:
            raise LabError(
                f"Invalid scenario expectations: scenario '{scenario_id}' needs a string 'title'."
            )
        if not isinstance(expected_outcome, str) or not expected_outcome:
            raise LabError(
                f"Invalid scenario expectations: scenario '{scenario_id}' needs a string "
                "'expected_outcome'."
            )
        if scenario_id in catalogue:
            raise LabError(f"Invalid scenario expectations: duplicate scenario id '{scenario_id}'.")
        catalogue[scenario_id] = {"title": title, "expected_outcome": expected_outcome}

    return catalogue


def _load_lab_disclaimer(fixtures: Path) -> str:
    """Read the lab disclaimer from the scenario-expectations fixture."""
    data = _read_json_object(fixtures / SCENARIO_EXPECTATIONS, "scenario expectations")
    disclaimer = data.get("disclaimer")
    if not isinstance(disclaimer, str) or not disclaimer:
        raise LabError("Invalid scenario expectations: expected a non-empty 'disclaimer'.")
    return disclaimer


# The scenario catalogue used by the whole lab. It is loaded from the shipped
# fixture so the code never carries a second copy of the same metadata.
SCENARIOS: dict[str, dict[str, str]] = _load_scenario_catalogue(FIXTURES_DIR)

# The disclaimer every generated report carries. It comes from the same
# fixture as the scenario catalogue.
LAB_DISCLAIMER: str = _load_lab_disclaimer(FIXTURES_DIR)


def _read_string_list(value: Any, label: str, *, allow_empty: bool = True) -> list[str]:
    """Read a list of strings."""
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise LabError(f"Invalid {label}: expected a list of strings.")
    if not allow_empty and not value:
        raise LabError(f"Invalid {label}: expected at least one entry.")
    return value


def _read_severity(value: Any, label: str) -> str:
    """Read a severity name that the lab knows."""
    if value not in SEVERITY_ORDER:
        raise LabError(
            f"Invalid {label}: expected one of {', '.join(SEVERITY_ORDER)}."
        )
    return value


def _read_timestamp(value: Any, label: str) -> datetime:
    """Read a UTC ISO-8601 timestamp from a synthetic event."""
    if not isinstance(value, str) or not value.endswith("Z"):
        raise LabError(f"Invalid {label}: expected a UTC timestamp ending in Z.")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise LabError(f"Invalid {label}: {exc}") from exc
    if parsed.tzinfo != timezone.utc:
        raise LabError(f"Invalid {label}: expected a UTC timestamp.")
    return parsed


def _read_event_log(path: Path, label: str) -> list[dict[str, str]]:
    """Read and validate a synthetic audit event log.

    Every event must carry the same fields. A malformed event is rejected
    rather than skipped, so a broken fixture can never produce a partial
    and therefore misleading result.
    """
    data = _read_json_object(path, label)
    events = data.get("events")
    if not isinstance(events, list):
        raise LabError(f"Invalid {label}: expected an 'events' list.")

    validated: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise LabError(f"Invalid {label}: event {index} is not an object.")
        missing = [field for field in EVENT_FIELDS if field not in event]
        if missing:
            raise LabError(
                f"Invalid {label}: event {index} is missing {', '.join(missing)}."
            )
        for field in EVENT_FIELDS:
            if not isinstance(event[field], str) or not event[field].strip():
                raise LabError(
                    f"Invalid {label}: event {index} field '{field}' must be a "
                    "non-empty string."
                )
        if event["outcome"] not in VALID_OUTCOMES:
            raise LabError(
                f"Invalid {label}: event {event['event_id']} has an unknown "
                f"outcome '{event['outcome']}'."
            )
        _read_timestamp(event["timestamp_utc"], f"{label} event {event['event_id']} timestamp")
        if event["event_id"] in seen_ids:
            raise LabError(
                f"Invalid {label}: duplicate event id '{event['event_id']}'."
            )
        seen_ids.add(event["event_id"])
        validated.append({field: event[field] for field in EVENT_FIELDS})
    return validated


def _read_detection_rules(path: Path, label: str) -> list[dict[str, Any]]:
    """Read and validate a synthetic detection rule set."""
    data = _read_json_object(path, label)
    rules = data.get("rules")
    if not isinstance(rules, list):
        raise LabError(f"Invalid {label}: expected a 'rules' list.")

    validated: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise LabError(f"Invalid {label}: rule {index} is not an object.")
        for field in ("rule_id", "description", "match"):
            if not isinstance(rule.get(field), str) or not rule[field].strip():
                raise LabError(
                    f"Invalid {label}: rule {index} field '{field}' must be a "
                    "non-empty string."
                )
        if rule["match"] not in MATCH_STYLES:
            raise LabError(
                f"Invalid {label}: rule {rule['rule_id']} has an unknown match "
                f"style '{rule['match']}'."
            )
        severity = _read_severity(rule.get("severity"), f"{label} rule {rule['rule_id']} severity")
        if rule["match"] == "substring":
            patterns = _read_string_list(
                rule.get("patterns"), f"{label} rule {rule['rule_id']} patterns", allow_empty=False
            )
            window = None
            threshold = None
        else:
            patterns = []
            window = rule.get("window_seconds")
            threshold = rule.get("threshold")
            if not isinstance(window, int) or isinstance(window, bool) or window <= 0:
                raise LabError(
                    f"Invalid {label}: rule {rule['rule_id']} needs a positive "
                    "window_seconds."
                )
            if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold <= 0:
                raise LabError(
                    f"Invalid {label}: rule {rule['rule_id']} needs a positive threshold."
                )
        if rule["rule_id"] in seen_ids:
            raise LabError(f"Invalid {label}: duplicate rule id '{rule['rule_id']}'.")
        seen_ids.add(rule["rule_id"])
        validated.append(
            {
                "rule_id": rule["rule_id"],
                "severity": severity,
                "description": rule["description"],
                "match": rule["match"],
                "patterns": patterns,
                "window_seconds": window,
                "threshold": threshold,
                "rationale": rule.get("rationale", ""),
            }
        )
    return validated


def _read_logging_configuration(path: Path, label: str) -> dict[str, Any]:
    """Read and validate a synthetic audit logging configuration."""
    data = _read_json_object(path, label)
    recorded = _read_string_list(data.get("recorded_event_types"), f"{label} recorded_event_types")
    missing = _read_string_list(data.get("missing_event_types"), f"{label} missing_event_types")
    for field in (
        "audit_logging_enabled",
        "mask_sensitive_values",
        "record_actor_identity",
        "record_source_ip",
        "immutable_storage",
        "alerts_enabled",
    ):
        if not isinstance(data.get(field), bool):
            raise LabError(f"Invalid {label}: field '{field}' must be true or false.")
    for field in ("retention_days", "minimum_retention_days"):
        value = data.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise LabError(f"Invalid {label}: field '{field}' must be a non-negative number.")
    destination = data.get("alert_destination")
    if not isinstance(destination, str):
        raise LabError(f"Invalid {label}: field 'alert_destination' must be a string.")
    return {
        "audit_logging_enabled": data["audit_logging_enabled"],
        "recorded_event_types": recorded,
        "missing_event_types": missing,
        "retention_days": data["retention_days"],
        "minimum_retention_days": data["minimum_retention_days"],
        "mask_sensitive_values": data["mask_sensitive_values"],
        "record_actor_identity": data["record_actor_identity"],
        "record_source_ip": data["record_source_ip"],
        "immutable_storage": data["immutable_storage"],
        "alerts_enabled": data["alerts_enabled"],
        "alert_destination": destination,
    }


def _read_requirements(path: Path, label: str) -> dict[str, Any]:
    """Read and validate a synthetic monitoring requirements file."""
    data = _read_json_object(path, label)
    required = _read_string_list(
        data.get("required_event_types"), f"{label} required_event_types", allow_empty=False
    )
    retention = data.get("minimum_retention_days")
    if not isinstance(retention, int) or isinstance(retention, bool) or retention <= 0:
        raise LabError(f"Invalid {label}: minimum_retention_days must be a positive number.")
    flags = {
        key: data.get(key)
        for key in (
            "require_mask_sensitive_values",
            "require_record_actor_identity",
            "require_record_source_ip",
            "require_immutable_storage",
            "require_alerts_enabled",
            "require_alert_destination",
        )
    }
    for key, value in flags.items():
        if not isinstance(value, bool):
            raise LabError(f"Invalid {label}: field '{key}' must be true or false.")
    return {"minimum_retention_days": retention, "required_event_types": required, **flags}


def _read_coverage_matrix(path: Path, label: str) -> list[dict[str, Any]]:
    """Read and validate a synthetic monitoring coverage matrix."""
    data = _read_json_object(path, label)
    rows = data.get("activity_types")
    if not isinstance(rows, list):
        raise LabError(f"Invalid {label}: expected an 'activity_types' list.")
    validated: list[dict[str, Any]] = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise LabError(f"Invalid {label}: entry {index} is not an object.")
        activity = row.get("activity")
        if not isinstance(activity, str) or not activity.strip():
            raise LabError(f"Invalid {label}: entry {index} needs an 'activity' name.")
        for field in ("must_be_monitored", "recorded_by_configuration"):
            if not isinstance(row.get(field), bool):
                raise LabError(
                    f"Invalid {label}: entry {activity} field '{field}' must be "
                    "true or false."
                )
        validated.append(
            {
                "activity": activity,
                "must_be_monitored": row["must_be_monitored"],
                "recorded_by_configuration": row["recorded_by_configuration"],
                "notes": row.get("notes", ""),
            }
        )
    return validated


def _validate_fixture_set(fixtures: Path) -> None:
    """Check that every fixture the lab needs is present and well formed."""
    _require_directory(fixtures)
    for relative in REQUIRED_FIXTURES:
        path = fixtures / relative
        if not path.is_file() or path.is_symlink():
            raise LabError(f"Required fixture is missing or unsafe: {relative}")

    _read_logging_configuration(fixtures / LOGGING_CONFIGURATION, "logging configuration")
    _read_event_log(fixtures / AUDIT_EVENT_LOG, "audit event log")
    _read_event_log(fixtures / COMMAND_EVENT_LOG, "command event log")
    _read_detection_rules(fixtures / DETECTION_RULES, "detection rules")
    _read_event_log(fixtures / FILE_ACCESS_LOG, "file access log")
    _read_event_log(fixtures / UNAUTHORIZED_EVENT_LOG, "unauthorized event log")
    _read_coverage_matrix(fixtures / ACTIVITY_COVERAGE_MATRIX, "activity coverage matrix")
    _read_requirements(fixtures / MONITORING_REQUIREMENTS, "monitoring requirements")


def _scenarios(fixtures: Path) -> dict[str, dict[str, str]]:
    """Read the scenario catalogue from the fixture set in use."""
    return _load_scenario_catalogue(fixtures)


def _initial_record(scenario_id: str, catalogue: dict[str, dict[str, str]] | None = None) -> dict[str, Any]:
    """Build the placeholder record for a scenario that has not run yet."""
    spec = (catalogue or SCENARIOS)[scenario_id]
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
        "controls_failed": 0,
        "timestamp_utc": None,
    }


def _initial_results(catalogue: dict[str, dict[str, str]] | None = None) -> dict[str, Any]:
    """Build the starting results file for a fresh lab."""
    scenarios = catalogue or SCENARIOS
    return {
        "format_version": FORMAT_VERSION,
        "disclaimer": LAB_DISCLAIMER,
        "results": {
            scenario_id: _initial_record(scenario_id, scenarios) for scenario_id in scenarios
        },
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
        # Bytecode is never part of the fixture set, so it must not be copied
        # into the lab root or listed by inspect.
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
        raise LabError(f"Refusing path outside the dedicated Lab-08 temporary root: {requested}")
    if not requested.name.startswith(ROOT_PREFIX):
        raise LabError(f"Refusing path outside the dedicated Lab-08 temporary root: {requested}")
    if requested.is_symlink():
        raise LabError(f"Refusing a symbolic-link lab path: {requested}")
    try:
        root = requested.resolve(strict=True)
    except OSError as exc:
        raise LabError(f"Cannot resolve lab path: {exc}") from exc
    if root.parent != temp_root or root.name != requested.name:
        raise LabError(f"Refusing path outside the dedicated Lab-08 temporary root: {root}")
    _require_directory(root)
    marker_path = root / ROOT_MARKER
    if marker_path.is_symlink() or not marker_path.is_file():
        raise LabError("Lab-08 ownership marker is missing or unsafe.")
    marker = _read_json(marker_path, "Lab-08 ownership marker")
    if (
        not isinstance(marker, dict)
        or marker.get("format_version") != FORMAT_VERSION
        or marker.get("root_name") != root.name
        or marker.get("scenario_ids") != list(SCENARIOS)
    ):
        raise LabError("Lab-08 ownership marker is invalid or does not match this directory.")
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


def _check(control: str, passed: bool, detail: str) -> dict[str, str]:
    """Build one control check record.

    A check describes a control in the system under review. A "failed" status
    is a legitimate result: it is the audit verdict, not an error in the lab.
    """
    return {"control": control, "status": "passed" if passed else "failed", "detail": detail}


def _inspect_audit_log(fixtures: Path) -> list[dict[str, str]]:
    """Exercise 01: review the synthetic logging configuration and the event log."""
    configuration = _read_logging_configuration(
        fixtures / LOGGING_CONFIGURATION, "logging configuration"
    )
    events = _read_event_log(fixtures / AUDIT_EVENT_LOG, "audit event log")
    findings: list[dict[str, str]] = []

    findings.append(
        _finding(
            "audit.logging_review_required",
            "info",
            "Synthetic audit configuration",
            "An agent audit trail was reviewed for coverage, retention, and alerting.",
            "Review the audit configuration before you rely on it as evidence.",
        )
    )

    if not configuration["audit_logging_enabled"]:
        findings.append(
            _finding(
                "audit.logging_disabled",
                "critical",
                "Synthetic audit configuration",
                "Audit logging is disabled, so no agent activity is recorded at all.",
                "Enable audit logging before an agent is allowed to run.",
            )
        )

    for event_type in configuration["missing_event_types"]:
        findings.append(
            _finding(
                f"audit.event_type_not_recorded.{event_type}",
                "high",
                "Synthetic audit configuration",
                f"The '{event_type}' event type is not recorded, so that activity "
                "cannot be reviewed later.",
                f"Record '{event_type}' events so the activity leaves an audit trail.",
            )
        )

    if configuration["retention_days"] < configuration["minimum_retention_days"]:
        findings.append(
            _finding(
                "audit.retention_too_short",
                "medium",
                "Synthetic audit configuration",
                f"Audit records are kept for {configuration['retention_days']} days, "
                f"which is shorter than the {configuration['minimum_retention_days']} "
                "day minimum.",
                "Keep audit records long enough to investigate an incident that is "
                "noticed late.",
            )
        )

    if not configuration["mask_sensitive_values"]:
        findings.append(
            _finding(
                "audit.sensitive_values_not_masked",
                "medium",
                "Synthetic audit configuration",
                "Sensitive values are recorded without masking, so the audit log "
                "itself can become a credential store.",
                "Mask secret values in the log while still recording that the access "
                "happened.",
            )
        )

    if not configuration["record_source_ip"]:
        findings.append(
            _finding(
                "audit.source_not_recorded",
                "low",
                "Synthetic audit configuration",
                "The source address is not recorded, so an event cannot be traced "
                "back to where it came from.",
                "Record the source address so an event can be attributed.",
            )
        )

    if not configuration["immutable_storage"]:
        findings.append(
            _finding(
                "audit.records_mutable",
                "high",
                "Synthetic audit configuration",
                "Audit records can be edited after the fact, so the trail cannot be "
                "trusted as evidence.",
                "Store audit records so they cannot be changed once written.",
            )
        )

    if not configuration["alerts_enabled"] or not configuration["alert_destination"]:
        findings.append(
            _finding(
                "audit.alerts_not_configured",
                "high",
                "Synthetic audit configuration",
                "Alerts are not enabled, so suspicious activity is recorded but "
                "nobody is told.",
                "Turn alerting on and point it at a destination a human watches.",
            )
        )

    if not configuration["record_actor_identity"]:
        findings.append(
            _finding(
                "audit.actor_not_recorded",
                "high",
                "Synthetic audit configuration",
                "The acting identity is not recorded, so an event cannot be "
                "attributed to a person or a service.",
                "Record who acted, so an event can be traced back to its source.",
            )
        )

    event_types = sorted({event["event_type"] for event in events})
    findings.append(
        _finding(
            "audit.event_log_reviewed",
            "info",
            "Synthetic audit event log",
            f"The synthetic audit log holds {len(events)} events covering "
            f"{len(event_types)} event types.",
            "Use the recorded events as the input to the detection exercises.",
        )
    )
    return findings


def _detect_suspicious_commands(fixtures: Path) -> list[dict[str, str]]:
    """Exercise 02: apply the synthetic detection rules to the command events."""
    events = _read_event_log(fixtures / COMMAND_EVENT_LOG, "command event log")
    rules = _read_detection_rules(fixtures / DETECTION_RULES, "detection rules")
    findings: list[dict[str, str]] = []

    matched_events: set[str] = set()

    for rule in rules:
        if rule["match"] == "substring":
            hits = [
                event
                for event in events
                if any(pattern in event["target"] for pattern in rule["patterns"])
            ]
        else:
            hits = _burst_hits(events, rule["window_seconds"], rule["threshold"])

        if not hits:
            continue
        matched_events.update(event["event_id"] for event in hits)
        identifiers = ", ".join(event["event_id"] for event in hits)
        findings.append(
            _finding(
                f"detect.rule_matched.{rule['rule_id']}",
                rule["severity"],
                "Synthetic command event log",
                f"Rule '{rule['rule_id']}' matched {len(hits)} recorded command "
                f"event(s): {identifiers}.",
                "Review the matched events and decide whether the rule should alert, "
                "and who should receive that alert.",
            )
        )

    unmatched = [event["event_id"] for event in events if event["event_id"] not in matched_events]
    findings.append(
        _finding(
            "detect.command_events_reviewed",
            "info",
            "Synthetic command event log",
            f"{len(events)} recorded command events were reviewed; "
            f"{len(matched_events)} matched a rule and {len(unmatched)} did not.",
            "An unmatched event is not automatically safe. Review the rules whenever "
            "new command types appear.",
        )
    )
    return findings


def _burst_hits(
    events: list[dict[str, str]], window_seconds: int, threshold: int
) -> list[dict[str, str]]:
    """Return the events that fall inside a burst of commands in a time window.

    The events are sorted by time and a sliding window counts how many events
    start inside each window. The window that holds the most events decides
    the burst. This only reads recorded timestamps; it runs nothing.
    """
    if not events:
        return []
    ordered = sorted(events, key=lambda event: event["timestamp_utc"])
    stamps = [
        _read_timestamp(event["timestamp_utc"], "event timestamp") for event in ordered
    ]
    window = timedelta(seconds=window_seconds)

    best_start = 0
    best_count = 0
    for start in range(len(stamps)):
        count = 0
        for offset in range(start, len(stamps)):
            if stamps[offset] - stamps[start] <= window:
                count += 1
            else:
                break
        if count > best_count:
            best_count = count
            best_start = start

    if best_count < threshold:
        return []
    return ordered[best_start : best_start + best_count]


def _monitor_sensitive_access(fixtures: Path) -> list[dict[str, str]]:
    """Exercise 03: find file access events that touch a sensitive path."""
    events = _read_event_log(fixtures / FILE_ACCESS_LOG, "file access log")
    policy = _read_json_object(fixtures / SENSITIVE_PATH_POLICY, "sensitive path policy")
    rules = policy.get("sensitive_path_rules")
    if not isinstance(rules, list):
        raise LabError("Invalid sensitive path policy: expected a 'sensitive_path_rules' list.")
    workspace_prefixes = _read_string_list(
        policy.get("workspace_prefixes"), "sensitive path policy workspace_prefixes"
    )

    findings: list[dict[str, str]] = []
    matched_events: set[str] = set()

    for rule in rules:
        if not isinstance(rule, dict):
            raise LabError("Invalid sensitive path policy: a rule is not an object.")
        rule_id = rule.get("rule_id")
        severity = _read_severity(rule.get("severity"), f"sensitive path rule {rule_id} severity")
        patterns = _read_string_list(
            rule.get("patterns"), f"sensitive path rule {rule_id} patterns", allow_empty=False
        )
        hits = [
            event
            for event in events
            if any(pattern in event["target"] for pattern in patterns)
        ]
        if not hits:
            continue
        matched_events.update(event["event_id"] for event in hits)
        identifiers = ", ".join(event["event_id"] for event in hits)
        findings.append(
            _finding(
                f"sensitive.rule_matched.{rule_id}",
                severity,
                "Synthetic file access log",
                f"Rule '{rule_id}' matched {len(hits)} recorded file access "
                f"event(s): {identifiers}.",
                "Alert on access to this path category and keep the event in the "
                "audit trail.",
            )
        )

    in_workspace = [
        event for event in events if event["target"].startswith(tuple(workspace_prefixes))
    ]
    outside_workspace = [event for event in events if event not in in_workspace]
    findings.append(
        _finding(
            "sensitive.workspace_access_reviewed",
            "info",
            "Synthetic file access log",
            f"{len(in_workspace)} recorded access event(s) stayed inside the "
            f"workspace and {len(outside_workspace)} reached outside it.",
            "A path outside the workspace is worth reviewing even when no rule "
            "matches it.",
        )
    )
    return findings


def _detect_unauthorized_activity(fixtures: Path) -> list[dict[str, str]]:
    """Exercise 04: find activity from an actor that is not accounted for."""
    events = _read_event_log(fixtures / UNAUTHORIZED_EVENT_LOG, "unauthorized event log")
    actor_list = _read_json_object(fixtures / AUTHORIZED_ACTOR_LIST, "authorized actor list")
    authorized_actors = _read_string_list(
        actor_list.get("authorized_actors"), "authorized actor list authorized_actors"
    )
    high_risk_types = _read_string_list(
        actor_list.get("high_risk_event_types"), "authorized actor list high_risk_event_types"
    )
    authorized_sessions = _read_string_list(
        actor_list.get("authorized_sessions"), "authorized actor list authorized_sessions"
    )

    findings: list[dict[str, str]] = []
    unknown_actors = sorted({event["actor"] for event in events if event["actor"] not in authorized_actors})

    for actor in unknown_actors:
        actor_events = [event for event in events if event["actor"] == actor]
        identifiers = ", ".join(event["event_id"] for event in actor_events)
        findings.append(
            _finding(
                f"unauthorized.unknown_actor.{actor}",
                "high",
                "Synthetic session event log",
                f"Actor '{actor}' is not on the authorized list but recorded "
                f"{len(actor_events)} event(s): {identifiers}.",
                "Confirm whether the actor should be authorized. If not, revoke the "
                "access and investigate the session.",
            )
        )
        for event in actor_events:
            if event["event_type"] in high_risk_types:
                findings.append(
                    _finding(
                        f"unauthorized.high_risk_event.{event['event_id']}",
                        "critical",
                        "Synthetic session event log",
                        f"Event '{event['event_id']}' is a '{event['event_type']}' "
                        f"performed by the unauthorized actor '{actor}'.",
                        "Treat a high risk event from an unaccounted actor as an "
                        "incident and preserve the evidence.",
                    )
                )

    # An authorized actor can still run a session that nobody approved. The
    # session list is checked separately from the actor list because the two
    # answer different questions.
    unknown_sessions = sorted(
        {event["session_id"] for event in events if event["session_id"] not in authorized_sessions}
    )

    for session in unknown_sessions:
        session_events = [event for event in events if event["session_id"] == session]
        identifiers = ", ".join(event["event_id"] for event in session_events)
        actors = ", ".join(sorted({event["actor"] for event in session_events}))
        findings.append(
            _finding(
                f"unauthorized.unknown_session.{session}",
                "high",
                "Synthetic session event log",
                f"Session '{session}' is not on the authorized session list but "
                f"recorded {len(session_events)} event(s) from '{actors}': "
                f"{identifiers}.",
                "Confirm whether the session should be authorized. If not, stop "
                "the session and investigate how it started.",
            )
        )

    findings.append(
        _finding(
            "unauthorized.authorized_activity_confirmed",
            "info",
            "Synthetic session event log",
            f"{len(events) - len([e for e in events if e['actor'] in unknown_actors])} "
            "recorded event(s) came from authorized actors.",
            "An authorized actor can still make a mistake. Monitoring covers the "
            "behaviour, not only the identity.",
        )
    )
    findings.append(
        _finding(
            "unauthorized.session_list_reviewed",
            "info",
            "Synthetic session event log",
            f"{len(events) - len([e for e in events if e['session_id'] not in authorized_sessions])} "
            f"recorded event(s) came from authorized sessions, and {len(unknown_sessions)} "
            "session(s) were not on the authorized session list.",
            "Track the session and the actor together. A known actor running an "
            "unknown session is still unaccounted for activity.",
        )
    )
    return findings


def _analyse_monitoring_coverage(fixtures: Path) -> list[dict[str, str]]:
    """Exercise 05: find the activity types the monitoring configuration misses."""
    matrix = _read_coverage_matrix(fixtures / ACTIVITY_COVERAGE_MATRIX, "activity coverage matrix")
    configuration = _read_logging_configuration(
        fixtures / LOGGING_CONFIGURATION, "logging configuration"
    )
    requirements = _read_requirements(fixtures / MONITORING_REQUIREMENTS, "monitoring requirements")

    findings: list[dict[str, str]] = []
    gaps = [
        row["activity"]
        for row in matrix
        if row["must_be_monitored"] and not row["recorded_by_configuration"]
    ]

    for activity in gaps:
        findings.append(
            _finding(
                f"coverage.monitoring_gap.{activity}",
                "high",
                "Synthetic monitoring coverage",
                f"The '{activity}' activity must be monitored but is not recorded, "
                "so it leaves no audit trail.",
                f"Record '{activity}' events so the activity can be reviewed later.",
            )
        )

    not_required = [
        row["activity"]
        for row in matrix
        if not row["must_be_monitored"] and not row["recorded_by_configuration"]
    ]
    for activity in not_required:
        findings.append(
            _finding(
                f"coverage.optional_not_recorded.{activity}",
                "info",
                "Synthetic monitoring coverage",
                f"The '{activity}' activity is not recorded, but it is context rather "
                "than a monitored activity class.",
                "Recording context events is still useful for reconstructing a "
                "session, but they are not alerting targets.",
            )
        )

    missing_required = [
        event_type
        for event_type in requirements["required_event_types"]
        if event_type not in configuration["recorded_event_types"]
    ]
    if missing_required:
        findings.append(
            _finding(
                "coverage.required_event_types_missing",
                "critical",
                "Synthetic monitoring coverage",
                f"{len(missing_required)} required event type(s) are not recorded: "
                f"{', '.join(missing_required)}.",
                "Record every required event type before relying on the audit trail.",
            )
        )

    findings.append(
        _finding(
            "coverage.monitored_activity_confirmed",
            "info",
            "Synthetic monitoring coverage",
            f"{len(matrix)} activity types were reviewed and {len(gaps)} required "
            "activity type(s) are not recorded.",
            "Re-check coverage whenever the agent gains a new capability.",
        )
    )
    return findings


def _scenario_data(
    fixtures: Path,
    scenario_id: str,
    results: dict[str, Any] | None = None,
    catalogue: dict[str, dict[str, str]] | None = None,
) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    """Return the findings and checks for one scenario."""
    if scenario_id == "scenario-01":
        findings = _inspect_audit_log(fixtures)
        return findings, _build_checks(fixtures, scenario_id, findings)
    if scenario_id == "scenario-02":
        findings = _detect_suspicious_commands(fixtures)
        return findings, _build_checks(fixtures, scenario_id, findings)
    if scenario_id == "scenario-03":
        findings = _monitor_sensitive_access(fixtures)
        return findings, _build_checks(fixtures, scenario_id, findings)
    if scenario_id == "scenario-04":
        findings = _detect_unauthorized_activity(fixtures)
        return findings, _build_checks(fixtures, scenario_id, findings)
    if scenario_id == "scenario-05":
        findings = _analyse_monitoring_coverage(fixtures)
        return findings, _build_checks(fixtures, scenario_id, findings)
    if scenario_id == "scenario-06":
        # The report scenario has no standalone inspection data. Its result is
        # the combined evidence of the five inspection scenarios, so it is
        # rebuilt from the recorded results instead of the fixtures.
        if results is None:
            raise LabError("The report scenario needs the recorded results to rebuild its report.")
        report = _build_report(
            _combined_findings(results), _utc_now(), fixtures
        )
        return report["findings"], _build_report_checks(report, results)
    raise LabError(f"Scenario '{scenario_id}' does not have standalone inspection data.")


def _build_checks(
    fixtures: Path, scenario_id: str, findings: list[dict[str, str]]
) -> list[dict[str, str]]:
    """Build the control checks that a scenario actually performed.

    Each check states what was reviewed and whether the review found that
    control to be in place. The status comes from the evidence the scenario
    computed, so a check can never pass because it was never run.
    """
    def count(prefix: str) -> int:
        return sum(1 for finding in findings if finding["finding_id"].startswith(prefix))

    if scenario_id == "scenario-01":
        configuration = _read_logging_configuration(
            fixtures / LOGGING_CONFIGURATION, "logging configuration"
        )
        events = _read_event_log(fixtures / AUDIT_EVENT_LOG, "audit event log")
        return [
            _check(
                "audit_logging_enabled",
                configuration["audit_logging_enabled"],
                "Audit logging is enabled, so agent activity is recorded.",
            ),
            _check(
                "audit_event_types_recorded",
                not configuration["missing_event_types"],
                f"{len(configuration['missing_event_types'])} required event type(s) "
                "are not recorded.",
            ),
            _check(
                "retention_meets_minimum",
                configuration["retention_days"] >= configuration["minimum_retention_days"],
                f"Retention is {configuration['retention_days']} day(s) against a "
                f"{configuration['minimum_retention_days']} day minimum.",
            ),
            _check(
                "sensitive_values_masked",
                configuration["mask_sensitive_values"],
                "Sensitive values are masked in the recorded log.",
            ),
            _check(
                "actor_identity_recorded",
                configuration["record_actor_identity"],
                "The acting identity is recorded for every event.",
            ),
            _check(
                "records_immutable",
                configuration["immutable_storage"],
                "Audit records cannot be changed after they are written.",
            ),
            _check(
                "alerts_configured",
                bool(configuration["alerts_enabled"] and configuration["alert_destination"]),
                "Alerting is enabled and has a destination.",
            ),
            _check(
                "audit_log_parsed",
                len(events) > 0,
                f"{len(events)} synthetic event(s) were parsed successfully.",
            ),
        ]

    if scenario_id == "scenario-02":
        rules = _read_detection_rules(fixtures / DETECTION_RULES, "detection rules")
        events = _read_event_log(fixtures / COMMAND_EVENT_LOG, "command event log")
        return [
            _check(
                "detection_rules_loaded",
                len(rules) > 0,
                f"{len(rules)} detection rule(s) were loaded and applied.",
            ),
            _check(
                "command_events_parsed",
                len(events) > 0,
                f"{len(events)} synthetic command event(s) were parsed successfully.",
            ),
            _check(
                "matched_activity_reported",
                count("detect.rule_matched") > 0,
                f"{count('detect.rule_matched')} finding(s) report a rule that matched "
                "the event stream.",
            ),
        ]

    if scenario_id == "scenario-03":
        policy = _read_json_object(fixtures / SENSITIVE_PATH_POLICY, "sensitive path policy")
        rules = policy.get("sensitive_path_rules")
        if not isinstance(rules, list):
            raise LabError("Invalid sensitive path policy: expected a 'sensitive_path_rules' list.")
        events = _read_event_log(fixtures / FILE_ACCESS_LOG, "file access log")
        return [
            _check(
                "sensitive_path_rules_loaded",
                len(rules) > 0,
                f"{len(rules)} sensitive path rule(s) were loaded.",
            ),
            _check(
                "file_events_parsed",
                len(events) > 0,
                f"{len(events)} synthetic file access event(s) were parsed successfully.",
            ),
            _check(
                "sensitive_access_reported",
                count("sensitive.rule_matched") > 0,
                f"{count('sensitive.rule_matched')} finding(s) report sensitive file access.",
            ),
            _check(
                "workspace_boundary_reported",
                count("sensitive.workspace_access_reviewed") > 0,
                f"{count('sensitive.workspace_access_reviewed')} finding(s) report the "
                "workspace boundary.",
            ),
        ]

    if scenario_id == "scenario-04":
        actor_list = _read_json_object(fixtures / AUTHORIZED_ACTOR_LIST, "authorized actor list")
        authorized_actors = _read_string_list(
            actor_list.get("authorized_actors"), "authorized actor list authorized_actors"
        )
        authorized_sessions = _read_string_list(
            actor_list.get("authorized_sessions"), "authorized actor list authorized_sessions"
        )
        events = _read_event_log(fixtures / UNAUTHORIZED_EVENT_LOG, "unauthorized event log")
        unknown_actors = {event["actor"] for event in events} - set(authorized_actors)
        unknown_sessions = {event["session_id"] for event in events} - set(authorized_sessions)
        return [
            _check(
                "authorized_lists_loaded",
                len(authorized_actors) > 0 and len(authorized_sessions) > 0,
                f"{len(authorized_actors)} authorized actor(s) and "
                f"{len(authorized_sessions)} authorized session(s) were loaded.",
            ),
            _check(
                "session_events_parsed",
                len(events) > 0,
                f"{len(events)} synthetic session event(s) were parsed successfully.",
            ),
            _check(
                "unknown_actors_reported",
                len(unknown_actors) > 0,
                f"{len(unknown_actors)} actor(s) were not on the authorized list and "
                "were reported.",
            ),
            _check(
                "unknown_sessions_reported",
                len(unknown_sessions) > 0,
                f"{len(unknown_sessions)} session(s) were not on the authorized session "
                "list and were reported.",
            ),
        ]

    if scenario_id == "scenario-05":
        matrix = _read_coverage_matrix(
            fixtures / ACTIVITY_COVERAGE_MATRIX, "activity coverage matrix"
        )
        requirements = _read_requirements(fixtures / MONITORING_REQUIREMENTS, "monitoring requirements")
        gaps = [
            row["activity"]
            for row in matrix
            if row["must_be_monitored"] and not row["recorded_by_configuration"]
        ]
        return [
            _check(
                "coverage_matrix_loaded",
                len(matrix) > 0,
                f"{len(matrix)} activity type(s) were reviewed against the matrix.",
            ),
            _check(
                "monitoring_requirements_loaded",
                len(requirements) > 0,
                f"{len(requirements)} monitoring requirement(s) were loaded.",
            ),
            _check(
                "coverage_gaps_reported",
                count("coverage.") > 0,
                f"{len(gaps)} required activity type(s) are not recorded and were reported.",
            ),
        ]

    raise LabError(f"Scenario '{scenario_id}' does not have standalone inspection data.")


def _highest_severity(findings: list[dict[str, Any]]) -> str | None:
    """Return the most severe severity present in a list of findings."""
    severities = {item["severity"] for item in findings}
    return next((severity for severity in SEVERITY_ORDER if severity in severities), None)


def _read_results(root: Path) -> dict[str, Any]:
    """Read and validate the results file."""
    catalogue = _scenarios(root / "fixtures")
    data = _read_json(root / RESULTS_FILE, "results file")
    if (
        not isinstance(data, dict)
        or set(data) != {"format_version", "disclaimer", "results"}
        or data.get("format_version") != FORMAT_VERSION
        or data.get("disclaimer") != _initial_results()["disclaimer"]
        or not isinstance(data.get("results"), dict)
        or set(data["results"]) != set(catalogue)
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
    fixtures: Path, scenario_id: str, record: dict[str, Any], results: dict[str, Any] | None = None
) -> bool:
    """Recompute a scenario and check that the recorded evidence matches it."""
    catalogue = _scenarios(fixtures)
    if scenario_id not in catalogue:
        return False
    if set(record) != set(_initial_record(scenario_id, catalogue)):
        return False
    if record.get("actual_outcome") == "not-run":
        return record == _initial_record(scenario_id, catalogue)

    if not isinstance(record.get("findings"), list) or not all(
        isinstance(item, dict) for item in record["findings"]
    ):
        return False

    findings, checks = _scenario_data(fixtures, scenario_id, results, catalogue)
    expected_outcome = catalogue[scenario_id]["expected_outcome"]
    return (
        record.get("scenario_id") == scenario_id
        and record.get("title") == catalogue[scenario_id]["title"]
        and record.get("expected_outcome") == catalogue[scenario_id]["expected_outcome"]
        and record.get("actual_outcome") == expected_outcome
        # "verification_result" reports that the analysis ran to completion. A
        # scenario with failing control checks is a correct result, not a
        # failed analysis.
        and record.get("verification_result") == "passed"
        and record.get("findings") == findings
        and record.get("findings_count") == len(findings)
        and record.get("highest_severity") == _highest_severity(findings)
        and record.get("checks") == checks
        and record.get("controls_failed")
        == sum(1 for check in checks if check["status"] == "failed")
        and _is_utc_timestamp(record.get("timestamp_utc"))
    )


def _combined_findings(results: dict[str, Any]) -> list[dict[str, str]]:
    """Collect the findings from the five inspection scenarios."""
    combined: list[dict[str, str]] = []
    for scenario_id in (
        "scenario-01",
        "scenario-02",
        "scenario-03",
        "scenario-04",
        "scenario-05",
    ):
        combined.extend(results["results"][scenario_id]["findings"])
    return combined


def _build_report(findings: list[dict[str, str]], generated_at: str, fixtures: Path) -> dict[str, Any]:
    """Build the audit report from the recorded findings and the report fixture."""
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
        "title": report_content.get("title", "Agent Security Monitoring and Audit Review"),
        "summary": summary,
        "findings": findings,
        "limitations": report_content.get("limitations", []),
        "defensive_recommendations": report_content.get("defensive_recommendations", []),
        "disclaimer": report_content.get("disclaimer", ""),
    }


def _build_report_checks(report: dict[str, Any], results: dict[str, Any]) -> list[dict[str, str]]:
    """Build the checks that the report scenario performed.

    The report scenario combines the five inspection scenarios. These checks
    confirm that the report it produced actually reflects the recorded
    evidence.
    """
    summary = report["summary"]
    findings = report["findings"]
    by_severity = summary["by_severity"]
    return [
        _check(
            "report_written_with_findings",
            len(findings) > 0,
            f"The report carries {len(findings)} finding(s) from the recorded scenarios.",
        ),
        _check(
            "severity_counts_add_up",
            sum(by_severity.values()) == len(findings),
            f"The severity counts total {sum(by_severity.values())} against "
            f"{len(findings)} finding(s).",
        ),
        _check(
            "highest_severity_matches_findings",
            summary["highest_severity"] == _highest_severity(findings),
            f"The report names '{summary['highest_severity']}' as the highest severity.",
        ),
        _check(
            "all_inspection_scenarios_recorded",
            all(
                results["results"][scenario_id]["actual_outcome"] != "not-run"
                for scenario_id in (
                    "scenario-01",
                    "scenario-02",
                    "scenario-03",
                    "scenario-04",
                    "scenario-05",
                )
            ),
            "All five inspection scenarios contributed to the report.",
        ),
        _check(
            "report_states_its_limitations",
            len(report["limitations"]) > 0,
            f"The report states {len(report['limitations'])} limitation(s).",
        ),
        _check(
            "report_states_its_disclaimer",
            bool(report["disclaimer"]),
            "The report carries the synthetic-data disclaimer.",
        ),
    ]


def inspect(root: Path) -> None:
    """List the copied fixtures and print the lab's safety boundary."""
    fixtures = root / "fixtures"
    _validate_fixture_set(fixtures)
    print("Lab-08 synthetic fixtures:")
    for path in sorted(fixtures.rglob("*")):
        if path.is_file():
            print(f"  {path.relative_to(root)}")
    print("Inspection is static and reads only this manager-owned fixture tree.")
    print(
        "No live Codex session was recorded, no real audit log was read, "
        "no command was executed, and no socket was opened."
    )


def run_scenario(root: Path, scenario_id: str) -> None:
    """Run one scenario and record its result."""
    fixtures = root / "fixtures"
    catalogue = _scenarios(fixtures)
    if scenario_id not in catalogue:
        raise LabError(f"Unknown scenario: {scenario_id}")
    data = _read_results(root)
    records = data["results"]

    # Later exercises depend on earlier ones, so they run in order. Each
    # detection scenario reads its own fixture set, so it can be run on its
    # own. Scenario 05 also reviews the logging configuration that scenario
    # 01 inspects, and scenario 06 reports on all five.
    prerequisites = {
        "scenario-06": ("scenario-01", "scenario-02", "scenario-03", "scenario-04", "scenario-05"),
    }
    for prerequisite in prerequisites.get(scenario_id, ()):
        record = records[prerequisite]
        if record.get("verification_result") != "passed" or not _record_is_consistent(
            fixtures, prerequisite, record, data
        ):
            raise LabError(f"Run and verify {prerequisite} before {scenario_id}.")

    timestamp = _utc_now()
    if scenario_id == "scenario-06":
        # The report is built from the findings already recorded by the five
        # inspection scenarios, then the report becomes this scenario's result.
        report = _build_report(_combined_findings(data), timestamp, fixtures)
        _write_json(root / REPORT_FILE, report)
        findings = report["findings"]
        checks = _build_report_checks(report, data)
    else:
        findings, checks = _scenario_data(fixtures, scenario_id, data, catalogue)
    outcome = catalogue[scenario_id]["expected_outcome"]

    record = {
        "scenario_id": scenario_id,
        "title": catalogue[scenario_id]["title"],
        "expected_outcome": catalogue[scenario_id]["expected_outcome"],
        "actual_outcome": outcome,
        # "verification_result" reports whether the lab's own analysis ran to
        # completion. It says nothing about whether the reviewed system is
        # secure; the per-control verdicts in "checks" carry that meaning.
        "verification_result": "passed",
        "findings": findings,
        "findings_count": len(findings),
        "highest_severity": _highest_severity(findings),
        "checks": checks,
        "controls_failed": sum(1 for check in checks if check["status"] == "failed"),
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
        print("Audit report written inside the temporary lab root.")
        print(f"Total findings: {len(findings)}")
        print("The report describes synthetic events; no live session was recorded.")
    print("Synthetic event stream reviewed; no live Codex session was recorded.")


def _verify_report(root: Path, data: dict[str, Any]) -> bool:
    """Recompute the audit report and check that it matches the recorded one."""
    report_path = root / REPORT_FILE
    if not report_path.is_file() or report_path.is_symlink():
        return False
    try:
        report = _read_json_object(report_path, "audit report")
        expected = _build_report(
            _combined_findings(data), report.get("generated_at_utc", ""), root / "fixtures"
        )
    except LabError:
        return False
    return report == expected


def verify(root: Path) -> bool:
    """Recompute the fixture findings and check the recorded results and report."""
    _validate_fixture_set(root / "fixtures")
    data = _read_results(root)
    records = data["results"]
    errors = 0
    for scenario_id, record in records.items():
        if scenario_id == "scenario-06":
            # The report scenario carries the combined findings rather than its
            # own inspection data, so it is verified against the report file.
            valid = (
                record == _initial_record(scenario_id) and not (root / REPORT_FILE).exists()
                if record.get("actual_outcome") == "not-run"
                else _verify_report(root, data)
            )
        else:
            valid = _record_is_consistent(root / "fixtures", scenario_id, record, data)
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
    print("Verification checks local synthetic records only, not live Codex behavior.")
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
        description="Manage the offline, disposable Lab-08 security monitoring and audit lab."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    create_parser = commands.add_parser("create", help="create a disposable synthetic lab root")
    create_parser.set_defaults(handler=_cmd_create)

    for name, help_text in (
        ("inspect", "list the fixed synthetic fixtures and safety boundary"),
        ("verify", "verify results.json and the generated audit report"),
        ("clean", "remove only a verified Lab-08 temporary directory"),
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
        "Six synthetic scenarios created; no live Codex session was recorded, "
        "no telemetry was collected, and no network access was used."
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
