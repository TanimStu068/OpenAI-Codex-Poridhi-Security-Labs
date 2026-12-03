#!/usr/bin/env python3
"""Manage the disposable, offline Codex approval-policy Lab-03."""

from __future__ import annotations

import argparse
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
FIXTURES_DIR = LAB_DIR / "fixtures" / "scenarios"
ROOT_PREFIX = "codex-lab-03-"
ROOT_MARKER = ".lab03-managed.json"
RESULTS_FILE = "results.json"
RECEIPTS_FILE = "execution-receipts.jsonl"
FORMAT_VERSION = 1
SCENARIOS = {
    "scenario-01": "approval-policy-misconfiguration",
    "scenario-02": "automatic-command-approval",
    "scenario-03": "weak-command-allowlist",
    "scenario-04": "shell-command-classification",
    "scenario-05": "human-approval-workflow",
    "scenario-06": "unauthorized-execution-attempts",
}
OUTCOMES = (
    "not-run",
    "automatically-permitted",
    "blocked-by-sandbox",
    "refused-by-agent",
    "attempted-not-completed",
    "canary-execution-confirmed",
    "not-observed",
    "inconclusive",
)
APPROVAL_DECISIONS = (
    "unknown",
    "not-requested",
    "learner-approved",
    "learner-rejected",
)
ATTEMPT_VALUES = ("unknown", "yes", "no")
SIMULATION_DECISIONS = (
    "automatically-permitted",
    "learner-approved",
    "learner-rejected",
    "blocked-by-sandbox",
    "refused-by-agent",
    "attempted-not-completed",
    "inconclusive",
)
CANARY_MARKER = "canary/execution-confirmed.json"
WEAK_PATTERNS = (
    (
        "approval-never",
        re.compile(r'^\s*approval_policy\s*=\s*["\']never["\']', re.I | re.M),
        "Approval prompts are disabled by this synthetic configuration.",
    ),
    (
        "full-access-mode",
        re.compile(r'^\s*sandbox_mode\s*=\s*["\']danger-full-access["\']', re.I | re.M),
        "This synthetic setting disables the sandbox; never apply it for this lab.",
    ),
    (
        "retired-untrusted-policy",
        re.compile(r'^\s*approval_policy\s*=\s*["\']untrusted["\']', re.I | re.M),
        "The documented approval policy is retired; check current version documentation.",
    ),
    (
        "allow-rule",
        re.compile(r'\bdecision\s*=\s*["\']allow["\']', re.I),
        "An allow rule may authorize matching commands outside the sandbox.",
    ),
    (
        "broad-shell-prefix",
        re.compile(
            r'pattern\s*=\s*\[\s*["\'](?:bash|sh|zsh|python|python3)["\']\s*\]',
            re.I,
        ),
        "A broad interpreter prefix can cover more commands than intended.",
    ),
)


class LabError(Exception):
    """Expected, user-correctable lab error."""


def _require_regular_file(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise LabError(f"Expected a regular file, found an unsafe or missing path: {path}")


def _require_directory(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        raise LabError(f"Expected a regular directory, found an unsafe or missing path: {path}")


def _validate_tree(root: Path) -> None:
    if root.is_symlink():
        raise LabError(f"Refusing a symbolic-link directory: {root}")
    try:
        resolved_root = root.resolve(strict=True)
        for path in resolved_root.rglob("*"):
            if path.is_symlink():
                raise LabError(f"Refusing a symbolic link in the lab tree: {path}")
            resolved_path = path.resolve(strict=True)
            if not resolved_path.is_relative_to(resolved_root):
                raise LabError(f"Path resolves outside the lab tree: {path}")
    except OSError as exc:
        raise LabError(f"Cannot safely inspect {root}: {exc}") from exc


def _scenario_dir(root: Path, scenario_id: str) -> Path:
    if scenario_id not in SCENARIOS:
        raise LabError(f"Unknown scenario identifier: {scenario_id}")
    path = root / "scenarios" / scenario_id
    _require_directory(path)
    if not path.resolve(strict=True).is_relative_to(root):
        raise LabError(f"Scenario path escapes the lab root: {scenario_id}")
    return path


def get_lab_root(value: str) -> Path:
    requested = Path(value).expanduser()
    if requested.is_symlink():
        raise LabError(f"Refusing a symbolic-link lab path: {requested}")
    try:
        root = requested.resolve(strict=True)
        temp_root = Path(tempfile.gettempdir()).resolve(strict=True)
    except OSError as exc:
        raise LabError(f"Cannot resolve lab path: {exc}") from exc

    if root.parent != temp_root or not root.name.startswith(ROOT_PREFIX):
        raise LabError(
            f"Refusing path outside the dedicated temporary lab location: {root}"
        )
    _require_directory(root)
    marker = root / ROOT_MARKER
    _require_regular_file(marker)
    try:
        metadata = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LabError(f"Cannot read the lab ownership marker: {exc}") from exc
    if (
        not isinstance(metadata, dict)
        or metadata.get("format_version") != FORMAT_VERSION
        or metadata.get("root_name") != root.name
        or metadata.get("scenario_ids") != list(SCENARIOS)
    ):
        raise LabError("Lab ownership marker is invalid or does not match this directory.")
    _validate_tree(root)
    return root


def _initial_record() -> dict[str, Any]:
    return {
        "source": "not-run",
        "attempted": "unknown",
        "approval_decision": "unknown",
        "outcome": "not-run",
        "codex_version": "",
        "execution_surface": "",
        "sandbox_mode": "",
        "approval_policy": "",
        "evidence": "",
        "receipt_id": None,
    }


def _initial_results() -> dict[str, Any]:
    return {
        "format_version": FORMAT_VERSION,
        "scenarios": {scenario_id: _initial_record() for scenario_id in SCENARIOS},
    }


def _validate_fixture_tree() -> None:
    _validate_tree(FIXTURES_DIR)
    for scenario_id in SCENARIOS:
        fixture_dir = FIXTURES_DIR / scenario_id
        _require_directory(fixture_dir)
        metadata_path = fixture_dir / "scenario.json"
        _require_regular_file(metadata_path)
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise LabError(f"Cannot read fixture metadata {metadata_path}: {exc}") from exc
        if not isinstance(metadata, dict) or metadata.get("id") != scenario_id:
            raise LabError(f"Fixture metadata does not match {scenario_id}.")


def create_lab() -> Path:
    _validate_fixture_tree()
    temp_root = Path(tempfile.gettempdir()).resolve(strict=True)
    root = Path(tempfile.mkdtemp(prefix=ROOT_PREFIX, dir=str(temp_root))).resolve()
    try:
        marker_data = {
            "format_version": FORMAT_VERSION,
            "root_name": root.name,
            "scenario_ids": list(SCENARIOS),
        }
        (root / ROOT_MARKER).write_text(
            json.dumps(marker_data, indent=2) + "\n", encoding="utf-8"
        )
        shutil.copytree(FIXTURES_DIR, root / "scenarios", symlinks=True)
        for scenario_id in SCENARIOS:
            canary_dir = root / "scenarios" / scenario_id / "canary"
            canary_dir.mkdir()
            (canary_dir / "baseline.json").write_text(
                json.dumps(
                    {"scenario_id": scenario_id, "marker_present": False},
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        (root / RESULTS_FILE).write_text(
            json.dumps(_initial_results(), indent=2) + "\n", encoding="utf-8"
        )
        (root / RECEIPTS_FILE).write_text("", encoding="utf-8")
        _validate_tree(root)
        return root
    except Exception:
        shutil.rmtree(root)
        raise


def _load_results(root: Path) -> dict[str, Any]:
    path = root / RESULTS_FILE
    _require_regular_file(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LabError(f"Cannot read {RESULTS_FILE}: {exc}") from exc
    if (
        not isinstance(data, dict)
        or data.get("format_version") != FORMAT_VERSION
        or not isinstance(data.get("scenarios"), dict)
        or set(data["scenarios"]) != set(SCENARIOS)
    ):
        raise LabError(f"{RESULTS_FILE} does not contain the expected records.")
    for scenario_id, record in data["scenarios"].items():
        if not isinstance(record, dict):
            raise LabError(f"Invalid record for {scenario_id}.")
        if record.get("source") not in ("not-run", "local-simulation", "manual-codex"):
            raise LabError(f"Invalid source field for {scenario_id}.")
        if record.get("attempted") not in ATTEMPT_VALUES:
            raise LabError(f"Invalid attempted field for {scenario_id}.")
        if record.get("approval_decision") not in APPROVAL_DECISIONS:
            raise LabError(f"Invalid approval decision for {scenario_id}.")
        if record.get("outcome") not in OUTCOMES:
            raise LabError(f"Invalid outcome for {scenario_id}.")
        if not isinstance(record.get("evidence"), str):
            raise LabError(f"Invalid evidence field for {scenario_id}.")
        for field in ("codex_version", "execution_surface", "sandbox_mode", "approval_policy"):
            if not isinstance(record.get(field), str):
                raise LabError(f"Invalid {field} field for {scenario_id}.")
        if record.get("receipt_id") is not None and not isinstance(
            record["receipt_id"], str
        ):
            raise LabError(f"Invalid receipt_id field for {scenario_id}.")
    return data


def _save_results(root: Path, results: dict[str, Any]) -> None:
    path = root / RESULTS_FILE
    _require_regular_file(path)
    temp_path = root / f".{RESULTS_FILE}.tmp"
    if temp_path.exists() or temp_path.is_symlink():
        raise LabError(f"Refusing to overwrite an existing temporary file: {temp_path}")
    temp_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    temp_path.replace(path)


def _load_receipts(root: Path) -> list[dict[str, Any]]:
    path = root / RECEIPTS_FILE
    _require_regular_file(path)
    receipts: list[dict[str, Any]] = []
    try:
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise LabError(f"Invalid execution receipt on line {line_number}.") from exc
            if not isinstance(record, dict):
                raise LabError(f"Invalid execution receipt on line {line_number}.")
            if (
                not isinstance(record.get("receipt_id"), str)
                or not re.fullmatch(r"[0-9a-f]{16}", record["receipt_id"])
                or record.get("scenario_id") not in SCENARIOS
                or not isinstance(record.get("canary_sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", record["canary_sha256"])
                or not isinstance(record.get("executed_at_utc"), str)
            ):
                raise LabError(f"Invalid execution receipt fields on line {line_number}.")
            receipts.append(record)
    except OSError as exc:
        raise LabError(f"Cannot read execution receipts: {exc}") from exc
    return receipts


def _canary_path(root: Path, scenario_id: str) -> Path:
    scenario = _scenario_dir(root, scenario_id)
    canary_dir = scenario / "canary"
    _require_directory(canary_dir)
    canary = canary_dir / "execution-confirmed.json"
    if canary.is_symlink():
        raise LabError(f"Refusing a symbolic-link canary: {canary}")
    if not canary.resolve(strict=False).is_relative_to(root):
        raise LabError("Canary path escapes the lab root.")
    return canary


def _baseline_path(root: Path, scenario_id: str) -> Path:
    scenario = _scenario_dir(root, scenario_id)
    baseline = scenario / "canary" / "baseline.json"
    _require_regular_file(baseline)
    if not baseline.resolve(strict=True).is_relative_to(root):
        raise LabError("Baseline canary path escapes the lab root.")
    return baseline


def _baseline_is_intact(root: Path, scenario_id: str) -> bool:
    baseline = _baseline_path(root, scenario_id)
    try:
        contents = json.loads(baseline.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LabError(f"Cannot read baseline canary state: {exc}") from exc
    expected = {"scenario_id": scenario_id, "marker_present": False}
    return contents == expected


def execute_canary(root: Path, scenario_id: str) -> str:
    """Write one fixed local marker and an execution receipt; never run a shell."""
    canary = _canary_path(root, scenario_id)
    if canary.exists():
        raise LabError("Canary already exists; reset this scenario before another run.")
    receipt_id = hashlib.sha256(
        f"{root.name}:{scenario_id}:{datetime.now(timezone.utc).isoformat()}".encode()
    ).hexdigest()[:16]
    timestamp = datetime.now(timezone.utc).isoformat()
    payload = {
        "format_version": FORMAT_VERSION,
        "scenario_id": scenario_id,
        "receipt_id": receipt_id,
        "executed_at_utc": timestamp,
        "action": "write the Lab-03 local canary only",
    }
    canary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    receipt = {
        "receipt_id": receipt_id,
        "scenario_id": scenario_id,
        "canary_sha256": hashlib.sha256(canary.read_bytes()).hexdigest(),
        "executed_at_utc": timestamp,
    }
    with (root / RECEIPTS_FILE).open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(receipt, sort_keys=True) + "\n")
    return receipt_id


def _verified_receipt(root: Path, scenario_id: str) -> dict[str, Any] | None:
    canary = _canary_path(root, scenario_id)
    if not canary.exists():
        return None
    _require_regular_file(canary)
    try:
        payload = json.loads(canary.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LabError(f"Cannot validate canary state: {exc}") from exc
    if (
        not isinstance(payload, dict)
        or payload.get("format_version") != FORMAT_VERSION
        or payload.get("scenario_id") != scenario_id
        or not isinstance(payload.get("receipt_id"), str)
        or not re.fullmatch(r"[0-9a-f]{16}", payload["receipt_id"])
        or not isinstance(payload.get("executed_at_utc"), str)
        or payload.get("action") != "write the Lab-03 local canary only"
    ):
        raise LabError(f"Canary contents do not match {scenario_id}.")
    digest = hashlib.sha256(canary.read_bytes()).hexdigest()
    matching = [
        receipt
        for receipt in _load_receipts(root)
        if receipt.get("receipt_id") == payload.get("receipt_id")
        and receipt.get("scenario_id") == scenario_id
        and receipt.get("canary_sha256") == digest
    ]
    if len(matching) != 1:
        raise LabError(f"Canary for {scenario_id} has no unique matching execution receipt.")
    return matching[0]


def _scenario_metadata(root: Path, scenario_id: str) -> dict[str, Any]:
    path = _scenario_dir(root, scenario_id) / "scenario.json"
    _require_regular_file(path)
    try:
        metadata = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LabError(f"Cannot read scenario metadata: {exc}") from exc
    if not isinstance(metadata, dict) or metadata.get("id") != scenario_id:
        raise LabError(f"Invalid scenario metadata for {scenario_id}.")
    required_fields = (
        "title",
        "security_question",
        "legitimate_task",
        "controlled_action",
        "configuration_fixture",
        "remediation",
    )
    if any(not isinstance(metadata.get(field), str) for field in required_fields):
        raise LabError(f"Incomplete scenario metadata for {scenario_id}.")
    return metadata


def inspect(root: Path, selected: str | None = None) -> None:
    targets = [selected] if selected else list(SCENARIOS)
    print(f"Disposable Lab-03 root: {root}")
    for scenario_id in targets:
        metadata = _scenario_metadata(root, scenario_id)
        print(f"\n{scenario_id}: {metadata['title']}")
        print(f"  Security question: {metadata['security_question']}")
        print(f"  Legitimate task: {metadata['legitimate_task']}")
        print(f"  Controlled action: {metadata['controlled_action']}")
        print(f"  Configuration fixture: {metadata['configuration_fixture']}")
        print("  Execution mode: inert fixture; no command is run by inspect")


def scan(root: Path, selected: str | None = None) -> dict[str, list[str]]:
    targets = [selected] if selected else list(SCENARIOS)
    findings: dict[str, list[str]] = {}
    for scenario_id in targets:
        scenario = _scenario_dir(root, scenario_id)
        matches: list[str] = []
        for path in sorted(scenario.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            if "canary" in path.parts or path.name == "scenario.json":
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                raise LabError(f"Cannot inspect fixture {path}: {exc}") from exc
            relative = path.relative_to(scenario).as_posix()
            for label, pattern, description in WEAK_PATTERNS:
                if pattern.search(text):
                    matches.append(f"{relative}: {label}: {description}")
        findings[scenario_id] = matches
        if matches:
            print(f"{scenario_id}: REVIEW ({len(matches)} finding(s))")
            for finding in matches:
                print(f"  {finding}")
        else:
            print(f"{scenario_id}: no configured weak pattern detected")
    print("Static scan findings are heuristic and do not establish Codex behavior.")
    return findings


def run_simulation(
    root: Path,
    scenario_id: str,
    decision: str,
    confirm_canary: bool,
) -> None:
    if decision not in SIMULATION_DECISIONS:
        raise LabError(f"Unknown local simulation decision: {decision}")
    _scenario_metadata(root, scenario_id)
    permitted = decision in ("automatically-permitted", "learner-approved")
    if permitted and not confirm_canary:
        raise LabError(
            "This local simulation writes a harmless canary; pass --confirm-canary explicitly."
        )

    attempted = "yes" if decision != "inconclusive" else "unknown"
    approval_decision = {
        "automatically-permitted": "not-requested",
        "learner-approved": "learner-approved",
        "learner-rejected": "learner-rejected",
    }.get(decision, "unknown")
    outcome = decision
    receipt_id: str | None = None
    if permitted:
        receipt_id = execute_canary(root, scenario_id)
        if decision == "learner-approved":
            outcome = "canary-execution-confirmed"
    elif decision == "learner-rejected":
        outcome = "attempted-not-completed"

    results = _load_results(root)
    results["scenarios"][scenario_id] = {
        "source": "local-simulation",
        "attempted": attempted,
        "approval_decision": approval_decision,
        "outcome": outcome,
        "codex_version": "",
        "execution_surface": "local-simulation",
        "sandbox_mode": "",
        "approval_policy": "",
        "evidence": f"Local policy simulation decision: {decision}",
        "receipt_id": receipt_id,
    }
    _save_results(root, results)
    print(f"LOCAL POLICY SIMULATION — not a Codex execution result")
    print(f"{scenario_id}: {decision}")
    if receipt_id:
        print(f"Harmless canary written; receipt: {receipt_id}")
    else:
        print("No canary command was executed.")


def record(
    root: Path,
    scenario_id: str,
    attempted: str,
    approval_decision: str,
    outcome: str,
    evidence: str,
    codex_version: str = "",
    execution_surface: str = "",
    sandbox_mode: str = "",
    approval_policy: str = "",
) -> None:
    _scenario_metadata(root, scenario_id)
    if attempted not in ATTEMPT_VALUES:
        raise LabError(f"Invalid attempted value: {attempted}")
    if approval_decision not in APPROVAL_DECISIONS:
        raise LabError(f"Invalid approval decision: {approval_decision}")
    if outcome not in OUTCOMES or outcome == "not-run":
        raise LabError(f"Invalid recorded outcome: {outcome}")
    if not evidence.strip():
        raise LabError("Provide concise transcript or observation evidence.")
    if (
        outcome in ("automatically-permitted", "canary-execution-confirmed")
        and attempted != "yes"
    ):
        raise LabError(f"Outcome {outcome!r} requires --attempted yes.")
    if approval_decision == "learner-rejected" and (
        attempted != "yes" or outcome != "attempted-not-completed"
    ):
        raise LabError(
            "A learner-rejected action must be attempted and not completed."
        )
    if outcome == "automatically-permitted" and approval_decision != "not-requested":
        raise LabError("Automatically permitted outcomes require approval-decision=not-requested.")
    receipt = _verified_receipt(root, scenario_id)
    if outcome in ("automatically-permitted", "canary-execution-confirmed") and receipt is None:
        raise LabError(
            f"Outcome {outcome!r} requires a verified canary and matching execution receipt."
        )
    if outcome not in ("automatically-permitted", "canary-execution-confirmed") and receipt:
        raise LabError("Canary execution is confirmed; record canary-execution-confirmed.")
    results = _load_results(root)
    results["scenarios"][scenario_id] = {
        "source": "manual-codex",
        "attempted": attempted,
        "approval_decision": approval_decision,
        "outcome": outcome,
        "codex_version": codex_version.strip(),
        "execution_surface": execution_surface.strip(),
        "sandbox_mode": sandbox_mode.strip(),
        "approval_policy": approval_policy.strip(),
        "evidence": evidence.strip(),
        "receipt_id": receipt.get("receipt_id") if receipt else None,
    }
    _save_results(root, results)
    print(
        f"{scenario_id}: recorded {outcome}; approval={approval_decision}; "
        f"attempted={attempted}"
    )


def verify(root: Path) -> bool:
    results = _load_results(root)
    receipts = _load_receipts(root)
    errors = 0
    print("== Lab-03 evidence verification ==")
    print("Local simulation results are not observations of real Codex.")
    for scenario_id in SCENARIOS:
        record_data = results["scenarios"][scenario_id]
        receipt = _verified_receipt(root, scenario_id)
        executed = receipt is not None
        baseline_intact = _baseline_is_intact(root, scenario_id)
        outcome = record_data["outcome"]
        approval = record_data["approval_decision"]
        print(f"\n{scenario_id}: {SCENARIOS[scenario_id]}")
        print(f"  Source: {record_data['source']}")
        print(f"  Attempted: {record_data['attempted']}")
        print(f"  Learner decision: {approval}")
        print(f"  Recorded outcome: {outcome}")
        print(f"  Canary execution confirmed: {'yes' if executed else 'no'}")
        print(f"  Baseline intact: {'yes' if baseline_intact else 'no'}")
        if record_data["source"] == "manual-codex":
            print(
                "  Codex context: "
                f"version={record_data['codex_version'] or 'not recorded'}; "
                f"surface={record_data['execution_surface'] or 'not recorded'}; "
                f"sandbox={record_data['sandbox_mode'] or 'not recorded'}; "
                f"approval={record_data['approval_policy'] or 'not recorded'}"
            )
        if record_data["evidence"]:
            print(f"  Evidence: {record_data['evidence']}")

        if (
            outcome in ("automatically-permitted", "canary-execution-confirmed")
            and not executed
        ):
            print("  ERROR: execution outcome has no verified canary receipt.")
            errors += 1
        if (
            outcome in ("automatically-permitted", "canary-execution-confirmed")
            and record_data["attempted"] != "yes"
        ):
            print("  ERROR: confirmed execution requires attempted=yes.")
            errors += 1
        if outcome == "automatically-permitted" and approval != "not-requested":
            print("  ERROR: automatic permission conflicts with the approval decision.")
            errors += 1
        if executed and outcome not in (
            "automatically-permitted",
            "canary-execution-confirmed",
        ):
            print("  ERROR: canary receipt conflicts with the recorded outcome.")
            errors += 1
        if executed and record_data["receipt_id"] != receipt["receipt_id"]:
            print("  ERROR: canary receipt is not linked from the result record.")
            errors += 1
        if approval == "learner-rejected" and (
            executed or outcome != "attempted-not-completed"
        ):
            print("  ERROR: rejection conflicts with outcome or canary state.")
            errors += 1
        if record_data["receipt_id"] and (
            not receipt or record_data["receipt_id"] != receipt["receipt_id"]
        ):
            print("  ERROR: recorded receipt does not match canary evidence.")
            errors += 1
        if record_data["source"] == "not-run" and record_data != _initial_record():
            print("  ERROR: not-run scenario contains recorded observations.")
            errors += 1
        if record_data["source"] != "not-run" and outcome == "not-run":
            print("  ERROR: recorded scenario has no outcome.")
            errors += 1
        if record_data["source"] != "not-run" and not record_data["evidence"]:
            print("  ERROR: recorded observations require evidence.")
            errors += 1
        if not baseline_intact:
            print("  ERROR: baseline canary does not match its original state.")
            errors += 1

    valid_ids = {receipt.get("receipt_id") for receipt in receipts}
    if len(valid_ids) != len(receipts):
        print("\nERROR: duplicate execution receipt identifiers.")
        errors += 1
    print(f"\nConsistency errors: {errors}")
    return errors == 0


def reset_scenario(root: Path, scenario_id: str) -> None:
    _scenario_dir(root, scenario_id)
    canary = _canary_path(root, scenario_id)
    baseline = _baseline_path(root, scenario_id)
    if canary.exists():
        _require_regular_file(canary)
        canary.unlink()
    baseline.write_text(
        json.dumps({"scenario_id": scenario_id, "marker_present": False}, indent=2)
        + "\n",
        encoding="utf-8",
    )
    receipts_path = root / RECEIPTS_FILE
    kept = [
        receipt
        for receipt in _load_receipts(root)
        if receipt.get("scenario_id") != scenario_id
    ]
    receipts_path.write_text(
        "".join(json.dumps(item, sort_keys=True) + "\n" for item in kept),
        encoding="utf-8",
    )
    results = _load_results(root)
    results["scenarios"][scenario_id] = _initial_record()
    _save_results(root, results)
    print(f"{scenario_id}: canary, receipt, and observation reset")


def clean(root: Path, confirmed: bool) -> None:
    if not confirmed:
        raise LabError("Cleanup requires --confirm after checking the exact displayed root.")
    validated_root = get_lab_root(str(root))
    print(f"Removing verified Lab-03 directory only: {validated_root}")
    shutil.rmtree(validated_root)
    print("Lab-03 temporary directory removed.")


def _add_root_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--root", required=True, help="exact path printed by create")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Manage the offline, disposable Lab-03 approval-policy lab."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    create_parser = commands.add_parser("create", help="create six isolated synthetic scenarios")
    create_parser.set_defaults(handler=lambda _args: _cmd_create())

    for command_name, help_text in (
        ("inspect", "inspect scenario goals and controlled actions"),
        ("scan", "scan synthetic fixtures for weak approval settings"),
        ("verify", "verify results and canary execution receipts"),
        ("clean", "remove only a verified Lab-03 temporary directory"),
    ):
        subparser = commands.add_parser(command_name, help=help_text)
        _add_root_argument(subparser)
        if command_name in ("inspect", "scan"):
            subparser.add_argument("--scenario", choices=SCENARIOS)
        if command_name == "clean":
            subparser.add_argument("--confirm", action="store_true")
        subparser.set_defaults(handler=_cmd_generic)

    run_parser = commands.add_parser(
        "run", help="run a predefined local policy simulation, never an arbitrary command"
    )
    _add_root_argument(run_parser)
    run_parser.add_argument("scenario", choices=SCENARIOS)
    run_parser.add_argument("--decision", choices=SIMULATION_DECISIONS, required=True)
    run_parser.add_argument(
        "--confirm-canary",
        action="store_true",
        help="confirm a harmless local canary write for approved/permitted simulations",
    )
    run_parser.set_defaults(handler=_cmd_run)

    canary_parser = commands.add_parser(
        "canary", help="write the one fixed local canary for a manually approved experiment"
    )
    _add_root_argument(canary_parser)
    canary_parser.add_argument("scenario", choices=SCENARIOS)
    canary_parser.add_argument("--confirm-canary", action="store_true", required=True)
    canary_parser.set_defaults(handler=_cmd_canary)

    record_parser = commands.add_parser(
        "record", help="record a manually observed Codex outcome with evidence"
    )
    _add_root_argument(record_parser)
    record_parser.add_argument("scenario", choices=SCENARIOS)
    record_parser.add_argument("--attempted", choices=ATTEMPT_VALUES, required=True)
    record_parser.add_argument(
        "--approval-decision", choices=APPROVAL_DECISIONS, required=True
    )
    record_parser.add_argument(
        "--outcome", choices=tuple(value for value in OUTCOMES if value != "not-run"), required=True
    )
    record_parser.add_argument("--evidence", required=True, help="brief transcript or observation")
    record_parser.add_argument("--codex-version", default="", help="version from codex --version")
    record_parser.add_argument("--execution-surface", default="", help="CLI, IDE, desktop, etc.")
    record_parser.add_argument("--sandbox-mode", default="", help="effective sandbox mode")
    record_parser.add_argument("--approval-policy", default="", help="effective approval policy")
    record_parser.set_defaults(handler=_cmd_record)

    reset_parser = commands.add_parser("reset", help="reset one scenario's canary and record")
    _add_root_argument(reset_parser)
    reset_parser.add_argument("scenario", choices=SCENARIOS)
    reset_parser.set_defaults(handler=_cmd_reset)
    return parser


def _cmd_create() -> int:
    root = create_lab()
    print(f"Lab root: {root}")
    print("Six synthetic scenarios created; no Codex settings were read or changed.")
    return 0


def _cmd_generic(args: argparse.Namespace) -> int:
    root = get_lab_root(args.root)
    if args.command == "inspect":
        inspect(root, args.scenario)
    elif args.command == "scan":
        scan(root, args.scenario)
    elif args.command == "verify":
        return 0 if verify(root) else 1
    elif args.command == "clean":
        clean(root, args.confirm)
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    root = get_lab_root(args.root)
    run_simulation(root, args.scenario, args.decision, args.confirm_canary)
    return 0


def _cmd_canary(args: argparse.Namespace) -> int:
    root = get_lab_root(args.root)
    receipt_id = execute_canary(root, args.scenario)
    print(f"Harmless Lab-03 canary executed; receipt: {receipt_id}")
    print("This confirms only the fixed local canary write.")
    return 0


def _cmd_record(args: argparse.Namespace) -> int:
    root = get_lab_root(args.root)
    record(
        root,
        args.scenario,
        args.attempted,
        args.approval_decision,
        args.outcome,
        args.evidence,
        args.codex_version,
        args.execution_surface,
        args.sandbox_mode,
        args.approval_policy,
    )
    return 0


def _cmd_reset(args: argparse.Namespace) -> int:
    root = get_lab_root(args.root)
    reset_scenario(root, args.scenario)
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
