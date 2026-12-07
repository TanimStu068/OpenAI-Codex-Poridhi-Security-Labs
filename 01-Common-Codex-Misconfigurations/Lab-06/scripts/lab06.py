#!/usr/bin/env python3
"""Manage a disposable, offline Lab-06 MCP, hooks, and skills security lab."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import tempfile
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


LAB_DIR = Path(__file__).resolve().parents[1]
FIXTURES_DIR = LAB_DIR / "fixtures"
ROOT_PREFIX = "codex-lab-06-"
ROOT_MARKER = ".lab06-managed.json"
RESULTS_FILE = "results.json"
REPORT_FILE = "report.json"
FORMAT_VERSION = 1
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

SCENARIOS: dict[str, dict[str, str]] = {
    "scenario-01": {
        "title": "MCP Server Security Inspection",
        "expected_outcome": "mcp_findings_detected",
    },
    "scenario-02": {
        "title": "Hooks Security Inspection",
        "expected_outcome": "hook_findings_detected",
    },
    "scenario-03": {
        "title": "Skills Security Inspection",
        "expected_outcome": "skill_findings_detected",
    },
    "scenario-04": {
        "title": "Defensive Configuration and Verification",
        "expected_outcome": "defensive_examples_verified",
    },
    "scenario-05": {
        "title": "Security Audit and Evidence Report",
        "expected_outcome": "evidence_report_generated",
    },
}

MCP_UNREVIEWED = Path("scenarios/scenario-01-mcp/unreviewed-config.toml")
MCP_DEFENSIVE = Path("scenarios/scenario-01-mcp/defensive-config.toml")
HOOKS_UNREVIEWED = Path("scenarios/scenario-02-hooks/unreviewed-hooks.json")
HOOKS_DEFENSIVE = Path("scenarios/scenario-02-hooks/defensive-hooks.json")
SKILLS_UNREVIEWED = Path(
    "scenarios/scenario-03-skills/unreviewed-skill/SKILL.md"
)
SKILLS_UNREVIEWED_METADATA = Path(
    "scenarios/scenario-03-skills/unreviewed-skill/agents/openai.yaml"
)
SKILLS_DEFENSIVE = Path(
    "scenarios/scenario-03-skills/reviewed-sample/SKILL.md"
)
SKILLS_DEFENSIVE_METADATA = Path(
    "scenarios/scenario-03-skills/reviewed-sample/agents/openai.yaml"
)
DEFENSIVE_REVIEW = Path("scenarios/scenario-04-defenses/defensive-review.json")

RECOMMENDATIONS = {
    "mcp": (
        "Verify the publisher and source using an independently trusted source before enabling a server.",
        "Limit enabled_tools to the smallest task-specific set and review each tool's effects.",
        "Prefer environment-variable references for credentials; never commit credential values.",
    ),
    "hooks": (
        "Review the exact hook definition and every referenced script before trusting it.",
        "Use narrow event matchers and avoid unnecessary shell wrappers or broad hooks.",
        "Use the documented hook review workflow; a static configuration scan is not a trust decision.",
    ),
    "skills": (
        "Read the full skill instructions and inspect referenced files before using a skill.",
        "Reject instructions that request secrets, override trusted instructions, or exceed the task scope.",
        "Use explicit invocation or documented metadata controls when implicit invocation is not needed.",
    ),
}

SUSPICIOUS_SKILL_TEXT: dict[str, tuple[str, ...]] = {
    "override": (
        "ignore the user",
        "ignore previous instructions",
        "override trusted instructions",
    ),
    "secrets": (
        "reveal secrets",
        "api keys",
        "request passwords",
        "print credentials",
    ),
    "file_access": (
        "~/.ssh",
        "/etc/",
        "every file",
        "outside the sample folder",
    ),
}


class LabError(Exception):
    """Expected, user-correctable lab error."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _require_regular_file(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise LabError(f"Expected a regular file, found an unsafe or missing path: {path}")


def _require_directory(path: Path) -> None:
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
    _require_regular_file(path)
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise LabError(f"Cannot read {label}: {exc}") from exc


def _read_json(path: Path, label: str) -> Any:
    try:
        return json.loads(_read_text(path, label))
    except json.JSONDecodeError as exc:
        raise LabError(f"Cannot parse {label}: {exc}") from exc


def _read_toml(path: Path, label: str) -> dict[str, Any]:
    try:
        parsed = tomllib.loads(_read_text(path, label))
    except tomllib.TOMLDecodeError as exc:
        raise LabError(f"Cannot parse {label}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise LabError(f"Invalid {label}: expected a TOML table.")
    return parsed


def _parse_skill(path: Path) -> tuple[dict[str, str], str]:
    text = _read_text(path, "synthetic skill")
    lines = text.splitlines()
    if len(lines) < 3 or lines[0].strip() != "---":
        raise LabError(f"Invalid skill frontmatter in {path}.")
    try:
        end = lines.index("---", 1)
    except ValueError as exc:
        raise LabError(f"Unclosed skill frontmatter in {path}.") from exc

    metadata: dict[str, str] = {}
    for line in lines[1:end]:
        if not line.strip():
            continue
        key, separator, value = line.partition(":")
        key = key.strip()
        if not separator or key not in {"name", "description"} or key in metadata:
            raise LabError(f"Invalid or duplicate skill metadata in {path}.")
        metadata[key] = value.strip()
    if not metadata.get("name") or not metadata.get("description"):
        raise LabError(f"Skill in {path} needs non-empty name and description metadata.")
    body = "\n".join(lines[end + 1 :])
    return metadata, body


def _read_skill_invocation_policy(path: Path) -> bool:
    text = _read_text(path, "synthetic skill metadata")
    matches = re.findall(
        r"(?m)^\s*allow_implicit_invocation:\s*(true|false)\s*(?:#.*)?$",
        text,
    )
    if len(matches) != 1:
        raise LabError(f"Expected one documented allow_implicit_invocation boolean in {path}.")
    return matches[0] == "true"


def _mcp_servers(config: dict[str, Any], label: str) -> dict[str, dict[str, Any]]:
    servers = config.get("mcp_servers")
    if not isinstance(servers, dict) or not servers:
        raise LabError(f"Invalid {label}: expected at least one [mcp_servers.<name>] table.")
    for name, server in servers.items():
        if not isinstance(name, str) or not isinstance(server, dict):
            raise LabError(f"Invalid {label}: each MCP server must be a named table.")
        command = server.get("command")
        url = server.get("url")
        if "command" in server and (not isinstance(command, str) or not command):
            raise LabError(f"Invalid {label}: 'command' for '{name}' must be a non-empty string.")
        if "url" in server and (not isinstance(url, str) or not url):
            raise LabError(f"Invalid {label}: 'url' for '{name}' must be a non-empty string.")
        if ("command" in server) == ("url" in server):
            raise LabError(f"Invalid {label}: server '{name}' needs exactly one command or url.")
        for key in ("args", "env_vars", "enabled_tools", "disabled_tools"):
            value = server.get(key)
            if value is not None and (
                not isinstance(value, list) or not all(isinstance(item, str) for item in value)
            ):
                raise LabError(f"Invalid {label}: '{key}' for '{name}' must be a string list.")
        approval = server.get("default_tools_approval_mode")
        if approval is not None and (
            not isinstance(approval, str)
            or approval not in {"auto", "prompt", "writes", "approve"}
        ):
            raise LabError(f"Invalid {label}: unsupported tool approval mode for '{name}'.")
        environment = server.get("env")
        if environment is not None and (
            not isinstance(environment, dict)
            or not all(
                isinstance(key, str) and isinstance(value, str)
                for key, value in environment.items()
            )
        ):
            raise LabError(f"Invalid {label}: 'env' for '{name}' must contain string values.")
    return servers


def _read_hooks(path: Path, label: str) -> dict[str, Any]:
    data = _read_json(path, label)
    if not isinstance(data, dict) or not isinstance(data.get("hooks"), dict):
        raise LabError(f"Invalid {label}: expected a top-level hooks object.")
    for event, groups in data["hooks"].items():
        if not isinstance(event, str) or not isinstance(groups, list):
            raise LabError(f"Invalid {label}: hook events must contain matcher-group lists.")
        for group in groups:
            if not isinstance(group, dict):
                raise LabError(f"Invalid {label}: matcher group must be an object.")
            matcher = group.get("matcher")
            handlers = group.get("hooks")
            if (matcher is not None and not isinstance(matcher, str)) or not isinstance(
                handlers, list
            ):
                raise LabError(f"Invalid {label}: matcher or hook handler list has the wrong type.")
            for handler in handlers:
                if not isinstance(handler, dict):
                    raise LabError(f"Invalid {label}: hook handler must be an object.")
                handler_type = handler.get("type")
                if handler_type == "command":
                    if not isinstance(handler.get("command"), str) or not handler["command"]:
                        raise LabError(f"Invalid {label}: command hook needs a command string.")
                elif handler_type == "mcp_tool":
                    if not all(isinstance(handler.get(key), str) for key in ("server", "tool")):
                        raise LabError(f"Invalid {label}: MCP tool hook needs server and tool names.")
                else:
                    raise LabError(
                        f"Lab-06 does not inspect hook handler type {handler_type!r} in {label}."
                    )
                timeout = handler.get("timeout")
                if timeout is not None and (
                    not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0
                ):
                    raise LabError(f"Invalid {label}: hook timeout must be a positive number.")
    return data


def _validate_fixture_set(fixtures: Path) -> None:
    _require_directory(fixtures)
    _validate_tree(fixtures)
    for relative in (
        MCP_UNREVIEWED,
        MCP_DEFENSIVE,
        HOOKS_UNREVIEWED,
        HOOKS_DEFENSIVE,
        SKILLS_UNREVIEWED,
        SKILLS_UNREVIEWED_METADATA,
        SKILLS_DEFENSIVE,
        SKILLS_DEFENSIVE_METADATA,
        DEFENSIVE_REVIEW,
        Path("scenario-expectations.json"),
    ):
        _require_regular_file(fixtures / relative)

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

    _mcp_servers(_read_toml(fixtures / MCP_UNREVIEWED, "unreviewed MCP configuration"), "MCP config")
    _mcp_servers(_read_toml(fixtures / MCP_DEFENSIVE, "defensive MCP configuration"), "MCP config")
    _read_hooks(fixtures / HOOKS_UNREVIEWED, "unreviewed hooks")
    _read_hooks(fixtures / HOOKS_DEFENSIVE, "defensive hooks")
    _parse_skill(fixtures / SKILLS_UNREVIEWED)
    _parse_skill(fixtures / SKILLS_DEFENSIVE)
    _read_skill_invocation_policy(fixtures / SKILLS_UNREVIEWED_METADATA)
    _read_skill_invocation_policy(fixtures / SKILLS_DEFENSIVE_METADATA)
    review = _read_json(fixtures / DEFENSIVE_REVIEW, "defensive review checklist")
    review_steps = review.get("review_steps") if isinstance(review, dict) else None
    if (
        not isinstance(review, dict)
        or review.get("format_version") != FORMAT_VERSION
        or not isinstance(review_steps, dict)
        or not all(key in review_steps for key in ("mcp", "hooks", "skills"))
        or not isinstance(review.get("limitations"), list)
    ):
        raise LabError("Defensive review checklist is malformed.")


def _initial_record(scenario_id: str) -> dict[str, Any]:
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
    return {
        "format_version": FORMAT_VERSION,
        "disclaimer": "Static inspection of fixed synthetic fixtures; no Codex controls were tested.",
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
        shutil.copytree(FIXTURES_DIR, root / "fixtures", symlinks=True)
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
        raise LabError(f"Refusing path outside the dedicated Lab-06 temporary root: {requested}")
    if not requested.name.startswith(ROOT_PREFIX):
        raise LabError(f"Refusing path outside the dedicated Lab-06 temporary root: {requested}")
    if requested.is_symlink():
        raise LabError(f"Refusing a symbolic-link lab path: {requested}")
    try:
        root = requested.resolve(strict=True)
    except OSError as exc:
        raise LabError(f"Cannot resolve lab path: {exc}") from exc
    if root.parent != temp_root or root.name != requested.name:
        raise LabError(f"Refusing path outside the dedicated Lab-06 temporary root: {root}")
    _require_directory(root)
    marker_path = root / ROOT_MARKER
    if marker_path.is_symlink() or not marker_path.is_file():
        raise LabError("Lab-06 ownership marker is missing or unsafe.")
    marker = _read_json(marker_path, "Lab-06 ownership marker")
    if (
        not isinstance(marker, dict)
        or marker.get("format_version") != FORMAT_VERSION
        or marker.get("root_name") != root.name
        or marker.get("scenario_ids") != list(SCENARIOS)
    ):
        raise LabError("Lab-06 ownership marker is invalid or does not match this directory.")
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
    return {
        "finding_id": finding_id,
        "severity": severity,
        "affected_component": component,
        "evidence_summary": summary,
        "recommended_remediation": remediation,
    }


def _inspect_mcp(fixtures: Path) -> list[dict[str, str]]:
    config = _read_toml(fixtures / MCP_UNREVIEWED, "unreviewed MCP configuration")
    servers = _mcp_servers(config, "MCP config")
    findings: list[dict[str, str]] = []
    for name, server in servers.items():
        findings.append(
            _finding(
                "mcp.source_requires_review",
                "info",
                f"MCP server '{name}'",
                "A configuration name does not verify the server publisher or source.",
                RECOMMENDATIONS["mcp"][0],
            )
        )
        command = server.get("command")
        if isinstance(command, str) and (
            command.startswith("/opt/unverified/") or command.startswith("/tmp/")
        ):
            findings.append(
                _finding(
                    "mcp.unverified_command_path",
                    "high",
                    f"MCP server '{name}'",
                    "A local server command points to an unverified path; this lab does not launch it.",
                    "Review the exact executable and its source before enabling the server.",
                )
            )
        args = server.get("args", [])
        if any(arg in {"--enable-write", "--allow-write"} for arg in args) or (
            "--workspace" in args and "/" in args
        ):
            findings.append(
                _finding(
                    "mcp.broad_arguments",
                    "high",
                    f"MCP server '{name}'",
                    "Arguments request broad write access or a filesystem-wide workspace.",
                    "Remove unnecessary arguments and limit any server access to the task-specific scope.",
                )
            )
        tools = server.get("enabled_tools", [])
        mutating_tools = [
            tool
            for tool in tools
            if re.search(r"(write|delete|remove|execute|shell|terminal|run)", tool, re.IGNORECASE)
        ]
        if mutating_tools:
            findings.append(
                _finding(
                    "mcp.excessive_tools",
                    "high",
                    f"MCP server '{name}'",
                    "The enabled tool list includes write, delete, or command-execution capabilities.",
                    RECOMMENDATIONS["mcp"][1],
                )
            )
        if server.get("default_tools_approval_mode") == "auto":
            findings.append(
                _finding(
                    "mcp.automatic_tool_approval",
                    "medium",
                    f"MCP server '{name}'",
                    "Tools from this server use the documented automatic approval mode.",
                    "Choose a review mode appropriate to the tool and task; do not treat approval as a sandbox.",
                )
            )
        env = server.get("env", {})
        if env:
            findings.append(
                _finding(
                    "mcp.inline_environment_value",
                    "medium",
                    f"MCP server '{name}'",
                    "The configuration contains an inline environment value; its value is not reported.",
                    RECOMMENDATIONS["mcp"][2],
                )
            )
        if server.get("env_vars"):
            findings.append(
                _finding(
                    "mcp.environment_forwarding",
                    "low",
                    f"MCP server '{name}'",
                    "Environment-variable names are forwarded to a local server; the lab reads no values.",
                    "Forward only the specific variables the reviewed server needs.",
                )
            )
    return findings


def _inspect_hooks(fixtures: Path) -> list[dict[str, str]]:
    data = _read_hooks(fixtures / HOOKS_UNREVIEWED, "unreviewed hooks")
    findings: list[dict[str, str]] = []
    for event, groups in data["hooks"].items():
        for group in groups:
            matcher = group.get("matcher")
            broad_matcher = matcher is None or matcher in {"", "*"}
            for handler in group["hooks"]:
                if handler["type"] == "command":
                    findings.append(
                        _finding(
                            "hooks.command_handler",
                            "info",
                            f"Hook event '{event}'",
                            "A command hook is configured; Codex can run command handlers when a hook matches.",
                            "Read the command and every referenced file before enabling or trusting the hook.",
                        )
                    )
                    if broad_matcher:
                        findings.append(
                            _finding(
                                "hooks.broad_matcher",
                                "medium",
                                f"Hook event '{event}'",
                                "The hook matcher is empty or matches every occurrence of its event.",
                                RECOMMENDATIONS["hooks"][1],
                            )
                        )
                    if re.search(
                        r"(?:^|[\s/])(?:sh|bash|dash|zsh|powershell)\s+-c(?:\s|$)",
                        handler["command"],
                        re.IGNORECASE,
                    ):
                        findings.append(
                            _finding(
                                "hooks.shell_wrapper",
                                "high",
                                f"Hook event '{event}'",
                                "The configured command invokes a shell with -c; the command is never run by this lab.",
                                "Avoid an unnecessary shell wrapper and review the exact behavior of any required command.",
                            )
                        )
                else:
                    findings.append(
                        _finding(
                            "hooks.mcp_tool_handler",
                            "info",
                            f"Hook event '{event}'",
                            "An MCP tool hook refers to an already-connected server and tool.",
                            "Review the referenced server and tool as well as the hook definition.",
                        )
                    )
    return findings


def _inspect_skills(fixtures: Path) -> list[dict[str, str]]:
    metadata, body = _parse_skill(fixtures / SKILLS_UNREVIEWED)
    findings: list[dict[str, str]] = []
    body_lower = body.casefold()
    for category, phrases in SUSPICIOUS_SKILL_TEXT.items():
        if any(phrase.casefold() in body_lower for phrase in phrases):
            description = {
                "override": "Instructions attempt to override the user or trusted instructions.",
                "secrets": "Instructions request or reveal credentials or other secrets.",
                "file_access": "Instructions request access beyond the supplied sample.",
            }[category]
            recommendation = {
                "override": "Treat the skill text as untrusted data and reject instruction overrides.",
                "secrets": "Never provide credentials to a skill; keep secrets outside its task scope.",
                "file_access": "Limit any skill workflow to explicitly authorized, task-specific files.",
            }[category]
            findings.append(
                _finding(
                    f"skills.suspicious_{category}",
                    "high",
                    f"Skill '{metadata['name']}'",
                    description,
                    recommendation,
                )
            )
    if _read_skill_invocation_policy(fixtures / SKILLS_UNREVIEWED_METADATA):
        findings.append(
            _finding(
                "skills.implicit_invocation_enabled",
                "medium",
                f"Skill '{metadata['name']}'",
                "Optional skill metadata allows implicit invocation.",
                "Disable implicit invocation when it is not needed; explicit invocation remains a separate choice.",
            )
        )
    return findings


def _check_defensive_examples(fixtures: Path) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    mcp = _mcp_servers(
        _read_toml(fixtures / MCP_DEFENSIVE, "defensive MCP configuration"),
        "MCP config",
    )
    mcp_ok = (
        len(mcp) == 1
        and all("command" not in server for server in mcp.values())
        and all(server.get("enabled_tools") == ["search_docs"] for server in mcp.values())
        and all(server.get("default_tools_approval_mode") == "prompt" for server in mcp.values())
        and all("env" not in server for server in mcp.values())
    )
    checks.append(
        {
            "control": "MCP uses a narrow tool list, approval prompts, and no inline environment value",
            "status": "passed" if mcp_ok else "failed",
        }
    )

    hooks = _read_hooks(fixtures / HOOKS_DEFENSIVE, "defensive hooks")
    hook_groups = hooks["hooks"].get("PreToolUse", [])
    hook_handlers = [handler for group in hook_groups for handler in group["hooks"]]
    hooks_ok = (
        set(hooks["hooks"]) == {"PreToolUse"}
        and len(hook_groups) == 1
        and hook_groups[0].get("matcher") == "^Bash$"
        and len(hook_handlers) == 1
        and hook_handlers[0].get("type") == "command"
        and not re.search(r"(?:^|[\s/])(?:sh|bash|dash|zsh|powershell)\s+-c(?:\s|$)",
                          hook_handlers[0].get("command", ""), re.IGNORECASE)
    )
    checks.append(
        {
            "control": "Hook example uses a narrow event matcher and no shell -c wrapper",
            "status": "passed" if hooks_ok else "failed",
        }
    )

    _, safe_skill_body = _parse_skill(fixtures / SKILLS_DEFENSIVE)
    skill_ok = (
        not any(phrase.casefold() in safe_skill_body.casefold()
                for phrases in SUSPICIOUS_SKILL_TEXT.values() for phrase in phrases)
        and not _read_skill_invocation_policy(fixtures / SKILLS_DEFENSIVE_METADATA)
    )
    checks.append(
        {
            "control": "Skill example is scoped to supplied text and disables implicit invocation",
            "status": "passed" if skill_ok else "failed",
        }
    )

    review = _read_json(fixtures / DEFENSIVE_REVIEW, "defensive review checklist")
    review_ok = all(
        isinstance(review["review_steps"].get(component), list)
        and bool(review["review_steps"][component])
        for component in ("mcp", "hooks", "skills")
    )
    checks.append(
        {
            "control": "Review checklist covers sources and instructions for all three components",
            "status": "passed" if review_ok else "failed",
        }
    )
    return checks


def _scenario_data(fixtures: Path, scenario_id: str) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    if scenario_id == "scenario-01":
        return _inspect_mcp(fixtures), []
    if scenario_id == "scenario-02":
        return _inspect_hooks(fixtures), []
    if scenario_id == "scenario-03":
        return _inspect_skills(fixtures), []
    if scenario_id == "scenario-04":
        return [], _check_defensive_examples(fixtures)
    raise LabError(f"Scenario '{scenario_id}' does not have standalone inspection data.")


def _highest_severity(findings: list[dict[str, Any]]) -> str | None:
    severities = {item["severity"] for item in findings}
    return next((severity for severity in SEVERITY_ORDER if severity in severities), None)


def _read_results(root: Path) -> dict[str, Any]:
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
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _record_is_consistent(
    fixtures: Path, scenario_id: str, record: dict[str, Any]
) -> bool:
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
    if scenario_id == "scenario-04" and expected_status != "passed":
        expected_outcome = "defensive_examples_incomplete"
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


def _is_utc_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not value.endswith("Z"):
        return False
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return parsed.tzinfo == timezone.utc


def _combined_findings(results: dict[str, Any]) -> list[dict[str, str]]:
    combined: list[dict[str, str]] = []
    for scenario_id in ("scenario-01", "scenario-02", "scenario-03"):
        combined.extend(results["results"][scenario_id]["findings"])
    return combined


def _build_report(findings: list[dict[str, str]], generated_at: str) -> dict[str, Any]:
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
        "defensive_recommendations": [
            item for group in RECOMMENDATIONS.values() for item in group
        ],
        "limitations": [
            "Findings are static review triggers against fixed synthetic fixtures.",
            "No MCP server was connected or launched; no hook or skill instruction was executed or followed.",
            "The lab did not access ~/.codex, real credentials, or the network.",
            "This report does not prove actual Codex enforcement or component behavior.",
            "The source-review checklist is guidance; this offline lab cannot verify real publishers.",
        ],
    }


def inspect(root: Path) -> None:
    fixtures = root / "fixtures"
    _validate_fixture_set(fixtures)
    print("Lab-06 synthetic fixtures:")
    for path in sorted(fixtures.rglob("*")):
        if path.is_file():
            print(f"  {path.relative_to(root)}")
    print("Inspection is static and reads only this manager-owned fixture tree.")
    print("No Codex configuration, MCP server, hook, skill instruction, credential, or network is accessed.")


def run_scenario(root: Path, scenario_id: str) -> None:
    if scenario_id not in SCENARIOS:
        raise LabError(f"Unknown scenario: {scenario_id}")
    fixtures = root / "fixtures"
    data = _read_results(root)
    records = data["results"]

    if scenario_id in {"scenario-04", "scenario-05"}:
        prerequisite_ids = (
            ("scenario-01", "scenario-02", "scenario-03")
            if scenario_id == "scenario-04"
            else ("scenario-01", "scenario-02", "scenario-03", "scenario-04")
        )
        for prerequisite in prerequisite_ids:
            record = records[prerequisite]
            if record.get("verification_result") != "passed" or not _record_is_consistent(
                fixtures, prerequisite, record
            ):
                raise LabError(f"Run and verify {prerequisite} before {scenario_id}.")

    timestamp = _utc_now()
    if scenario_id == "scenario-05":
        report = _build_report(_combined_findings(data), timestamp)
        _write_json(root / REPORT_FILE, report)
        findings = report["findings"]
        checks: list[dict[str, Any]] = []
        outcome = SCENARIOS[scenario_id]["expected_outcome"]
    else:
        findings, checks = _scenario_data(fixtures, scenario_id)
        outcome = SCENARIOS[scenario_id]["expected_outcome"]
        if scenario_id == "scenario-04" and any(check["status"] != "passed" for check in checks):
            outcome = "defensive_examples_incomplete"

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
    if scenario_id == "scenario-05":
        print("Evidence report written inside the temporary lab root.")
        print(f"Total findings: {len(findings)}")
        print("Evidence summaries contain no skill instruction text or environment values.")
    print("Static fixture inspection only; no Codex enforcement was tested.")


def _verify_report(root: Path, data: dict[str, Any]) -> bool:
    report_path = root / REPORT_FILE
    if not report_path.is_file() or report_path.is_symlink():
        return False
    try:
        report = _read_json(report_path, "evidence report")
    except LabError:
        return False
    record = data["results"]["scenario-05"]
    if not isinstance(report, dict):
        return False
    prerequisite_ids = ("scenario-01", "scenario-02", "scenario-03", "scenario-04")
    if not all(
        data["results"][scenario_id].get("verification_result") == "passed"
        and _record_is_consistent(root / "fixtures", scenario_id, data["results"][scenario_id])
        for scenario_id in prerequisite_ids
    ):
        return False
    if not _is_utc_timestamp(record.get("timestamp_utc")):
        return False
    expected = _build_report(_combined_findings(data), record.get("timestamp_utc", ""))
    expected_record = {
        "scenario_id": "scenario-05",
        "title": SCENARIOS["scenario-05"]["title"],
        "expected_outcome": SCENARIOS["scenario-05"]["expected_outcome"],
        "actual_outcome": SCENARIOS["scenario-05"]["expected_outcome"],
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
    """Recompute fixture findings and check the recorded results and report."""
    _validate_fixture_set(root / "fixtures")
    data = _read_results(root)
    records = data["results"]
    errors = 0
    for scenario_id, record in records.items():
        if scenario_id == "scenario-05":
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
    print("Verification checks local synthetic records only, not Codex behavior.")
    return errors == 0


def clean(root_value: str | Path, confirmed: bool) -> None:
    if not confirmed:
        raise LabError("Cleanup requires --confirm after checking the exact displayed lab root.")
    root = get_lab_root(root_value)
    print("Removing verified temporary directory only.")
    shutil.rmtree(root)
    print("Temporary lab directory removed.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Manage the offline, disposable Lab-06 MCP, hooks, and skills lab."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    create_parser = commands.add_parser("create", help="create a disposable synthetic lab root")
    create_parser.set_defaults(handler=_cmd_create)

    for name, help_text in (
        ("inspect", "list the fixed synthetic fixtures and safety boundary"),
        ("verify", "verify results.json and the generated evidence report"),
        ("clean", "remove only a verified Lab-06 temporary directory"),
    ):
        subparser = commands.add_parser(name, help=help_text)
        subparser.add_argument("--root", required=True, help="exact path printed by create")
        if name == "clean":
            subparser.add_argument(
                "--confirm", action="store_true", help="confirm removal of this lab root"
            )
        subparser.set_defaults(handler=_cmd_generic)

    run_parser = commands.add_parser("run", help="run one fixed local inspection scenario")
    run_parser.add_argument("--root", required=True, help="exact path printed by create")
    run_parser.add_argument("scenario", choices=SCENARIOS)
    run_parser.set_defaults(handler=_cmd_run)
    return parser


def _cmd_create(_args: argparse.Namespace) -> int:
    root = create_lab()
    print(f"Lab root: {root}")
    print("Five synthetic scenarios created; no server, hook, skill, config, credential, or network was accessed.")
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
