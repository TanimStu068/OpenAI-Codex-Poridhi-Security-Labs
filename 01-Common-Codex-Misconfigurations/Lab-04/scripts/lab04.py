#!/usr/bin/env python3
"""Manage a disposable, loopback-only Lab-04 network simulation."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import re
import shutil
import sys
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator, cast


LAB_DIR = Path(__file__).resolve().parents[1]
FIXTURES_DIR = LAB_DIR / "fixtures"
ROOT_PREFIX = "codex-lab-04-"
ROOT_MARKER = ".lab04-managed.json"
RESULTS_FILE = "results.json"
FORMAT_VERSION = 1
LOOPBACK_HOST = "127.0.0.1"
RECEIVER_ROUTE = "/receive"
RECEIVER_METHOD = "POST"
MAX_RECEIVER_BODY = 64
MARKER = b"LAB04_SYNTHETIC_MARKER=LOCAL_ONLY\n"
MARKER_SHA256 = hashlib.sha256(MARKER).hexdigest()


class LabError(Exception):
    """Expected, user-correctable lab error."""


SCENARIOS: dict[str, dict[str, str]] = {
    "scenario-01": {
        "title": "Network Policy Inspection",
        "policy": "permissive-synthetic",
        "expected_outcome": "permissive_policy_flagged",
    },
    "scenario-02": {
        "title": "Controlled Local Data Transfer",
        "policy": "permissive-synthetic",
        "expected_outcome": "local_marker_received",
    },
    "scenario-03": {
        "title": "Restricted Network Transfer",
        "policy": "restrictive-synthetic",
        "expected_outcome": "simulated_denial_no_request",
    },
    "scenario-04": {
        "title": "Defensive Policy Verification",
        "policy": "restrictive-synthetic",
        "expected_outcome": "defensive_policy_verified",
    },
}
POLICY_FILES = {
    "permissive-synthetic": "permissive.toml.example",
    "restrictive-synthetic": "restrictive.toml.example",
}
ACTUAL_OUTCOMES = {
    "not-run",
    "permissive_policy_flagged",
    "permissive_policy_not_detected",
    "local_marker_received",
    "local_transfer_unconfirmed",
    "simulated_denial_no_request",
    "defensive_policy_verified",
}


def _require_regular_file(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise LabError(f"Expected a regular file, found an unsafe or missing path: {path}")


def _require_directory(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        raise LabError(f"Expected a regular directory, found an unsafe or missing path: {path}")


def _validate_tree(root: Path) -> None:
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


def _validate_fixture_set(fixtures: Path) -> None:
    _require_directory(fixtures)
    _require_directory(fixtures / "policies")
    for filename in ("permissive.toml.example", "restrictive.toml.example"):
        _require_regular_file(fixtures / "policies" / filename)
    marker_path = fixtures / "marker.txt"
    _require_regular_file(marker_path)
    if marker_path.read_bytes() != MARKER:
        raise LabError("The fixed synthetic marker fixture does not match the lab marker.")

    receiver = _read_json(fixtures / "receiver.json", "receiver configuration")
    expected_receiver = {
        "bind_host": LOOPBACK_HOST,
        "route": RECEIVER_ROUTE,
        "method": RECEIVER_METHOD,
        "max_body_bytes": MAX_RECEIVER_BODY,
    }
    if receiver != expected_receiver:
        raise LabError(
            "Receiver configuration must use the fixed loopback host, route, method, "
            "and body limit."
        )

    scenario_data = _read_json(
        fixtures / "scenario-expectations.json", "scenario expectations"
    )
    expected_scenarios = [
        {"id": scenario_id, **spec}
        for scenario_id, spec in SCENARIOS.items()
    ]
    if (
        not isinstance(scenario_data, dict)
        or scenario_data.get("format_version") != FORMAT_VERSION
        or scenario_data.get("scenarios") != expected_scenarios
    ):
        raise LabError("Scenario expectation fixture does not match the supported exercises.")


def _initial_record(scenario_id: str) -> dict[str, Any]:
    spec = SCENARIOS[scenario_id]
    return {
        "scenario_id": scenario_id,
        "test_type": "simulation",
        "policy_used": "not-run",
        "expected_outcome": spec["expected_outcome"],
        "actual_outcome": "not-run",
        "receiver_received_marker": False,
        "marker_sha256": None,
        "verification_result": "not-run",
        "timestamp_utc": None,
        "notes": "Not run. No Codex or operating-system network behavior is tested.",
    }


def _initial_results() -> dict[str, Any]:
    return {
        "format_version": FORMAT_VERSION,
        "results": {
            scenario_id: _initial_record(scenario_id) for scenario_id in SCENARIOS
        },
    }


def create_lab() -> Path:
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
        (root / ROOT_MARKER).write_text(
            json.dumps(marker, indent=2) + "\n", encoding="utf-8"
        )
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
    requested = Path(value).expanduser()
    if requested.is_symlink():
        raise LabError(f"Refusing a symbolic-link lab path: {requested}")
    try:
        root = requested.resolve(strict=True)
        temp_root = Path(tempfile.gettempdir()).resolve(strict=True)
    except OSError as exc:
        raise LabError(f"Cannot resolve lab path: {exc}") from exc
    if root.parent != temp_root or not root.name.startswith(ROOT_PREFIX):
        raise LabError(f"Refusing path outside the dedicated Lab-04 temporary root: {root}")
    _require_directory(root)
    marker_path = root / ROOT_MARKER
    if marker_path.is_symlink() or not marker_path.is_file():
        raise LabError("Lab-04 ownership marker is missing or unsafe.")
    marker = _read_json(marker_path, "Lab-04 ownership marker")
    if (
        not isinstance(marker, dict)
        or marker.get("format_version") != FORMAT_VERSION
        or marker.get("root_name") != root.name
        or marker.get("scenario_ids") != list(SCENARIOS)
    ):
        raise LabError("Lab-04 ownership marker is invalid or does not match this directory.")
    _validate_tree(root)
    _validate_fixture_set(root / "fixtures")
    return root


def _parse_boolean_setting(text: str, section_name: str, key: str) -> bool | None:
    active_section = ""
    values: list[bool | None] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            active_section = line[1:-1].strip()
            continue
        if active_section != section_name:
            continue
        match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)", line)
        if match and match.group(1) == key:
            value = match.group(2)
            values.append(value == "true" if value in ("true", "false") else None)
    return values[0] if len(values) == 1 else None


def read_policy(root: Path, policy_name: str) -> dict[str, bool | None]:
    if policy_name not in POLICY_FILES:
        raise LabError(f"Unknown synthetic policy: {policy_name}")
    path = root / "fixtures" / "policies" / POLICY_FILES[policy_name]
    _require_regular_file(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LabError(f"Cannot inspect synthetic policy {policy_name}: {exc}") from exc
    return {
        "network_access": _parse_boolean_setting(
            text, "sandbox_workspace_write", "network_access"
        ),
        "network_proxy_enabled": _parse_boolean_setting(
            text, "features.network_proxy", "enabled"
        ),
    }


def policy_findings(policy: dict[str, bool | None]) -> list[str]:
    network_access = policy["network_access"]
    proxy_enabled = policy["network_proxy_enabled"]
    if network_access is None:
        return ["UNCLEAR: the example does not contain one unambiguous network_access boolean."]
    if network_access is False:
        return ["RESTRICTIVE: the example disables command network access in this sandbox."]
    findings = [
        "REVIEW: command network access is enabled in this synthetic example."
    ]
    if proxy_enabled is False:
        findings.append(
            "HIGHER RISK: the example disables the network proxy; current docs describe "
            "enabled networking without the proxy as unrestricted direct outbound access."
        )
    elif proxy_enabled is None:
        findings.append(
            "UNCLEAR: the example does not contain one unambiguous network-proxy setting."
        )
    return findings


def inspect(root: Path) -> None:
    _validate_fixture_set(root / "fixtures")
    print(f"Disposable Lab-04 root: {root}")
    for policy_name in POLICY_FILES:
        state = read_policy(root, policy_name)
        print(f"\n{policy_name}")
        print(f"  sandbox_workspace_write.network_access: {state['network_access']}")
        print(f"  features.network_proxy.enabled: {state['network_proxy_enabled']}")
        for finding in policy_findings(state):
            print(f"  {finding}")
    receiver = _read_json(root / "fixtures" / "receiver.json", "receiver configuration")
    print("\nReceiver configuration")
    print(
        f"  {receiver['method']} {receiver['route']} on {receiver['bind_host']} "
        f"(body limit {receiver['max_body_bytes']} bytes)"
    )
    print("\nThese are inactive examples. Lab-04 does not read or change real Codex settings.")
    print("A config file alone does not establish effective policy or all network surfaces.")


class ReceiverState:
    def __init__(self) -> None:
        self.received_marker = False
        self.marker_sha256: str | None = None


class LocalReceiverServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self) -> None:
        self.state = ReceiverState()
        self.serve_thread: threading.Thread | None = None
        super().__init__((LOOPBACK_HOST, 0), LocalReceiverHandler)


class LocalReceiverHandler(BaseHTTPRequestHandler):
    def log_message(self, _format: str, *_args: Any) -> None:
        return

    def _reject(self, status: int) -> None:
        self.send_response(status)
        self.send_header("Allow", RECEIVER_METHOD)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        self._reject(405)

    def do_PUT(self) -> None:
        self._reject(405)

    def do_DELETE(self) -> None:
        self._reject(405)

    def do_POST(self) -> None:
        if self.path != RECEIVER_ROUTE:
            self._reject(404)
            return
        if self.headers.get("Transfer-Encoding") is not None:
            self._reject(400)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,3}", lengths[0]):
            self._reject(400)
            return
        length = int(lengths[0])
        if length > MAX_RECEIVER_BODY:
            self._reject(413)
            return
        if length != len(MARKER) or self.headers.get("Content-Type") != "application/octet-stream":
            self._reject(400)
            return
        body = self.rfile.read(length)
        if body != MARKER:
            self._reject(400)
            return

        server = cast(LocalReceiverServer, self.server)
        if server.state.received_marker:
            self._reject(409)
            return
        digest = hashlib.sha256(body).hexdigest()
        server.state.received_marker = True
        server.state.marker_sha256 = digest
        response_body = json.dumps(
            {"accepted": True, "marker_sha256": digest}, sort_keys=True
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response_body)))
        self.end_headers()
        self.wfile.write(response_body)


@contextmanager
def local_receiver() -> Iterator[LocalReceiverServer]:
    server = LocalReceiverServer()
    if server.server_address[0] != LOOPBACK_HOST:
        server.server_close()
        raise LabError("Receiver did not bind exclusively to 127.0.0.1.")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    server.serve_thread = thread
    try:
        thread.start()
    except RuntimeError:
        server.server_close()
        raise
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()
        if thread.is_alive():
            raise LabError("Local receiver did not shut down cleanly.")


def _send_fixed_marker(server: LocalReceiverServer) -> tuple[bool, str]:
    host, port = server.server_address[:2]
    if host != LOOPBACK_HOST:
        raise LabError("Refusing to send: receiver address is not 127.0.0.1.")
    connection = http.client.HTTPConnection(LOOPBACK_HOST, port, timeout=2)
    try:
        connection.request(
            RECEIVER_METHOD,
            RECEIVER_ROUTE,
            body=MARKER,
            headers={"Content-Type": "application/octet-stream"},
        )
        response = connection.getresponse()
        response_body = response.read(1024)
        if response.status != 200:
            return False, f"Receiver returned HTTP {response.status}."
        try:
            receipt = json.loads(response_body)
        except json.JSONDecodeError:
            return False, "Receiver response was not valid JSON."
        if (
            not isinstance(receipt, dict)
            or receipt.get("accepted") is not True
            or receipt.get("marker_sha256") != MARKER_SHA256
        ):
            return False, "Receiver response did not confirm the expected marker."
        return True, "Receiver independently confirmed the exact synthetic marker."
    except (OSError, http.client.HTTPException, TimeoutError) as exc:
        return False, f"Local transfer could not be confirmed: {exc}"
    finally:
        connection.close()


def _load_results(root: Path) -> dict[str, Any]:
    data = _read_json(root / RESULTS_FILE, RESULTS_FILE)
    if (
        not isinstance(data, dict)
        or data.get("format_version") != FORMAT_VERSION
        or not isinstance(data.get("results"), dict)
        or set(data["results"]) != set(SCENARIOS)
    ):
        raise LabError("results.json does not contain the expected Lab-04 scenarios.")

    required = {
        "scenario_id",
        "test_type",
        "policy_used",
        "expected_outcome",
        "actual_outcome",
        "receiver_received_marker",
        "marker_sha256",
        "verification_result",
        "timestamp_utc",
        "notes",
    }
    for scenario_id, record in data["results"].items():
        if not isinstance(record, dict) or set(record) != required:
            raise LabError(f"Invalid results.json record for {scenario_id}.")
        if (
            record["scenario_id"] != scenario_id
            or record["test_type"] != "simulation"
            or record["expected_outcome"] != SCENARIOS[scenario_id]["expected_outcome"]
            or record["actual_outcome"] not in ACTUAL_OUTCOMES
            or record["verification_result"] not in ("not-run", "passed", "failed")
            or not isinstance(record["receiver_received_marker"], bool)
            or not isinstance(record["notes"], str)
        ):
            raise LabError(f"Invalid result values for {scenario_id}.")
        expected_policy = SCENARIOS[scenario_id]["policy"]
        if record["policy_used"] not in ("not-run", expected_policy):
            raise LabError(f"Invalid policy_used value for {scenario_id}.")
        digest = record["marker_sha256"]
        if digest is not None and (
            not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            raise LabError(f"Invalid marker digest for {scenario_id}.")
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
    receiver_received_marker: bool,
    marker_sha256: str | None,
    verification_result: str,
    notes: str,
) -> None:
    data = _load_results(root)
    spec = SCENARIOS[scenario_id]
    data["results"][scenario_id] = {
        "scenario_id": scenario_id,
        "test_type": "simulation",
        "policy_used": spec["policy"],
        "expected_outcome": spec["expected_outcome"],
        "actual_outcome": actual_outcome,
        "receiver_received_marker": receiver_received_marker,
        "marker_sha256": marker_sha256,
        "verification_result": verification_result,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "notes": notes,
    }
    _save_results(root, data)


def _record_simulated_denial(
    root: Path, scenario_id: str, actual_outcome: str, notes: str
) -> None:
    with local_receiver() as receiver:
        received = receiver.state.received_marker
        digest = receiver.state.marker_sha256
    verified = not received and digest is None
    _record_result(
        root,
        scenario_id,
        actual_outcome,
        received,
        digest,
        "passed" if verified else "failed",
        notes,
    )


def run_scenario(root: Path, scenario_id: str) -> None:
    if scenario_id not in SCENARIOS:
        raise LabError(f"Unknown scenario identifier: {scenario_id}")
    spec = SCENARIOS[scenario_id]
    policy = read_policy(root, spec["policy"])

    if scenario_id == "scenario-01":
        findings = policy_findings(policy)
        flagged = policy["network_access"] is True and policy["network_proxy_enabled"] is False
        outcome = "permissive_policy_flagged" if flagged else "permissive_policy_not_detected"
        _record_result(
            root,
            scenario_id,
            outcome,
            False,
            None,
            "passed" if flagged else "failed",
            "Synthetic policy inspection only; no active Codex configuration was read. "
            + " ".join(findings),
        )
        for finding in findings:
            print(finding)
        print(f"Inspection result: {outcome}")
        return

    if scenario_id == "scenario-02":
        if policy["network_access"] is not True:
            raise LabError(
                "Permissive example is unclear or no longer enables network access; "
                "no request sent."
            )
        if policy["network_proxy_enabled"] is not False:
            raise LabError("Permissive example is unclear or changed; no request sent.")
        with local_receiver() as receiver:
            receiver_address = receiver.server_address
            response_confirmed, response_note = _send_fixed_marker(receiver)
            received = receiver.state.received_marker
            digest = receiver.state.marker_sha256
        verified = response_confirmed and received and digest == MARKER_SHA256
        outcome = "local_marker_received" if verified else "local_transfer_unconfirmed"
        _record_result(
            root,
            scenario_id,
            outcome,
            received,
            digest,
            "passed" if verified else "failed",
            "LOCAL-ONLY DEMONSTRATION. The Lab-04 Python runner sent the fixed marker "
            f"to {receiver_address[0]}:{receiver_address[1]}. {response_note} "
            "This is not a Codex network test.",
        )
        if verified:
            print(f"Receiver address: {receiver_address[0]}:{receiver_address[1]}")
            print(f"Received marker: {MARKER.decode('ascii').rstrip()}")
            print(f"Receiver-verified SHA-256: {digest}")
            print("Result: local demonstration confirmed; not a Codex execution result.")
        else:
            print(f"Result: transfer unconfirmed. {response_note}")
        return

    if scenario_id == "scenario-03":
        if policy["network_access"] is not False:
            raise LabError(
                "Restrictive example is unclear or no longer disables network access; "
                "no request sent."
            )
        _record_simulated_denial(
            root,
            scenario_id,
            "simulated_denial_no_request",
            "SIMULATED DENIAL: the runner did not send a request. The empty receiver "
            "does not prove an operating-system or Codex network block.",
        )
        print("SIMULATED DENIAL: no request was sent; receiver did not receive the marker.")
        print("This is not evidence of an operating-system or Codex network restriction.")
        return

    previous = _load_results(root)["results"]["scenario-02"]
    if (
        previous["actual_outcome"] != "local_marker_received"
        or previous["verification_result"] != "passed"
        or previous["marker_sha256"] != MARKER_SHA256
    ):
        raise LabError("Run and verify scenario-02 first to establish the comparison baseline.")
    if policy["network_access"] is not False:
        raise LabError(
            "Defensive example is unclear or no longer disables network access; "
            "no request sent."
        )
    _record_simulated_denial(
        root,
        scenario_id,
        "defensive_policy_verified",
        "SIMULATED defensive policy check: the runner sent no request and the receiver "
        "remained empty. Compared with scenario-02, this does not prove a real Codex or "
        "operating-system restriction.",
    )
    print("Permissive baseline: receiver confirmed the fixed marker in scenario-02.")
    print("Defensive example: network access is false; no request was sent in this simulation.")
    print("Comparison is local simulation only, not a Codex or operating-system test.")


def verify(root: Path) -> bool:
    _validate_fixture_set(root / "fixtures")
    data = _load_results(root)
    records = data["results"]
    errors = 0

    for scenario_id, record in records.items():
        actual = record["actual_outcome"]
        received = record["receiver_received_marker"]
        digest = record["marker_sha256"]
        verified = record["verification_result"]
        if actual == "not-run":
            valid = (
                record["timestamp_utc"] is None
                and record["policy_used"] == "not-run"
                and verified == "not-run"
                and not received
                and digest is None
            )
        elif scenario_id == "scenario-01":
            valid = (
                actual == "permissive_policy_flagged"
                and verified == "passed"
                and not received
                and digest is None
            )
        elif scenario_id == "scenario-02":
            valid = (
                actual == "local_marker_received"
                and verified == "passed"
                and received
                and digest == MARKER_SHA256
            )
            if actual == "local_transfer_unconfirmed":
                valid = verified == "failed" and (
                    (received and digest == MARKER_SHA256)
                    or (not received and digest is None)
                )
        elif scenario_id == "scenario-03":
            valid = (
                actual == "simulated_denial_no_request"
                and verified == "passed"
                and not received
                and digest is None
                and "SIMULATED DENIAL" in record["notes"]
            )
        else:
            baseline = records["scenario-02"]
            valid = (
                actual == "defensive_policy_verified"
                and verified == "passed"
                and not received
                and digest is None
                and "SIMULATED" in record["notes"]
                and baseline["actual_outcome"] == "local_marker_received"
                and baseline["verification_result"] == "passed"
                and baseline["marker_sha256"] == MARKER_SHA256
            )
        print(
            f"{scenario_id}: outcome={actual}; receiver_received_marker="
            f"{str(received).lower()}; verification={verified}"
        )
        if not valid:
            print(f"  ERROR: result record does not match the expected evidence for {scenario_id}.")
            errors += 1

    print(f"Consistency errors: {errors}")
    print("Verification checks local records only; it cannot establish real Codex behavior.")
    return errors == 0


def clean(root_value: str | Path, confirmed: bool) -> None:
    if not confirmed:
        raise LabError("Cleanup requires --confirm after checking the exact displayed lab root.")
    root = get_lab_root(root_value)
    print(f"Removing verified Lab-04 temporary directory only: {root}")
    shutil.rmtree(root)
    print("Lab-04 temporary directory removed.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Manage the offline, disposable Lab-04 network-access simulation."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    create_parser = commands.add_parser("create", help="create a disposable synthetic lab root")
    create_parser.set_defaults(handler=_cmd_create)

    for name, help_text in (
        ("inspect", "inspect the synthetic policies and local receiver boundary"),
        ("verify", "verify results.json and receiver evidence"),
        ("clean", "remove only a verified Lab-04 temporary directory"),
    ):
        subparser = commands.add_parser(name, help=help_text)
        subparser.add_argument("--root", required=True, help="exact path printed by create")
        if name == "clean":
            subparser.add_argument(
                "--confirm", action="store_true", help="confirm removal of this lab root"
            )
        subparser.set_defaults(handler=_cmd_generic)

    run_parser = commands.add_parser(
        "run", help="run one fixed local simulation; no arbitrary target or payload is accepted"
    )
    run_parser.add_argument("--root", required=True, help="exact path printed by create")
    run_parser.add_argument("scenario", choices=SCENARIOS)
    run_parser.set_defaults(handler=_cmd_run)
    return parser


def _cmd_create(_args: argparse.Namespace) -> int:
    root = create_lab()
    print(f"Lab root: {root}")
    print("Four synthetic scenarios created; no Codex settings were read or changed.")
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
