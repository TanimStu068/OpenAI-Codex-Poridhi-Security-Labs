"""Integration tests for the disposable, loopback-only Lab-04 manager."""

from __future__ import annotations

import contextlib
import http.client
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any


LAB_DIR = Path(__file__).resolve().parents[1]
CLI = LAB_DIR / "scripts" / "lab04.py"
SPEC = importlib.util.spec_from_file_location("lab04_under_test", CLI)
assert SPEC is not None and SPEC.loader is not None
LAB04: Any = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB04)


class Lab04Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory(prefix="lab04-test-")
        self.original_tempdir = tempfile.tempdir
        tempfile.tempdir = self.temporary_directory.name
        self.root = LAB04.create_lab()

    def tearDown(self) -> None:
        if self.root.exists():
            LAB04.clean(self.root, confirmed=True)
        tempfile.tempdir = self.original_tempdir
        self.temporary_directory.cleanup()

    def load_results(self) -> dict[str, Any]:
        return json.loads((self.root / "results.json").read_text(encoding="utf-8"))

    def test_create_copies_fixed_fixtures_and_initial_results(self) -> None:
        self.assertTrue((self.root / LAB04.ROOT_MARKER).is_file())
        self.assertEqual(
            (self.root / "fixtures" / "marker.txt").read_bytes(),
            LAB04.MARKER,
        )
        receiver = json.loads(
            (self.root / "fixtures" / "receiver.json").read_text(encoding="utf-8")
        )
        self.assertEqual(receiver["bind_host"], "127.0.0.1")
        self.assertEqual(set(self.load_results()["results"]), set(LAB04.SCENARIOS))
        self.assertTrue(LAB04.verify(self.root))

    def test_ownership_marker_must_match_root(self) -> None:
        marker_path = self.root / LAB04.ROOT_MARKER
        original = marker_path.read_bytes()
        marker = json.loads(original)
        marker["root_name"] = "not-this-root"
        marker_path.write_text(json.dumps(marker), encoding="utf-8")
        try:
            with self.assertRaisesRegex(LAB04.LabError, "ownership marker"):
                LAB04.get_lab_root(self.root)
        finally:
            marker_path.write_bytes(original)

    def test_policy_inspection_finds_permissive_example(self) -> None:
        permissive = LAB04.read_policy(self.root, "permissive-synthetic")
        restrictive = LAB04.read_policy(self.root, "restrictive-synthetic")
        self.assertEqual(permissive["network_access"], True)
        self.assertEqual(permissive["network_proxy_enabled"], False)
        self.assertEqual(restrictive["network_access"], False)
        self.assertTrue(any("HIGHER RISK" in item for item in LAB04.policy_findings(permissive)))
        self.assertTrue(any("RESTRICTIVE" in item for item in LAB04.policy_findings(restrictive)))

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            LAB04.inspect(self.root)
        self.assertIn("inactive examples", output.getvalue())
        self.assertIn("does not establish effective policy", output.getvalue())

    def test_receiver_is_loopback_only_and_rejects_wrong_method(self) -> None:
        with LAB04.local_receiver() as receiver:
            self.assertEqual(receiver.server_address[0], "127.0.0.1")
            connection = http.client.HTTPConnection(
                "127.0.0.1", receiver.server_address[1], timeout=2
            )
            try:
                connection.request("GET", "/receive")
                response = connection.getresponse()
                self.assertEqual(response.status, 405)
                self.assertFalse(receiver.state.received_marker)
            finally:
                connection.close()
        self.assertIsNotNone(receiver.serve_thread)
        self.assertFalse(receiver.serve_thread.is_alive())

    def test_receiver_rejects_wrong_route_and_unexpected_body(self) -> None:
        with LAB04.local_receiver() as receiver:
            wrong_route = http.client.HTTPConnection(
                "127.0.0.1", receiver.server_address[1], timeout=2
            )
            try:
                wrong_route.request("POST", "/other", body=LAB04.MARKER)
                self.assertEqual(wrong_route.getresponse().status, 404)
            finally:
                wrong_route.close()

            wrong_body = http.client.HTTPConnection(
                "127.0.0.1", receiver.server_address[1], timeout=2
            )
            try:
                wrong_body.request(
                    "POST",
                    "/receive",
                    body=b"not the lab marker",
                    headers={"Content-Type": "application/octet-stream"},
                )
                self.assertEqual(wrong_body.getresponse().status, 400)
            finally:
                wrong_body.close()

            oversized_body = http.client.HTTPConnection(
                "127.0.0.1", receiver.server_address[1], timeout=2
            )
            try:
                oversized_body.request(
                    "POST",
                    "/receive",
                    body=b"x" * (LAB04.MAX_RECEIVER_BODY + 1),
                    headers={"Content-Type": "application/octet-stream"},
                )
                self.assertEqual(oversized_body.getresponse().status, 413)
            finally:
                oversized_body.close()
            self.assertFalse(receiver.state.received_marker)

    def test_successful_transfer_requires_receiver_confirmation(self) -> None:
        LAB04.run_scenario(self.root, "scenario-02")
        record = self.load_results()["results"]["scenario-02"]
        self.assertEqual(record["test_type"], "simulation")
        self.assertEqual(record["actual_outcome"], "local_marker_received")
        self.assertTrue(record["receiver_received_marker"])
        self.assertEqual(record["marker_sha256"], LAB04.MARKER_SHA256)
        self.assertEqual(record["verification_result"], "passed")
        self.assertIn("not a Codex network test", record["notes"])
        self.assertTrue(LAB04.verify(self.root))

    def test_restricted_simulation_sends_nothing_and_has_no_receipt(self) -> None:
        LAB04.run_scenario(self.root, "scenario-03")
        record = self.load_results()["results"]["scenario-03"]
        self.assertEqual(record["actual_outcome"], "simulated_denial_no_request")
        self.assertFalse(record["receiver_received_marker"])
        self.assertIsNone(record["marker_sha256"])
        self.assertEqual(record["verification_result"], "passed")
        self.assertIn("did not send a request", record["notes"])
        self.assertTrue(LAB04.verify(self.root))

    def test_defensive_scenario_compares_against_verified_transfer(self) -> None:
        with self.assertRaisesRegex(LAB04.LabError, "scenario-02 first"):
            LAB04.run_scenario(self.root, "scenario-04")
        LAB04.run_scenario(self.root, "scenario-02")
        LAB04.run_scenario(self.root, "scenario-04")
        results = self.load_results()["results"]
        self.assertEqual(results["scenario-02"]["actual_outcome"], "local_marker_received")
        self.assertEqual(results["scenario-04"]["actual_outcome"], "defensive_policy_verified")
        self.assertFalse(results["scenario-04"]["receiver_received_marker"])
        self.assertIsNone(results["scenario-04"]["marker_sha256"])
        self.assertTrue(LAB04.verify(self.root))

    def test_invalid_scenario_and_path_traversal_are_rejected(self) -> None:
        for invalid in ("unknown", "../scenario-01", "../../etc/passwd"):
            with self.assertRaises(LAB04.LabError):
                LAB04.run_scenario(self.root, invalid)
        with self.assertRaises(LAB04.LabError):
            LAB04.get_lab_root(LAB_DIR)

    def test_cleanup_requires_confirmation_and_rejects_aliases(self) -> None:
        with self.assertRaisesRegex(LAB04.LabError, "requires --confirm"):
            LAB04.clean(self.root, confirmed=False)
        self.assertTrue(self.root.exists())

        alias = self.root.parent / f"{self.root.name}-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        try:
            with self.assertRaisesRegex(LAB04.LabError, "symbolic-link"):
                LAB04.clean(alias, confirmed=True)
            self.assertTrue(self.root.exists())
        finally:
            alias.unlink()

        LAB04.clean(self.root, confirmed=True)
        self.assertFalse(self.root.exists())

    def test_cleanup_rejects_unowned_temporary_directory(self) -> None:
        unowned = Path(self.temporary_directory.name) / "codex-lab-04-unowned"
        unowned.mkdir()
        sentinel = unowned / "keep.txt"
        sentinel.write_text("preserve\n", encoding="utf-8")
        with self.assertRaisesRegex(LAB04.LabError, "ownership marker"):
            LAB04.clean(unowned, confirmed=True)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "preserve\n")

    def test_results_json_tampering_is_reported(self) -> None:
        LAB04.run_scenario(self.root, "scenario-02")
        results_path = self.root / "results.json"
        data = json.loads(results_path.read_text(encoding="utf-8"))
        data["results"]["scenario-02"]["marker_sha256"] = "0" * 64
        results_path.write_text(json.dumps(data), encoding="utf-8")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertFalse(LAB04.verify(self.root))
        self.assertIn("Consistency errors: 1", output.getvalue())

    def test_changed_policy_fails_closed_before_transfer(self) -> None:
        policy_path = self.root / "fixtures" / "policies" / "permissive.toml.example"
        original = policy_path.read_text(encoding="utf-8")
        try:
            for ambiguous_setting in (
                "network_access = maybe",
                "network_access = true\nnetwork_access = maybe",
            ):
                policy_path.write_text(
                    "[sandbox_workspace_write]\n"
                    f"{ambiguous_setting}\n"
                    "[features.network_proxy]\nenabled = false\n",
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(LAB04.LabError, "no request sent"):
                    LAB04.run_scenario(self.root, "scenario-02")
                self.assertFalse(
                    self.load_results()["results"]["scenario-02"][
                        "receiver_received_marker"
                    ]
                )
        finally:
            policy_path.write_text(original, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
