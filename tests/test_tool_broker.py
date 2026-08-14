from __future__ import annotations

import json
from pathlib import Path
import tempfile
import threading
import unittest

from host.tool_broker import (
    FrontierToolBroker,
    call_endpoint,
    sign_envelope,
)


class ToolBrokerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="pmw-tool-broker-")
        root = Path(self.temporary.name)
        self.calls: list[tuple[str, dict[str, object]]] = []
        self.lock = threading.Lock()

        def echo(life_id: str, arguments: dict[str, object]):
            with self.lock:
                self.calls.append((life_id, dict(arguments)))
            return {"life_id": life_id, "arguments": dict(arguments)}

        self.broker = FrontierToolBroker(
            socket_root=root / "sockets",
            observation_log=root / "evidence" / "tools.jsonl",
            life_handlers={"life-a": {"pmw_search": echo}, "life-b": {"pmw_search": echo}},
            maximum_calls_per_life=2,
        )
        self.endpoints = self.broker.start()

    def tearDown(self) -> None:
        self.broker.stop()
        self.temporary.cleanup()

    def request(self, life_id: str, call_number: int, *, query: str = "math"):
        endpoint = self.endpoints[life_id]
        envelope = sign_envelope(
            channel_token=endpoint.channel_token,
            channel_ref=endpoint.channel_ref,
            tool_call_id=f"pi-frontier-sha256-{call_number:064x}",
            action="pmw_search",
            arguments={"query": query},
        )
        return endpoint, envelope

    def test_authenticated_dispatch_is_life_scoped_and_observed(self) -> None:
        endpoint, envelope = self.request("life-a", 1)
        response = call_endpoint(endpoint, envelope)
        self.assertTrue(response["ok"])
        self.assertEqual(response["result"]["life_id"], "life-a")
        self.assertEqual(self.calls, [("life-a", {"query": "math"})])
        log = json.loads(self.broker.observation_log.read_text(encoding="utf-8"))
        self.assertEqual(log["sequence"], 0)
        self.assertEqual(log["action"], "pmw_search")
        self.assertTrue(log["ok"])

    def test_same_call_is_replayed_at_most_once_and_drift_rejects(self) -> None:
        endpoint, envelope = self.request("life-a", 1)
        first = call_endpoint(endpoint, envelope)
        second = call_endpoint(endpoint, envelope)
        self.assertEqual(first, second)
        self.assertEqual(len(self.calls), 1)
        drifted = dict(envelope)
        drifted["arguments"] = {"query": "different"}
        # Re-signing proves authorization but must not permit id reuse.
        drifted = sign_envelope(
            channel_token=endpoint.channel_token,
            channel_ref=endpoint.channel_ref,
            tool_call_id=str(envelope["tool_call_id"]),
            action="pmw_search",
            arguments={"query": "different"},
        )
        rejected = call_endpoint(endpoint, drifted)
        self.assertEqual(rejected["code"], "TOOL_CALL_ID_REUSE")
        self.assertEqual(len(self.calls), 1)

    def test_cross_life_token_action_and_call_cap_fail_closed(self) -> None:
        endpoint_a, envelope_a = self.request("life-a", 1)
        endpoint_b = self.endpoints["life-b"]
        wrong_socket = call_endpoint(endpoint_b, envelope_a)
        self.assertEqual(wrong_socket["code"], "MALFORMED_ENVELOPE")

        allowed = call_endpoint(endpoint_a, envelope_a)
        self.assertTrue(allowed["ok"])
        endpoint_a, second = self.request("life-a", 2)
        self.assertTrue(call_endpoint(endpoint_a, second)["ok"])
        endpoint_a, third = self.request("life-a", 3)
        self.assertEqual(call_endpoint(endpoint_a, third)["code"], "TOOL_CALL_LIMIT")
        endpoint_a, fourth = self.request("life-a", 4)
        self.assertEqual(call_endpoint(endpoint_a, fourth)["code"], "TOOL_CALL_LIMIT")

        forbidden = sign_envelope(
            channel_token=endpoint_a.channel_token,
            channel_ref=endpoint_a.channel_ref,
            tool_call_id=f"pi-frontier-sha256-{5:064x}",
            action="web_fetch",
            arguments={"url": "https://example.com"},
        )
        # The cap is already exhausted, and cannot be bypassed by another action.
        self.assertEqual(call_endpoint(endpoint_a, forbidden)["code"], "TOOL_CALL_LIMIT")

    def test_tampered_authentication_never_dispatches(self) -> None:
        endpoint, envelope = self.request("life-a", 1)
        envelope["channel_auth"] = "0" * 64
        response = call_endpoint(endpoint, envelope)
        self.assertEqual(response["code"], "AUTHENTICATION_FAILED")
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
