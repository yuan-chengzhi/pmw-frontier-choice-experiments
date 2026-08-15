from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

import host.context_probe as context_probe
from host.context_probe import (
    CANARY_CAPABILITY,
    CANARY_FILLER_TOKEN_UNITS,
    CANARY_MAXIMUM_INPUT_TOKENS,
    CANARY_MINIMUM_INPUT_TOKENS,
    CANARY_POSTHOC_OUTPUT_TOKEN_LIMIT,
    CANARY_PROBE_THINKING_LEVEL,
    CANARY_PROVIDER_REASONING_EFFORT,
    CANARY_TRANSPORT,
    CONFIGURED_CONTEXT_WINDOW_TOKENS,
    MEASUREMENT_AUTHORITY,
    OAUTH_MINIMUM_VALIDITY_SECONDS,
    OPERATIONAL_INPUT_CAP_TOKENS,
    ContextProbeError,
    ContextProbeObservation,
    ContextProbeSpec,
    PiOAuthContextProbeTransport,
    build_probe_prompt,
    openai_codex_credential_identity,
    validate_oauth_sse_profile,
    validate_persisted_transport_audit,
    validate_probe_observation,
)


def _b64(value: object) -> str:
    raw = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _access_token(account_id: str) -> str:
    return ".".join((
        _b64({"alg": "none", "typ": "JWT"}),
        _b64({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": account_id,
            }
        }),
        "fixture-signature",
    ))


def _write_profile(
    directory: Path,
    *,
    account_id: str = "acct-fixture",
    token_account_id: str | None = None,
    expires_in_seconds: int = OAUTH_MINIMUM_VALIDITY_SECONDS + 3_600,
) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    auth = {
        "openai-codex": {
            "type": "oauth",
            "access": _access_token(token_account_id or account_id),
            "refresh": "fixture-refresh-secret",
            "expires": int(time.time() * 1_000) + expires_in_seconds * 1_000,
            "accountId": account_id,
        }
    }
    auth_path = directory / "auth.json"
    auth_path.write_text(json.dumps(auth, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(auth_path, 0o600)
    settings = {
        "transport": "sse",
        "retry": {
            "enabled": False,
            "maxRetries": 0,
            "provider": {"maxRetries": 0},
        },
        "compaction": {"enabled": False},
    }
    (directory / "settings.json").write_text(
        json.dumps(settings, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def spec(**overrides: object) -> ContextProbeSpec:
    values: dict[str, object] = {
        "node_path": Path("/not-read/node"),
        "pi_path": Path("/not-read/pi.js"),
        "pi_config_dir": Path("/not-read/config"),
        "working_directory": Path("/not-read/campaign"),
        "transport_audit_extension_path": Path("/not-read/audit.ts"),
        "transport_audit_path": Path("/not-read/audit.jsonl"),
        "transport_audit_nonce_sha256": "f" * 64,
        "provider": "openai-codex",
        "model": "gpt-5.6-sol",
        "api": "openai-codex-responses",
        "base_url": "https://chatgpt.com/backend-api",
        "credential_file_sha256": "c" * 64,
        "account_id_sha256": "a" * 64,
        "settings_file_sha256": "d" * 64,
        "node_file_sha256": "1" * 64,
        "pi_installation_tree_sha256": "2" * 64,
        "pi_models_sha256": "3" * 64,
        "pi_models_store_sha256": "4" * 64,
        "transport_audit_extension_sha256": "5" * 64,
        "context_window_tokens": CONFIGURED_CONTEXT_WINDOW_TOKENS,
        "operational_input_cap_tokens": OPERATIONAL_INPUT_CAP_TOKENS,
        "runtime_maximum_output_tokens": 128_000,
        "minimum_input_tokens": CANARY_MINIMUM_INPUT_TOKENS,
        "maximum_input_tokens": CANARY_MAXIMUM_INPUT_TOKENS,
        "http_proxy": "http://127.0.0.1:7890",
        "https_proxy": "http://127.0.0.1:7890",
        "no_proxy": "127.0.0.1,localhost",
    }
    values.update(overrides)
    return ContextProbeSpec(**values)  # type: ignore[arg-type]


def observation(
    sentinels: tuple[str, str, str], **overrides: object
) -> ContextProbeObservation:
    values: dict[str, object] = {
        "observed_input_tokens": 350_000,
        "provider_reported_output_tokens": 12,
        "provider_reported_total_tokens": 350_012,
        "provider_evidence_sha256": "b" * 64,
        "assistant_text": "\n".join(sentinels),
        "input_token_count_request_count": 0,
        "model_call_count": 1,
        "provider_response_count": 1,
        "retry_count": 0,
        "tool_call_count": 0,
        "cache_read_tokens": 0,
        "cache_write_tokens": 0,
        "compaction_count": 0,
        "session_reuse": False,
        "account_id_sha256": "a" * 64,
        "profile": {
            "provider": "openai-codex",
            "model": "gpt-5.6-sol",
            "api": "openai-codex-responses",
            "base_url": "https://chatgpt.com/backend-api",
            "generation_transport": CANARY_TRANSPORT,
            "context_window_tokens": CONFIGURED_CONTEXT_WINDOW_TOKENS,
            "operational_input_cap_tokens": OPERATIONAL_INPUT_CAP_TOKENS,
            "runtime_maximum_output_tokens": 128_000,
            "probe_thinking_level": CANARY_PROBE_THINKING_LEVEL,
            "posthoc_output_token_limit": CANARY_POSTHOC_OUTPUT_TOKEN_LIMIT,
            "automatic_compaction": False,
            "automatic_retry": False,
            "fresh_ephemeral_session": True,
            "credential_file_unchanged": True,
            "settings_file_sha256": "d" * 64,
            "node_file_sha256": "1" * 64,
            "pi_installation_tree_sha256": "2" * 64,
            "pi_models_sha256": "3" * 64,
            "pi_models_store_sha256": "4" * 64,
            "transport_audit_extension_sha256": "5" * 64,
            "session_id_sha256": "e" * 64,
        },
    }
    values.update(overrides)
    return ContextProbeObservation(**values)  # type: ignore[arg-type]


def _state(selected: ContextProbeSpec, count: int) -> dict[str, object]:
    return {
        "model": {
            "provider": selected.provider,
            "id": selected.model,
            "api": selected.api,
            "baseUrl": selected.base_url,
            "contextWindow": selected.context_window_tokens,
            "maxTokens": selected.runtime_maximum_output_tokens,
        },
        "thinkingLevel": CANARY_PROBE_THINKING_LEVEL,
        "isStreaming": False,
        "isCompacting": False,
        "autoCompactionEnabled": False,
        "messageCount": count,
        "pendingMessageCount": 0,
        "sessionId": "fixture-ephemeral-session",
    }


class _FakeRpc:
    def __init__(
        self,
        selected: ContextProbeSpec,
        sentinels: tuple[str, str, str],
        *,
        extra_event: dict[str, object] | None = None,
    ) -> None:
        self.selected = selected
        self.started = False
        self.terminated = False
        self.prompted = False
        message = {
            "role": "assistant",
            "api": selected.api,
            "provider": selected.provider,
            "model": selected.model,
            "stopReason": "stop",
            "rawStopReason": "completed",
            "responseId": "resp_fixture",
            "content": [{"type": "text", "text": "\n".join(sentinels)}],
            "usage": {
                "input": 350_000,
                "output": 12,
                "cacheRead": 0,
                "cacheWrite": 0,
                "reasoning": 0,
                "totalTokens": 350_012,
                "cost": {
                    "input": 0,
                    "output": 0,
                    "cacheRead": 0,
                    "cacheWrite": 0,
                    "total": 0,
                },
            },
        }
        self.events = [
            {"type": "agent_start"},
            {"type": "turn_start"},
            {"type": "message_start", "message": {"role": "user"}},
            {"type": "message_end", "message": {"role": "user"}},
            {"type": "message_start", "message": {"role": "assistant"}},
            {"type": "message_end", "message": message},
            {"type": "turn_end", "message": message, "toolResults": []},
            {"type": "agent_end", "messages": [message], "willRetry": False},
        ]
        if extra_event is not None:
            self.events.append(extra_event)
        self.events.append({"type": "agent_settled"})

    async def start(self) -> None:
        self.started = True

    async def call(self, command, body=None, *, timeout=120):  # noqa: ANN001
        del body, timeout
        if command == "get_state":
            return {
                "type": "response",
                "data": _state(self.selected, 2 if self.prompted else 0),
            }
        if command == "get_session_stats":
            if not self.prompted:
                data = {
                    "userMessages": 0,
                    "assistantMessages": 0,
                    "toolCalls": 0,
                    "toolResults": 0,
                    "totalMessages": 0,
                }
            else:
                data = {
                    "userMessages": 1,
                    "assistantMessages": 1,
                    "toolCalls": 0,
                    "toolResults": 0,
                    "totalMessages": 2,
                    "tokens": {
                        "input": 350_000,
                        "output": 12,
                        "cacheRead": 0,
                        "cacheWrite": 0,
                        "total": 350_012,
                    },
                }
            return {"type": "response", "data": data}
        if command == "prompt":
            self.prompted = True
            return {"type": "response"}
        raise AssertionError(command)

    async def next_event(self, *, timeout):  # noqa: ANN001
        del timeout
        return self.events.pop(0)

    async def terminate(self) -> None:
        self.terminated = True


class ContextProbeTests(unittest.TestCase):
    def _undici_proxy_fixture(self, mode: str) -> tuple[bytes, dict[str, object]]:
        node = Path("/usr/local/bin/node")
        if not node.is_file():
            self.skipTest("pinned Node is unavailable")
        root = Path(__file__).resolve().parents[1]
        extension = root / "extension" / "context-canary-audit.ts"
        manifest = json.loads((root / "campaign.json").read_text(encoding="utf-8"))
        pi_cli = Path(manifest["runtime"]["pi_resolved_cli_path"])
        undici = pi_cli.parent.parent / "node_modules" / "undici" / "index.js"
        if not undici.is_file():
            self.skipTest("pinned Undici fixture dependency is unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            fixture_root = Path(temporary)
            audit = fixture_root / "audit.jsonl"
            audit.write_bytes(b"")
            os.chmod(audit, 0o600)
            script = r'''
import { createServer } from "node:http";
import { connect } from "node:net";
import { pathToFileURL } from "node:url";
const { Client } = await import(pathToFileURL(process.argv[2]).href);
const hooks = new Map();
const module = await import(pathToFileURL(process.argv[1]).href);
module.default({ on(name, callback) { hooks.set(name, callback); } });
const appSocket = process.argv[3];
const proxySocket = process.argv[4];
const mode = process.argv[5];
let serverReceived = 0;
let abortCalls = 0;
const app = createServer((request, response) => {
  serverReceived += 1;
  request.resume();
  request.on("end", () => {
    response.writeHead(200, { "content-type": "text/event-stream" });
    response.end("data: fixture\n\n");
  });
});
const proxy = createServer();
proxy.on("connect", (_request, socket) => {
  // A successful CONNECT response is enough to exercise Undici's raw tunnel
  // request locally; closing it avoids any target or Internet connection.
  socket.end("HTTP/1.1 200 Connection Established\r\n\r\n");
});
await new Promise((resolve, reject) => {
  app.once("error", reject);
  app.listen(appSocket, resolve);
});
await new Promise((resolve, reject) => {
  proxy.once("error", reject);
  proxy.listen(proxySocket, resolve);
});
const connector = (socketPath) => (_options, callback) => {
  const socket = connect(socketPath);
  socket.once("connect", () => callback(null, socket));
  socket.once("error", callback);
};
async function post(origin, path) {
  const client = new Client(origin, { connect: connector(appSocket) });
  try {
    const response = await client.request({ method: "POST", path, body: "fixture" });
    await response.body.text();
  } finally {
    await client.destroy();
  }
}
const providerPayload = mode === "effort-mismatch"
  ? {reasoning: {effort: "ultra"}, secret: "DO_NOT_PERSIST_FULL_PAYLOAD"}
  : {reasoning: {effort: "max"}};
const hookResult = await hooks.get("before_provider_request")(
  {type: "before_provider_request", payload: providerPayload},
  {abort() { abortCalls += 1; }},
);
if (abortCalls === 0) {
  await post("https://chatgpt.com", "/backend-api/codex/responses");
  if (mode === "retry") {
    await post("https://chatgpt.com", "/backend-api/codex/responses");
  }
  if (mode === "refresh") {
    await post("https://auth.openai.com", "/oauth/token?refresh_secret=DO_NOT_PERSIST");
  }
  for (let index = 0; index < 2; index += 1) {
    const client = new Client("http://127.0.0.1:7890", {
      connect: connector(proxySocket),
    });
    try {
      await client.connect({ path: "chatgpt.com:443" });
    } catch (_error) {
      // The local fixture intentionally closes the established tunnel.
    } finally {
      await client.destroy();
    }
  }
  await hooks.get("after_provider_response")({ status: 200 }, {});
}
await new Promise((resolve) => app.close(resolve));
await new Promise((resolve) => proxy.close(resolve));
await hooks.get("session_shutdown")({}, {});
process.stdout.write(JSON.stringify({
  server_received: serverReceived,
  abort_calls: abortCalls,
  hook_result: hookResult ?? null,
}));
'''
            environment = {
                **os.environ,
                "PMW_CANARY_TRANSPORT_AUDIT_PATH": str(audit),
                "PMW_CANARY_TRANSPORT_AUDIT_NONCE_SHA256": "f" * 64,
                "PMW_CANARY_EXPECTED_PROVIDER_REASONING_EFFORT": (
                    CANARY_PROVIDER_REASONING_EFFORT
                ),
            }
            completed = subprocess.run(
                [
                    str(node),
                    "--experimental-strip-types",
                    "--input-type=module",
                    "-e",
                    script,
                    str(extension),
                    str(undici),
                    str(fixture_root / "app.sock"),
                    str(fixture_root / "proxy.sock"),
                    mode,
                ],
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            return audit.read_bytes(), json.loads(completed.stdout)

    def test_transport_audit_allows_one_post_and_multiple_exact_connects(self) -> None:
        raw, fixture = self._undici_proxy_fixture("pass")
        self.assertEqual(fixture["server_received"], 1)
        with tempfile.TemporaryDirectory() as temporary:
            audit = Path(temporary) / "audit.jsonl"
            audit.write_bytes(raw)
            os.chmod(audit, 0o600)
            facts = validate_persisted_transport_audit(
                audit,
                expected_sha256=hashlib.sha256(raw).hexdigest(),
            )
        self.assertEqual(facts["provider_application_request_count"], 1)
        self.assertEqual(facts["provider_application_send_headers_count"], 1)
        self.assertEqual(facts["provider_application_response_headers_count"], 1)
        self.assertEqual(
            facts["provider_reasoning_effort"],
            CANARY_PROVIDER_REASONING_EFFORT,
        )
        self.assertIs(facts["provider_reasoning_effort_validated"], True)
        self.assertEqual(facts["proxy_connect_request_count"], 2)
        self.assertEqual(facts["proxy_connect_send_headers_count"], 2)
        self.assertEqual(facts["disallowed_raw_http_request_count"], 0)

    def test_transport_audit_aborts_effort_mismatch_without_payload_persistence(self) -> None:
        raw, fixture = self._undici_proxy_fixture("effort-mismatch")
        self.assertEqual(fixture["server_received"], 0)
        self.assertEqual(fixture["abort_calls"], 1)
        self.assertEqual(
            fixture["hook_result"]["model"],
            "PMW_CONTEXT_CANARY_PROVIDER_EFFORT_BLOCKED",
        )
        self.assertNotIn(b"DO_NOT_PERSIST_FULL_PAYLOAD", raw)
        self.assertNotIn(b'"effort":"ultra"', raw)
        rows = [json.loads(line) for line in raw.splitlines()]
        before = next(row for row in rows if row["kind"] == "before_provider_request")
        self.assertIsNone(before["provider_reasoning_effort"])
        self.assertIs(before["provider_reasoning_effort_validated"], False)
        with tempfile.TemporaryDirectory() as temporary:
            audit = Path(temporary) / "audit.jsonl"
            audit.write_bytes(raw)
            os.chmod(audit, 0o600)
            with self.assertRaises(ContextProbeError):
                validate_persisted_transport_audit(
                    audit,
                    expected_sha256=hashlib.sha256(raw).hexdigest(),
                )

    def test_transport_audit_rejects_two_provider_posts_as_retry(self) -> None:
        raw, fixture = self._undici_proxy_fixture("retry")
        self.assertEqual(fixture["server_received"], 2)
        with tempfile.TemporaryDirectory() as temporary:
            audit = Path(temporary) / "audit.jsonl"
            audit.write_bytes(raw)
            os.chmod(audit, 0o600)
            with self.assertRaises(ContextProbeError):
                validate_persisted_transport_audit(
                    audit,
                    expected_sha256=hashlib.sha256(raw).hexdigest(),
                )

    def test_transport_audit_rejects_foreign_refresh_without_query_leak(self) -> None:
        raw, fixture = self._undici_proxy_fixture("refresh")
        self.assertEqual(fixture["server_received"], 2)
        self.assertNotIn(b"DO_NOT_PERSIST", raw)
        with tempfile.TemporaryDirectory() as temporary:
            audit = Path(temporary) / "audit.jsonl"
            audit.write_bytes(raw)
            os.chmod(audit, 0o600)
            with self.assertRaises(ContextProbeError):
                validate_persisted_transport_audit(
                    audit,
                    expected_sha256=hashlib.sha256(raw).hexdigest(),
                )

    def test_transport_audit_rejects_lifecycle_before_request_create(self) -> None:
        raw, _fixture = self._undici_proxy_fixture("pass")
        rows = [json.loads(line) for line in raw.splitlines()]
        create_index = next(
            index
            for index, row in enumerate(rows)
            if row.get("kind") == "raw_http_request"
            and row.get("method") == "CONNECT"
        )
        request_id = rows[create_index]["request_id"]
        send_index = next(
            index
            for index, row in enumerate(rows)
            if row.get("kind") == "raw_http_send_headers"
            and row.get("request_id") == request_id
        )
        send = rows.pop(send_index)
        rows.insert(create_index, send)
        for sequence, row in enumerate(rows, start=1):
            row["sequence"] = sequence
        malformed = b"".join(
            json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
            + b"\n"
            for row in rows
        )
        with tempfile.TemporaryDirectory() as temporary:
            audit = Path(temporary) / "audit.jsonl"
            audit.write_bytes(malformed)
            os.chmod(audit, 0o600)
            with self.assertRaises(ContextProbeError):
                validate_persisted_transport_audit(
                    audit,
                    expected_sha256=hashlib.sha256(malformed).hexdigest(),
                )

    def test_transport_audit_rejects_bool_or_float_integer_fields(self) -> None:
        raw, _fixture = self._undici_proxy_fixture("pass")
        original = [json.loads(line) for line in raw.splitlines()]
        mutations = []
        float_sequence = [dict(row) for row in original]
        float_sequence[0]["sequence"] = 1.0
        mutations.append(float_sequence)
        boolean_request_id = [dict(row) for row in original]
        lifecycle = next(
            row for row in boolean_request_id
            if row.get("kind") == "raw_http_send_headers"
        )
        lifecycle["request_id"] = True
        mutations.append(boolean_request_id)
        for rows in mutations:
            with self.subTest(rows=rows[:2]):
                malformed = b"".join(
                    json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
                    + b"\n"
                    for row in rows
                )
                with tempfile.TemporaryDirectory() as temporary:
                    audit = Path(temporary) / "audit.jsonl"
                    audit.write_bytes(malformed)
                    os.chmod(audit, 0o600)
                    with self.assertRaises(ContextProbeError):
                        validate_persisted_transport_audit(
                            audit,
                            expected_sha256=hashlib.sha256(malformed).hexdigest(),
                        )

    def test_prompt_places_exact_three_sentinels_near_ten_fifty_ninety(self) -> None:
        sentinels = ("alpha", "beta", "gamma")
        prompt = build_probe_prompt(
            sentinels,
            filler_token_units=CANARY_FILLER_TOKEN_UNITS,
        )
        self.assertEqual(prompt.count(" x"), CANARY_FILLER_TOKEN_UNITS)
        positions = [prompt.index(item) / len(prompt) for item in sentinels]
        for observed, expected in zip(positions, (0.1, 0.5, 0.9), strict=True):
            self.assertAlmostEqual(observed, expected, delta=0.01)

    def test_validation_is_redacted_and_explicitly_lower_bound_not_one_million(self) -> None:
        sentinels = ("secret-one", "secret-two", "secret-three")
        facts = validate_probe_observation(spec(), sentinels, observation(sentinels))
        self.assertEqual(facts["capability"], CANARY_CAPABILITY)
        self.assertEqual(facts["measurement_authority"], MEASUREMENT_AUTHORITY)
        self.assertEqual(
            facts["claim_scope"],
            "OBSERVED_ACCEPTED_INPUT_LOWER_BOUND_ONLY",
        )
        self.assertIs(facts["one_million_context_claimed"], False)
        self.assertEqual(facts["observed_input_tokens"], 350_000)
        encoded = json.dumps(facts)
        for raw in sentinels:
            self.assertNotIn(raw, encoded)
        self.assertEqual(
            facts["sentinels"][0]["expected_sha256"],
            hashlib.sha256(sentinels[0].encode()).hexdigest(),
        )

    def test_validation_fails_closed_on_output_usage_call_or_recall_drift(self) -> None:
        sentinels = ("one", "two", "three")
        invalid = (
            {"observed_input_tokens": 344_999,
             "provider_reported_total_tokens": 345_011},
            {"provider_reported_output_tokens": 513,
             "provider_reported_total_tokens": 350_513},
            {"provider_reported_total_tokens": 350_011},
            {"input_token_count_request_count": 1},
            {"model_call_count": 2},
            {"tool_call_count": 1},
            {"assistant_text": "one\ntwo\nwrong"},
        )
        for overrides in invalid:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ContextProbeError):
                    validate_probe_observation(
                        spec(), sentinels, observation(sentinels, **overrides)
                    )

    def test_oauth_profile_identity_checks_shape_account_expiry_and_sse(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary)
            _write_profile(config)
            identity = openai_codex_credential_identity(config)
            self.assertEqual(len(identity.account_id_sha256), 64)
            self.assertEqual(len(identity.credential_file_sha256), 64)
            self.assertNotIn(
                "acct-fixture",
                json.dumps(identity.__dict__, sort_keys=True),
            )
            self.assertEqual(len(validate_oauth_sse_profile(config)), 64)

            settings = json.loads((config / "settings.json").read_text())
            settings["transport"] = "auto"
            (config / "settings.json").write_text(json.dumps(settings) + "\n")
            with self.assertRaises(ContextProbeError):
                validate_oauth_sse_profile(config)

        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary)
            _write_profile(config, token_account_id="different-account")
            with self.assertRaisesRegex(ContextProbeError, "disagrees"):
                openai_codex_credential_identity(config)

        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary)
            _write_profile(config, expires_in_seconds=60)
            with self.assertRaisesRegex(ContextProbeError, "expires too soon"):
                openai_codex_credential_identity(config)

    def test_oauth_auth_file_must_be_owner_only(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary)
            _write_profile(config)
            os.chmod(config / "auth.json", 0o644)
            with self.assertRaises(ContextProbeError):
                openai_codex_credential_identity(config)

    def test_fake_rpc_proves_one_fresh_clean_provider_reported_turn(self) -> None:
        sentinels = ("one", "two", "three")
        selected = spec()
        rpc = _FakeRpc(selected, sentinels)
        observed = asyncio.run(
            PiOAuthContextProbeTransport()._run_rpc(selected, "prompt", rpc)
        )
        self.assertTrue(rpc.started)
        self.assertTrue(rpc.terminated)
        self.assertEqual(observed.observed_input_tokens, 350_000)
        self.assertEqual(observed.provider_reported_output_tokens, 12)
        self.assertEqual(observed.assistant_text, "one\ntwo\nthree")
        self.assertEqual(observed.model_call_count, 1)

    def test_fake_rpc_rejects_retry_or_compaction_events(self) -> None:
        selected = spec()
        for event in (
            {"type": "auto_retry_start"},
            {"type": "compaction_start"},
            {"type": "tool_execution_start"},
        ):
            with self.subTest(event=event):
                rpc = _FakeRpc(selected, ("one", "two", "three"), extra_event=event)
                with self.assertRaises(ContextProbeError):
                    asyncio.run(
                        PiOAuthContextProbeTransport()._run_rpc(
                            selected, "prompt", rpc
                        )
                    )
                self.assertTrue(rpc.terminated)

    def test_rpc_argv_and_environment_are_ephemeral_toolless_oauth(self) -> None:
        rpc = context_probe._CanaryRpc(spec())
        argv = rpc.argv
        self.assertIn("--no-session", argv)
        self.assertIn("--no-tools", argv)
        self.assertIn("--no-extensions", argv)
        self.assertIn("--extension", argv)
        self.assertEqual(
            argv[argv.index("--extension") + 1],
            "/not-read/audit.ts",
        )
        self.assertEqual(
            argv[argv.index("--thinking") + 1],
            CANARY_PROBE_THINKING_LEVEL,
        )
        self.assertEqual(
            argv[argv.index("--provider") + 1],
            "openai-codex",
        )
        self.assertNotIn("OPENAI_API_KEY", rpc.environment)
        self.assertNotIn("CODEX_API_KEY", rpc.environment)
        self.assertEqual(rpc.environment["PI_OFFLINE"], "1")
        self.assertEqual(
            rpc.environment["PMW_CANARY_TRANSPORT_AUDIT_PATH"],
            "/not-read/audit.jsonl",
        )
        self.assertEqual(
            rpc.environment["PMW_CANARY_EXPECTED_PROVIDER_REASONING_EFFORT"],
            CANARY_PROVIDER_REASONING_EFFORT,
        )

    def test_spec_rejects_direct_api_or_one_million_catalog_claim(self) -> None:
        with self.assertRaises(ValueError):
            spec(provider="openai", api="openai-responses")
        with self.assertRaises(ValueError):
            spec(model="gpt-5.6-luna")
        with self.assertRaises(ValueError):
            spec(context_window_tokens=1_050_000)
        with self.assertRaises(ValueError):
            spec(https_proxy="http://127.0.0.1:7891")


if __name__ == "__main__":
    unittest.main()
