from __future__ import annotations

import asyncio
import copy
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest

from host.context_status import ContextThresholds
from host.pi_session import (
    CHECKPOINT_STEER_TEXT,
    FINALIZE_STEER_TEXT,
    EXPECTED_RUNTIME_POLICY_SETTINGS,
    FilePin,
    PersistentPiSession,
    PiRpcProcess,
    PiSessionConfig,
    RpcFailure,
    atomic_json,
    canonical_json,
    input_token_count_record_sha256,
    provider_transport_record_sha256,
    read_input_token_count_audit,
    read_provider_transport_audit,
    sha256_file,
    sha256_tree,
    tool_allowlist_sha256,
)
from host.workspace_quota import WorkspaceQuotaLimits, WorkspaceQuotaManager


def write(path: Path, content: bytes, *, owner_only: bool = False) -> FilePin:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    os.chmod(path, 0o600 if owner_only else 0o700)
    return FilePin(path, sha256_file(path), owner_only=owner_only)


def assistant_message(*, tokens: int, error: str | None = None) -> dict[str, object]:
    message: dict[str, object] = {
        "role": "assistant",
        "content": [{"type": "text", "text": "phase output"}],
        "stopReason": "error" if error else "stop",
    }
    if error is not None:
        message["errorMessage"] = error
    return {"type": "message_end", "message": message, "_context_tokens": tokens}


def context_hard_gate_event(
    *,
    status: str = "HARD_STOP",
    stage: str = "INPUT_TOKEN_COUNT",
    reason: str = "PROVIDER_EXACT_INPUT_LIMIT_REACHED",
    observed: int | None = None,
    upper_bound: int | None = 922_001,
) -> dict[str, object]:
    return {
        "type": "entry_appended",
        "entry": {
            "type": "custom",
            "customType": "pmw-context-input-hard-gate",
            "data": {
                "schema": "PMW_CONTEXT_INPUT_HARD_GATE_1",
                "status": status,
                "stage": stage,
                "reason_code": reason,
                "maximum_input_tokens": 922_000,
                "observed_utf8_bytes": observed,
                "structural_margin_bytes": None,
                "conservative_token_upper_bound": upper_bound,
            },
        },
    }


def pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def write_provider_audit_fixture(
    path: Path,
    *,
    life_id: str,
    campaign_id: str,
    request_cap: int,
    events: list[tuple[str, str | None, int | None]],
) -> list[dict[str, object]]:
    """Write a hash-valid transport trace; event order may be adversarial."""

    requests = 0
    responses = 0
    previous = "0" * 64
    rows: list[dict[str, object]] = []
    for sequence, (event, phase, status) in enumerate(events):
        if event == "PRE_HTTP_PROVIDER_REQUEST_ATTEMPT":
            requests += 1
        elif event == "RESPONSE":
            responses += 1
        core: dict[str, object] = {
            "campaign_id": campaign_id,
            "event": event,
            "http_status": status,
            "life_id": life_id,
            "measurement_point": (
                "AWAITED_PRE_HTTP_DISPATCH_AFTER_CONTEXT_GATE_BEFORE_CLIENT_REQUEST"
            ),
            "phase": phase,
            "previous_record_sha256": previous,
            "recorded_at_unix_ms": sequence,
            "request_cap": request_cap,
            "request_ordinal": (
                requests + 1 if event == "BUDGET_BLOCKED" else requests
            ),
            "response_ordinal": responses,
            "schema": "PMW_PI_PROVIDER_TRANSPORT_AUDIT_1",
            "sequence": sequence,
        }
        row = {**core, "record_sha256": provider_transport_record_sha256(core)}
        rows.append(row)
        previous = str(row["record_sha256"])
    path.write_bytes(b"".join(canonical_json(row) + b"\n" for row in rows))
    os.chmod(path, 0o600)
    return rows


class FakeRpc:
    def __init__(
        self,
        config: PiSessionConfig,
        phase_events: list[list[dict[str, object]]],
        *,
        prompt_rejected_at: int | None = None,
        missing_context_usage: bool = False,
        budget_block_on_prompt: int | None = None,
        delay_audit_until_get_commands: bool = False,
    ) -> None:
        self.config = config
        self.phase_events = copy.deepcopy(phase_events)
        self.prompt_rejected_at = prompt_rejected_at
        self.missing_context_usage = missing_context_usage
        self.budget_block_on_prompt = budget_block_on_prompt
        self.delay_audit_until_get_commands = delay_audit_until_get_commands
        self.session_id = "persistent-session-id"
        self.current_tokens = 10
        self.events: list[dict[str, object]] = []
        self.calls: list[tuple[str, dict[str, object]]] = []
        self.prompt_count = 0
        self.message_count = 0
        self.provider_turn_open = False
        self.audit_sequence = 0
        self.audit_requests = 0
        self.audit_responses = 0
        self.audit_previous = "0" * 64
        self.count_audit_sequence = 0
        self.count_audit_requests = 0
        self.count_audit_responses = 0
        self.count_audit_errors = 0
        self.count_audit_mismatches = 0
        self.count_audit_previous = "0" * 64
        self.started = False
        self.terminated = False
        self.closed = False

    async def start(self) -> None:
        self.started = True
        if not self.delay_audit_until_get_commands:
            self._append_provider_audit("AUDIT_OPEN", None, None)
            self._append_count_audit("AUDIT_OPEN", None, None, None)

    def _append_provider_audit(
        self, event: str, phase: str | None, status: int | None
    ) -> None:
        if event == "PRE_HTTP_PROVIDER_REQUEST_ATTEMPT":
            self.audit_requests += 1
        elif event == "RESPONSE":
            self.audit_responses += 1
        core: dict[str, object] = {
            "campaign_id": self.config.provider_transport_campaign_id,
            "event": event,
            "http_status": status,
            "life_id": self.config.run_id,
            "measurement_point": (
                "AWAITED_PRE_HTTP_DISPATCH_AFTER_CONTEXT_GATE_BEFORE_CLIENT_REQUEST"
            ),
            "phase": phase,
            "previous_record_sha256": self.audit_previous,
            "recorded_at_unix_ms": self.audit_sequence,
            "request_cap": self.config.provider_request_attempt_cap,
            "request_ordinal": (
                self.audit_requests + 1
                if event == "BUDGET_BLOCKED"
                else self.audit_requests
            ),
            "response_ordinal": self.audit_responses,
            "schema": "PMW_PI_PROVIDER_TRANSPORT_AUDIT_1",
            "sequence": self.audit_sequence,
        }
        record = {**core, "record_sha256": provider_transport_record_sha256(core)}
        path = self.config.provider_transport_audit_path
        with path.open("ab") as stream:
            stream.write(canonical_json(record) + b"\n")
        os.chmod(path, 0o600)
        self.audit_previous = str(record["record_sha256"])
        self.audit_sequence += 1

    def _append_count_audit(
        self,
        event: str,
        phase: str | None,
        status: int | None,
        reported: int | None,
    ) -> None:
        count_sha: str | None = None
        generation_sha: str | None = None
        error_code: str | None = None
        provider_reported: int | None = None
        if event == "PRE_HTTP_INPUT_TOKEN_COUNT_ATTEMPT":
            self.count_audit_requests += 1
        elif event == "RESPONSE":
            self.count_audit_responses += 1
        elif event == "REQUEST_ERROR":
            self.count_audit_errors += 1
            error_code = "INPUT_TOKEN_COUNT_FETCH_FAILED"
        elif event == "GENERATION_USAGE_MISMATCH":
            self.count_audit_mismatches += 1
            error_code = "COUNT_GENERATION_USAGE_MISMATCH"
            provider_reported = (reported or 0) + 1
        if event != "AUDIT_OPEN":
            ordinal = max(self.count_audit_requests, 1)
            count_sha = hashlib.sha256(f"count-{ordinal}".encode()).hexdigest()
            generation_sha = hashlib.sha256(
                f"generation-{ordinal}".encode()
            ).hexdigest()
        if event == "BUDGET_BLOCKED":
            error_code = "COUNT_REQUEST_CAP_REACHED"
        overlay = self.config.environment_overlay
        core: dict[str, object] = {
            "campaign_id": self.config.provider_transport_campaign_id,
            "count_payload_sha256": count_sha,
            "credential_file_sha256": self.config.credential.sha256,
            "endpoint": "https://api.openai.com/v1/responses/input_tokens",
            "error_code": error_code,
            "error_ordinal": self.count_audit_errors,
            "event": event,
            "generation_payload_sha256": generation_sha,
            "http_proxy": str(overlay.get("HTTP_PROXY", "")),
            "http_status": status,
            "https_proxy": str(overlay.get("HTTPS_PROXY", "")),
            "life_id": self.config.run_id,
            "measurement_point": (
                "AWAITED_PROVIDER_INPUT_TOKEN_COUNT_BEFORE_GENERATION_PRE_HTTP_HOOK"
            ),
            "mismatch_ordinal": self.count_audit_mismatches,
            "no_proxy": str(overlay.get("NO_PROXY", "")),
            "phase": phase,
            "previous_record_sha256": self.count_audit_previous,
            "provider_reported_generation_input_tokens": provider_reported,
            "recorded_at_unix_ms": self.count_audit_sequence,
            "reported_input_tokens": reported,
            "request_cap": self.config.input_token_count_request_cap,
            "request_ordinal": (
                self.count_audit_requests + 1
                if event == "BUDGET_BLOCKED"
                else self.count_audit_requests
            ),
            "response_ordinal": self.count_audit_responses,
            "schema": "PMW_PI_INPUT_TOKEN_COUNT_AUDIT_1",
            "sequence": self.count_audit_sequence,
            "tls_ca_bundle_sha256": str(
                overlay.get("PMW_INPUT_COUNT_TLS_CA_BUNDLE_SHA256", "")
            ),
        }
        record = {**core, "record_sha256": input_token_count_record_sha256(core)}
        with self.config.input_token_count_audit_path.open("ab") as stream:
            stream.write(canonical_json(record) + b"\n")
        os.chmod(self.config.input_token_count_audit_path, 0o600)
        self.count_audit_previous = str(record["record_sha256"])
        self.count_audit_sequence += 1

    async def call(
        self,
        command: str,
        body: dict[str, object] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, object]:
        del timeout
        payload = dict(body or {})
        self.calls.append((command, payload))
        if command == "get_state":
            return self._response(command, {
                "model": {
                    "provider": self.config.provider,
                    "api": self.config.api,
                    "id": self.config.model,
                    "baseUrl": self.config.base_url,
                    "contextWindow": self.config.context_window_tokens,
                    "maxTokens": self.config.maximum_output_tokens,
                },
                "thinkingLevel": self.config.thinking,
                "autoCompactionEnabled": False,
                "isCompacting": False,
                "isStreaming": False,
                "sessionId": self.session_id,
                "messageCount": self.message_count,
            })
        if command == "get_commands":
            if (
                self.delay_audit_until_get_commands
                and not self.config.provider_transport_audit_path.exists()
            ):
                self._append_provider_audit("AUDIT_OPEN", None, None)
                self._append_count_audit("AUDIT_OPEN", None, None, None)
            return self._response(command, {
                "commands": [
                    {"name": name, "source": "extension"}
                    for name in self.config.required_extension_commands
                ]
            })
        if command == "get_session_stats":
            data: dict[str, object] = {
                "sessionId": self.session_id,
                "userMessages": self.prompt_count,
                "assistantMessages": self.prompt_count,
                "toolCalls": sum(1 for name, _ in self.calls if name == "fake_tool"),
                "toolResults": 0,
            }
            # The zero-model profile probe is the first stats call.
            if self.prompt_count == 0:
                data["userMessages"] = 0
                data["assistantMessages"] = 0
                data["toolCalls"] = 0
            if not self.missing_context_usage:
                data["contextUsage"] = {
                    "tokens": self.current_tokens,
                    "contextWindow": self.config.context_window_tokens,
                    "percent": self.current_tokens / self.config.context_window_tokens * 100,
                }
            return self._response(command, data)
        if command == "get_entries":
            return self._response(command, {"entries": []})
        if command == "prompt":
            ordinal = self.prompt_count
            if self.prompt_rejected_at == ordinal:
                return {
                    "type": "response",
                    "command": command,
                    "success": False,
                    "error": "fake rejection",
                }
            if ordinal >= len(self.phase_events):
                raise AssertionError("unexpected third prompt reached fake RPC")
            phase = "S0" if ordinal == 0 else "S1"
            assistant_responses = sum(
                1
                for frame in self.phase_events[ordinal]
                if frame.get("type") == "message_end"
                and type(frame.get("message")) is dict
                and frame["message"].get("role") == "assistant"
            )
            for _ in range(assistant_responses):
                self._append_count_audit(
                    "PRE_HTTP_INPUT_TOKEN_COUNT_ATTEMPT", phase, None, None
                )
                self._append_count_audit("RESPONSE", phase, 200, 100)
                self._append_provider_audit(
                    "PRE_HTTP_PROVIDER_REQUEST_ATTEMPT", phase, None
                )
                self._append_provider_audit("RESPONSE", phase, 200)
            if self.budget_block_on_prompt == ordinal:
                self._append_provider_audit("BUDGET_BLOCKED", phase, None)
            self.events.extend(self.phase_events[ordinal])
            self.prompt_count += 1
            self.message_count += 2
            return self._response(command, {})
        if command in {"steer", "abort"}:
            return self._response(command, {})
        raise AssertionError(f"unexpected fake command: {command}")

    def _response(self, command: str, data: dict[str, object]) -> dict[str, object]:
        return {"type": "response", "command": command, "success": True, "data": data}

    async def next_event(self, *, timeout: float) -> dict[str, object]:
        del timeout
        if not self.events:
            raise RpcFailure("FAKE_EVENT_QUEUE_EMPTY")
        frame = self.events.pop(0)
        if (
            frame.get("type") == "message_end"
            and type(frame.get("message")) is dict
            and frame["message"].get("role") == "assistant"
            and not self.provider_turn_open
        ):
            # Pi documents one turn_start for each LLM/provider request.  Most
            # historical fixtures predate request accounting; synthesize that
            # real transport event rather than weakening production checks.
            self.events.insert(0, frame)
            self.provider_turn_open = True
            return {"type": "turn_start"}
        if frame.get("type") == "turn_start":
            self.provider_turn_open = True
        elif (
            frame.get("type") == "message_end"
            and type(frame.get("message")) is dict
            and frame["message"].get("role") == "assistant"
        ):
            self.provider_turn_open = False
        value = copy.deepcopy(frame)
        workspace_write = value.pop("_workspace_write_bytes", None)
        if type(workspace_write) is int:
            (self.config.workspace / "tool-output.bin").write_bytes(
                b"x" * workspace_write
            )
        delay = value.pop("_delay_seconds", None)
        if isinstance(delay, (int, float)):
            await asyncio.sleep(float(delay))
        tokens = value.pop("_context_tokens", None)
        if type(tokens) is int:
            self.current_tokens = tokens
        return value

    async def terminate_group(self) -> None:
        self.terminated = True

    async def close(self) -> None:
        self.closed = True

    def observation(self) -> dict[str, object]:
        return {
            "fake": True,
            "started": self.started,
            "terminated": self.terminated,
            "closed": self.closed,
            "single_stdout_reader": True,
        }


class PiSessionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.config = self._config()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _config(self, **overrides: object) -> PiSessionConfig:
        pi_root = self.root / "pi-install"
        pi_entrypoint = pi_root / "dist" / "cli.js"
        write(pi_entrypoint, b"// frozen fake Pi CLI\n")
        node = write(self.root / "runtime" / "node", b"fake-node\n")
        pi_config = self.root / "pi-config"
        settings = write(
            pi_config / "settings.json",
            json.dumps(EXPECTED_RUNTIME_POLICY_SETTINGS, sort_keys=True).encode("utf-8"),
            owner_only=True,
        )
        models = (
            write(pi_config / "models-store.json", b"{}\n", owner_only=True),
            write(pi_config / "models.json", b"{}\n", owner_only=True),
        )
        credential = write(pi_config / "auth.json", b"{}\n", owner_only=True)
        extension = write(self.root / "extensions" / "tools.ts", b"export default () => {};\n")
        compute_kit_root = self.root / "compute-kit-runtime"
        compute_kit_root.mkdir(exist_ok=True)
        (compute_kit_root / "site-packages").mkdir(exist_ok=True)
        compute_kit_python = write(
            compute_kit_root / "bin" / "python3", b"#!/bin/sh\nexit 0\n"
        )
        compute_kit_manifest = write(
            self.root / "compute-kit" / "manifest.json", b'{"fixture":true}\n'
        )
        capability = write(
            self.root / "authority" / "context-probe.json",
            b'{"schema":"test-only"}\n',
            owner_only=True,
        )
        workspace = self.root / "workspace"
        session_dir = self.root / "sessions"
        evidence_dir = self.root / "evidence"
        for path in (workspace, session_dir, evidence_dir):
            path.mkdir(parents=True, exist_ok=True)
        tools = ("context_status", "frontier_tool")
        values: dict[str, object] = {
            "run_id": "test-life",
            "node": node,
            "pi_installation_root": pi_root,
            "pi_installation_tree_sha256": sha256_tree(pi_root),
            "pi_entrypoint": pi_entrypoint,
            "settings": settings,
            "models": models,
            "credential": credential,
            "extensions": (extension,),
            "compute_kit_root": compute_kit_root,
            "compute_kit_tree_sha256": sha256_tree(compute_kit_root),
            "compute_kit_manifest": compute_kit_manifest,
            "compute_kit_python": compute_kit_python,
            "expected_tool_names": tools,
            "expected_tool_allowlist_sha256": tool_allowlist_sha256(tools),
            "required_extension_commands": ("frontier-extension-probe",),
            "provider": "openai",
            "api": "openai-responses",
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-5.6-sol",
            "thinking": "max",
            "context_window_tokens": 1_000,
            "maximum_output_tokens": 128,
            "context_thresholds": ContextThresholds(100, 200, 300),
            "context_capability_trusted": True,
            "context_capability_receipt": capability,
            "pi_config_dir": pi_config,
            "workspace": workspace,
            "session_dir": session_dir,
            "evidence_dir": evidence_dir,
            "environment_overlay": {
                "PMW_CAMPAIGN_ID": "unbound-test-test-life",
                "HTTP_PROXY": "http://127.0.0.1:7890",
                "HTTPS_PROXY": "http://127.0.0.1:7890",
                "NO_PROXY": "127.0.0.1,localhost",
                "PMW_INPUT_COUNT_TLS_CA_BUNDLE_SHA256": "a" * 64,
            },
            "s0_phase_timeout_seconds": 2,
            "s1_phase_timeout_seconds": 3,
            "life_wall_timeout_seconds": 5,
            "response_timeout_seconds": 1,
            "shutdown_grace_seconds": 1,
        }
        values.update(overrides)
        return PiSessionConfig(**values)  # type: ignore[arg-type]

    def _runner(
        self,
        events: list[list[dict[str, object]]],
        *,
        config: PiSessionConfig | None = None,
        **fake_options: object,
    ) -> tuple[PersistentPiSession, dict[str, FakeRpc]]:
        holder: dict[str, FakeRpc] = {}

        def factory(selected: PiSessionConfig) -> FakeRpc:
            fake = FakeRpc(selected, events, **fake_options)  # type: ignore[arg-type]
            holder["rpc"] = fake
            return fake

        return PersistentPiSession(config or self.config, rpc_factory=factory), holder

    def _real_process_config(
        self,
        source: str,
        **overrides: object,
    ) -> PiSessionConfig:
        self.config.pi_entrypoint.write_text(source, encoding="utf-8")
        os.chmod(self.config.pi_entrypoint, 0o700)
        python = Path(sys.executable).resolve(strict=True)
        values: dict[str, object] = {
            "node": FilePin(python, sha256_file(python)),
            "pi_installation_tree_sha256": sha256_tree(
                self.config.pi_installation_root
            ),
        }
        values.update(overrides)
        return replace(self.config, **values)

    def test_atomic_json_uses_unique_temp_without_clobbering_fixed_tmp(self) -> None:
        target = self.root / "atomic" / "receipt.json"
        target.parent.mkdir()
        old_fixed_temp = target.with_name(target.name + ".tmp")
        old_fixed_temp.write_text("unrelated\n", encoding="utf-8")

        atomic_json(target, {"status": "PASS"})

        self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"status": "PASS"})
        self.assertEqual(old_fixed_temp.read_text(encoding="utf-8"), "unrelated\n")
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_provider_transport_parser_preserves_unmatched_and_budget_block(self) -> None:
        unmatched_path = self.root / "unmatched-provider-audit.jsonl"
        write_provider_audit_fixture(
            unmatched_path,
            life_id="life-a",
            campaign_id="campaign-a",
            request_cap=2,
            events=[
                ("AUDIT_OPEN", None, None),
                ("PRE_HTTP_PROVIDER_REQUEST_ATTEMPT", "S0", None),
            ],
        )
        unmatched = read_provider_transport_audit(
            unmatched_path,
            life_id="life-a",
            campaign_id="campaign-a",
            request_cap=2,
        )
        self.assertEqual(unmatched["provider_request_attempts"], 1)
        self.assertEqual(unmatched["provider_responses"], 0)
        self.assertEqual(unmatched["unmatched_provider_request_attempts"], 1)
        self.assertTrue(unmatched["complete"])

        blocked_path = self.root / "blocked-provider-audit.jsonl"
        write_provider_audit_fixture(
            blocked_path,
            life_id="life-a",
            campaign_id="campaign-a",
            request_cap=2,
            events=[
                ("AUDIT_OPEN", None, None),
                ("PRE_HTTP_PROVIDER_REQUEST_ATTEMPT", "S0", None),
                ("RESPONSE", "S0", 200),
                ("PRE_HTTP_PROVIDER_REQUEST_ATTEMPT", "S1", None),
                ("RESPONSE", "S1", 200),
                ("BUDGET_BLOCKED", "S1", None),
            ],
        )
        blocked = read_provider_transport_audit(
            blocked_path,
            life_id="life-a",
            campaign_id="campaign-a",
            request_cap=2,
        )
        self.assertEqual(blocked["provider_request_attempts"], 2)
        self.assertEqual(blocked["provider_responses"], 2)
        self.assertEqual(blocked["budget_blocked_count"], 1)

    def test_provider_transport_parser_rejects_tamper_and_invalid_order(self) -> None:
        tampered_path = self.root / "tampered-provider-audit.jsonl"
        rows = write_provider_audit_fixture(
            tampered_path,
            life_id="life-a",
            campaign_id="campaign-a",
            request_cap=2,
            events=[
                ("AUDIT_OPEN", None, None),
                ("PRE_HTTP_PROVIDER_REQUEST_ATTEMPT", "S0", None),
                ("RESPONSE", "S0", 200),
            ],
        )
        rows[-1]["http_status"] = 503
        tampered_path.write_bytes(
            b"".join(canonical_json(row) + b"\n" for row in rows)
        )
        with self.assertRaises(RpcFailure) as tampered:
            read_provider_transport_audit(
                tampered_path,
                life_id="life-a",
                campaign_id="campaign-a",
                request_cap=2,
            )
        self.assertEqual(tampered.exception.code, "PROVIDER_ACCOUNTING_AUDIT_FAILED")

        for name, events in {
            "overlapping": [
                ("AUDIT_OPEN", None, None),
                ("PRE_HTTP_PROVIDER_REQUEST_ATTEMPT", "S0", None),
                ("PRE_HTTP_PROVIDER_REQUEST_ATTEMPT", "S0", None),
            ],
            "response-phase-mismatch": [
                ("AUDIT_OPEN", None, None),
                ("PRE_HTTP_PROVIDER_REQUEST_ATTEMPT", "S0", None),
                ("RESPONSE", "S1", 200),
            ],
            "phase-regression": [
                ("AUDIT_OPEN", None, None),
                ("PRE_HTTP_PROVIDER_REQUEST_ATTEMPT", "S1", None),
                ("RESPONSE", "S1", 200),
                ("PRE_HTTP_PROVIDER_REQUEST_ATTEMPT", "S0", None),
            ],
        }.items():
            with self.subTest(name=name):
                path = self.root / f"{name}.provider-audit.jsonl"
                write_provider_audit_fixture(
                    path,
                    life_id="life-a",
                    campaign_id="campaign-a",
                    request_cap=2,
                    events=events,
                )
                with self.assertRaises(RpcFailure) as raised:
                    read_provider_transport_audit(
                        path,
                        life_id="life-a",
                        campaign_id="campaign-a",
                        request_cap=2,
                    )
                self.assertEqual(
                    raised.exception.code, "PROVIDER_ACCOUNTING_AUDIT_FAILED"
                )

    def test_provider_transport_parser_rejects_unsafe_file_identity(self) -> None:
        target = self.root / "provider-audit-target.jsonl"
        write_provider_audit_fixture(
            target,
            life_id="life-a",
            campaign_id="campaign-a",
            request_cap=2,
            events=[("AUDIT_OPEN", None, None)],
        )
        os.chmod(target, 0o640)
        with self.assertRaises(RpcFailure) as unsafe_mode:
            read_provider_transport_audit(
                target,
                life_id="life-a",
                campaign_id="campaign-a",
                request_cap=2,
            )
        self.assertEqual(
            unsafe_mode.exception.code, "PROVIDER_ACCOUNTING_AUDIT_FAILED"
        )

        os.chmod(target, 0o600)
        link = self.root / "provider-audit-link.jsonl"
        link.symlink_to(target)
        with self.assertRaises(RpcFailure) as unsafe_link:
            read_provider_transport_audit(
                link,
                life_id="life-a",
                campaign_id="campaign-a",
                request_cap=2,
            )
        self.assertEqual(
            unsafe_link.exception.code, "PROVIDER_ACCOUNTING_AUDIT_FAILED"
        )

    def _read_count_audit(self, config: PiSessionConfig) -> dict[str, object]:
        overlay = config.environment_overlay
        return read_input_token_count_audit(
            config.input_token_count_audit_path,
            life_id=config.run_id,
            campaign_id=config.provider_transport_campaign_id,
            request_cap=config.input_token_count_request_cap,
            credential_file_sha256=config.credential.sha256,
            tls_ca_bundle_sha256=str(
                overlay["PMW_INPUT_COUNT_TLS_CA_BUNDLE_SHA256"]
            ),
            http_proxy=str(overlay["HTTP_PROXY"]),
            https_proxy=str(overlay["HTTPS_PROXY"]),
            no_proxy=str(overlay["NO_PROXY"]),
        )

    def test_input_token_count_parser_binds_exact_request_response(self) -> None:
        fake = FakeRpc(self.config, [])
        asyncio.run(fake.start())
        fake._append_count_audit(
            "PRE_HTTP_INPUT_TOKEN_COUNT_ATTEMPT", "S0", None, None
        )
        fake._append_count_audit("RESPONSE", "S0", 200, 921_999)

        accounting = self._read_count_audit(self.config)

        self.assertEqual(accounting["input_token_count_request_attempts"], 1)
        self.assertEqual(accounting["input_token_count_responses"], 1)
        self.assertEqual(accounting["successful_input_token_count_responses"], 1)
        self.assertEqual(accounting["invalid_input_token_count_responses"], 0)
        self.assertEqual(
            accounting["phase_successful_input_token_count_responses"],
            {"S0": 1, "S1": 0},
        )

    def test_input_token_count_parser_rejects_cross_phase_terminal_events(self) -> None:
        cases = {
            "request-error-phase": [
                ("PRE_HTTP_INPUT_TOKEN_COUNT_ATTEMPT", "S0", None, None),
                ("RESPONSE", "S0", 503, None),
                ("REQUEST_ERROR", "S1", None, None),
            ],
            "mismatch-phase": [
                ("PRE_HTTP_INPUT_TOKEN_COUNT_ATTEMPT", "S0", None, None),
                ("RESPONSE", "S0", 200, 100),
                ("GENERATION_USAGE_MISMATCH", "S1", None, 100),
            ],
            "error-after-success": [
                ("PRE_HTTP_INPUT_TOKEN_COUNT_ATTEMPT", "S0", None, None),
                ("RESPONSE", "S0", 200, 100),
                ("REQUEST_ERROR", "S0", None, None),
            ],
        }
        for name, events in cases.items():
            with self.subTest(name=name):
                self.config.input_token_count_audit_path.unlink(missing_ok=True)
                fake = FakeRpc(self.config, [])
                asyncio.run(fake.start())
                for event, phase, status, reported in events:
                    fake._append_count_audit(event, phase, status, reported)
                with self.assertRaises(RpcFailure) as raised:
                    self._read_count_audit(self.config)
                self.assertEqual(
                    raised.exception.code,
                    "INPUT_TOKEN_COUNT_ACCOUNTING_AUDIT_FAILED",
                )

    def test_environment_overlay_rejects_base_and_secret_variables(self) -> None:
        with self.assertRaisesRegex(ValueError, "base variable"):
            self._config(environment_overlay={"PATH": "/tmp"})
        with self.assertRaisesRegex(ValueError, "secret environment"):
            self._config(environment_overlay={"OPENAI_API_KEY": "not-a-real-key"})
        with self.assertRaisesRegex(ValueError, "secret environment"):
            self._config(environment_overlay={"PMW_BROKER_TOKEN": "raw-token"})
        accepted = self._config(
            environment_overlay={"PMW_PI_AUTH_FILE_SHA256": "a" * 64}
        )
        self.assertEqual(
            accepted.environment_overlay["PMW_PI_AUTH_FILE_SHA256"], "a" * 64
        )

    def test_pass_fds_must_be_unique_nonstdio_and_close_on_exec(self) -> None:
        descriptor = os.open(os.devnull, os.O_RDONLY)
        try:
            with self.assertRaisesRegex(ValueError, "unique"):
                self._config(
                    pass_fds=(descriptor, descriptor),
                    post_spawn_cleanup=lambda: None,
                )
            with self.assertRaisesRegex(ValueError, ">= 3"):
                self._config(pass_fds=(2,), post_spawn_cleanup=lambda: None)
            os.set_inheritable(descriptor, True)
            with self.assertRaisesRegex(ValueError, "close-on-exec"):
                self._config(
                    pass_fds=(descriptor,),
                    post_spawn_cleanup=lambda: None,
                )
        finally:
            os.close(descriptor)

    async def test_launch_injects_overlay_and_fd_then_cleans_once(self) -> None:
        output = self.root / "injected.json"
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"pipe-lease-payload")
        os.close(write_fd)
        cleanup_calls: list[int] = []

        def cleanup() -> None:
            cleanup_calls.append(read_fd)
            os.close(read_fd)

        source = """
import json
import os

descriptor = int(os.environ["PMW_TEST_READ_FD"])
payload = os.read(descriptor, 4096).decode("utf-8")
os.close(descriptor)
with open(os.environ["PMW_TEST_OUTPUT"], "w", encoding="utf-8") as stream:
    json.dump({"marker": os.environ["PMW_TEST_MARKER"], "payload": payload}, stream)
"""
        config = self._real_process_config(
            source,
            environment_overlay={
                "PMW_TEST_MARKER": "overlay-reached-child",
                "PMW_TEST_OUTPUT": str(output),
                "PMW_TEST_READ_FD": str(read_fd),
            },
            pass_fds=(read_fd,),
            post_spawn_cleanup=cleanup,
        )
        transport = PiRpcProcess(config)
        await transport.start()
        assert transport.process is not None
        await asyncio.wait_for(transport.process.wait(), 3)
        await transport.close()

        self.assertEqual(cleanup_calls, [read_fd])
        self.assertEqual(
            json.loads(output.read_text(encoding="utf-8")),
            {
                "marker": "overlay-reached-child",
                "payload": "pipe-lease-payload",
            },
        )
        observation = transport.observation()
        self.assertTrue(observation["post_spawn_cleanup_done"])
        self.assertEqual(observation["post_spawn_cleanup_count"], 1)

    async def test_post_spawn_cleanup_runs_once_when_spawn_fails(self) -> None:
        cleanup_calls: list[str] = []
        config = replace(
            self.config,
            post_spawn_cleanup=lambda: cleanup_calls.append("released"),
        )
        transport = PiRpcProcess(config)

        with self.assertRaisesRegex(RpcFailure, "PROCESS_SPAWN_FAILED"):
            await transport.start()
        await transport.close()

        self.assertEqual(cleanup_calls, ["released"])
        self.assertEqual(transport.observation()["post_spawn_cleanup_count"], 1)

    async def test_runtime_receipt_hashes_overlay_and_counts_pass_fds(self) -> None:
        descriptor = os.open(os.devnull, os.O_RDONLY)
        try:
            config = replace(
                self.config,
                environment_overlay={"PMW_TEST_MARKER": "not-written-to-receipt"},
                pass_fds=(descriptor,),
                post_spawn_cleanup=lambda: None,
            )
            events = [
                [assistant_message(tokens=20), {"type": "agent_settled"}],
                [assistant_message(tokens=30), {"type": "agent_settled"}],
            ]
            runner, _holder = self._runner(events, config=config)
            result = await runner.run("s0", "s1")
        finally:
            os.close(descriptor)

        runtime = result["runtime_identity"]
        self.assertEqual(runtime["pass_fd_count"], 1)
        self.assertEqual(runtime["environment_overlay_entry_count"], 1)
        self.assertEqual(runtime["environment_overlay_sha256"], config.environment_overlay_sha256)
        self.assertEqual(
            runtime["compute_kit"]["tree_sha256"],
            config.compute_kit_tree_sha256,
        )
        self.assertEqual(
            runtime["compute_kit"]["manifest_sha256"],
            config.compute_kit_manifest.sha256,
        )
        self.assertNotIn("not-written-to-receipt", json.dumps(result, sort_keys=True))

    async def test_compute_kit_drift_fails_before_prompt(self) -> None:
        marker = self.config.compute_kit_root / "drift.txt"
        marker.write_text("drift\n", encoding="utf-8")
        with self.assertRaisesRegex(RpcFailure, "RUNTIME_ARTIFACT_DRIFT"):
            self.config.assert_runtime_identity()

    async def test_exited_leader_does_not_hide_process_group_child(self) -> None:
        child_pid_path = self.root / "child.pid"
        source = """
import os
import subprocess
import time

child = subprocess.Popen(
    ["/bin/sleep", "60"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    close_fds=True,
    start_new_session=True,
)
with open(os.environ["PMW_TEST_CHILD_PID_PATH"], "w", encoding="ascii") as stream:
    stream.write(str(child.pid))
time.sleep(60)
"""
        config = self._real_process_config(
            source,
            environment_overlay={"PMW_TEST_CHILD_PID_PATH": str(child_pid_path)},
            shutdown_grace_seconds=1,
        )
        transport = PiRpcProcess(config)
        child_pid: int | None = None
        try:
            await transport.start()
            assert transport.process is not None
            deadline = asyncio.get_running_loop().time() + 3
            child_pid_text = ""
            while not child_pid_text:
                if asyncio.get_running_loop().time() >= deadline:
                    self.fail("detached child pid was not recorded")
                try:
                    child_pid_text = child_pid_path.read_text(
                        encoding="ascii"
                    ).strip()
                except FileNotFoundError:
                    pass
                if child_pid_text:
                    break
                await asyncio.sleep(0.02)
            child_pid = int(child_pid_text)
            self.assertIsNone(transport.process.returncode)
            self.assertTrue(pid_exists(child_pid))

            await transport.terminate_group()

            self.assertFalse(pid_exists(child_pid))
            observation = transport.observation()
            self.assertTrue(observation["process_group_cleanup_attempted"])
            self.assertTrue(observation["process_group_cleanup_complete"])
            self.assertTrue(observation["descendant_group_cleanup_attempted"])
            self.assertTrue(observation["descendant_group_cleanup_complete"])
        finally:
            if child_pid is not None and pid_exists(child_pid):
                try:
                    os.kill(child_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            await transport.close()

    async def test_large_tool_result_can_jump_directly_to_finalize_once(self) -> None:
        large = "x" * 50_000
        events = [
            [
                {"type": "tool_execution_start", "toolName": "frontier_tool"},
                {
                    "type": "tool_execution_end",
                    "toolName": "frontier_tool",
                    "result": {"content": [{"type": "text", "text": large}]},
                    "isError": False,
                    "_context_tokens": 220,
                },
                assistant_message(tokens=220),
                {"type": "agent_settled"},
            ],
            [assistant_message(tokens=220), {"type": "agent_settled"}],
        ]
        runner, holder = self._runner(events)
        result = await runner.run("sealed selection", "live research")
        fake = holder["rpc"]
        steer_messages = [body["message"] for command, body in fake.calls if command == "steer"]

        self.assertEqual(result["classification"], "COMPLETED_TWO_PHASE")
        self.assertEqual(steer_messages, [FINALIZE_STEER_TEXT])
        self.assertEqual(result["cumulative"]["checkpoint_steers"], 0)
        self.assertEqual(result["cumulative"]["finalize_steers"], 1)
        self.assertGreater(result["cumulative"]["tool_result_bytes"], 50_000)

    async def test_foreground_tool_post_audit_fails_life_closed(self) -> None:
        quota = WorkspaceQuotaManager(
            audit_root=self.root / "workspace-quota",
            workspaces={"test-life": self.config.workspace},
            limits=WorkspaceQuotaLimits(
                maximum_total_bytes=1_000,
                maximum_entries=100,
                maximum_file_bytes=10,
                audit_interval_seconds=0.05,
            ),
        )
        config = replace(self.config, workspace_quota=quota)
        events = [[
            {"type": "tool_execution_start", "toolName": "bash"},
            {
                "type": "tool_execution_end",
                "toolName": "bash",
                "result": {"content": []},
                "isError": False,
                "_workspace_write_bytes": 11,
                "_delay_seconds": 0.2,
            },
            {"type": "agent_settled"},
        ], []]
        runner, holder = self._runner(events, config=config)
        result = await runner.run("s0", "s1")
        self.assertEqual(result["classification"], "WORKSPACE_RESOURCE_LIMIT")
        self.assertEqual(result["failure"]["code"], "WORKSPACE_RESOURCE_LIMIT")
        self.assertTrue(holder["rpc"].terminated)
        self.assertEqual(result["workspace_quota"]["status"], "FAILED_CLOSED")
        settlement = quota.close()["life_results"]["test-life"]
        self.assertEqual(settlement["status"], "FAILED_CLOSED")

    async def test_checkpoint_and_finalize_steers_are_each_one_shot(self) -> None:
        events = [
            [
                assistant_message(tokens=100),
                assistant_message(tokens=150),
                {"type": "agent_settled"},
            ],
            [
                assistant_message(tokens=200),
                assistant_message(tokens=250),
                {"type": "agent_settled"},
            ],
        ]
        runner, holder = self._runner(events)
        result = await runner.run("s0", "s1")
        steers = [body["message"] for command, body in holder["rpc"].calls if command == "steer"]
        self.assertEqual(steers, [CHECKPOINT_STEER_TEXT, FINALIZE_STEER_TEXT])
        self.assertEqual(result["cumulative"]["checkpoint_steers"], 1)
        self.assertEqual(result["cumulative"]["finalize_steers"], 1)
        self.assertEqual(result["host_phase_prompt_count"], 2)
        self.assertEqual(result["host_context_steer_count"], 2)
        self.assertEqual(result["provider_request_attempt_count"], 4)
        self.assertEqual(result["provider_response_count"], 4)
        self.assertEqual(result["unmatched_provider_request_attempt_count"], 0)
        self.assertEqual(
            result["provider_request_measurement_point"],
            "AWAITED_PRE_HTTP_DISPATCH_AFTER_CONTEXT_GATE_BEFORE_CLIENT_REQUEST",
        )
        self.assertTrue(result["provider_accounting_complete"])

    async def test_s0_and_s1_keep_one_process_session_and_two_prompts(self) -> None:
        events = [
            [assistant_message(tokens=20), {"type": "agent_settled"}],
            [assistant_message(tokens=30), {"type": "agent_settled"}],
        ]
        runner, holder = self._runner(events)
        result = await runner.run("s0", "s1")
        fake = holder["rpc"]
        self.assertTrue(result["same_session_across_phases"])
        self.assertEqual(result["phase_order"], ["S0", "S1"])
        self.assertEqual(result["prompt_count"], 2)
        self.assertEqual(result["host_phase_prompt_count"], 2)
        self.assertEqual(result["provider_request_attempt_count"], 2)
        self.assertEqual(result["provider_response_count"], 2)
        self.assertEqual(sum(command == "prompt" for command, _ in fake.calls), 2)
        self.assertEqual(
            {row["session_id"] for row in result["phase_receipts"]},
            {fake.session_id},
        )
        self.assertTrue(fake.closed)
        self.assertFalse(fake.terminated)
        self.assertEqual(
            result["profile_probe"]["extension_probe_semantics"],
            "GET_COMMANDS_LOAD_PROBE_NOT_MODEL_TOOL_ENUMERATION",
        )

    async def test_life_wall_watchdog_expires_during_barrier_before_s1(self) -> None:
        config = replace(
            self.config,
            s0_phase_timeout_seconds=1,
            s1_phase_timeout_seconds=1,
            life_wall_timeout_seconds=0.12,
        )
        runner, holder = self._runner(
            [
                [assistant_message(tokens=20), {"type": "agent_settled"}],
                [assistant_message(tokens=30), {"type": "agent_settled"}],
            ],
            config=config,
        )

        await runner.start()
        await runner.run_phase("S0", "s0")
        # This models a settled life waiting idle for peers at the S0 barrier.
        await asyncio.sleep(0.18)
        self.assertTrue(holder["rpc"].terminated)
        with self.assertRaises(RpcFailure) as raised:
            await runner.run_phase("S1", "s1")
        self.assertEqual(raised.exception.code, "LIFE_WALL_TIMEOUT")
        result = await runner.finish(
            classification="LIFE_WALL_TIMEOUT",
            failure={"code": "LIFE_WALL_TIMEOUT", "detail": "fixture"},
        )

        wall = result["life_wall_clock"]
        self.assertEqual(result["classification"], "LIFE_WALL_TIMEOUT")
        self.assertTrue(wall["timer_armed"])
        self.assertTrue(wall["deadline_triggered"])
        self.assertFalse(wall["within_budget"])
        self.assertEqual(wall["budget_ms"], 120)
        self.assertEqual(wall["phase_timings"][0]["outcome"], "COMPLETED")
        self.assertEqual(
            wall["phase_timings"][1]["failure_code"], "LIFE_WALL_TIMEOUT"
        )
        self.assertEqual(holder["rpc"].prompt_count, 1)

    async def test_s1_effective_timeout_uses_remaining_total_wall_budget(self) -> None:
        config = replace(
            self.config,
            s0_phase_timeout_seconds=1,
            s1_phase_timeout_seconds=1,
            life_wall_timeout_seconds=0.8,
        )
        runner, _holder = self._runner(
            [
                [
                    assistant_message(tokens=20) | {"_delay_seconds": 0.05},
                    {"type": "agent_settled"},
                ],
                [assistant_message(tokens=30), {"type": "agent_settled"}],
            ],
            config=config,
        )

        await runner.start()
        await runner.run_phase("S0", "s0")
        await asyncio.sleep(0.05)
        await runner.run_phase("S1", "s1")
        result = await runner.finish()

        wall = result["life_wall_clock"]
        s1_timing = wall["phase_timings"][1]
        self.assertGreaterEqual(s1_timing["life_elapsed_ms_at_start"], 80)
        self.assertLess(s1_timing["effective_budget_ms_at_start"], 800)
        self.assertLess(
            s1_timing["effective_budget_ms_at_start"],
            s1_timing["phase_budget_ms"],
        )
        self.assertTrue(wall["within_budget"])
        self.assertFalse(wall["deadline_triggered"])

    async def test_phase_timeout_is_distinct_when_it_precedes_life_deadline(self) -> None:
        config = replace(
            self.config,
            s0_phase_timeout_seconds=0.05,
            s1_phase_timeout_seconds=0.5,
            life_wall_timeout_seconds=0.55,
        )
        runner, holder = self._runner(
            [
                [
                    assistant_message(tokens=20) | {"_delay_seconds": 0.2},
                    {"type": "agent_settled"},
                ],
                [],
            ],
            config=config,
        )

        result = await runner.run("s0", "s1")

        self.assertEqual(result["classification"], "PHASE_TIMEOUT")
        self.assertEqual(result["failure"]["code"], "PHASE_TIMEOUT")
        self.assertFalse(result["life_wall_clock"]["deadline_triggered"])
        self.assertTrue(result["life_wall_clock"]["within_budget"])
        self.assertEqual(
            result["life_wall_clock"]["phase_timings"][0]["outcome"],
            "PHASE_TIMEOUT",
        )
        self.assertTrue(holder["rpc"].terminated)

    async def test_start_waits_for_extension_probe_before_audit_read(self) -> None:
        events = [
            [assistant_message(tokens=20), {"type": "agent_settled"}],
            [assistant_message(tokens=30), {"type": "agent_settled"}],
        ]
        runner, holder = self._runner(
            events,
            delay_audit_until_get_commands=True,
        )

        result = await runner.run("s0", "s1")

        fake = holder["rpc"]
        commands = [command for command, _body in fake.calls]
        self.assertLess(commands.index("get_state"), commands.index("get_commands"))
        self.assertTrue(result["profile_probe"]["zero_model_calls"])
        self.assertEqual(
            result["profile_probe"]["provider_transport_accounting"]["audit_record_count"],
            1,
        )
        self.assertEqual(
            result["profile_probe"]["input_token_count_accounting"][
                "audit_record_count"
            ],
            1,
        )

    async def test_provider_context_failure_is_classified_and_terminated(self) -> None:
        events = [
            [
                assistant_message(
                    tokens=40,
                    error="input exceeds the context window for this model",
                ),
                {"type": "agent_settled"},
            ],
            [],
        ]
        runner, holder = self._runner(events)
        result = await runner.run("s0", "s1")
        self.assertEqual(result["classification"], "CONTEXT_LIMIT_FAILURE")
        self.assertEqual(result["failure"]["code"], "PROVIDER_CONTEXT_LIMIT")
        self.assertEqual(result["prompt_count"], 1)
        self.assertTrue(holder["rpc"].terminated)
        self.assertTrue(result["abort_then_terminate"])

    async def test_untrusted_context_aborts_and_terminates(self) -> None:
        events = [
            [assistant_message(tokens=40), {"type": "agent_settled"}],
            [],
        ]
        runner, holder = self._runner(events, missing_context_usage=True)
        result = await runner.run("s0", "s1")
        self.assertEqual(result["classification"], "CONTEXT_SAFETY_UNTRUSTED")
        self.assertEqual(result["failure"]["code"], "CONTEXT_UNTRUSTED")
        self.assertTrue(holder["rpc"].terminated)
        self.assertIn("abort", [command for command, _ in holder["rpc"].calls])

    async def test_extension_input_hard_gate_has_distinct_classification(self) -> None:
        events = [
            [{"type": "turn_start"}, context_hard_gate_event()],
            [],
        ]
        runner, holder = self._runner(events)

        result = await runner.run("s0", "s1")

        self.assertEqual(result["classification"], "CONTEXT_HARD_GATE")
        self.assertEqual(result["failure"]["code"], "CONTEXT_HARD_GATE")
        self.assertEqual(result["provider_request_attempt_count"], 0)
        self.assertEqual(result["provider_response_count"], 0)
        self.assertEqual(result["logical_provider_turn_start_count"], 1)
        self.assertEqual(result["cumulative"]["context_input_hard_gate_events"], 1)
        self.assertEqual(
            result["context_input_hard_gate"]["reason_code"],
            "PROVIDER_EXACT_INPUT_LIMIT_REACHED",
        )
        self.assertTrue(result["provider_accounting_complete"])
        self.assertTrue(holder["rpc"].terminated)

    async def test_malformed_reserved_hard_gate_fails_untrusted(self) -> None:
        malformed = context_hard_gate_event()
        malformed["entry"]["data"]["maximum_input_tokens"] = True
        events = [[{"type": "turn_start"}, malformed], []]
        runner, holder = self._runner(events)

        result = await runner.run("s0", "s1")

        self.assertEqual(result["classification"], "CONTEXT_SAFETY_UNTRUSTED")
        self.assertEqual(result["failure"]["code"], "CONTEXT_UNTRUSTED")
        self.assertEqual(
            result["context_input_hard_gate"],
            {
                "schema": "PMW_CONTEXT_INPUT_HARD_GATE_HOST_OBSERVATION_1",
                "status": "MALFORMED",
                "reason_code": "MALFORMED_RESERVED_ENTRY",
            },
        )
        self.assertEqual(result["provider_request_attempt_count"], 0)
        self.assertTrue(holder["rpc"].terminated)

    async def test_valid_untrusted_input_gate_preserves_reason(self) -> None:
        gate = context_hard_gate_event(
            status="UNTRUSTED",
            stage="PROVIDER_PAYLOAD",
            reason="CONTEXT_INPUT_PROVIDER_PREFIX_DRIFT",
            observed=None,
            upper_bound=None,
        )
        runner, holder = self._runner([[{"type": "turn_start"}, gate], []])

        result = await runner.run("s0", "s1")

        self.assertEqual(result["classification"], "CONTEXT_SAFETY_UNTRUSTED")
        self.assertEqual(result["failure"]["code"], "CONTEXT_UNTRUSTED")
        self.assertEqual(
            result["context_input_hard_gate"]["reason_code"],
            "CONTEXT_INPUT_PROVIDER_PREFIX_DRIFT",
        )
        self.assertEqual(result["provider_request_attempt_count"], 0)
        self.assertTrue(holder["rpc"].terminated)

    async def test_tool_call_cap_is_cumulative_across_phases(self) -> None:
        config = replace(
            self.config,
            tool_call_cap=1,
            s0_tool_call_cap=1,
            s1_tool_call_cap=1,
        )
        events = [
            [
                {"type": "tool_execution_start", "toolName": "frontier_tool"},
                assistant_message(tokens=20),
                {"type": "agent_settled"},
            ],
            [
                {"type": "tool_execution_start", "toolName": "frontier_tool"},
                {"type": "agent_settled"},
            ],
        ]
        runner, holder = self._runner(events, config=config)
        result = await runner.run("s0", "s1")
        self.assertEqual(result["classification"], "TOOL_CALL_LIMIT")
        self.assertEqual(result["failure"]["detail"], "CUMULATIVE_CAP")
        self.assertEqual(result["cumulative"]["tool_calls"], 2)
        self.assertEqual(
            result["cumulative"]["phase_tool_calls"], {"S0": 1, "S1": 1}
        )
        self.assertTrue(holder["rpc"].terminated)

    async def test_s0_tool_call_cap_terminates_before_s1(self) -> None:
        config = replace(
            self.config,
            tool_call_cap=10,
            s0_tool_call_cap=1,
            s1_tool_call_cap=5,
        )
        events = [
            [
                {"type": "tool_execution_start", "toolName": "frontier_tool"},
                {"type": "tool_execution_start", "toolName": "frontier_tool"},
                {"type": "agent_settled"},
            ],
            [],
        ]
        runner, holder = self._runner(events, config=config)

        result = await runner.run("s0", "s1")

        self.assertEqual(result["classification"], "TOOL_CALL_LIMIT")
        self.assertEqual(result["failure"]["detail"], "S0_PHASE_CAP")
        self.assertEqual(result["prompt_count"], 1)
        self.assertEqual(
            result["cumulative"]["phase_tool_calls"], {"S0": 2, "S1": 0}
        )
        self.assertTrue(holder["rpc"].terminated)

    async def test_pre_http_budget_block_terminates_before_next_phase(self) -> None:
        config = replace(
            self.config,
            tool_call_cap=1,
            s0_tool_call_cap=1,
            s1_tool_call_cap=1,
            provider_request_attempt_cap=5,
        )
        events = [
            [
                *(assistant_message(tokens=20) for _ in range(5)),
                {"type": "agent_settled"},
            ],
            [assistant_message(tokens=30), {"type": "agent_settled"}],
        ]
        runner, holder = self._runner(
            events,
            config=config,
            budget_block_on_prompt=0,
        )

        result = await runner.run("s0", "s1")

        self.assertEqual(
            result["classification"], "PROVIDER_REQUEST_BUDGET_EXCEEDED"
        )
        self.assertEqual(
            result["failure"]["code"], "PROVIDER_REQUEST_BUDGET_EXCEEDED"
        )
        self.assertEqual(result["host_phase_prompt_count"], 1)
        self.assertEqual(
            result["provider_transport_accounting"]["budget_blocked_count"], 1
        )
        self.assertTrue(holder["rpc"].terminated)

    async def test_manual_api_rejects_third_prompt_before_rpc_send(self) -> None:
        events = [
            [assistant_message(tokens=20), {"type": "agent_settled"}],
            [assistant_message(tokens=30), {"type": "agent_settled"}],
        ]
        runner, holder = self._runner(events)
        await runner.start()
        await runner.run_phase("S0", "s0")
        await runner.run_phase("S1", "s1")
        with self.assertRaisesRegex(RpcFailure, "PHASE_SEQUENCE_VIOLATION"):
            await runner.run_phase("S2", "third")
        result = await runner.finish()
        self.assertEqual(result["prompt_count"], 2)
        self.assertEqual(sum(command == "prompt" for command, _ in holder["rpc"].calls), 2)


if __name__ == "__main__":
    unittest.main()
