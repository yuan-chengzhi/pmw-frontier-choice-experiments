from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from host.context_canary import (
    APPARATUS_PATHS,
    CONSENT_SCHEMA,
    PASS_ATTEMPT_FIELDS,
    PASS_REPORT_FIELDS,
    REPORT_SCHEMA,
    ContextCanaryError,
    ContextCanarySpec,
    context_apparatus_sha256,
    context_canary_consent_template,
    preflight_context_canary,
    run_context_canary,
)
from host.context_probe import (
    CANARY_CAPABILITY,
    CANARY_MAXIMUM_PROXY_CONNECT_REQUESTS,
    CANARY_POSTHOC_OUTPUT_TOKEN_LIMIT,
    CANARY_PROBE_THINKING_LEVEL,
    CANARY_PROVIDER_APPLICATION_METHOD,
    CANARY_PROVIDER_APPLICATION_ORIGIN,
    CANARY_PROVIDER_APPLICATION_PATH,
    CANARY_PROVIDER_REASONING_EFFORT,
    CANARY_PROXY_CONNECT_METHOD,
    CANARY_PROXY_CONNECT_ORIGIN,
    CANARY_PROXY_CONNECT_PATH,
    CANARY_TRANSPORT_AUDIT_SCHEMA,
    CANARY_TRANSPORT,
    CANARY_THINKING_LEVEL_MAPPING,
    MEASUREMENT_AUTHORITY,
    OAUTH_MINIMUM_VALIDITY_SECONDS,
    ContextProbeError,
    ContextProbeObservation,
    openai_codex_credential_identity,
    validate_oauth_sse_profile,
)


def canonical(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def _b64(value: object) -> str:
    return base64.urlsafe_b64encode(canonical(value)).decode().rstrip("=")


def _access_token(account_id: str) -> str:
    return ".".join((
        _b64({"alg": "none"}),
        _b64({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": account_id,
            }
        }),
        "fixture-signature",
    ))


class FakeTransport:
    def __init__(
        self,
        *,
        fail: bool = False,
        mutate_tracked: Path | None = None,
        mutate_auth: Path | None = None,
        mutate_node: Path | None = None,
        extra_raw_request: bool = False,
        provider_reasoning_effort: str = CANARY_PROVIDER_REASONING_EFFORT,
    ) -> None:
        self.calls = 0
        self.fail = fail
        self.mutate_tracked = mutate_tracked
        self.mutate_auth = mutate_auth
        self.mutate_node = mutate_node
        self.extra_raw_request = extra_raw_request
        self.provider_reasoning_effort = provider_reasoning_effort
        self.working_directories: list[Path] = []

    async def run(self, spec, prompt):  # noqa: ANN001
        self.calls += 1
        self.working_directories.append(spec.working_directory)
        if self.fail:
            raise ContextProbeError("synthetic provider failure")
        if self.mutate_tracked is not None:
            self.mutate_tracked.write_text("drift\n", encoding="utf-8")
        if self.mutate_auth is not None:
            auth = json.loads(self.mutate_auth.read_text(encoding="utf-8"))
            auth["openai-codex"]["refresh"] = "synthetic-refresh-drift"
            self.mutate_auth.write_text(
                json.dumps(auth, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            os.chmod(self.mutate_auth, 0o600)
        if self.mutate_node is not None:
            self.mutate_node.write_bytes(b"mutated-node\n")
        rows = [
            {"kind": "extension_loaded"},
            {
                "kind": "before_provider_request",
                "provider_reasoning_effort": self.provider_reasoning_effort,
                "provider_reasoning_effort_validated": (
                    self.provider_reasoning_effort
                    == CANARY_PROVIDER_REASONING_EFFORT
                ),
            },
            {
                "kind": "raw_http_request",
                "request_id": 1,
                "method": "POST",
                "origin": "https://chatgpt.com",
                "path": "/backend-api/codex/responses",
                "query_present": False,
            },
            {"kind": "raw_http_send_headers", "request_id": 1},
            {
                "kind": "raw_http_response_headers",
                "request_id": 1,
                "status": 200,
            },
        ]
        next_request_id = 2
        if self.extra_raw_request:
            rows.append({
                "kind": "raw_http_request",
                "request_id": next_request_id,
                "method": "POST",
                "origin": "https://auth.openai.com",
                "path": "/oauth/token",
                "query_present": False,
            })
            rows.append({
                "kind": "raw_http_send_headers",
                "request_id": next_request_id,
            })
            next_request_id += 1
        for _index in range(2):
            rows.extend((
                {
                    "kind": "raw_http_request",
                    "request_id": next_request_id,
                    "method": "CONNECT",
                    "origin": "http://127.0.0.1:7890",
                    "path": "chatgpt.com:443",
                    "query_present": False,
                },
                {
                    "kind": "raw_http_send_headers",
                    "request_id": next_request_id,
                },
            ))
            next_request_id += 1
        rows.append({"kind": "after_provider_response", "status": 200})
        with spec.transport_audit_path.open("ab") as audit:
            for sequence, row in enumerate(rows, start=1):
                value = {
                    "schema": CANARY_TRANSPORT_AUDIT_SCHEMA,
                    "nonce_sha256": spec.transport_audit_nonce_sha256,
                    "sequence": sequence,
                    **row,
                }
                audit.write(canonical(value) + b"\n")
        sentinels = tuple(prompt.splitlines())
        return ContextProbeObservation(
            observed_input_tokens=350_000,
            provider_reported_output_tokens=12,
            provider_reported_total_tokens=350_012,
            provider_evidence_sha256="b" * 64,
            assistant_text="\n".join(sentinels),
            input_token_count_request_count=0,
            model_call_count=1,
            provider_response_count=1,
            retry_count=0,
            tool_call_count=0,
            cache_read_tokens=0,
            cache_write_tokens=0,
            compaction_count=0,
            session_reuse=False,
            account_id_sha256=spec.account_id_sha256,
            profile={
                "provider": spec.provider,
                "model": spec.model,
                "api": spec.api,
                "base_url": spec.base_url,
                "generation_transport": CANARY_TRANSPORT,
                "context_window_tokens": spec.context_window_tokens,
                "operational_input_cap_tokens": spec.operational_input_cap_tokens,
                "runtime_maximum_output_tokens": spec.runtime_maximum_output_tokens,
                "probe_thinking_level": CANARY_PROBE_THINKING_LEVEL,
                "posthoc_output_token_limit": spec.posthoc_output_token_limit,
                "automatic_compaction": False,
                "automatic_retry": False,
                "fresh_ephemeral_session": True,
                "credential_file_unchanged": True,
                "settings_file_sha256": spec.settings_file_sha256,
                "node_file_sha256": spec.node_file_sha256,
                "pi_installation_tree_sha256": (
                    spec.pi_installation_tree_sha256
                ),
                "pi_models_sha256": spec.pi_models_sha256,
                "pi_models_store_sha256": spec.pi_models_store_sha256,
                "transport_audit_extension_sha256": (
                    spec.transport_audit_extension_sha256
                ),
                "session_id_sha256": "e" * 64,
            },
        )


class ContextCanaryControllerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        for relative in APPARATUS_PATHS:
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"fixture {relative}\n", encoding="utf-8")
        (self.root / ".gitignore").write_text(".launch/\n", encoding="utf-8")
        self.manifest = self.root / "campaign.json"
        self.manifest.write_text(
            json.dumps({"experiment_id": "fixture-campaign"}, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        self.projection = self.root / "portfolio.json"
        self.projection.write_text('{"targets":[]}\n', encoding="utf-8")
        self.tracked = self.root / "tracked.txt"
        self.tracked.write_text("stable\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        subprocess.run(["git", "-C", str(self.root), "add", "."], check=True)
        subprocess.run(
            [
                "git", "-C", str(self.root),
                "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "commit", "-qm", "fixture",
            ],
            check=True,
        )

        launch = self.root / ".launch"
        self.config = launch / "pi-config"
        self.config.mkdir(parents=True)
        os.chmod(launch, 0o700)
        self.auth = self.config / "auth.json"
        account_id = "acct-fixture"
        self.auth.write_text(
            json.dumps({
                "openai-codex": {
                    "type": "oauth",
                    "access": _access_token(account_id),
                    "refresh": "fixture-refresh-secret",
                    "expires": (
                        int(time.time() * 1_000)
                        + (OAUTH_MINIMUM_VALIDITY_SECONDS + 7_200) * 1_000
                    ),
                    "accountId": account_id,
                }
            }, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.chmod(self.auth, 0o600)
        self.settings = self.config / "settings.json"
        self.settings.write_text(
            json.dumps({
                "transport": "sse",
                "retry": {
                    "enabled": False,
                    "maxRetries": 0,
                    "provider": {"maxRetries": 0},
                },
                "compaction": {"enabled": False},
            }, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        self.models = self.config / "models.json"
        self.models_store = self.config / "models-store.json"
        self.models.write_text('{"providers":{}}\n', encoding="utf-8")
        self.models_store.write_text('{"providers":{}}\n', encoding="utf-8")
        os.chmod(self.models, 0o600)
        os.chmod(self.models_store, 0o600)
        self.node = self.root / "node"
        self.node.write_bytes(b"fixture-node\n")
        os.chmod(self.node, 0o755)
        self.pi_root = launch / "pi-installation"
        (self.pi_root / "dist").mkdir(parents=True)
        self.pi = self.pi_root / "dist" / "cli.js"
        self.pi.write_bytes(b"fixture-pi\n")
        self.spec = ContextCanarySpec(
            campaign_root=self.root,
            campaign_id="fixture-campaign",
            manifest_path=self.manifest,
            projection_path=self.projection,
            consent_path=launch / "consent.json",
            report_path=launch / "context.json",
            attempt_path=launch / "context-attempt.json",
            transport_audit_path=launch / "context-transport-audit.jsonl",
            node_path=self.node,
            pi_path=self.pi,
            pi_config_dir=self.config,
            provider="openai-codex",
            model="gpt-5.6-sol",
            api="openai-codex-responses",
            base_url="https://chatgpt.com/backend-api",
            context_window_tokens=372_000,
            operational_input_cap_tokens=325_000,
            runtime_maximum_output_tokens=128_000,
            minimum_input_tokens=345_000,
            maximum_input_tokens=355_000,
            http_proxy="http://127.0.0.1:7890",
            https_proxy="http://127.0.0.1:7890",
            no_proxy="127.0.0.1,localhost",
        )
        self._write_consent()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _git(self, *args: str) -> str:
        return subprocess.check_output(
            ["git", "-C", str(self.root), *args],
            text=True,
        ).strip()

    def _write_consent(self, **overrides: object) -> None:
        now = datetime.now(timezone.utc)
        identity = openai_codex_credential_identity(self.config)
        from host.context_probe import canary_runtime_pins
        pins = canary_runtime_pins(
            self.node,
            self.pi,
            self.config,
            self.root / "extension" / "context-canary-audit.ts",
        )
        value: dict[str, object] = {
            "schema": CONSENT_SCHEMA,
            "campaign_id": "fixture-campaign",
            "authorization_kind": "OAUTH_CONTEXT_CAPABILITY_CANARY_ONLY",
            "capability": CANARY_CAPABILITY,
            "claim_scope": "OBSERVED_ACCEPTED_INPUT_LOWER_BOUND_ONLY",
            "provider": "openai-codex",
            "model": "gpt-5.6-sol",
            "api": "openai-codex-responses",
            "base_url": "https://chatgpt.com/backend-api",
            "generation_transport": CANARY_TRANSPORT,
            "measurement_authority": MEASUREMENT_AUTHORITY,
            "probe_thinking_level": CANARY_PROBE_THINKING_LEVEL,
            "provider_reasoning_effort": CANARY_PROVIDER_REASONING_EFFORT,
            "thinking_level_mapping": CANARY_THINKING_LEVEL_MAPPING,
            "campaign_git_head": self._git("rev-parse", "HEAD"),
            "campaign_git_tree": self._git("rev-parse", "HEAD^{tree}"),
            "manifest_sha256": hashlib.sha256(self.manifest.read_bytes()).hexdigest(),
            "apparatus_sha256": context_apparatus_sha256(self.root),
            "account_id_sha256": identity.account_id_sha256,
            "pi_settings_sha256": validate_oauth_sse_profile(self.config),
            "node_file_sha256": pins.node_file_sha256,
            "pi_installation_tree_sha256": pins.pi_installation_tree_sha256,
            "pi_models_sha256": pins.pi_models_sha256,
            "pi_models_store_sha256": pins.pi_models_store_sha256,
            "transport_audit_extension_sha256": (
                pins.transport_audit_extension_sha256
            ),
            "configured_context_window_tokens": 372_000,
            "operational_input_cap_tokens": 325_000,
            "minimum_observed_input_tokens": 345_000,
            "maximum_observed_input_tokens": 355_000,
            "maximum_input_token_count_requests": 0,
            "maximum_model_calls": 1,
            "posthoc_maximum_output_tokens": CANARY_POSTHOC_OUTPUT_TOKEN_LIMIT,
            "retry_count": 0,
            "oauth_refresh_permitted": False,
            "provider_application_request_cap": 1,
            "provider_application_method": CANARY_PROVIDER_APPLICATION_METHOD,
            "provider_application_origin": CANARY_PROVIDER_APPLICATION_ORIGIN,
            "provider_application_path": CANARY_PROVIDER_APPLICATION_PATH,
            "proxy_connect_request_minimum": 1,
            "proxy_connect_request_maximum": (
                CANARY_MAXIMUM_PROXY_CONNECT_REQUESTS
            ),
            "proxy_connect_method": CANARY_PROXY_CONNECT_METHOD,
            "proxy_connect_origin": CANARY_PROXY_CONNECT_ORIGIN,
            "proxy_connect_path": CANARY_PROXY_CONNECT_PATH,
            "acknowledges_chatgpt_account_usage": True,
            "issued_at": (now - timedelta(minutes=1)).isoformat(),
            "expires_at": (now + timedelta(hours=1)).isoformat(),
        }
        value.update(overrides)
        self.spec.consent_path.parent.mkdir(parents=True, exist_ok=True)
        self.spec.consent_path.write_bytes(canonical(value) + b"\n")

    def _run(self, transport: FakeTransport) -> dict[str, object]:
        with mock.patch(
            "host.context_canary.build_probe_prompt",
            side_effect=lambda sentinels, **_kwargs: "\n".join(sentinels),
        ):
            return run_context_canary(self.spec, transport)

    def test_preflight_is_offline_and_binds_one_oauth_attempt(self) -> None:
        report = preflight_context_canary(self.spec)
        self.assertEqual(report["status"], "READY_FOR_ONE_OAUTH_CANARY")
        self.assertTrue(report["zero_network_calls"])
        self.assertTrue(report["zero_model_calls"])
        self.assertEqual(report["input_token_count_request_cap"], 0)
        self.assertEqual(report["model_call_cap"], 1)
        self.assertEqual(
            report["oauth_minimum_validity_seconds"],
            OAUTH_MINIMUM_VALIDITY_SECONDS,
        )
        self.assertIs(report["oauth_refresh_permitted"], False)
        encoded = json.dumps(report)
        self.assertNotIn("fixture-refresh-secret", encoded)
        self.assertNotIn("credential_file_sha256", encoded)
        self.assertFalse(self.spec.attempt_path.exists())
        self.assertFalse(self.spec.report_path.exists())

    def test_legacy_pre_v6_evidence_is_ignored_and_left_byte_exact(self) -> None:
        legacy = {
            "context-canary-consent-v4.json": b"legacy-consent\n",
            "context-capability-probe-v4-attempt.json": b"legacy-attempt\n",
            "context-canary-transport-audit-v4.jsonl": b"legacy-audit\n",
            "context-capability-probe-v4.json": b"legacy-receipt\n",
            "context-canary-consent-v5.json": b"failed-ultra-consent\n",
            "context-capability-probe-v5-attempt.json": b"failed-ultra-attempt\n",
            "context-canary-transport-audit-v5.jsonl": b"failed-ultra-audit\n",
            "context-capability-probe-v5.json": b"hypothetical-v5-receipt\n",
        }
        for name, raw in legacy.items():
            path = self.spec.consent_path.parent / name
            path.write_bytes(raw)
            os.chmod(path, 0o600)

        report = preflight_context_canary(self.spec)

        self.assertEqual(report["status"], "READY_FOR_ONE_OAUTH_CANARY")
        for name, raw in legacy.items():
            path = self.spec.consent_path.parent / name
            self.assertEqual(path.read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_any_current_revision_output_blocks_preflight(self) -> None:
        for path in (
            self.spec.report_path,
            self.spec.attempt_path,
            self.spec.transport_audit_path,
        ):
            with self.subTest(path=path.name):
                path.write_bytes(b"already consumed\n")
                with self.assertRaises(ContextCanaryError):
                    preflight_context_canary(self.spec)
                path.unlink()

    def test_consent_template_binds_runtime_pins_and_defaults_ack_false(self) -> None:
        expected_fields = set(json.loads(
            self.spec.consent_path.read_text(encoding="utf-8")
        ))
        self.spec.consent_path.unlink()
        template = context_canary_consent_template(self.spec)
        self.assertIs(template["acknowledges_chatgpt_account_usage"], False)
        self.assertEqual(set(template), expected_fields)
        self.assertEqual(len(template["node_file_sha256"]), 64)
        self.assertEqual(len(template["pi_installation_tree_sha256"]), 64)

    def test_pass_is_lower_bound_redacted_and_prevents_second_attempt(self) -> None:
        transport = FakeTransport()
        report = self._run(transport)
        self.assertEqual(transport.calls, 1)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["capability"], CANARY_CAPABILITY)
        self.assertEqual(report["observed_input_tokens"], 350_000)
        self.assertEqual(report["provider_reported_output_tokens"], 12)
        self.assertIs(report["isolated_owner_only_cwd"], True)
        self.assertEqual(report["raw_http_request_count"], 3)
        self.assertEqual(report["provider_application_request_count"], 1)
        self.assertEqual(report["provider_application_send_headers_count"], 1)
        self.assertEqual(report["proxy_connect_request_count"], 2)
        self.assertEqual(report["proxy_connect_send_headers_count"], 2)
        self.assertEqual(report["before_provider_request_count"], 1)
        self.assertEqual(
            report["provider_reasoning_effort"],
            CANARY_PROVIDER_REASONING_EFFORT,
        )
        self.assertIs(report["provider_reasoning_effort_validated"], True)
        self.assertEqual(
            report["probe_thinking_level"],
            CANARY_PROBE_THINKING_LEVEL,
        )
        self.assertEqual(
            report["thinking_level_mapping"],
            CANARY_THINKING_LEVEL_MAPPING,
        )
        self.assertEqual(report["after_provider_response_count"], 1)
        self.assertNotEqual(transport.working_directories, [self.root])
        self.assertTrue(all(path != self.root for path in transport.working_directories))
        self.assertEqual(
            report["claim_scope"],
            "OBSERVED_ACCEPTED_INPUT_LOWER_BOUND_ONLY",
        )
        self.assertIs(report["one_million_context_claimed"], False)
        self.assertIs(report["oauth_refresh_during_canary"], False)
        self.assertEqual(set(report), PASS_REPORT_FIELDS)
        encoded = self.spec.report_path.read_text(encoding="utf-8")
        self.assertNotIn("pmw-frontier-context-", encoded)
        self.assertNotIn("fixture-refresh-secret", encoded)
        self.assertNotIn("credential_file_sha256", encoded)
        self.assertNotIn("acct-fixture", encoded)
        self.assertTrue(self.spec.transport_audit_path.is_file())
        self.assertEqual(
            report["transport_audit_sha256"],
            hashlib.sha256(self.spec.transport_audit_path.read_bytes()).hexdigest(),
        )
        attempt = json.loads(self.spec.attempt_path.read_text(encoding="utf-8"))
        self.assertEqual(set(attempt), PASS_ATTEMPT_FIELDS)
        self.assertEqual(attempt["status"], "PASS")
        self.assertEqual(attempt["capability"], CANARY_CAPABILITY)
        self.assertEqual(
            attempt["provider_reasoning_effort"],
            CANARY_PROVIDER_REASONING_EFFORT,
        )
        self.assertEqual(
            attempt["report_sha256"],
            hashlib.sha256(self.spec.report_path.read_bytes()).hexdigest(),
        )
        with self.assertRaises(ContextCanaryError):
            preflight_context_canary(self.spec)

    def test_transport_failure_is_durable_and_never_retried(self) -> None:
        transport = FakeTransport(fail=True)
        with self.assertRaises(ContextCanaryError):
            self._run(transport)
        self.assertEqual(transport.calls, 1)
        attempt = json.loads(self.spec.attempt_path.read_text(encoding="utf-8"))
        self.assertEqual(attempt["status"], "FAIL")
        self.assertEqual(attempt["failure_stage"], "TRANSPORT_EXECUTION_FAILURE")
        self.assertFalse(self.spec.report_path.exists())

    def test_project_level_pi_override_blocks_before_attempt(self) -> None:
        (self.root / ".pi").mkdir()
        transport = FakeTransport()
        with self.assertRaises(ContextCanaryError):
            self._run(transport)
        self.assertEqual(transport.calls, 0)
        self.assertFalse(self.spec.attempt_path.exists())

    def test_extra_raw_http_dispatch_fails_closed(self) -> None:
        transport = FakeTransport(extra_raw_request=True)
        with self.assertRaises(ContextCanaryError):
            self._run(transport)
        self.assertEqual(transport.calls, 1)
        attempt = json.loads(self.spec.attempt_path.read_text(encoding="utf-8"))
        self.assertEqual(attempt["status"], "FAIL")
        self.assertEqual(attempt["failure_stage"], "TRANSPORT_AUDIT_FAILURE")
        self.assertEqual(
            attempt["failure_transport_audit_sha256"],
            hashlib.sha256(self.spec.transport_audit_path.read_bytes()).hexdigest(),
        )
        self.assertFalse(self.spec.report_path.exists())

    def test_provider_effort_mismatch_cannot_form_pass_receipt(self) -> None:
        transport = FakeTransport(provider_reasoning_effort="ultra")
        with self.assertRaises(ContextCanaryError):
            self._run(transport)
        attempt = json.loads(self.spec.attempt_path.read_text(encoding="utf-8"))
        self.assertEqual(attempt["status"], "FAIL")
        self.assertEqual(attempt["failure_stage"], "TRANSPORT_AUDIT_FAILURE")
        self.assertFalse(self.spec.report_path.exists())

    def test_node_runtime_drift_after_provider_fails_receipt(self) -> None:
        transport = FakeTransport(mutate_node=self.node)
        with self.assertRaises(ContextCanaryError):
            self._run(transport)
        self.assertEqual(transport.calls, 1)
        attempt = json.loads(self.spec.attempt_path.read_text(encoding="utf-8"))
        self.assertEqual(attempt["status"], "FAIL")
        self.assertFalse(self.spec.report_path.exists())
        with self.assertRaises(ContextCanaryError):
            self._run(transport)
        self.assertEqual(transport.calls, 1)

    def test_stale_or_broadened_consent_blocks_before_attempt(self) -> None:
        self._write_consent(maximum_model_calls=2)
        transport = FakeTransport()
        with self.assertRaises(ContextCanaryError):
            self._run(transport)
        self.assertEqual(transport.calls, 0)
        self.assertFalse(self.spec.attempt_path.exists())

    def test_boolean_cannot_satisfy_integer_transport_consent_cap(self) -> None:
        self._write_consent(provider_application_request_cap=True)
        transport = FakeTransport()
        with self.assertRaises(ContextCanaryError):
            self._run(transport)
        self.assertEqual(transport.calls, 0)
        self.assertFalse(self.spec.attempt_path.exists())

    def test_sse_profile_drift_blocks_before_attempt(self) -> None:
        settings = json.loads(self.settings.read_text(encoding="utf-8"))
        settings["transport"] = "auto"
        self.settings.write_text(json.dumps(settings) + "\n", encoding="utf-8")
        transport = FakeTransport()
        with self.assertRaises(ContextCanaryError):
            self._run(transport)
        self.assertEqual(transport.calls, 0)
        self.assertFalse(self.spec.attempt_path.exists())

    def test_tracked_state_drift_after_provider_pass_fails_receipt(self) -> None:
        transport = FakeTransport(mutate_tracked=self.tracked)
        with self.assertRaises(ContextCanaryError):
            self._run(transport)
        self.assertEqual(transport.calls, 1)
        attempt = json.loads(self.spec.attempt_path.read_text(encoding="utf-8"))
        self.assertEqual(attempt["status"], "FAIL")
        self.assertFalse(self.spec.report_path.exists())

    def test_oauth_refresh_or_rewrite_during_canary_fails_receipt(self) -> None:
        transport = FakeTransport(mutate_auth=self.auth)
        with self.assertRaises(ContextCanaryError):
            self._run(transport)
        self.assertEqual(transport.calls, 1)
        attempt = json.loads(self.spec.attempt_path.read_text(encoding="utf-8"))
        self.assertEqual(attempt["status"], "FAIL")
        encoded = self.spec.attempt_path.read_text(encoding="utf-8")
        self.assertNotIn("synthetic-refresh-drift", encoded)
        self.assertNotIn("credential_file_sha256", encoded)
        self.assertFalse(self.spec.report_path.exists())

    def test_consent_schema_lists_exact_controller_fields(self) -> None:
        schema_path = (
            Path(__file__).resolve().parents[1]
            / "schemas"
            / "context-canary-consent.schema.json"
        )
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        consent = json.loads(self.spec.consent_path.read_text(encoding="utf-8"))
        self.assertEqual(set(schema["required"]), set(consent))
        self.assertEqual(
            schema["properties"]["schema"]["const"],
            CONSENT_SCHEMA,
        )
        self.assertNotIn("credential_file_sha256", schema["properties"])
        self.assertIn("extension/context-canary-audit.ts", APPARATUS_PATHS)
        extension = (
            Path(__file__).resolve().parents[1]
            / "extension"
            / "context-status.ts"
        ).read_text(encoding="utf-8")
        # Historical canary control remains separately testable, but the v7
        # runtime extension must no longer consume its receipt as authority.
        self.assertNotIn("RECEIPT_SCHEMA", extension)
        self.assertIn(
            'const AUTHORITY_SCHEMA = "PMW_CONTEXT_AUTHORITY_1";',
            extension,
        )


if __name__ == "__main__":
    unittest.main()
