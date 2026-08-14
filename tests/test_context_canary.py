from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from host.context_canary import (
    APPARATUS_PATHS,
    CONSENT_SCHEMA,
    PASS_ATTEMPT_FIELDS,
    ContextCanaryError,
    ContextCanarySpec,
    context_apparatus_sha256,
    preflight_context_canary,
    run_context_canary,
)
from host.context_probe import ContextProbeError, ContextProbeObservation


def canonical(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


class FakeTransport:
    def __init__(self, *, fail: bool = False, mutate: Path | None = None) -> None:
        self.calls = 0
        self.fail = fail
        self.mutate = mutate

    async def run(self, spec, prompt):  # noqa: ANN001
        self.calls += 1
        if self.fail:
            raise ContextProbeError("synthetic provider failure")
        if self.mutate is not None:
            self.mutate.write_text("drift\n", encoding="utf-8")
        sentinels = tuple(prompt.splitlines())
        return ContextProbeObservation(
            observed_input_tokens=900_000,
            generation_reported_input_tokens=900_000,
            generation_input_sha256="a" * 64,
            provider_evidence_sha256="b" * 64,
            assistant_text="\n".join(sentinels),
            input_token_count_request_count=1,
            model_call_count=1,
            provider_response_count=1,
            retry_count=0,
            tool_call_count=0,
            cache_read_tokens=0,
            cache_write_tokens=None,
            compaction_count=0,
            session_reuse=False,
            provider_status=200,
            profile={
                "provider": spec.provider,
                "model": spec.model,
                "api": spec.api,
                "base_url": spec.base_url,
                "generation_transport": "DIRECT_OPENAI_RESPONSES_HOST_V1",
                "context_window_tokens": spec.context_window_tokens,
                "runtime_maximum_output_tokens": spec.runtime_maximum_output_tokens,
                "probe_maximum_output_tokens": 256,
                "probe_reasoning_effort": "none",
                "automatic_compaction": False,
                "tls_ca_bundle_path": str(spec.tls_ca_bundle_path),
                "tls_ca_bundle_sha256": spec.tls_ca_bundle_sha256,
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
        self.config = self.root / "pi-config"
        self.config.mkdir()
        self.auth = self.config / "auth.json"
        self.auth.write_text(
            '{"openai":{"type":"api_key","key":"sk-fixture-not-real"}}\n',
            encoding="utf-8",
        )
        self.ca_bundle = self.root / "fixture-ca.pem"
        self.ca_bundle.write_text(
            "-----BEGIN CERTIFICATE-----\nfixture-only\n-----END CERTIFICATE-----\n",
            encoding="ascii",
        )
        self.ca_sha256 = hashlib.sha256(self.ca_bundle.read_bytes()).hexdigest()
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
        self.spec = ContextCanarySpec(
            campaign_root=self.root,
            campaign_id="fixture-campaign",
            manifest_path=self.manifest,
            projection_path=self.projection,
            consent_path=launch / "consent.json",
            report_path=launch / "context.json",
            attempt_path=launch / "context-attempt.json",
            pi_path=self.root / "pi.js",
            pi_config_dir=self.config,
            provider="openai",
            model="gpt-5.6-sol",
            api="openai-responses",
            base_url="https://api.openai.com/v1",
            context_window_tokens=1_050_000,
            runtime_maximum_output_tokens=128_000,
            minimum_input_tokens=895_000,
            maximum_input_tokens=905_000,
            http_proxy="http://127.0.0.1:7890",
            https_proxy="http://127.0.0.1:7890",
            no_proxy="127.0.0.1,localhost",
            tls_ca_bundle_path=self.ca_bundle,
            tls_ca_bundle_sha256=self.ca_sha256,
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
        value: dict[str, object] = {
            "schema": CONSENT_SCHEMA,
            "campaign_id": "fixture-campaign",
            "authorization_kind": "CONTEXT_CAPABILITY_CANARY_ONLY",
            "provider": "openai",
            "model": "gpt-5.6-sol",
            "api": "openai-responses",
            "base_url": "https://api.openai.com/v1",
            "campaign_git_head": self._git("rev-parse", "HEAD"),
            "campaign_git_tree": self._git("rev-parse", "HEAD^{tree}"),
            "manifest_sha256": hashlib.sha256(self.manifest.read_bytes()).hexdigest(),
            "apparatus_sha256": context_apparatus_sha256(self.root),
            "credential_file_sha256": hashlib.sha256(self.auth.read_bytes()).hexdigest(),
            "tls_ca_bundle_path": str(self.ca_bundle),
            "tls_ca_bundle_sha256": self.ca_sha256,
            "maximum_input_token_count_requests": 1,
            "maximum_model_calls": 1,
            "maximum_output_tokens": 256,
            "retry_count": 0,
            "acknowledges_provider_usage_billing": True,
            "issued_at": (now - timedelta(minutes=1)).isoformat(),
            "expires_at": (now + timedelta(hours=1)).isoformat(),
        }
        value.update(overrides)
        self.spec.consent_path.parent.mkdir(parents=True, exist_ok=True)
        self.spec.consent_path.write_bytes(canonical(value) + b"\n")

    def test_preflight_is_read_only_and_binds_one_charged_attempt(self) -> None:
        report = preflight_context_canary(self.spec)
        self.assertEqual(report["status"], "READY_FOR_ONE_CHARGED_CANARY")
        self.assertTrue(report["zero_network_calls"])
        self.assertTrue(report["zero_model_calls"])
        self.assertEqual(report["model_call_cap"], 1)
        self.assertEqual(report["tls_ca_bundle_sha256"], self.ca_sha256)
        self.assertFalse(self.spec.attempt_path.exists())
        self.assertFalse(self.spec.report_path.exists())

    def test_campaign_and_readiness_hash_the_same_apparatus(self) -> None:
        import importlib.util

        readiness_path = Path(__file__).resolve().parents[1] / "scripts" / "readiness.py"
        module_spec = importlib.util.spec_from_file_location(
            "frontier_readiness_for_canary_test",
            readiness_path,
        )
        assert module_spec is not None and module_spec.loader is not None
        module = importlib.util.module_from_spec(module_spec)
        module_spec.loader.exec_module(module)
        self.assertEqual(
            tuple(path.relative_to(module.ROOT).as_posix() for path in module.CONTEXT_APPARATUS_PATHS),
            APPARATUS_PATHS,
        )

    def test_pass_writes_only_hashes_and_prevents_a_second_attempt(self) -> None:
        transport = FakeTransport()
        with mock.patch(
            "host.context_canary.build_probe_prompt",
            side_effect=lambda sentinels, **_kwargs: "\n".join(sentinels),
        ):
            report = run_context_canary(self.spec, transport)
        self.assertEqual(transport.calls, 1)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["tls_ca_bundle_path"], str(self.ca_bundle))
        self.assertEqual(report["tls_ca_bundle_sha256"], self.ca_sha256)
        encoded = self.spec.report_path.read_text(encoding="utf-8")
        self.assertNotIn("pmw-frontier-context-", encoded)
        attempt = json.loads(self.spec.attempt_path.read_text(encoding="utf-8"))
        self.assertEqual(set(attempt), PASS_ATTEMPT_FIELDS)
        self.assertEqual(attempt["status"], "PASS")
        self.assertEqual(
            attempt["report_sha256"],
            hashlib.sha256(self.spec.report_path.read_bytes()).hexdigest(),
        )
        with self.assertRaises(ContextCanaryError):
            preflight_context_canary(self.spec)

    def test_transport_failure_is_durable_and_never_retried(self) -> None:
        transport = FakeTransport(fail=True)
        with (
            mock.patch(
                "host.context_canary.build_probe_prompt",
                side_effect=lambda sentinels, **_kwargs: "\n".join(sentinels),
            ),
            self.assertRaises(ContextCanaryError),
        ):
            run_context_canary(self.spec, transport)
        self.assertEqual(transport.calls, 1)
        attempt = json.loads(self.spec.attempt_path.read_text(encoding="utf-8"))
        self.assertEqual(attempt["status"], "FAIL")
        self.assertFalse(self.spec.report_path.exists())
        with self.assertRaises(ContextCanaryError):
            run_context_canary(self.spec, transport)
        self.assertEqual(transport.calls, 1)

    def test_stale_consent_blocks_before_transport(self) -> None:
        self._write_consent(maximum_model_calls=2)
        transport = FakeTransport()
        with self.assertRaises(ContextCanaryError):
            run_context_canary(self.spec, transport)
        self.assertEqual(transport.calls, 0)
        self.assertFalse(self.spec.attempt_path.exists())

    def test_ca_identity_drift_blocks_before_attempt_or_transport(self) -> None:
        self._write_consent(tls_ca_bundle_sha256="0" * 64)
        transport = FakeTransport()
        with self.assertRaises(ContextCanaryError):
            run_context_canary(self.spec, transport)
        self.assertEqual(transport.calls, 0)
        self.assertFalse(self.spec.attempt_path.exists())

    def test_tracked_state_drift_after_provider_pass_fails_receipt(self) -> None:
        transport = FakeTransport(mutate=self.tracked)
        with (
            mock.patch(
                "host.context_canary.build_probe_prompt",
                side_effect=lambda sentinels, **_kwargs: "\n".join(sentinels),
            ),
            self.assertRaises(ContextCanaryError),
        ):
            run_context_canary(self.spec, transport)
        self.assertEqual(transport.calls, 1)
        attempt = json.loads(self.spec.attempt_path.read_text(encoding="utf-8"))
        self.assertEqual(attempt["status"], "FAIL")
        self.assertFalse(self.spec.report_path.exists())


if __name__ == "__main__":
    unittest.main()
