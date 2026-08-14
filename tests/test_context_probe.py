from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from host.context_probe import (
    ContextProbeError,
    ContextProbeObservation,
    ContextProbeSpec,
    DirectOpenAIContextProbeTransport,
    build_probe_prompt,
    direct_openai_credential_sha256,
    validate_probe_observation,
)


def spec(**overrides: object) -> ContextProbeSpec:
    values: dict[str, object] = {
        "pi_path": Path("/not-read/pi"),
        "pi_config_dir": Path("/not-read/config"),
        "provider": "openai",
        "model": "gpt-5.6-sol",
        "api": "openai-responses",
        "base_url": "https://api.openai.com/v1",
        "credential_file_sha256": "c" * 64,
        "context_window_tokens": 1_050_000,
        "runtime_maximum_output_tokens": 128_000,
        "minimum_input_tokens": 895_000,
        "maximum_input_tokens": 905_000,
        "http_proxy": "http://127.0.0.1:7890",
        "https_proxy": "http://127.0.0.1:7890",
        "no_proxy": "127.0.0.1,localhost",
        "tls_ca_bundle_path": Path("/not-read/fixture-ca.pem"),
        "tls_ca_bundle_sha256": "d" * 64,
    }
    values.update(overrides)
    return ContextProbeSpec(**values)  # type: ignore[arg-type]


def observation(sentinels: tuple[str, str, str], **overrides: object) -> ContextProbeObservation:
    values: dict[str, object] = {
        "observed_input_tokens": 900_000,
        "generation_reported_input_tokens": 900_000,
        "generation_input_sha256": "a" * 64,
        "provider_evidence_sha256": "b" * 64,
        "assistant_text": "\n".join(sentinels),
        "input_token_count_request_count": 1,
        "model_call_count": 1,
        "provider_response_count": 1,
        "retry_count": 0,
        "tool_call_count": 0,
        "cache_read_tokens": 0,
        "cache_write_tokens": None,
        "compaction_count": 0,
        "session_reuse": False,
        "provider_status": 200,
        "profile": {
            "provider": "openai",
            "model": "gpt-5.6-sol",
            "api": "openai-responses",
            "base_url": "https://api.openai.com/v1",
            "generation_transport": "DIRECT_OPENAI_RESPONSES_HOST_V1",
            "context_window_tokens": 1_050_000,
            "runtime_maximum_output_tokens": 128_000,
            "probe_maximum_output_tokens": 256,
            "probe_reasoning_effort": "none",
            "automatic_compaction": False,
            "tls_ca_bundle_path": "/not-read/fixture-ca.pem",
            "tls_ca_bundle_sha256": "d" * 64,
        },
    }
    values.update(overrides)
    return ContextProbeObservation(**values)  # type: ignore[arg-type]


class _Response:
    def __init__(self, url: str, body: bytes, status: int = 200) -> None:
        self.status = status
        self._url = url
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def geturl(self) -> str:
        return self._url

    def read(self, limit: int) -> bytes:
        return self._body[:limit]

    def __iter__(self):
        return iter(self._body.splitlines(keepends=True))


class _CountOnlyOpener:
    def __init__(self, count: int) -> None:
        self.count = count
        self.urls: list[str] = []

    def open(self, request, timeout):  # noqa: ANN001
        self.urls.append(request.full_url)
        if request.full_url.endswith("/responses/input_tokens"):
            return _Response(
                request.full_url,
                json.dumps({
                    "object": "response.input_tokens",
                    "input_tokens": self.count,
                }).encode(),
            )
        raise AssertionError("generation must not be reached")


def completed_stream(
    sentinels: tuple[str, str, str], **response_overrides: object
) -> bytes:
    completed: dict[str, object] = {
        "id": "resp_fixture",
        "object": "response",
        "status": "completed",
        "model": "gpt-5.6-sol",
        "error": None,
        "incomplete_details": None,
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "\n".join(sentinels)}],
            }
        ],
        "usage": {
            "input_tokens": 900_000,
            "input_tokens_details": {"cached_tokens": 0},
            "output_tokens": 12,
            "total_tokens": 900_012,
        },
    }
    completed.update(response_overrides)
    events = (
        b": keepalive\n\n",
        b"data: " + json.dumps({
            "type": "response.output_text.delta",
            "delta": "\n".join(sentinels),
        }).encode() + b"\n\n",
        b"data: " + json.dumps({
            "type": "response.completed",
            "response": completed,
        }).encode() + b"\n\n",
        b"data: [DONE]\n\n",
    )
    return b"".join(events)


class _ScriptedOpener:
    def __init__(self, generation_body: bytes) -> None:
        self.generation_body = generation_body
        self.calls: list[dict[str, object]] = []

    def open(self, request, timeout):  # noqa: ANN001
        self.calls.append({
            "url": request.full_url,
            "timeout": timeout,
            "method": request.method,
            "body": json.loads(request.data),
        })
        if request.full_url.endswith("/responses/input_tokens"):
            return _Response(
                request.full_url,
                json.dumps({
                    "object": "response.input_tokens",
                    "input_tokens": 900_000,
                }).encode(),
            )
        if request.full_url.endswith("/responses"):
            return _Response(request.full_url, self.generation_body)
        raise AssertionError(f"unexpected URL: {request.full_url}")


class ContextProbeTests(unittest.TestCase):
    def test_opener_uses_and_rechecks_the_pinned_ca_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            ca = Path(temporary) / "ca.pem"
            ca.write_bytes(b"fixture CA bytes\n")
            digest = hashlib.sha256(ca.read_bytes()).hexdigest()
            selected = spec(
                tls_ca_bundle_path=ca,
                tls_ca_bundle_sha256=digest,
            )
            transport = DirectOpenAIContextProbeTransport()
            with (
                mock.patch(
                    "host.context_probe.ssl.create_default_context",
                    return_value=mock.sentinel.ssl_context,
                ) as create_context,
                mock.patch(
                    "host.context_probe.urllib.request.build_opener",
                    return_value=mock.sentinel.opener,
                ),
            ):
                self.assertIs(transport._opener(selected), mock.sentinel.opener)
            create_context.assert_called_once_with(cafile=str(ca))

            ca.write_bytes(b"drifted CA bytes\n")
            with self.assertRaisesRegex(ContextProbeError, "identity drifted"):
                transport._opener(selected)

    def test_prompt_places_three_sentinels_near_ten_fifty_ninety_percent(self) -> None:
        sentinels = ("alpha", "beta", "gamma")
        prompt = build_probe_prompt(sentinels, filler_token_units=10_000)
        positions = [prompt.index(item) / len(prompt) for item in sentinels]
        for observed, expected in zip(positions, (0.1, 0.5, 0.9), strict=True):
            self.assertAlmostEqual(observed, expected, delta=0.02)

    def test_validation_retains_only_hashes_and_usage_agreement(self) -> None:
        sentinels = ("secret-one", "secret-two", "secret-three")
        facts = validate_probe_observation(spec(), sentinels, observation(sentinels))
        self.assertEqual(facts["generation_reported_input_tokens"], 900_000)
        self.assertTrue(facts["input_token_count_matches_generation"])
        self.assertEqual(
            facts["measurement_authority"],
            "OPENAI_RESPONSES_PROVIDER_REPORTED_USAGE",
        )
        self.assertEqual(
            [row["position"] for row in facts["sentinels"]],
            ["TEN_PERCENT", "MIDDLE", "NINETY_PERCENT"],
        )
        encoded = json.dumps(facts)
        for raw in sentinels:
            self.assertNotIn(raw, encoded)
        self.assertEqual(
            facts["sentinels"][0]["expected_sha256"],
            hashlib.sha256(sentinels[0].encode()).hexdigest(),
        )

    def test_validation_fails_closed_on_usage_cache_tool_or_recall_drift(self) -> None:
        sentinels = ("one", "two", "three")
        invalid = (
            {"generation_reported_input_tokens": 899_999},
            {"cache_read_tokens": 1},
            {"cache_write_tokens": 0},
            {"tool_call_count": 1},
            {"assistant_text": "one\ntwo\nwrong"},
        )
        for overrides in invalid:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ContextProbeError):
                    validate_probe_observation(
                        spec(), sentinels, observation(sentinels, **overrides)
                    )

    def test_failed_or_out_of_range_count_cannot_reach_generation(self) -> None:
        selected = spec(minimum_input_tokens=10, maximum_input_tokens=20)
        opener = _CountOnlyOpener(count=9)
        transport = DirectOpenAIContextProbeTransport()
        with (
            mock.patch(
                "host.context_probe._load_direct_openai_api_key",
                return_value=("not-a-real-key", selected.credential_file_sha256),
            ),
            mock.patch.object(transport, "_opener", return_value=opener),
            self.assertRaises(ContextProbeError),
        ):
            transport._run_blocking(selected, "small in-memory prompt")
        self.assertEqual(
            opener.urls,
            ["https://api.openai.com/v1/responses/input_tokens"],
        )

    def test_direct_transport_count_then_generation_happy_path_is_exact(self) -> None:
        sentinels = ("sentinel-one", "sentinel-two", "sentinel-three")
        selected = spec()
        opener = _ScriptedOpener(completed_stream(sentinels))
        transport = DirectOpenAIContextProbeTransport()
        with (
            mock.patch(
                "host.context_probe._load_direct_openai_api_key",
                return_value=("not-a-real-key", selected.credential_file_sha256),
            ),
            mock.patch.object(transport, "_opener", return_value=opener),
        ):
            observed = transport._run_blocking(
                selected, "fixture prompt containing all sentinels"
            )
        self.assertEqual(
            [call["url"] for call in opener.calls],
            [
                "https://api.openai.com/v1/responses/input_tokens",
                "https://api.openai.com/v1/responses",
            ],
        )
        counted, generated = (call["body"] for call in opener.calls)
        for key in ("model", "input", "reasoning", "truncation", "parallel_tool_calls"):
            self.assertEqual(counted[key], generated[key])
        self.assertEqual(generated["max_output_tokens"], 256)
        self.assertEqual(generated["stream"], True)
        self.assertEqual(generated["store"], False)
        self.assertEqual(generated["prompt_cache_options"], {"mode": "explicit"})
        self.assertEqual(observed.assistant_text, "\n".join(sentinels))
        self.assertEqual(observed.generation_reported_input_tokens, 900_000)
        self.assertEqual(observed.cache_read_tokens, 0)
        self.assertIsNone(observed.cache_write_tokens)
        self.assertEqual(observed.model_call_count, 1)
        self.assertEqual(observed.retry_count, 0)

    def test_direct_transport_fails_closed_on_usage_or_completion_drift(self) -> None:
        sentinels = ("one", "two", "three")
        valid_usage = {
            "input_tokens": 900_000,
            "input_tokens_details": {"cached_tokens": 0},
        }
        invalid_responses = {
            "missing_details": {"usage": {"input_tokens": 900_000}},
            "cached": {"usage": {
                "input_tokens": 900_000,
                "input_tokens_details": {"cached_tokens": 1},
            }},
            "wrong_model": {"model": "gpt-5.6-luna", "usage": valid_usage},
            "wrong_status": {"status": "incomplete", "usage": valid_usage},
            "error": {"error": {"code": "fixture"}, "usage": valid_usage},
            "incomplete": {
                "incomplete_details": {"reason": "max_output_tokens"},
                "usage": valid_usage,
            },
        }
        for label, overrides in invalid_responses.items():
            with self.subTest(label=label):
                selected = spec()
                opener = _ScriptedOpener(completed_stream(sentinels, **overrides))
                transport = DirectOpenAIContextProbeTransport()
                with (
                    mock.patch(
                        "host.context_probe._load_direct_openai_api_key",
                        return_value=(
                            "not-a-real-key", selected.credential_file_sha256
                        ),
                    ),
                    mock.patch.object(transport, "_opener", return_value=opener),
                    self.assertRaises(ContextProbeError),
                ):
                    transport._run_blocking(selected, "fixture")
                self.assertEqual(len(opener.calls), 2)

    def test_credential_drift_blocks_before_any_http_request(self) -> None:
        selected = spec()
        transport = DirectOpenAIContextProbeTransport()
        opener = mock.Mock()
        with (
            mock.patch(
                "host.context_probe._load_direct_openai_api_key",
                return_value=("not-a-real-key", "d" * 64),
            ),
            mock.patch.object(transport, "_opener", return_value=opener) as open_factory,
            self.assertRaisesRegex(ContextProbeError, "credential identity drifted"),
        ):
            transport._run_blocking(selected, "fixture")
        open_factory.assert_not_called()
        opener.open.assert_not_called()

    def test_direct_credential_shape_is_exact_and_returns_only_a_digest(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary)
            auth = config / "auth.json"
            body = b'{"openai":{"type":"api_key","key":"sk-test-literal"}}\n'
            auth.write_bytes(body)
            self.assertEqual(
                direct_openai_credential_sha256(config),
                hashlib.sha256(body).hexdigest(),
            )
            for invalid in (
                {},
                {"openai": {"type": "api_key", "key": "$OPENAI_API_KEY"}},
                {"openai": {"type": "api_key", "key": "sk-${OPENAI_API_KEY}"}},
                {"openai": {"type": "api_key", "key": "sk test"}},
                {
                    "openai": {"type": "api_key", "key": "sk-test"},
                    "extra": {},
                },
            ):
                auth.write_text(json.dumps(invalid) + "\n", encoding="utf-8")
                with self.assertRaises(ContextProbeError):
                    direct_openai_credential_sha256(config)

    def test_exact_recall_rejects_whitespace_decorated_sentinels(self) -> None:
        sentinels = ("one", "two", "three")
        for assistant_text in (
            " one\ntwo\nthree",
            "one\ntwo \nthree",
            "one\ntwo\nthree\n\n",
        ):
            with self.subTest(assistant_text=assistant_text):
                with self.assertRaises(ContextProbeError):
                    validate_probe_observation(
                        spec(),
                        sentinels,
                        observation(sentinels, assistant_text=assistant_text),
                    )


if __name__ == "__main__":
    unittest.main()
