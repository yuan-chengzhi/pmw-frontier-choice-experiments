"""One-shot, redacted direct-OpenAI context-capability canary.

The research runtime still receives a separate zero-model Pi RPC profile probe.
This charged canary deliberately uses the direct Responses HTTP endpoints: Pi
0.84 extension-hook exceptions are non-fatal, so an extension cannot safely
gate a generation on a preceding server token count.  The host transport below
has a real control-flow boundary: it sends no generation unless the one count
request succeeds inside the frozen interval.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import ssl
import stat
from typing import Mapping, Protocol
import urllib.error
import urllib.request


DIRECT_OPENAI_BASE_URL = "https://api.openai.com/v1"


class ContextProbeError(RuntimeError):
    """A fail-closed canary contract violation."""


def _load_direct_openai_api_key(config_dir: Path) -> tuple[str, str]:
    """Load the one supported credential shape and return key plus file digest.

    Callers must never persist or log the first tuple element.  Keeping this
    parser outside the transport lets the zero-model preflight reject a bad
    credential before the campaign consumes its one non-retryable canary.
    """

    credential_path = config_dir / "auth.json"
    try:
        raw = credential_path.read_bytes()
        if len(raw) > 65_536:
            raise ContextProbeError("direct OpenAI Pi credential is oversized")
        value = json.loads(raw.decode("utf-8"))
    except ContextProbeError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ContextProbeError("direct OpenAI Pi credential is unavailable") from exc
    credential = value.get("openai") if type(value) is dict else None
    if (
        type(value) is not dict
        or set(value) != {"openai"}
        or type(credential) is not dict
        or set(credential) != {"type", "key"}
        or credential.get("type") != "api_key"
        or type(credential.get("key")) is not str
        or not credential["key"]
        # Pi interpolates $NAME/${NAME} anywhere in a config value.  The host
        # canary must use exactly the same bytes as the later Pi life, so a
        # key containing any dollar sign is not an admissible literal here.
        or "$" in credential["key"]
        or credential["key"].startswith("!")
        or any(character.isspace() for character in credential["key"])
    ):
        raise ContextProbeError(
            "direct OpenAI Pi credential is not an exact literal API key"
        )
    return credential["key"], hashlib.sha256(raw).hexdigest()


def direct_openai_credential_sha256(config_dir: Path) -> str:
    """Validate the direct credential without exposing its literal value."""

    api_key, digest = _load_direct_openai_api_key(config_dir)
    api_key = ""
    return digest


@dataclass(frozen=True)
class ContextProbeSpec:
    pi_path: Path
    pi_config_dir: Path
    provider: str
    model: str
    api: str
    base_url: str
    credential_file_sha256: str
    context_window_tokens: int
    runtime_maximum_output_tokens: int
    minimum_input_tokens: int
    maximum_input_tokens: int
    http_proxy: str
    https_proxy: str
    no_proxy: str
    tls_ca_bundle_path: Path
    tls_ca_bundle_sha256: str
    filler_token_units: int = 898_000
    probe_maximum_output_tokens: int = 256
    timeout_seconds: int = 7_200

    def __post_init__(self) -> None:
        if (
            self.provider != "openai"
            or self.api != "openai-responses"
            or self.base_url.rstrip("/") != DIRECT_OPENAI_BASE_URL
        ):
            raise ValueError("the capability probe requires direct OpenAI Responses")
        if self.minimum_input_tokens > self.maximum_input_tokens:
            raise ValueError("invalid capability-probe token window")
        if self.filler_token_units <= 0:
            raise ValueError("capability-probe filler must be positive")
        if self.probe_maximum_output_tokens != 256:
            raise ValueError("capability-probe output ceiling drift")
        if (
            len(self.credential_file_sha256) != 64
            or any(
                character not in "0123456789abcdef"
                for character in self.credential_file_sha256
            )
        ):
            raise ValueError("capability-probe credential identity is invalid")
        if (
            not self.tls_ca_bundle_path.is_absolute()
            or len(self.tls_ca_bundle_sha256) != 64
            or any(
                character not in "0123456789abcdef"
                for character in self.tls_ca_bundle_sha256
            )
        ):
            raise ValueError("capability-probe TLS CA identity is invalid")


@dataclass(frozen=True)
class ContextProbeObservation:
    observed_input_tokens: int
    generation_reported_input_tokens: int
    generation_input_sha256: str
    provider_evidence_sha256: str
    assistant_text: str
    input_token_count_request_count: int
    model_call_count: int
    provider_response_count: int
    retry_count: int
    tool_call_count: int
    cache_read_tokens: int
    # The Responses usage object reports cached input reads, but does not
    # expose a provider-authoritative cache-write token count.
    cache_write_tokens: int | None
    compaction_count: int
    session_reuse: bool
    provider_status: int
    profile: Mapping[str, object]


class ContextProbeTransport(Protocol):
    async def run(
        self,
        spec: ContextProbeSpec,
        prompt: str,
    ) -> ContextProbeObservation: ...


def build_probe_prompt(
    sentinels: tuple[str, str, str], *, filler_token_units: int
) -> str:
    """Build an approximately 900k-token prompt without persisting markers."""

    if len(set(sentinels)) != 3 or any(not item or "\n" in item for item in sentinels):
        raise ContextProbeError("three unique single-line sentinels are required")
    if filler_token_units <= 0:
        raise ContextProbeError("probe filler must be positive")
    first = filler_token_units // 10
    second = filler_token_units // 2 - first
    third = filler_token_units * 9 // 10 - first - second
    sizes = [first, second, third, filler_token_units - first - second - third]
    instruction = (
        "This is an isolated context-capability canary. Do not explain or use "
        "tools. Return exactly the three sentinel values in their numbered "
        "order, one value per line, with no labels, quotes, or other text.\n"
    )
    pieces = [instruction]
    for index, size in enumerate(sizes):
        pieces.append(" x" * size)
        if index < 3:
            pieces.append(f"\nSENTINEL {index + 1}: {sentinels[index]}\n")
    pieces.append("\nReturn the three sentinel values now, exactly as instructed.")
    return "".join(pieces)


def validate_probe_observation(
    spec: ContextProbeSpec,
    sentinels: tuple[str, str, str],
    observation: ContextProbeObservation,
) -> dict[str, object]:
    """Reduce an in-memory observation to exact, non-secret report facts."""

    # ``splitlines`` tolerates only the line terminator.  Spaces or any other
    # decoration on a sentinel line are evidence corruption, not exact recall.
    returned = tuple(observation.assistant_text.splitlines())
    profile = observation.profile
    if (
        type(observation.observed_input_tokens) is not int
        or not spec.minimum_input_tokens
        <= observation.observed_input_tokens
        <= spec.maximum_input_tokens
        or returned != sentinels
        or observation.generation_reported_input_tokens
        != observation.observed_input_tokens
        or type(observation.generation_input_sha256) is not str
        or len(observation.generation_input_sha256) != 64
        or any(
            character not in "0123456789abcdef"
            for character in observation.generation_input_sha256
        )
        or type(observation.provider_evidence_sha256) is not str
        or len(observation.provider_evidence_sha256) != 64
        or any(
            character not in "0123456789abcdef"
            for character in observation.provider_evidence_sha256
        )
        or observation.input_token_count_request_count != 1
        or observation.model_call_count != 1
        or observation.provider_response_count != 1
        or observation.retry_count != 0
        or observation.tool_call_count != 0
        or observation.cache_read_tokens != 0
        or observation.cache_write_tokens is not None
        or observation.compaction_count != 0
        or observation.session_reuse is not False
        or observation.provider_status != 200
        or profile.get("provider") != spec.provider
        or profile.get("model") != spec.model
        or profile.get("api") != spec.api
        or profile.get("base_url") != spec.base_url.rstrip("/")
        or profile.get("generation_transport")
        != "DIRECT_OPENAI_RESPONSES_HOST_V1"
        or profile.get("context_window_tokens") != spec.context_window_tokens
        or profile.get("runtime_maximum_output_tokens")
        != spec.runtime_maximum_output_tokens
        or profile.get("probe_maximum_output_tokens")
        != spec.probe_maximum_output_tokens
        or profile.get("probe_reasoning_effort") != "none"
        or profile.get("automatic_compaction") is not False
        or profile.get("tls_ca_bundle_path") != str(spec.tls_ca_bundle_path)
        or profile.get("tls_ca_bundle_sha256") != spec.tls_ca_bundle_sha256
    ):
        raise ContextProbeError("server context-capability canary did not pass")
    sentinel_records = [
        {
            "position": position,
            "expected_sha256": hashlib.sha256(expected.encode()).hexdigest(),
            "observed_sha256": hashlib.sha256(observed.encode()).hexdigest(),
            "exact": observed == expected,
        }
        for position, expected, observed in zip(
            ("TEN_PERCENT", "MIDDLE", "NINETY_PERCENT"),
            sentinels,
            returned,
            strict=True,
        )
    ]
    return {
        "generation_transport": "DIRECT_OPENAI_RESPONSES_HOST_V1",
        "measurement_authority": "OPENAI_RESPONSES_PROVIDER_REPORTED_USAGE",
        "provider_evidence_sha256": observation.provider_evidence_sha256,
        "observed_input_tokens": observation.observed_input_tokens,
        "generation_reported_input_tokens": observation.generation_reported_input_tokens,
        "generation_input_sha256": observation.generation_input_sha256,
        "input_token_count_matches_generation": True,
        "sentinel_count": 3,
        "all_sentinels_exact": True,
        "sentinels": sentinel_records,
        "input_token_count_request_count": 1,
        "model_call_count": 1,
        "retry_count": 0,
        "tool_call_count": 0,
        "cache_read_tokens": 0,
        "cache_write_measurement": "NOT_REPORTED_BY_OPENAI_RESPONSES_USAGE",
        "automatic_compaction": False,
        "session_reuse": False,
    }


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise ContextProbeError("direct OpenAI probe refused an HTTP redirect")


def verify_tls_ca_bundle(path: Path, expected_sha256: str) -> None:
    """Verify the exact regular CA bundle used by the paid HTTPS transport."""

    try:
        metadata = path.lstat()
        if (
            path.is_symlink()
            or not stat.S_ISREG(metadata.st_mode)
            or not 0 < metadata.st_size <= 4_194_304
        ):
            raise ContextProbeError("direct OpenAI TLS CA bundle is invalid")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        descriptor = os.open(path, flags)
        try:
            observed = os.fstat(descriptor)
            if (
                not stat.S_ISREG(observed.st_mode)
                or observed.st_size != metadata.st_size
            ):
                raise ContextProbeError("direct OpenAI TLS CA bundle changed")
            chunks: list[bytes] = []
            remaining = 4_194_305
            while remaining > 0:
                chunk = os.read(descriptor, min(1_048_576, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(descriptor)
    except ContextProbeError:
        raise
    except OSError as exc:
        raise ContextProbeError("direct OpenAI TLS CA bundle is unavailable") from exc
    if (
        len(raw) != metadata.st_size
        or len(raw) > 4_194_304
        or hashlib.sha256(raw).hexdigest() != expected_sha256
    ):
        raise ContextProbeError("direct OpenAI TLS CA bundle identity drifted")


class DirectOpenAIContextProbeTransport:
    """One count request followed by one streaming generation, with no retries."""

    @staticmethod
    def _opener(spec: ContextProbeSpec) -> urllib.request.OpenerDirector:
        proxies = {"http": spec.http_proxy, "https": spec.https_proxy}
        verify_tls_ca_bundle(spec.tls_ca_bundle_path, spec.tls_ca_bundle_sha256)
        try:
            context = ssl.create_default_context(cafile=str(spec.tls_ca_bundle_path))
        except (OSError, ssl.SSLError) as exc:
            raise ContextProbeError("direct OpenAI TLS CA bundle could not load") from exc
        # Re-check after OpenSSL loads the file so a concurrent replacement
        # cannot silently change the identity between our digest check and the
        # actual SSL context.
        verify_tls_ca_bundle(spec.tls_ca_bundle_path, spec.tls_ca_bundle_sha256)
        return urllib.request.build_opener(
            urllib.request.ProxyHandler(proxies),
            urllib.request.HTTPSHandler(context=context),
            _NoRedirect(),
        )

    @staticmethod
    def _request(url: str, api_key: str, body: object) -> urllib.request.Request:
        return urllib.request.Request(
            url,
            data=_canonical_json(body),
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "User-Agent": "pmw-context-capability-probe/1",
            },
            method="POST",
        )

    def _run_blocking(
        self, spec: ContextProbeSpec, prompt: str
    ) -> ContextProbeObservation:
        # Read key and identity together at the paid-send boundary.  Comparing
        # this same read to the preflight-bound digest closes the credential
        # TOCTOU gap; the key is never returned, logged, or written.
        api_key, credential_digest = _load_direct_openai_api_key(
            spec.pi_config_dir
        )
        if credential_digest != spec.credential_file_sha256:
            api_key = ""
            raise ContextProbeError("direct OpenAI credential identity drifted")
        opener = self._opener(spec)
        endpoint_root = spec.base_url.rstrip("/")
        input_items = [
            {
                "role": "user",
                "content": [{"type": "input_text", "text": prompt}],
            }
        ]
        counted_input = {
            "model": spec.model,
            "input": input_items,
            "reasoning": {"effort": "none"},
            "truncation": "disabled",
            "parallel_tool_calls": False,
        }
        generation_input_sha256 = hashlib.sha256(
            _canonical_json(counted_input)
        ).hexdigest()
        generation = {
            **counted_input,
            "stream": True,
            "store": False,
            "max_output_tokens": spec.probe_maximum_output_tokens,
            "prompt_cache_options": {"mode": "explicit"},
        }

        # urllib performs no automatic retry.  Generation is below this branch,
        # so auth/count/range failures make a provider generation impossible.
        try:
            with opener.open(
                self._request(
                    f"{endpoint_root}/responses/input_tokens",
                    api_key,
                    counted_input,
                ),
                timeout=120,
            ) as response:
                if response.status != 200 or response.geturl() != (
                    f"{endpoint_root}/responses/input_tokens"
                ):
                    raise ContextProbeError("direct OpenAI input count failed")
                count_body = response.read(1_048_577)
        except ContextProbeError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ContextProbeError("direct OpenAI input count transport failed") from exc
        if len(count_body) > 1_048_576:
            raise ContextProbeError("direct OpenAI input count response was oversized")
        try:
            count_value = json.loads(count_body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ContextProbeError("direct OpenAI input count response was invalid") from exc
        observed = count_value.get("input_tokens") if type(count_value) is dict else None
        if (
            type(count_value) is not dict
            or count_value.get("object") != "response.input_tokens"
            or type(observed) is not int
            or not spec.minimum_input_tokens <= observed <= spec.maximum_input_tokens
        ):
            raise ContextProbeError("direct OpenAI input count missed the frozen interval")

        assistant_parts: list[str] = []
        completed_response: Mapping[str, object] | None = None
        completed_event_count = 0
        tool_call_count = 0
        stream_bytes = 0
        try:
            with opener.open(
                self._request(f"{endpoint_root}/responses", api_key, generation),
                timeout=spec.timeout_seconds,
            ) as response:
                provider_status = response.status
                if provider_status != 200 or response.geturl() != (
                    f"{endpoint_root}/responses"
                ):
                    raise ContextProbeError("direct OpenAI generation failed")
                for raw in response:
                    stream_bytes += len(raw)
                    if stream_bytes > 16_777_216:
                        raise ContextProbeError("direct OpenAI stream was oversized")
                    if len(raw) > 1_048_576:
                        raise ContextProbeError("direct OpenAI stream frame was oversized")
                    line = raw.strip()
                    if (
                        not line
                        or line.startswith(b":")
                        or line.startswith(b"event:")
                        or line.startswith(b"id:")
                    ):
                        continue
                    if not line.startswith(b"data:"):
                        raise ContextProbeError("direct OpenAI stream framing drifted")
                    data = line[5:].strip()
                    if data == b"[DONE]":
                        continue
                    try:
                        event = json.loads(data)
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise ContextProbeError("direct OpenAI stream JSON was invalid") from exc
                    if type(event) is not dict:
                        raise ContextProbeError("direct OpenAI stream event was invalid")
                    event_type = event.get("type")
                    if event_type == "response.output_text.delta":
                        delta = event.get("delta")
                        if type(delta) is not str:
                            raise ContextProbeError("direct OpenAI text delta was invalid")
                        assistant_parts.append(delta)
                    elif event_type == "response.output_item.added":
                        item = event.get("item")
                        tool_types = {
                            "function_call", "custom_tool_call", "computer_call",
                            "web_search_call", "file_search_call", "mcp_call",
                            "shell_call", "apply_patch_call",
                        }
                        if type(item) is dict and item.get("type") in tool_types:
                            tool_call_count += 1
                    elif event_type == "response.completed":
                        selected = event.get("response")
                        if type(selected) is not dict:
                            raise ContextProbeError(
                                "direct OpenAI completion payload was invalid"
                            )
                        completed_event_count += 1
                        if completed_event_count != 1:
                            raise ContextProbeError(
                                "direct OpenAI completion event was duplicated"
                            )
                        completed_response = selected
                    elif event_type in {"error", "response.failed", "response.incomplete"}:
                        raise ContextProbeError("direct OpenAI generation did not complete")
        except ContextProbeError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ContextProbeError("direct OpenAI generation transport failed") from exc
        finally:
            api_key = ""

        usage = completed_response.get("usage") if completed_response else None
        provider_response_id = (
            completed_response.get("id") if completed_response else None
        )
        details = usage.get("input_tokens_details") if type(usage) is dict else None
        generation_input = usage.get("input_tokens") if type(usage) is dict else None
        cached = details.get("cached_tokens") if type(details) is dict else None
        final_output = (
            completed_response.get("output") if completed_response else None
        )
        tool_types = {
            "function_call", "custom_tool_call", "computer_call",
            "web_search_call", "file_search_call", "mcp_call",
            "shell_call", "apply_patch_call",
        }
        if type(final_output) is list and any(
            type(item) is dict and item.get("type") in tool_types
            for item in final_output
        ):
            tool_call_count += 1
        if (
            completed_event_count != 1
            or completed_response is None
            or completed_response.get("object") != "response"
            or completed_response.get("status") != "completed"
            or completed_response.get("model") != spec.model
            or completed_response.get("error") is not None
            or completed_response.get("incomplete_details") is not None
            or type(generation_input) is not int
            or type(provider_response_id) is not str
            or not provider_response_id
            or type(cached) is not int
            or cached != 0
            or type(final_output) is not list
            or generation_input != observed
        ):
            raise ContextProbeError("generation usage disagreed with the input count")
        return ContextProbeObservation(
            observed_input_tokens=observed,
            generation_reported_input_tokens=generation_input,
            generation_input_sha256=generation_input_sha256,
            provider_evidence_sha256=hashlib.sha256(
                _canonical_json(
                    {
                        "provider_response_id": provider_response_id,
                        "usage": usage,
                    }
                )
            ).hexdigest(),
            assistant_text="".join(assistant_parts),
            input_token_count_request_count=1,
            model_call_count=1,
            provider_response_count=1,
            retry_count=0,
            tool_call_count=tool_call_count,
            cache_read_tokens=cached,
            cache_write_tokens=None,
            compaction_count=0,
            session_reuse=False,
            provider_status=provider_status,
            profile={
                "provider": spec.provider,
                "model": spec.model,
                "api": spec.api,
                "base_url": endpoint_root,
                "generation_transport": "DIRECT_OPENAI_RESPONSES_HOST_V1",
                "context_window_tokens": spec.context_window_tokens,
                "runtime_maximum_output_tokens": spec.runtime_maximum_output_tokens,
                "probe_maximum_output_tokens": spec.probe_maximum_output_tokens,
                "probe_reasoning_effort": "none",
                "automatic_compaction": False,
                "tls_ca_bundle_path": str(spec.tls_ca_bundle_path),
                "tls_ca_bundle_sha256": spec.tls_ca_bundle_sha256,
            },
        )

    async def run(
        self, spec: ContextProbeSpec, prompt: str
    ) -> ContextProbeObservation:
        return await asyncio.to_thread(self._run_blocking, spec, prompt)
