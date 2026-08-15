"""One-shot OpenAI Codex OAuth context-capability canary.

The canary deliberately uses the same Pi RPC provider family as the research
life: ``openai-codex`` over the ChatGPT account OAuth credential.  It never
calls the direct OpenAI API and it has no input-token-count request.  A
successful terminal Pi message supplies the provider-reported usage after the
single generation; consequently the receipt is a lower-bound observation, not
an advance guarantee and not evidence for a one-million-token window.

Importing this module and validating a profile are zero-network operations.
Only :class:`PiOAuthContextProbeTransport` starts Pi and can reach the provider.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import time
from typing import Any, Mapping, Protocol


OPENAI_CODEX_BASE_URL = "https://chatgpt.com/backend-api"
CANARY_CAPABILITY = "OAUTH_CODEX_345K_INPUT_ACCEPTED_WITH_LITERAL_MAX_EFFORT"
CANARY_TRANSPORT = "PI_RPC_OPENAI_CODEX_OAUTH_SSE"
MEASUREMENT_AUTHORITY = "OPENAI_CODEX_PROVIDER_REPORTED_USAGE"
CANARY_PROBE_THINKING_LEVEL = "max"
CANARY_PROVIDER_REASONING_EFFORT = "max"
CANARY_THINKING_LEVEL_MAPPING = "PI_MAX_TO_PROVIDER_MAX_IDENTITY"
CONFIGURED_CONTEXT_WINDOW_TOKENS = 372_000
OPERATIONAL_INPUT_CAP_TOKENS = 325_000
CANARY_MINIMUM_INPUT_TOKENS = 345_000
CANARY_MAXIMUM_INPUT_TOKENS = 355_000
CANARY_FILLER_TOKEN_UNITS = 348_000
CANARY_POSTHOC_OUTPUT_TOKEN_LIMIT = 512
CANARY_TRANSPORT_AUDIT_SCHEMA = "PMW_CANARY_TRANSPORT_AUDIT_EVENT_4"
CANARY_PROVIDER_APPLICATION_METHOD = "POST"
CANARY_PROVIDER_APPLICATION_ORIGIN = "https://chatgpt.com"
CANARY_PROVIDER_APPLICATION_PATH = "/backend-api/codex/responses"
CANARY_PROXY_CONNECT_METHOD = "CONNECT"
CANARY_PROXY_CONNECT_ORIGIN = "http://127.0.0.1:7890"
CANARY_PROXY_CONNECT_PATH = "chatgpt.com:443"
CANARY_MAXIMUM_PROXY_CONNECT_REQUESTS = 8
CANARY_NO_PROXY = "127.0.0.1,localhost"
CANARY_TIMEOUT_SECONDS = 7_200
M01_MAXIMUM_WALL_SECONDS = 15_600
OAUTH_VALIDITY_SAFETY_SECONDS = 3_600
OAUTH_MINIMUM_VALIDITY_SECONDS = (
    CANARY_TIMEOUT_SECONDS
    + M01_MAXIMUM_WALL_SECONDS
    + OAUTH_VALIDITY_SAFETY_SECONDS
)
_ACCOUNT_HASH_DOMAIN = b"PMW_OPENAI_CODEX_ACCOUNT_ID_1\0"
_CANARY_SYSTEM_PROMPT = (
    "You are executing an isolated context-acceptance canary. Follow the user "
    "instruction exactly. Do not explain and do not attempt to use tools."
)


class ContextProbeError(RuntimeError):
    """A fail-closed canary contract violation."""


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ContextProbeError("probe value is not canonical JSON") from exc


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _sha256_regular_file(path: Path, *, owner_only: bool = False) -> str:
    """Hash one immutable runtime file through a no-follow descriptor."""

    try:
        metadata = path.lstat()
        if (
            path.is_symlink()
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or (owner_only and (
                metadata.st_uid != os.getuid() or metadata.st_mode & 0o077
            ))
        ):
            raise ContextProbeError("canary runtime file identity is invalid")
        descriptor = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            observed = os.fstat(descriptor)
            if (
                not stat.S_ISREG(observed.st_mode)
                or observed.st_dev != metadata.st_dev
                or observed.st_ino != metadata.st_ino
                or observed.st_size != metadata.st_size
            ):
                raise ContextProbeError("canary runtime file changed while opening")
            digest = hashlib.sha256()
            while chunk := os.read(descriptor, 1_048_576):
                digest.update(chunk)
            final = os.fstat(descriptor)
            if (
                final.st_dev != observed.st_dev
                or final.st_ino != observed.st_ino
                or final.st_size != observed.st_size
                or final.st_mtime_ns != observed.st_mtime_ns
            ):
                raise ContextProbeError("canary runtime file changed while hashing")
        finally:
            os.close(descriptor)
    except ContextProbeError:
        raise
    except OSError as exc:
        raise ContextProbeError("canary runtime file is unavailable") from exc
    return digest.hexdigest()


def _sha256_pi_installation_tree(root: Path) -> str:
    """Use the same names/modes/content tree commitment as M01 runtime."""

    try:
        resolved = root.resolve(strict=True)
        if not resolved.is_dir() or root.is_symlink():
            raise ContextProbeError("Pi installation root is invalid")
        digest = hashlib.sha256(b"PMW_PI_RUNTIME_TREE_V1\0")
        for path in sorted(
            resolved.rglob("*"),
            key=lambda item: item.relative_to(resolved).as_posix(),
        ):
            relative = path.relative_to(resolved).as_posix().encode("utf-8")
            metadata = path.lstat()
            mode = str(metadata.st_mode & 0o7777).encode("ascii")
            if path.is_symlink():
                kind = b"L"
                payload = os.readlink(path).encode("utf-8")
            elif path.is_dir():
                kind = b"D"
                payload = b""
            elif path.is_file():
                kind = b"F"
                payload = bytes.fromhex(_sha256_regular_file(path))
            else:
                raise ContextProbeError("unsupported Pi installation entry")
            for field in (kind, mode, relative, payload):
                digest.update(len(field).to_bytes(8, "big"))
                digest.update(field)
    except ContextProbeError:
        raise
    except OSError as exc:
        raise ContextProbeError("Pi installation tree is unavailable") from exc
    return digest.hexdigest()


def _read_regular_file(
    path: Path,
    *,
    maximum_bytes: int,
    owner_only: bool = False,
) -> bytes:
    try:
        metadata = path.lstat()
        if (
            path.is_symlink()
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or not 0 < metadata.st_size <= maximum_bytes
            or metadata.st_uid != os.getuid()
            or (owner_only and metadata.st_mode & 0o077)
        ):
            raise ContextProbeError("Pi profile file identity is invalid")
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
                or observed.st_dev != metadata.st_dev
                or observed.st_ino != metadata.st_ino
                or observed.st_size != metadata.st_size
            ):
                raise ContextProbeError("Pi profile file changed while opening")
            chunks: list[bytes] = []
            remaining = maximum_bytes + 1
            while remaining > 0:
                chunk = os.read(descriptor, min(65_536, remaining))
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
        raise ContextProbeError("Pi profile file is unavailable") from exc
    if len(raw) != metadata.st_size or len(raw) > maximum_bytes:
        raise ContextProbeError("Pi profile file changed while reading")
    return raw


def _strict_json_object(raw: bytes, label: str) -> dict[str, Any]:
    def pairs(rows: list[tuple[str, object]]) -> dict[str, object]:
        value: dict[str, object] = {}
        for key, item in rows:
            if key in value:
                raise ContextProbeError(f"{label} contains a duplicate key")
            value[key] = item
        return value

    try:
        value = json.loads(raw, object_pairs_hook=pairs)
    except ContextProbeError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ContextProbeError(f"{label} is invalid") from exc
    if type(value) is not dict:
        raise ContextProbeError(f"{label} must be an object")
    _canonical_json(value)
    return value


def _jwt_account_id(access_token: str) -> str:
    """Extract only the account identity needed to bind the OAuth credential."""

    try:
        pieces = access_token.split(".")
        if len(pieces) != 3 or len(pieces[1]) > 65_536:
            raise ValueError("invalid JWT shape")
        encoded = pieces[1] + "=" * (-len(pieces[1]) % 4)
        payload_raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
        payload = _strict_json_object(payload_raw, "OpenAI Codex access token")
        auth = payload.get("https://api.openai.com/auth")
        account_id = auth.get("chatgpt_account_id") if type(auth) is dict else None
    except (UnicodeError, ValueError, TypeError, binascii.Error) as exc:
        raise ContextProbeError("OpenAI Codex access token identity is invalid") from exc
    if type(account_id) is not str or not account_id:
        raise ContextProbeError("OpenAI Codex access token lacks an account identity")
    return account_id


@dataclass(frozen=True)
class OAuthCredentialIdentity:
    account_id_sha256: str
    credential_file_sha256: str
    expires_at_milliseconds: int


@dataclass(frozen=True)
class CanaryRuntimePins:
    node_file_sha256: str
    pi_installation_tree_sha256: str
    pi_models_sha256: str
    pi_models_store_sha256: str
    transport_audit_extension_sha256: str


def canary_runtime_pins(
    node_path: Path,
    pi_path: Path,
    config_dir: Path,
    transport_audit_extension_path: Path,
) -> CanaryRuntimePins:
    """Recompute every non-secret runtime identity shared with M01."""

    try:
        pi_root = pi_path.parent.parent.resolve(strict=True)
        if pi_path.resolve(strict=True) != pi_root / "dist" / "cli.js":
            raise ContextProbeError("Pi canary entrypoint is not installation CLI")
        return CanaryRuntimePins(
            node_file_sha256=_sha256_regular_file(node_path),
            pi_installation_tree_sha256=_sha256_pi_installation_tree(pi_root),
            pi_models_sha256=_sha256_regular_file(
                config_dir / "models.json", owner_only=True
            ),
            pi_models_store_sha256=_sha256_regular_file(
                config_dir / "models-store.json", owner_only=True
            ),
            transport_audit_extension_sha256=_sha256_regular_file(
                transport_audit_extension_path
            ),
        )
    except ContextProbeError:
        raise
    except OSError as exc:
        raise ContextProbeError("canary runtime identity is unavailable") from exc


def openai_codex_credential_identity(
    config_dir: Path,
    *,
    minimum_validity_seconds: int = OAUTH_MINIMUM_VALIDITY_SECONDS,
) -> OAuthCredentialIdentity:
    """Validate the stored OAuth credential without returning any secret.

    The whole-file digest is an in-memory TOCTOU pin.  Receipts persist only
    ``account_id_sha256``.  Requiring enough lifetime for the canary, the M01
    wall bound, and a safety margin makes an in-canary refresh both unnecessary
    and a contract failure rather than a silently changing treatment.
    """

    if type(minimum_validity_seconds) is not int or minimum_validity_seconds < 0:
        raise ContextProbeError("OAuth validity requirement is invalid")
    raw = _read_regular_file(
        config_dir / "auth.json",
        maximum_bytes=65_536,
        owner_only=True,
    )
    value = _strict_json_object(raw, "OpenAI Codex OAuth credential")
    credential = value.get("openai-codex")
    if (
        set(value) != {"openai-codex"}
        or type(credential) is not dict
        or set(credential) != {"type", "access", "refresh", "expires", "accountId"}
        or credential.get("type") != "oauth"
        or type(credential.get("access")) is not str
        or not credential["access"]
        or type(credential.get("refresh")) is not str
        or not credential["refresh"]
        or type(credential.get("accountId")) is not str
        or not credential["accountId"]
        or type(credential.get("expires")) is not int
    ):
        raise ContextProbeError("OpenAI Codex OAuth credential shape is invalid")
    token_account_id = _jwt_account_id(credential["access"])
    if token_account_id != credential["accountId"]:
        raise ContextProbeError("OpenAI Codex OAuth account identity disagrees")
    expires_at = credential["expires"]
    required_until = int(time.time() * 1_000) + minimum_validity_seconds * 1_000
    if expires_at < required_until:
        raise ContextProbeError("OpenAI Codex OAuth credential expires too soon")
    return OAuthCredentialIdentity(
        account_id_sha256=hashlib.sha256(
            _ACCOUNT_HASH_DOMAIN + token_account_id.encode("utf-8")
        ).hexdigest(),
        credential_file_sha256=hashlib.sha256(raw).hexdigest(),
        expires_at_milliseconds=expires_at,
    )


def openai_codex_account_id_sha256(config_dir: Path) -> str:
    """Return the sole credential-derived identifier permitted in receipts."""

    return openai_codex_credential_identity(config_dir).account_id_sha256


def validate_oauth_sse_profile(config_dir: Path) -> str:
    """Require the profile policy that makes the single Pi request auditable."""

    raw = _read_regular_file(
        config_dir / "settings.json",
        maximum_bytes=65_536,
    )
    value = _strict_json_object(raw, "Pi settings")
    if value != {
        "transport": "sse",
        "retry": {
            "enabled": False,
            "maxRetries": 0,
            "provider": {"maxRetries": 0},
        },
        "compaction": {"enabled": False},
    }:
        raise ContextProbeError(
            "Pi OAuth canary profile must pin SSE and disable retry/compaction"
        )
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class ContextProbeSpec:
    node_path: Path
    pi_path: Path
    pi_config_dir: Path
    working_directory: Path
    transport_audit_extension_path: Path
    transport_audit_path: Path
    transport_audit_nonce_sha256: str
    provider: str
    model: str
    api: str
    base_url: str
    credential_file_sha256: str
    account_id_sha256: str
    settings_file_sha256: str
    node_file_sha256: str
    pi_installation_tree_sha256: str
    pi_models_sha256: str
    pi_models_store_sha256: str
    transport_audit_extension_sha256: str
    context_window_tokens: int
    operational_input_cap_tokens: int
    runtime_maximum_output_tokens: int
    minimum_input_tokens: int
    maximum_input_tokens: int
    http_proxy: str
    https_proxy: str
    no_proxy: str
    filler_token_units: int = CANARY_FILLER_TOKEN_UNITS
    posthoc_output_token_limit: int = CANARY_POSTHOC_OUTPUT_TOKEN_LIMIT
    timeout_seconds: int = CANARY_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        if (
            self.provider != "openai-codex"
            or self.model != "gpt-5.6-sol"
            or self.api != "openai-codex-responses"
            or self.base_url.rstrip("/") != OPENAI_CODEX_BASE_URL
        ):
            raise ValueError(
                "the capability probe requires gpt-5.6-sol over OpenAI Codex OAuth"
            )
        if self.context_window_tokens != CONFIGURED_CONTEXT_WINDOW_TOKENS:
            raise ValueError("OAuth Codex configured context window drift")
        if self.operational_input_cap_tokens != OPERATIONAL_INPUT_CAP_TOKENS:
            raise ValueError("OAuth Codex operational input cap drift")
        if (
            self.minimum_input_tokens,
            self.maximum_input_tokens,
        ) != (CANARY_MINIMUM_INPUT_TOKENS, CANARY_MAXIMUM_INPUT_TOKENS):
            raise ValueError("OAuth Codex capability interval drift")
        if self.filler_token_units != CANARY_FILLER_TOKEN_UNITS:
            raise ValueError("OAuth Codex canary filler drift")
        if self.posthoc_output_token_limit != CANARY_POSTHOC_OUTPUT_TOKEN_LIMIT:
            raise ValueError("OAuth Codex post-hoc output limit drift")
        if self.timeout_seconds != CANARY_TIMEOUT_SECONDS:
            raise ValueError("OAuth Codex canary timeout drift")
        if (
            self.http_proxy != CANARY_PROXY_CONNECT_ORIGIN
            or self.https_proxy != CANARY_PROXY_CONNECT_ORIGIN
            or self.no_proxy != CANARY_NO_PROXY
        ):
            raise ValueError("OAuth Codex canary proxy routing drift")
        for digest in (
            self.credential_file_sha256,
            self.account_id_sha256,
            self.settings_file_sha256,
            self.node_file_sha256,
            self.pi_installation_tree_sha256,
            self.pi_models_sha256,
            self.pi_models_store_sha256,
            self.transport_audit_extension_sha256,
            self.transport_audit_nonce_sha256,
        ):
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError("OAuth Codex canary identity digest is invalid")
        if not all(path.is_absolute() for path in (
            self.working_directory,
            self.transport_audit_extension_path,
            self.transport_audit_path,
        )):
            raise ValueError("OAuth Codex canary runtime paths must be absolute")


@dataclass(frozen=True)
class ContextProbeObservation:
    observed_input_tokens: int
    provider_reported_output_tokens: int
    provider_reported_total_tokens: int
    provider_evidence_sha256: str
    assistant_text: str
    input_token_count_request_count: int
    model_call_count: int
    provider_response_count: int
    retry_count: int
    tool_call_count: int
    cache_read_tokens: int
    cache_write_tokens: int
    compaction_count: int
    session_reuse: bool
    account_id_sha256: str
    profile: Mapping[str, object]


class ContextProbeTransport(Protocol):
    async def run(
        self,
        spec: ContextProbeSpec,
        prompt: str,
    ) -> ContextProbeObservation: ...


def _validate_transport_audit_raw(
    raw: bytes, *, expected_nonce_sha256: str | None
) -> dict[str, object]:
    try:
        lines = raw.splitlines()
        rows = [
            _strict_json_object(line, "canary transport audit event")
            for line in lines
            if line
        ]
    except (UnicodeError, ValueError) as exc:
        raise ContextProbeError("canary transport audit is invalid") from exc
    # One application POST is permitted.  Undici's proxy dispatcher may open
    # more than one identical local CONNECT tunnel while establishing or
    # unwinding that single logical dispatch.  Keep a finite bound so a noisy
    # or adversarial trace cannot be admitted accidentally.
    maximum_proxy_connect_requests = CANARY_MAXIMUM_PROXY_CONNECT_REQUESTS
    maximum_audit_events = 4 * (maximum_proxy_connect_requests + 1) + 4
    if not rows or len(rows) > maximum_audit_events:
        raise ContextProbeError("canary transport audit event count is invalid")
    if expected_nonce_sha256 is None:
        candidate_nonce = rows[0].get("nonce_sha256")
        if (
            type(candidate_nonce) is not str
            or len(candidate_nonce) != 64
            or any(c not in "0123456789abcdef" for c in candidate_nonce)
        ):
            raise ContextProbeError("canary transport audit nonce is invalid")
        expected_nonce_sha256 = candidate_nonce
    common = {"schema", "nonce_sha256", "sequence", "kind"}
    for sequence, row in enumerate(rows, start=1):
        kind = row.get("kind")
        expected = common
        if kind == "raw_http_request":
            expected = common | {
                "request_id", "method", "origin", "path", "query_present"
            }
        elif kind in {"raw_http_send_headers", "raw_http_request_error"}:
            expected = common | {"request_id"}
        elif kind == "raw_http_response_headers":
            expected = common | {"request_id", "status"}
        elif kind == "before_provider_request":
            expected = common | {
                "provider_reasoning_effort",
                "provider_reasoning_effort_validated",
            }
        elif kind == "after_provider_response":
            expected = common | {"status"}
        elif kind not in {
            "extension_loaded",
            "session_shutdown",
        }:
            raise ContextProbeError("canary transport audit event kind is invalid")
        if (
            set(row) != expected
            or row.get("schema") != CANARY_TRANSPORT_AUDIT_SCHEMA
            or row.get("nonce_sha256") != expected_nonce_sha256
            or type(row.get("sequence")) is not int
            or row.get("sequence") != sequence
            or (
                kind == "raw_http_request"
                and (
                    type(row.get("request_id")) is not int
                    or row["request_id"] <= 0
                    or type(row.get("query_present")) is not bool
                )
            )
            or (
                kind in {
                    "raw_http_send_headers",
                    "raw_http_response_headers",
                    "raw_http_request_error",
                }
                and (
                    type(row.get("request_id")) is not int
                    or row["request_id"] <= 0
                )
            )
            or (
                kind == "raw_http_response_headers"
                and type(row.get("status")) is not int
            )
            or (
                kind == "before_provider_request"
                and (
                    row.get("provider_reasoning_effort")
                    != CANARY_PROVIDER_REASONING_EFFORT
                    or row.get("provider_reasoning_effort_validated") is not True
                )
            )
        ):
            raise ContextProbeError("canary transport audit event binding is invalid")

    def selected(kind: str) -> list[dict[str, Any]]:
        return [row for row in rows if row.get("kind") == kind]

    loaded = selected("extension_loaded")
    before = selected("before_provider_request")
    raw_requests = selected("raw_http_request")
    raw_send_headers = selected("raw_http_send_headers")
    raw_response_headers = selected("raw_http_response_headers")
    raw_request_errors = selected("raw_http_request_error")
    after = selected("after_provider_response")
    shutdown = selected("session_shutdown")
    provider_method = CANARY_PROVIDER_APPLICATION_METHOD
    provider_origin = CANARY_PROVIDER_APPLICATION_ORIGIN
    provider_path = CANARY_PROVIDER_APPLICATION_PATH
    proxy_method = CANARY_PROXY_CONNECT_METHOD
    proxy_origin = CANARY_PROXY_CONNECT_ORIGIN
    proxy_path = CANARY_PROXY_CONNECT_PATH
    provider_application_requests = [
        row
        for row in raw_requests
        if row.get("method") == provider_method
        and row.get("origin") == provider_origin
        and row.get("path") == provider_path
        and row.get("query_present") is False
    ]
    proxy_connect_requests = [
        row
        for row in raw_requests
        if row.get("method") == proxy_method
        and row.get("origin") == proxy_origin
        and row.get("path") == proxy_path
        and row.get("query_present") is False
    ]
    admitted_raw_sequences = {
        row["sequence"]
        for row in provider_application_requests + proxy_connect_requests
    }
    disallowed_raw_requests = [
        row for row in raw_requests if row["sequence"] not in admitted_raw_sequences
    ]
    request_ids = [row.get("request_id") for row in raw_requests]
    created_by_id = {
        row["request_id"]: row
        for row in raw_requests
        if type(row.get("request_id")) is int
    }
    lifecycle_rows = raw_send_headers + raw_response_headers + raw_request_errors
    application_request_id = (
        provider_application_requests[0].get("request_id")
        if len(provider_application_requests) == 1
        else None
    )
    application_send_headers = [
        row for row in raw_send_headers
        if row.get("request_id") == application_request_id
    ]
    application_response_headers = [
        row for row in raw_response_headers
        if row.get("request_id") == application_request_id
    ]
    application_errors = [
        row for row in raw_request_errors
        if row.get("request_id") == application_request_id
    ]
    proxy_request_ids = {row["request_id"] for row in proxy_connect_requests}
    proxy_send_headers = [
        row for row in raw_send_headers if row.get("request_id") in proxy_request_ids
    ]
    proxy_response_headers = [
        row for row in raw_response_headers
        if row.get("request_id") in proxy_request_ids
    ]
    proxy_errors = [
        row for row in raw_request_errors if row.get("request_id") in proxy_request_ids
    ]
    if (
        len(loaded) != 1
        or len(before) != 1
        or request_ids != list(range(1, len(raw_requests) + 1))
        or len(created_by_id) != len(raw_requests)
        or len(provider_application_requests) != 1
        or not 1 <= len(proxy_connect_requests) <= maximum_proxy_connect_requests
        or len(raw_requests)
        != len(provider_application_requests) + len(proxy_connect_requests)
        or disallowed_raw_requests
        or any(row.get("request_id") not in created_by_id for row in lifecycle_rows)
        or any(
            created_by_id[lifecycle["request_id"]]["sequence"]
            >= lifecycle["sequence"]
            for lifecycle in lifecycle_rows
        )
        or len(application_send_headers) != 1
        or len(application_response_headers) != 1
        or type(application_response_headers[0].get("status")) is not int
        or not 200 <= application_response_headers[0]["status"] < 300
        or len(application_errors) > 1
        or len(after) != 1
        or any(row["sequence"] <= after[0]["sequence"] for row in application_errors)
        or len(proxy_send_headers) != len(proxy_connect_requests)
        or any(
            sum(
                row.get("request_id") == proxy_request["request_id"]
                for row in proxy_send_headers
            )
            != 1
            for proxy_request in proxy_connect_requests
        )
        or proxy_response_headers
        or len(proxy_errors) > len(proxy_connect_requests)
        or any(
            sum(
                row.get("request_id") == proxy_request["request_id"]
                for row in proxy_errors
            )
            > 1
            for proxy_request in proxy_connect_requests
        )
        or any(
            error["sequence"]
            <= next(
                row["sequence"]
                for row in proxy_send_headers
                if row.get("request_id") == error.get("request_id")
            )
            for error in proxy_errors
        )
        or type(after[0].get("status")) is not int
        or not 200 <= after[0]["status"] < 300
        or after[0]["status"] != application_response_headers[0]["status"]
        or len(shutdown) > 1
        or rows[0].get("kind") != "extension_loaded"
        or before[0]["sequence"] >= provider_application_requests[0]["sequence"]
        or provider_application_requests[0]["sequence"]
        >= application_send_headers[0]["sequence"]
        or application_send_headers[0]["sequence"]
        >= application_response_headers[0]["sequence"]
        or application_response_headers[0]["sequence"] >= after[0]["sequence"]
        or any(
            row["sequence"] <= before[0]["sequence"]
            for row in proxy_connect_requests
        )
        or (shutdown and shutdown[0]["sequence"] != len(rows))
    ):
        raise ContextProbeError("canary transport audit did not prove one dispatch")
    return {
        "transport_audit_schema": CANARY_TRANSPORT_AUDIT_SCHEMA,
        "transport_audit_sha256": hashlib.sha256(raw).hexdigest(),
        "before_provider_request_count": 1,
        "provider_reasoning_effort": CANARY_PROVIDER_REASONING_EFFORT,
        "provider_reasoning_effort_validated": True,
        "after_provider_response_count": 1,
        "raw_http_event_count": len(lifecycle_rows) + len(raw_requests),
        "raw_http_request_count": len(raw_requests),
        "provider_application_request_count": 1,
        "provider_application_send_headers_count": 1,
        "provider_application_response_headers_count": 1,
        "provider_application_response_status": application_response_headers[0][
            "status"
        ],
        "provider_application_post_response_error_count": len(application_errors),
        "provider_application_method": provider_method,
        "provider_application_origin": provider_origin,
        "provider_application_path": provider_path,
        "proxy_connect_request_count": len(proxy_connect_requests),
        "proxy_connect_send_headers_count": len(proxy_send_headers),
        "proxy_connect_response_headers_count": 0,
        "proxy_connect_request_error_count": len(proxy_errors),
        "proxy_connect_request_maximum": maximum_proxy_connect_requests,
        "proxy_connect_method": proxy_method,
        "proxy_connect_origin": proxy_origin,
        "proxy_connect_path": proxy_path,
        "disallowed_raw_http_request_count": 0,
    }


def validate_transport_audit(spec: ContextProbeSpec) -> dict[str, object]:
    """Validate logical hooks and every raw Undici dispatch without secrets."""

    raw = _read_regular_file(
        spec.transport_audit_path,
        maximum_bytes=65_536,
        owner_only=True,
    )
    return {
        **_validate_transport_audit_raw(
            raw,
            expected_nonce_sha256=spec.transport_audit_nonce_sha256,
        ),
        "transport_audit_extension_sha256": (
            spec.transport_audit_extension_sha256
        ),
    }


def validate_persisted_transport_audit(
    path: Path, *, expected_sha256: str
) -> dict[str, object]:
    """Revalidate a sanitized owner-held audit after the canary process exits."""

    raw = _read_regular_file(path, maximum_bytes=65_536, owner_only=True)
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ContextProbeError("persisted canary transport audit digest drifted")
    return _validate_transport_audit_raw(raw, expected_nonce_sha256=None)


def build_probe_prompt(
    sentinels: tuple[str, str, str], *, filler_token_units: int
) -> str:
    """Build the frozen approximately 348K-token in-memory prompt."""

    if len(set(sentinels)) != 3 or any(not item or "\n" in item for item in sentinels):
        raise ContextProbeError("three unique single-line sentinels are required")
    if filler_token_units != CANARY_FILLER_TOKEN_UNITS:
        raise ContextProbeError("probe filler contract drift")
    first = filler_token_units // 10
    second = filler_token_units // 2 - first
    third = filler_token_units * 9 // 10 - first - second
    sizes = [first, second, third, filler_token_units - first - second - third]
    instruction = (
        "This is an isolated OAuth context-capability canary. Return exactly "
        "the three sentinel values in numbered order, one value per line, "
        "with no labels, quotes, spaces, tools, or other text.\n"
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
    """Reduce the successful provider response to redacted lower-bound facts."""

    returned = tuple(observation.assistant_text.splitlines())
    profile = observation.profile
    if (
        type(observation.observed_input_tokens) is not int
        or not spec.minimum_input_tokens
        <= observation.observed_input_tokens
        <= spec.maximum_input_tokens
        or returned != sentinels
        or type(observation.provider_reported_output_tokens) is not int
        or not 0 < observation.provider_reported_output_tokens
        <= spec.posthoc_output_token_limit
        or observation.provider_reported_total_tokens
        != observation.observed_input_tokens
        + observation.provider_reported_output_tokens
        or type(observation.provider_evidence_sha256) is not str
        or len(observation.provider_evidence_sha256) != 64
        or any(c not in "0123456789abcdef" for c in observation.provider_evidence_sha256)
        or observation.input_token_count_request_count != 0
        or observation.model_call_count != 1
        or observation.provider_response_count != 1
        or observation.retry_count != 0
        or observation.tool_call_count != 0
        or type(observation.cache_read_tokens) is not int
        or observation.cache_read_tokens < 0
        or type(observation.cache_write_tokens) is not int
        or observation.cache_write_tokens < 0
        or observation.compaction_count != 0
        or observation.session_reuse is not False
        or observation.account_id_sha256 != spec.account_id_sha256
        or profile.get("provider") != spec.provider
        or profile.get("model") != spec.model
        or profile.get("api") != spec.api
        or profile.get("base_url") != spec.base_url.rstrip("/")
        or profile.get("generation_transport") != CANARY_TRANSPORT
        or profile.get("context_window_tokens") != spec.context_window_tokens
        or profile.get("operational_input_cap_tokens")
        != spec.operational_input_cap_tokens
        or profile.get("runtime_maximum_output_tokens")
        != spec.runtime_maximum_output_tokens
        or profile.get("probe_thinking_level") != CANARY_PROBE_THINKING_LEVEL
        or profile.get("posthoc_output_token_limit")
        != spec.posthoc_output_token_limit
        or profile.get("automatic_compaction") is not False
        or profile.get("automatic_retry") is not False
        or profile.get("fresh_ephemeral_session") is not True
        or profile.get("credential_file_unchanged") is not True
        or profile.get("settings_file_sha256") != spec.settings_file_sha256
        or profile.get("node_file_sha256") != spec.node_file_sha256
        or profile.get("pi_installation_tree_sha256")
        != spec.pi_installation_tree_sha256
        or profile.get("pi_models_sha256") != spec.pi_models_sha256
        or profile.get("pi_models_store_sha256")
        != spec.pi_models_store_sha256
        or profile.get("transport_audit_extension_sha256")
        != spec.transport_audit_extension_sha256
    ):
        raise ContextProbeError("OAuth context-capability canary did not pass")
    sentinel_records = [
        {
            "position": position,
            "expected_sha256": _sha256_text(expected),
            "observed_sha256": _sha256_text(observed),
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
        "capability": CANARY_CAPABILITY,
        "generation_transport": CANARY_TRANSPORT,
        "measurement_authority": MEASUREMENT_AUTHORITY,
        "claim_scope": "OBSERVED_ACCEPTED_INPUT_LOWER_BOUND_ONLY",
        "one_million_context_claimed": False,
        "provider_evidence_sha256": observation.provider_evidence_sha256,
        "observed_input_tokens": observation.observed_input_tokens,
        "provider_reported_output_tokens": observation.provider_reported_output_tokens,
        "provider_reported_total_tokens": observation.provider_reported_total_tokens,
        "posthoc_output_token_limit": spec.posthoc_output_token_limit,
        "posthoc_output_token_limit_passed": True,
        "configured_context_window_tokens": spec.context_window_tokens,
        "operational_input_cap_tokens": spec.operational_input_cap_tokens,
        "sentinel_count": 3,
        "all_sentinels_exact": True,
        "sentinels": sentinel_records,
        "input_token_count_request_count": 0,
        "model_call_count": 1,
        "provider_response_count": 1,
        "retry_count": 0,
        "tool_call_count": 0,
        "cache_read_tokens": observation.cache_read_tokens,
        "cache_write_tokens": observation.cache_write_tokens,
        "automatic_compaction": False,
        "session_reuse": False,
    }


def _message_text(message: Mapping[str, object]) -> str:
    content = message.get("content")
    if type(content) is not list:
        raise ContextProbeError("Pi assistant content is invalid")
    pieces: list[str] = []
    for block in content:
        if type(block) is not dict:
            raise ContextProbeError("Pi assistant content block is invalid")
        if block.get("type") == "text":
            text = block.get("text")
            if type(text) is not str:
                raise ContextProbeError("Pi assistant text block is invalid")
            pieces.append(text)
        elif block.get("type") == "toolCall":
            raise ContextProbeError("OAuth canary attempted a tool call")
    return "".join(pieces)


class _CanaryRpc:
    """Minimal in-memory Pi RPC client; it never persists prompt frames."""

    def __init__(self, spec: ContextProbeSpec) -> None:
        self.spec = spec
        self.process: asyncio.subprocess.Process | None = None
        self._events: list[dict[str, object]] = []
        self._request_count = 0
        self._stderr_task: asyncio.Task[None] | None = None
        self._stderr_bytes = 0
        self._closing = False

    @property
    def argv(self) -> tuple[str, ...]:
        return (
            str(self.spec.node_path),
            str(self.spec.pi_path),
            "--mode", "rpc",
            "--no-session",
            "--name", "pmw-oauth-context-canary",
            "--provider", self.spec.provider,
            "--model", self.spec.model,
            "--thinking", CANARY_PROBE_THINKING_LEVEL,
            "--no-tools",
            "--no-extensions",
            "--extension", str(self.spec.transport_audit_extension_path),
            "--no-skills",
            "--no-prompt-templates",
            "--no-themes",
            "--no-context-files",
            "--system-prompt", _CANARY_SYSTEM_PROMPT,
        )

    @property
    def environment(self) -> dict[str, str]:
        return {
            "PATH": "/Users/ycz/.local/bin:/usr/local/bin:/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PI_CODING_AGENT_DIR": str(self.spec.pi_config_dir),
            "PI_OFFLINE": "1",
            "PI_SKIP_VERSION_CHECK": "1",
            "PI_TELEMETRY": "0",
            "PMW_CANARY_TRANSPORT_AUDIT_PATH": str(
                self.spec.transport_audit_path
            ),
            "PMW_CANARY_TRANSPORT_AUDIT_NONCE_SHA256": (
                self.spec.transport_audit_nonce_sha256
            ),
            "PMW_CANARY_EXPECTED_PROVIDER_REASONING_EFFORT": (
                CANARY_PROVIDER_REASONING_EFFORT
            ),
            "HTTP_PROXY": self.spec.http_proxy,
            "HTTPS_PROXY": self.spec.https_proxy,
            "NO_PROXY": self.spec.no_proxy,
        }

    async def start(self) -> None:
        self.process = await asyncio.create_subprocess_exec(
            *self.argv,
            cwd=self.spec.working_directory,
            env=self.environment,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            close_fds=True,
            start_new_session=True,
            limit=8_388_609,
        )
        self._stderr_task = asyncio.create_task(self._drain_stderr())

    async def _drain_stderr(self) -> None:
        assert self.process is not None and self.process.stderr is not None
        while chunk := await self.process.stderr.read(65_536):
            self._stderr_bytes += len(chunk)
            if self._stderr_bytes > 1_048_576:
                await self.terminate()
                return

    async def _frame(self, timeout: float) -> dict[str, object]:
        if self.process is None or self.process.stdout is None:
            raise ContextProbeError("Pi RPC process is not running")
        try:
            raw = await asyncio.wait_for(self.process.stdout.readline(), timeout)
        except asyncio.TimeoutError as exc:
            raise ContextProbeError("Pi RPC frame timed out") from exc
        if not raw or not raw.endswith(b"\n") or len(raw) > 8_388_608:
            raise ContextProbeError("Pi RPC stream ended or exceeded its frame cap")
        try:
            frame = json.loads(raw)
        except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
            raise ContextProbeError("Pi RPC emitted invalid JSON") from exc
        if type(frame) is not dict or type(frame.get("type")) is not str:
            raise ContextProbeError("Pi RPC emitted an invalid frame")
        return frame

    async def call(
        self,
        command: str,
        body: Mapping[str, object] | None = None,
        *,
        timeout: float = 120,
    ) -> dict[str, object]:
        if self.process is None or self.process.stdin is None:
            raise ContextProbeError("Pi RPC process is not running")
        self._request_count += 1
        request_id = f"oauth-canary:{self._request_count}:{command}"
        request: dict[str, object] = {"id": request_id, "type": command}
        if body:
            request.update(body)
        self.process.stdin.write(_canonical_json(request) + b"\n")
        try:
            await asyncio.wait_for(self.process.stdin.drain(), timeout)
        except (asyncio.TimeoutError, BrokenPipeError, ConnectionError) as exc:
            raise ContextProbeError("Pi RPC write failed") from exc
        while True:
            frame = await self._frame(timeout)
            if frame["type"] != "response":
                self._events.append(frame)
                continue
            if frame.get("id") != request_id or frame.get("command") != command:
                raise ContextProbeError("Pi RPC response identity mismatch")
            if frame.get("success") is not True:
                raise ContextProbeError(f"Pi RPC {command} command failed")
            return frame

    async def next_event(self, *, timeout: float) -> dict[str, object]:
        if self._events:
            return self._events.pop(0)
        frame = await self._frame(timeout)
        if frame["type"] == "response":
            raise ContextProbeError("Pi RPC emitted an unexpected response")
        return frame

    async def terminate(self) -> None:
        if self._closing:
            return
        self._closing = True
        process = self.process
        if process is None:
            return
        if process.stdin is not None:
            process.stdin.close()
            try:
                await process.stdin.wait_closed()
            except (BrokenPipeError, ConnectionError):
                pass
        if process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(process.wait(), 5)
            except asyncio.TimeoutError:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await process.wait()
        task = self._stderr_task
        if task is not None and task is not asyncio.current_task():
            if not task.done():
                task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass


def _response_data(frame: Mapping[str, object], command: str) -> Mapping[str, object]:
    data = frame.get("data")
    if type(data) is not dict:
        raise ContextProbeError(f"Pi RPC {command} response lacks data")
    return data


def _validate_state(
    spec: ContextProbeSpec,
    state: Mapping[str, object],
    *,
    expected_message_count: int,
) -> str:
    model = state.get("model")
    session_id = state.get("sessionId")
    if (
        type(model) is not dict
        or model.get("provider") != spec.provider
        or model.get("id") != spec.model
        or model.get("api") != spec.api
        or str(model.get("baseUrl", "")).rstrip("/") != spec.base_url.rstrip("/")
        or model.get("contextWindow") != spec.context_window_tokens
        or model.get("maxTokens") != spec.runtime_maximum_output_tokens
        or state.get("thinkingLevel") != CANARY_PROBE_THINKING_LEVEL
        or state.get("autoCompactionEnabled") is not False
        or state.get("isStreaming") is not False
        or state.get("isCompacting") is not False
        or state.get("messageCount") != expected_message_count
        or state.get("pendingMessageCount") != 0
        or "sessionFile" in state
        or type(session_id) is not str
        or not session_id
    ):
        raise ContextProbeError("Pi OAuth canary runtime profile drifted")
    return _sha256_text(session_id)


class PiOAuthContextProbeTransport:
    """Exactly one fresh Pi RPC generation over the pinned OAuth SSE profile."""

    async def _run_rpc(
        self,
        spec: ContextProbeSpec,
        prompt: str,
        rpc: Any,
    ) -> ContextProbeObservation:
        await rpc.start()
        try:
            state_before = _response_data(await rpc.call("get_state"), "get_state")
            session_id_sha256 = _validate_state(
                spec, state_before, expected_message_count=0
            )
            initial_stats = _response_data(
                await rpc.call("get_session_stats"), "get_session_stats"
            )
            if any(
                initial_stats.get(key) != 0
                for key in (
                    "userMessages", "assistantMessages", "toolCalls",
                    "toolResults", "totalMessages",
                )
            ):
                raise ContextProbeError("Pi OAuth canary session was not fresh")
            await rpc.call("prompt", {"message": prompt}, timeout=120)

            events: list[Mapping[str, object]] = []
            assistant_messages: list[Mapping[str, object]] = []
            settled = False
            while not settled:
                event = await rpc.next_event(timeout=spec.timeout_seconds)
                events.append(event)
                event_type = event.get("type")
                if event_type == "message_end":
                    message = event.get("message")
                    if type(message) is dict and message.get("role") == "assistant":
                        assistant_messages.append(message)
                elif event_type == "agent_settled":
                    settled = True

            state_after = _response_data(await rpc.call("get_state"), "get_state")
            if _validate_state(spec, state_after, expected_message_count=2) != session_id_sha256:
                raise ContextProbeError("Pi OAuth canary session identity changed")
            stats = _response_data(
                await rpc.call("get_session_stats"), "get_session_stats"
            )
        finally:
            await rpc.terminate()

        counts: dict[str, int] = {}
        for event in events:
            event_type = event.get("type")
            if type(event_type) is str:
                counts[event_type] = counts.get(event_type, 0) + 1
        retry_count = sum(
            count for name, count in counts.items()
            if name.startswith("auto_retry") or name.startswith("summarization_retry")
        )
        compaction_count = sum(
            count for name, count in counts.items()
            if name.startswith("compaction_") or name.startswith("auto_compaction")
        )
        tool_call_count = counts.get("tool_execution_start", 0)
        if (
            len(assistant_messages) != 1
            or counts.get("agent_start") != 1
            or counts.get("agent_end") != 1
            or counts.get("agent_settled") != 1
            or counts.get("turn_start") != 1
            or counts.get("turn_end") != 1
            or retry_count != 0
            or compaction_count != 0
            or tool_call_count != 0
        ):
            raise ContextProbeError("Pi OAuth canary made other than one clean turn")
        message = assistant_messages[0]
        usage = message.get("usage")
        if (
            message.get("api") != spec.api
            or message.get("provider") != spec.provider
            or message.get("model") != spec.model
            or message.get("stopReason") != "stop"
            or message.get("rawStopReason") != "completed"
            or type(usage) is not dict
        ):
            raise ContextProbeError("Pi OAuth canary assistant response was invalid")
        components = [usage.get(key) for key in ("input", "cacheRead", "cacheWrite")]
        output_tokens = usage.get("output")
        total_tokens = usage.get("totalTokens")
        response_id = message.get("responseId")
        if (
            not all(type(item) is int and item >= 0 for item in components)
            or type(output_tokens) is not int
            or output_tokens <= 0
            or type(total_tokens) is not int
            or type(response_id) is not str
            or not response_id
        ):
            raise ContextProbeError("Pi OAuth provider usage was invalid")
        observed_input = sum(components)
        token_totals = stats.get("tokens")
        if (
            stats.get("userMessages") != 1
            or stats.get("assistantMessages") != 1
            or stats.get("toolCalls") != 0
            or stats.get("toolResults") != 0
            or stats.get("totalMessages") != 2
            or type(token_totals) is not dict
            or token_totals.get("input") != components[0]
            or token_totals.get("cacheRead") != components[1]
            or token_totals.get("cacheWrite") != components[2]
            or token_totals.get("output") != output_tokens
        ):
            raise ContextProbeError("Pi OAuth session statistics disagreed with usage")
        return ContextProbeObservation(
            observed_input_tokens=observed_input,
            provider_reported_output_tokens=output_tokens,
            provider_reported_total_tokens=total_tokens,
            provider_evidence_sha256=hashlib.sha256(
                _canonical_json({"response_id": response_id, "usage": usage})
            ).hexdigest(),
            assistant_text=_message_text(message),
            input_token_count_request_count=0,
            model_call_count=1,
            provider_response_count=1,
            retry_count=0,
            tool_call_count=0,
            cache_read_tokens=components[1],
            cache_write_tokens=components[2],
            compaction_count=0,
            session_reuse=False,
            account_id_sha256=spec.account_id_sha256,
            profile={
                "provider": spec.provider,
                "model": spec.model,
                "api": spec.api,
                "base_url": spec.base_url.rstrip("/"),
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
                "session_id_sha256": session_id_sha256,
            },
        )

    async def run(
        self, spec: ContextProbeSpec, prompt: str
    ) -> ContextProbeObservation:
        before = openai_codex_credential_identity(spec.pi_config_dir)
        runtime_before = canary_runtime_pins(
            spec.node_path,
            spec.pi_path,
            spec.pi_config_dir,
            spec.transport_audit_extension_path,
        )
        if (
            before.credential_file_sha256 != spec.credential_file_sha256
            or before.account_id_sha256 != spec.account_id_sha256
            or validate_oauth_sse_profile(spec.pi_config_dir)
            != spec.settings_file_sha256
            or runtime_before.node_file_sha256 != spec.node_file_sha256
            or runtime_before.pi_installation_tree_sha256
            != spec.pi_installation_tree_sha256
            or runtime_before.pi_models_sha256 != spec.pi_models_sha256
            or runtime_before.pi_models_store_sha256
            != spec.pi_models_store_sha256
            or runtime_before.transport_audit_extension_sha256
            != spec.transport_audit_extension_sha256
        ):
            raise ContextProbeError("OAuth canary profile identity drifted")
        try:
            observation = await asyncio.wait_for(
                self._run_rpc(spec, prompt, _CanaryRpc(spec)),
                timeout=spec.timeout_seconds,
            )
        except asyncio.TimeoutError as exc:
            raise ContextProbeError("Pi OAuth context canary timed out") from exc
        after = openai_codex_credential_identity(
            spec.pi_config_dir,
            minimum_validity_seconds=(
                M01_MAXIMUM_WALL_SECONDS + OAUTH_VALIDITY_SAFETY_SECONDS
            ),
        )
        if after != before:
            raise ContextProbeError("OAuth credential changed during the canary")
        runtime_after = canary_runtime_pins(
            spec.node_path,
            spec.pi_path,
            spec.pi_config_dir,
            spec.transport_audit_extension_path,
        )
        if runtime_after != runtime_before:
            raise ContextProbeError("canary runtime identity changed during the canary")
        return observation


__all__ = [
    "CANARY_CAPABILITY",
    "CANARY_FILLER_TOKEN_UNITS",
    "CANARY_MAXIMUM_INPUT_TOKENS",
    "CANARY_MINIMUM_INPUT_TOKENS",
    "CANARY_POSTHOC_OUTPUT_TOKEN_LIMIT",
    "CANARY_PROBE_THINKING_LEVEL",
    "CANARY_PROVIDER_REASONING_EFFORT",
    "CANARY_THINKING_LEVEL_MAPPING",
    "CANARY_TIMEOUT_SECONDS",
    "CANARY_TRANSPORT",
    "CONFIGURED_CONTEXT_WINDOW_TOKENS",
    "MEASUREMENT_AUTHORITY",
    "M01_MAXIMUM_WALL_SECONDS",
    "OAUTH_MINIMUM_VALIDITY_SECONDS",
    "OAUTH_VALIDITY_SAFETY_SECONDS",
    "OPENAI_CODEX_BASE_URL",
    "OPERATIONAL_INPUT_CAP_TOKENS",
    "ContextProbeError",
    "ContextProbeObservation",
    "ContextProbeSpec",
    "ContextProbeTransport",
    "CanaryRuntimePins",
    "OAuthCredentialIdentity",
    "PiOAuthContextProbeTransport",
    "build_probe_prompt",
    "canary_runtime_pins",
    "openai_codex_account_id_sha256",
    "openai_codex_credential_identity",
    "validate_oauth_sse_profile",
    "validate_probe_observation",
    "validate_persisted_transport_audit",
    "validate_transport_audit",
]
