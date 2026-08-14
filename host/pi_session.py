"""Persistent two-phase Pi RPC session supervisor.

The module owns runtime identity, one Pi process/session, frame capture, bounded
resource accounting, context soft landing, and observational runtime receipts.
It deliberately has no PMW broker/world/campaign or launch-authority knowledge.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tempfile
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping, Protocol

from host.context_status import (
    ContextObservation,
    ContextSafetyMachine,
    ContextStatus,
    ContextThresholds,
    HostAction,
    classify_context,
)
from host.workspace_quota import WorkspaceQuotaError, WorkspaceQuotaManager


EXPECTED_RUNTIME_POLICY_SETTINGS = {
    "compaction": {"enabled": False},
    "retry": {
        "enabled": False,
        "maxRetries": 0,
        "provider": {"maxRetries": 0},
    },
}

FORBIDDEN_EVENT_PREFIXES = (
    "auto_retry",
    "summarization_retry",
    "compaction_",
    "auto_compaction",
)
FORBIDDEN_ENTRY_TYPES = {"compaction", "branch_summary"}

CHECKPOINT_STEER_TEXT = (
    "CONTEXT_CHECKPOINT: preserve your strongest reusable intermediate state now, "
    "using only actions allowed in the current phase. Do not claim completion or "
    "change research direction merely because this safety notice appeared."
)
FINALIZE_STEER_TEXT = (
    "CONTEXT_FINALIZE: stop opening new branches. Complete the strongest currently "
    "supportable phase action or final contribution now, preserving uncertainty and "
    "using only actions allowed in the current phase."
)

BASE_ENVIRONMENT_KEYS = frozenset({
    "PATH",
    "LANG",
    "LC_ALL",
    "PI_CODING_AGENT_DIR",
    "PI_CODING_AGENT_SESSION_DIR",
    "PI_OFFLINE",
    "PI_SKIP_VERSION_CHECK",
    "PI_TELEMETRY",
})
ENVIRONMENT_KEY_RE = re.compile(r"[A-Z][A-Z0-9_]*\Z")
SECRET_ENVIRONMENT_MARKERS = (
    "API_KEY",
    "ACCESS_KEY",
    "ACCESS_TOKEN",
    "AUTH_TOKEN",
    "BEARER_TOKEN",
    "CLIENT_SECRET",
    "CREDENTIAL",
    "PASSWORD",
    "PRIVATE_KEY",
    "SECRET_KEY",
)
SECRET_DESCRIPTOR_SUFFIXES = ("_FD", "_FILE", "_PATH")
PROVIDER_ENVIRONMENT_PREFIXES = (
    "ANTHROPIC_",
    "AWS_",
    "AZURE_",
    "COHERE_",
    "DEEPSEEK_",
    "FIREWORKS_",
    "GEMINI_",
    "GOOGLE_",
    "GROQ_",
    "MISTRAL_",
    "OPENAI_",
    "OPENROUTER_",
    "TOGETHER_",
    "XAI_",
)

PROVIDER_TRANSPORT_AUDIT_SCHEMA = "PMW_PI_PROVIDER_TRANSPORT_AUDIT_1"
PROVIDER_TRANSPORT_AUDIT_DOMAIN = b"PMW_PI_PROVIDER_TRANSPORT_AUDIT_1\0"
PROVIDER_REQUEST_MEASUREMENT_POINT = (
    "AWAITED_PRE_HTTP_DISPATCH_AFTER_CONTEXT_GATE_BEFORE_CLIENT_REQUEST"
)
PROVIDER_REQUEST_CAP_ENFORCEMENT = (
    "PRE_HTTP_HOOK_APPENDS_BUDGET_BLOCKED_ABORTS_AND_RETURNS_BLOCKED_PAYLOAD"
)
PROVIDER_TRANSPORT_AUDIT_FIELDS = {
    "schema",
    "sequence",
    "event",
    "life_id",
    "campaign_id",
    "measurement_point",
    "phase",
    "request_ordinal",
    "response_ordinal",
    "http_status",
    "recorded_at_unix_ms",
    "request_cap",
    "previous_record_sha256",
    "record_sha256",
}

INPUT_TOKEN_COUNT_AUDIT_SCHEMA = "PMW_PI_INPUT_TOKEN_COUNT_AUDIT_1"
INPUT_TOKEN_COUNT_AUDIT_DOMAIN = b"PMW_PI_INPUT_TOKEN_COUNT_AUDIT_1\0"
INPUT_TOKEN_COUNT_MEASUREMENT_POINT = (
    "AWAITED_PROVIDER_INPUT_TOKEN_COUNT_BEFORE_GENERATION_PRE_HTTP_HOOK"
)
INPUT_TOKEN_COUNT_ENDPOINT = "https://api.openai.com/v1/responses/input_tokens"
INPUT_TOKEN_COUNT_CAP_ENFORCEMENT = (
    "COUNT_HOOK_APPENDS_BUDGET_BLOCKED_ABORTS_AND_RETURNS_BLOCKED_PAYLOAD"
)
INPUT_TOKEN_COUNT_AUDIT_FIELDS = {
    "schema",
    "sequence",
    "event",
    "life_id",
    "campaign_id",
    "measurement_point",
    "phase",
    "endpoint",
    "request_ordinal",
    "response_ordinal",
    "error_ordinal",
    "mismatch_ordinal",
    "http_status",
    "reported_input_tokens",
    "provider_reported_generation_input_tokens",
    "count_payload_sha256",
    "generation_payload_sha256",
    "error_code",
    "credential_file_sha256",
    "tls_ca_bundle_sha256",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "recorded_at_unix_ms",
    "request_cap",
    "previous_record_sha256",
    "record_sha256",
}

CONTEXT_INPUT_HARD_GATE_SCHEMA = "PMW_CONTEXT_INPUT_HARD_GATE_1"
CONTEXT_INPUT_HARD_GATE_ENTRY_TYPE = "pmw-context-input-hard-gate"
CONTEXT_INPUT_HARD_GATE_FIELDS = {
    "schema",
    "status",
    "stage",
    "reason_code",
    "maximum_input_tokens",
    "observed_utf8_bytes",
    "structural_margin_bytes",
    "conservative_token_upper_bound",
}
CONTEXT_INPUT_MAXIMUM_TOKENS = 922_000
CONTEXT_INPUT_REASON_RE = re.compile(r"[A-Z][A-Z0-9_]{0,159}\Z")


def canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1_048_576):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_tree(root: Path) -> str:
    """Hash names, modes, file bytes, and symlink targets in one runtime tree."""

    resolved = root.resolve(strict=True)
    if not resolved.is_dir():
        raise ValueError("Pi installation root is not a directory")
    digest = hashlib.sha256(b"PMW_PI_RUNTIME_TREE_V1\0")
    for path in sorted(
        resolved.rglob("*"), key=lambda item: item.relative_to(resolved).as_posix()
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
            payload = bytes.fromhex(sha256_file(path))
        else:
            raise ValueError("unsupported Pi runtime tree entry")
        for field in (kind, mode, relative, payload):
            digest.update(len(field).to_bytes(8, "big"))
            digest.update(field)
    return digest.hexdigest()


def tool_allowlist_sha256(tool_names: tuple[str, ...]) -> str:
    return sha256_bytes(
        canonical_json(
            {"schema": "PMW_PI_TOOL_ALLOWLIST_1", "tool_names": list(tool_names)}
        )
    )


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def atomic_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary = Path(temporary_name)
    replaced = False
    try:
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(canonical_json(value) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        replaced = True
        directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        directory_descriptor = os.open(path.parent, directory_flags)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    finally:
        if not replaced:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def _valid_digest(value: str) -> bool:
    return len(value) == 64 and all(character in "0123456789abcdef" for character in value)


def provider_transport_record_sha256(value: Mapping[str, object]) -> str:
    core = dict(value)
    core.pop("record_sha256", None)
    return sha256_bytes(PROVIDER_TRANSPORT_AUDIT_DOMAIN + canonical_json(core))


def read_provider_transport_audit(
    path: Path,
    *,
    life_id: str,
    campaign_id: str,
    request_cap: int,
) -> dict[str, object]:
    """Validate the extension-owned transport hook log and return exact counts."""

    try:
        metadata = path.lstat()
        if (
            stat.S_ISLNK(metadata.st_mode)
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
            or metadata.st_mode & 0o777 != 0o600
            or metadata.st_size <= 0
            or metadata.st_size > 67_108_864
        ):
            raise ValueError("unsafe transport audit")
        descriptor = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0),
        )
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            opened = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_uid != os.getuid()
                or opened.st_nlink != 1
                or opened.st_mode & 0o777 != 0o600
                or opened.st_dev != metadata.st_dev
                or opened.st_ino != metadata.st_ino
                or opened.st_size != metadata.st_size
            ):
                raise ValueError("transport audit changed before open")
            raw = stream.read(67_108_865)
            after = os.fstat(stream.fileno())
        if (
            after.st_dev != opened.st_dev
            or after.st_ino != opened.st_ino
            or after.st_size != opened.st_size
            or len(raw) != opened.st_size
            or not raw.endswith(b"\n")
        ):
            raise ValueError("transport audit changed or is partial")
    except (OSError, ValueError) as exc:
        raise RpcFailure("PROVIDER_ACCOUNTING_AUDIT_FAILED", type(exc).__name__) from exc

    requests = 0
    responses = 0
    error_responses = 0
    blocked = 0
    previous = "0" * 64
    pending_phase: str | None = None
    latest_phase_rank = 0
    phase_requests: Counter[str] = Counter()
    phase_responses: Counter[str] = Counter()
    try:
        lines = raw.splitlines()
        if not lines:
            raise ValueError("empty transport audit")
        for sequence, line in enumerate(lines):
            value = json.loads(line)
            if type(value) is not dict or set(value) != PROVIDER_TRANSPORT_AUDIT_FIELDS:
                raise ValueError("transport audit fields")
            if canonical_json(value) != line:
                raise ValueError("transport audit is not canonical")
            if (
                value["schema"] != PROVIDER_TRANSPORT_AUDIT_SCHEMA
                or type(value["sequence"]) is not int
                or value["sequence"] != sequence
                or value["life_id"] != life_id
                or value["campaign_id"] != campaign_id
                or value["measurement_point"]
                != PROVIDER_REQUEST_MEASUREMENT_POINT
                or type(value["request_cap"]) is not int
                or value["request_cap"] != request_cap
                or type(value["request_ordinal"]) is not int
                or type(value["response_ordinal"]) is not int
                or value["previous_record_sha256"] != previous
                or value["record_sha256"] != provider_transport_record_sha256(value)
                or type(value["recorded_at_unix_ms"]) is not int
                or value["recorded_at_unix_ms"] < 0
            ):
                raise ValueError("transport audit binding")
            event = value["event"]
            phase = value["phase"]
            status = value["http_status"]
            if sequence == 0:
                if (
                    event != "AUDIT_OPEN"
                    or phase is not None
                    or value["request_ordinal"] != 0
                    or value["response_ordinal"] != 0
                    or status is not None
                ):
                    raise ValueError("transport audit genesis")
            elif event == "PRE_HTTP_PROVIDER_REQUEST_ATTEMPT":
                phase_rank = {"S0": 1, "S1": 2}.get(phase)
                if (
                    phase_rank is None
                    or phase_rank < latest_phase_rank
                    or value["request_ordinal"] != requests + 1
                    or value["response_ordinal"] != responses
                    or status is not None
                    or requests != responses
                    or requests >= request_cap
                    or blocked != 0
                ):
                    raise ValueError("transport request sequence")
                requests += 1
                pending_phase = str(phase)
                latest_phase_rank = phase_rank
                phase_requests[str(phase)] += 1
            elif event == "RESPONSE":
                if (
                    phase not in {"S0", "S1"}
                    or phase != pending_phase
                    or value["request_ordinal"] != requests
                    or value["response_ordinal"] != responses + 1
                    or type(status) is not int
                    or status < 100
                    or status > 599
                    or requests != responses + 1
                    or blocked != 0
                ):
                    raise ValueError("transport response sequence")
                responses += 1
                pending_phase = None
                phase_responses[str(phase)] += 1
                if status < 200 or status >= 400:
                    error_responses += 1
            elif event == "BUDGET_BLOCKED":
                phase_rank = {"S0": 1, "S1": 2}.get(phase)
                if (
                    phase_rank is None
                    or phase_rank < latest_phase_rank
                    or value["request_ordinal"] != requests + 1
                    or value["response_ordinal"] != responses
                    or status is not None
                    or requests != request_cap
                    or requests != responses
                    or blocked != 0
                ):
                    raise ValueError("transport budget block sequence")
                blocked = 1
            else:
                raise ValueError("transport audit event")
            previous = str(value["record_sha256"])
    except (UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise RpcFailure("PROVIDER_ACCOUNTING_AUDIT_FAILED", type(exc).__name__) from exc
    return {
        "schema": "PMW_PI_PROVIDER_TRANSPORT_ACCOUNTING_1",
        "provider_request_measurement_point": PROVIDER_REQUEST_MEASUREMENT_POINT,
        "audit_path": str(path),
        "audit_sha256": sha256_bytes(raw),
        "audit_record_count": len(lines),
        "audit_chain_head": previous,
        "provider_request_attempts": requests,
        "provider_responses": responses,
        "provider_error_responses": error_responses,
        "unmatched_provider_request_attempts": requests - responses,
        "budget_blocked_count": blocked,
        "phase_provider_request_attempts": {
            phase: phase_requests[phase] for phase in ("S0", "S1")
        },
        "phase_provider_responses": {
            phase: phase_responses[phase] for phase in ("S0", "S1")
        },
        "complete": True,
    }


def input_token_count_record_sha256(value: Mapping[str, object]) -> str:
    core = dict(value)
    core.pop("record_sha256", None)
    return sha256_bytes(INPUT_TOKEN_COUNT_AUDIT_DOMAIN + canonical_json(core))


def read_input_token_count_audit(
    path: Path,
    *,
    life_id: str,
    campaign_id: str,
    request_cap: int,
    credential_file_sha256: str,
    tls_ca_bundle_sha256: str,
    http_proxy: str,
    https_proxy: str,
    no_proxy: str,
) -> dict[str, object]:
    """Validate the independent pre-generation provider count-request log."""

    try:
        metadata = path.lstat()
        if (
            stat.S_ISLNK(metadata.st_mode)
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
            or metadata.st_mode & 0o777 != 0o600
            or metadata.st_size <= 0
            or metadata.st_size > 67_108_864
        ):
            raise ValueError("unsafe input-token-count audit")
        descriptor = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0),
        )
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            opened = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_uid != os.getuid()
                or opened.st_nlink != 1
                or opened.st_mode & 0o777 != 0o600
                or opened.st_dev != metadata.st_dev
                or opened.st_ino != metadata.st_ino
                or opened.st_size != metadata.st_size
            ):
                raise ValueError("input-token-count audit changed before open")
            raw = stream.read(67_108_865)
            after = os.fstat(stream.fileno())
        if (
            after.st_dev != opened.st_dev
            or after.st_ino != opened.st_ino
            or after.st_size != opened.st_size
            or len(raw) != opened.st_size
            or not raw.endswith(b"\n")
        ):
            raise ValueError("input-token-count audit changed or is partial")
    except (OSError, ValueError) as exc:
        raise RpcFailure(
            "INPUT_TOKEN_COUNT_ACCOUNTING_AUDIT_FAILED", type(exc).__name__
        ) from exc

    requests = 0
    responses = 0
    successful_responses = 0
    invalid_responses = 0
    errors = 0
    mismatches = 0
    blocked = 0
    previous = "0" * 64
    pending_phase: str | None = None
    pending_count_sha: str | None = None
    pending_generation_sha: str | None = None
    last_request_phase: str | None = None
    last_response_was_invalid: bool | None = None
    latest_success: tuple[str, str, str, int] | None = None
    latest_phase_rank = 0
    phase_requests: Counter[str] = Counter()
    phase_responses: Counter[str] = Counter()
    phase_successes: Counter[str] = Counter()
    try:
        lines = raw.splitlines()
        if not lines:
            raise ValueError("empty input-token-count audit")
        for sequence, line in enumerate(lines):
            value = json.loads(line)
            if type(value) is not dict or set(value) != INPUT_TOKEN_COUNT_AUDIT_FIELDS:
                raise ValueError("input-token-count audit fields")
            if canonical_json(value) != line:
                raise ValueError("input-token-count audit is not canonical")
            if (
                value["schema"] != INPUT_TOKEN_COUNT_AUDIT_SCHEMA
                or type(value["sequence"]) is not int
                or value["sequence"] != sequence
                or value["life_id"] != life_id
                or value["campaign_id"] != campaign_id
                or value["measurement_point"]
                != INPUT_TOKEN_COUNT_MEASUREMENT_POINT
                or value["endpoint"] != INPUT_TOKEN_COUNT_ENDPOINT
                or value["credential_file_sha256"] != credential_file_sha256
                or value["tls_ca_bundle_sha256"] != tls_ca_bundle_sha256
                or value["http_proxy"] != http_proxy
                or value["https_proxy"] != https_proxy
                or value["no_proxy"] != no_proxy
                or type(value["request_cap"]) is not int
                or value["request_cap"] != request_cap
                or type(value["request_ordinal"]) is not int
                or type(value["response_ordinal"]) is not int
                or type(value["error_ordinal"]) is not int
                or type(value["mismatch_ordinal"]) is not int
                or value["previous_record_sha256"] != previous
                or value["record_sha256"] != input_token_count_record_sha256(value)
                or type(value["recorded_at_unix_ms"]) is not int
                or value["recorded_at_unix_ms"] < 0
            ):
                raise ValueError("input-token-count audit binding")
            event = value["event"]
            phase = value["phase"]
            status = value["http_status"]
            reported = value["reported_input_tokens"]
            provider_reported = value["provider_reported_generation_input_tokens"]
            count_sha = value["count_payload_sha256"]
            generation_sha = value["generation_payload_sha256"]
            error_code = value["error_code"]
            if sequence == 0:
                if (
                    event != "AUDIT_OPEN"
                    or phase is not None
                    or value["request_ordinal"] != 0
                    or value["response_ordinal"] != 0
                    or value["error_ordinal"] != 0
                    or value["mismatch_ordinal"] != 0
                    or any(
                        item is not None
                        for item in (
                            status, reported, provider_reported, count_sha,
                            generation_sha, error_code,
                        )
                    )
                ):
                    raise ValueError("input-token-count audit genesis")
            elif event == "PRE_HTTP_INPUT_TOKEN_COUNT_ATTEMPT":
                phase_rank = {"S0": 1, "S1": 2}.get(phase)
                if (
                    phase_rank is None
                    or phase_rank < latest_phase_rank
                    or value["request_ordinal"] != requests + 1
                    or value["response_ordinal"] != responses
                    or value["error_ordinal"] != errors
                    or value["mismatch_ordinal"] != mismatches
                    or status is not None
                    or reported is not None
                    or provider_reported is not None
                    or error_code is not None
                    or type(count_sha) is not str
                    or not _valid_digest(count_sha)
                    or type(generation_sha) is not str
                    or not _valid_digest(generation_sha)
                    or pending_phase is not None
                    or requests != responses
                    or requests >= request_cap
                    or errors != 0
                    or mismatches != 0
                    or blocked != 0
                ):
                    raise ValueError("input-token-count request sequence")
                requests += 1
                pending_phase = str(phase)
                last_request_phase = str(phase)
                pending_count_sha = count_sha
                pending_generation_sha = generation_sha
                last_response_was_invalid = None
                latest_success = None
                latest_phase_rank = phase_rank
                phase_requests[str(phase)] += 1
            elif event == "RESPONSE":
                if (
                    phase not in {"S0", "S1"}
                    or phase != pending_phase
                    or value["request_ordinal"] != requests
                    or value["response_ordinal"] != responses + 1
                    or value["error_ordinal"] != errors
                    or value["mismatch_ordinal"] != mismatches
                    or type(status) is not int
                    or status < 100
                    or status > 599
                    or provider_reported is not None
                    or error_code is not None
                    or count_sha != pending_count_sha
                    or generation_sha != pending_generation_sha
                    or requests != responses + 1
                    or blocked != 0
                    or (
                        reported is not None
                        and (
                            type(reported) is not int
                            or reported < 0
                            or status != 200
                        )
                    )
                ):
                    raise ValueError("input-token-count response sequence")
                responses += 1
                pending_phase = None
                phase_responses[str(phase)] += 1
                if reported is None:
                    invalid_responses += 1
                    last_response_was_invalid = True
                else:
                    successful_responses += 1
                    phase_successes[str(phase)] += 1
                    last_response_was_invalid = False
                    latest_success = (
                        str(phase), str(count_sha), str(generation_sha), reported
                    )
            elif event == "REQUEST_ERROR":
                if (
                    phase not in {"S0", "S1"}
                    or phase != last_request_phase
                    or value["request_ordinal"] != requests
                    or value["response_ordinal"] != responses
                    or value["error_ordinal"] != errors + 1
                    or value["mismatch_ordinal"] != mismatches
                    or status is not None
                    or reported is not None
                    or provider_reported is not None
                    or type(error_code) is not str
                    or CONTEXT_INPUT_REASON_RE.fullmatch(error_code) is None
                    or count_sha != pending_count_sha
                    or generation_sha != pending_generation_sha
                    or errors != 0
                    or mismatches != 0
                    or blocked != 0
                    or (
                        pending_phase is None
                        and not (
                            requests == responses
                            and last_response_was_invalid is True
                        )
                    )
                    or (
                        pending_phase is not None
                        and requests != responses + 1
                    )
                ):
                    raise ValueError("input-token-count error sequence")
                errors += 1
                pending_phase = None
            elif event == "GENERATION_USAGE_MISMATCH":
                if (
                    latest_success is None
                    or phase not in {"S0", "S1"}
                    or value["request_ordinal"] != requests
                    or value["response_ordinal"] != responses
                    or value["error_ordinal"] != errors
                    or value["mismatch_ordinal"] != mismatches + 1
                    or status is not None
                    or type(reported) is not int
                    or type(provider_reported) is not int
                    or reported < 0
                    or provider_reported < 0
                    or reported == provider_reported
                    or (phase, count_sha, generation_sha, reported)
                    != latest_success
                    or error_code != "COUNT_GENERATION_USAGE_MISMATCH"
                    or pending_phase is not None
                    or requests != responses
                    or errors != 0
                    or mismatches != 0
                    or blocked != 0
                ):
                    raise ValueError("input-token-count mismatch sequence")
                mismatches += 1
            elif event == "BUDGET_BLOCKED":
                phase_rank = {"S0": 1, "S1": 2}.get(phase)
                if (
                    phase_rank is None
                    or phase_rank < latest_phase_rank
                    or value["request_ordinal"] != requests + 1
                    or value["response_ordinal"] != responses
                    or value["error_ordinal"] != errors
                    or value["mismatch_ordinal"] != mismatches
                    or status is not None
                    or reported is not None
                    or provider_reported is not None
                    or type(count_sha) is not str
                    or not _valid_digest(count_sha)
                    or type(generation_sha) is not str
                    or not _valid_digest(generation_sha)
                    or error_code != "COUNT_REQUEST_CAP_REACHED"
                    or pending_phase is not None
                    or requests != request_cap
                    or requests != responses
                    or errors != 0
                    or mismatches != 0
                    or blocked != 0
                ):
                    raise ValueError("input-token-count budget block sequence")
                blocked = 1
            else:
                raise ValueError("input-token-count audit event")
            previous = str(value["record_sha256"])
    except (UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise RpcFailure(
            "INPUT_TOKEN_COUNT_ACCOUNTING_AUDIT_FAILED", type(exc).__name__
        ) from exc
    return {
        "schema": "PMW_PI_INPUT_TOKEN_COUNT_ACCOUNTING_1",
        "input_token_count_measurement_point": INPUT_TOKEN_COUNT_MEASUREMENT_POINT,
        "count_endpoint": INPUT_TOKEN_COUNT_ENDPOINT,
        "audit_path": str(path),
        "audit_sha256": sha256_bytes(raw),
        "audit_record_count": len(lines),
        "audit_chain_head": previous,
        "input_token_count_request_attempts": requests,
        "input_token_count_responses": responses,
        "successful_input_token_count_responses": successful_responses,
        "invalid_input_token_count_responses": invalid_responses,
        "input_token_count_request_errors": errors,
        "generation_usage_mismatches": mismatches,
        "unmatched_input_token_count_request_attempts": requests - responses,
        "budget_blocked_count": blocked,
        "phase_input_token_count_request_attempts": {
            phase: phase_requests[phase] for phase in ("S0", "S1")
        },
        "phase_input_token_count_responses": {
            phase: phase_responses[phase] for phase in ("S0", "S1")
        },
        "phase_successful_input_token_count_responses": {
            phase: phase_successes[phase] for phase in ("S0", "S1")
        },
        "complete": True,
    }


def _environment_overlay_sha256(overlay: Mapping[str, str]) -> str:
    return sha256_bytes(canonical_json({
        "schema": "PMW_PI_ENVIRONMENT_OVERLAY_1",
        "environment": dict(sorted(overlay.items())),
    }))


def _is_secret_environment_key(key: str) -> bool:
    if key in {
        "PMW_INPUT_TOKEN_COUNT_AUDIT_PATH",
        "PMW_INPUT_TOKEN_COUNT_REQUEST_CAP",
    }:
        return False
    if key.startswith(PROVIDER_ENVIRONMENT_PREFIXES) and any(
        marker in key for marker in SECRET_ENVIRONMENT_MARKERS
    ):
        return True
    if key.endswith(SECRET_DESCRIPTOR_SUFFIXES):
        return False
    return (
        any(marker in key for marker in SECRET_ENVIRONMENT_MARKERS)
        or key.endswith("_TOKEN")
        or "_TOKEN_" in key
    )


def _strict_json_file(path: Path, *, maximum_bytes: int = 1_048_576) -> object:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise ValueError("runtime JSON is unavailable") from exc
    if path.is_symlink() or not stat.S_ISREG(metadata.st_mode):
        raise ValueError("runtime JSON must be a regular non-symlink file")
    if metadata.st_size <= 0 or metadata.st_size > maximum_bytes:
        raise ValueError("runtime JSON exceeds its byte contract")
    raw = path.read_bytes()
    if len(raw) != metadata.st_size:
        raise ValueError("runtime JSON changed while being read")

    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ValueError("runtime JSON contains duplicate keys")
            result[key] = value
        return result

    try:
        return json.loads(raw, object_pairs_hook=pairs)
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError("runtime JSON is not strict JSON") from exc


@dataclass(frozen=True)
class FilePin:
    path: Path
    sha256: str
    owner_only: bool = False

    def __post_init__(self) -> None:
        if not self.path.is_absolute() or not _valid_digest(self.sha256):
            raise ValueError("file pin is malformed")

    def verify(self) -> None:
        try:
            metadata = self.path.lstat()
        except OSError as exc:
            raise ValueError("pinned runtime file is unavailable") from exc
        if self.path.is_symlink() or not stat.S_ISREG(metadata.st_mode):
            raise ValueError("pinned runtime file is not regular")
        if self.owner_only and (
            metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
            or metadata.st_mode & 0o777 != 0o600
        ):
            raise ValueError("pinned runtime file is not owner-held mode 0600")
        if sha256_file(self.path) != self.sha256:
            raise ValueError("pinned runtime file digest drift")


class RpcFailure(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail[:2_000]
        super().__init__(f"{code}: {self.detail}" if self.detail else code)


@dataclass(frozen=True)
class PiSessionConfig:
    run_id: str
    node: FilePin
    pi_installation_root: Path
    pi_installation_tree_sha256: str
    pi_entrypoint: Path
    settings: FilePin
    models: tuple[FilePin, ...]
    credential: FilePin
    extensions: tuple[FilePin, ...]
    compute_kit_root: Path
    compute_kit_tree_sha256: str
    compute_kit_manifest: FilePin
    compute_kit_python: FilePin
    expected_tool_names: tuple[str, ...]
    expected_tool_allowlist_sha256: str
    required_extension_commands: tuple[str, ...]
    provider: str
    api: str
    base_url: str
    model: str
    thinking: str
    context_window_tokens: int
    maximum_output_tokens: int
    context_thresholds: ContextThresholds
    context_capability_trusted: bool
    context_capability_receipt: FilePin | None
    pi_config_dir: Path
    workspace: Path
    session_dir: Path
    evidence_dir: Path
    path_value: str = "/usr/bin:/bin"
    environment_overlay: Mapping[str, str] = field(
        default_factory=dict,
        repr=False,
        compare=False,
    )
    pass_fds: tuple[int, ...] = ()
    post_spawn_cleanup: Callable[[], None] | None = field(
        default=None,
        repr=False,
        compare=False,
    )
    workspace_quota: WorkspaceQuotaManager | None = field(
        default=None,
        repr=False,
        compare=False,
    )
    s0_phase_timeout_seconds: float = 1_200
    s1_phase_timeout_seconds: float = 14_400
    life_wall_timeout_seconds: float = 15_600
    response_timeout_seconds: float = 30
    shutdown_grace_seconds: float = 10
    jsonl_line_limit_bytes: int = 16_777_216
    stdout_limit_bytes: int = 67_108_864
    stderr_limit_bytes: int = 8_388_608
    event_frame_cap: int = 100_000
    context_check_cap: int = 4_096
    tool_call_cap: int = 512
    s0_tool_call_cap: int = 24
    s1_tool_call_cap: int = 512
    host_phase_prompt_cap: int = 2
    host_context_steer_cap: int = 2
    provider_request_attempt_cap: int = 516
    input_token_count_request_cap: int = 516
    single_tool_result_cap_bytes: int = 4_194_304
    cumulative_tool_result_cap_bytes: int = 67_108_864
    prompt_cap_bytes: int = 1_048_576

    def __post_init__(self) -> None:
        if type(self.environment_overlay) is not dict and not isinstance(
            self.environment_overlay, Mapping
        ):
            raise ValueError("environment overlay must be a mapping")
        normalized_overlay: dict[str, str] = {}
        for key, value in self.environment_overlay.items():
            if type(key) is not str or ENVIRONMENT_KEY_RE.fullmatch(key) is None:
                raise ValueError("environment overlay key is invalid")
            if key in BASE_ENVIRONMENT_KEYS:
                raise ValueError("environment overlay cannot replace a base variable")
            if _is_secret_environment_key(key):
                raise ValueError("provider or raw secret environment variables are forbidden")
            if type(value) is not str or "\0" in value or len(value.encode("utf-8")) > 32_768:
                raise ValueError("environment overlay value is invalid")
            normalized_overlay[key] = value
        if len(canonical_json(normalized_overlay)) > 1_048_576:
            raise ValueError("environment overlay exceeds its byte contract")
        object.__setattr__(
            self,
            "environment_overlay",
            MappingProxyType(dict(sorted(normalized_overlay.items()))),
        )
        if type(self.pass_fds) is not tuple or any(
            type(descriptor) is not int or descriptor < 3
            for descriptor in self.pass_fds
        ):
            raise ValueError("pass_fds must contain integer descriptors >= 3")
        if len(set(self.pass_fds)) != len(self.pass_fds):
            raise ValueError("pass_fds must be unique")
        object.__setattr__(self, "pass_fds", tuple(sorted(self.pass_fds)))
        for descriptor in self.pass_fds:
            try:
                os.fstat(descriptor)
            except OSError as exc:
                raise ValueError("pass_fds contains a closed descriptor") from exc
            if os.get_inheritable(descriptor):
                raise ValueError("pass_fds must be close-on-exec in the host")
        if self.post_spawn_cleanup is not None and not callable(self.post_spawn_cleanup):
            raise ValueError("post_spawn_cleanup must be callable")
        if self.pass_fds and self.post_spawn_cleanup is None:
            raise ValueError("pass_fds require a one-shot post-spawn cleanup hook")
        if self.workspace_quota is not None and (
            not isinstance(self.workspace_quota, WorkspaceQuotaManager)
            or not self.workspace_quota.owns(self.run_id, self.workspace)
        ):
            raise ValueError("workspace quota authority does not own this life")
        if not self.run_id or any(character in self.run_id for character in "/\\\0"):
            raise ValueError("run_id is invalid")
        if self.pi_entrypoint != self.pi_installation_root / "dist" / "cli.js":
            raise ValueError("Pi entrypoint must be the resolved installation CLI")
        if not _valid_digest(self.pi_installation_tree_sha256):
            raise ValueError("Pi tree digest is invalid")
        if not self.models or not self.extensions:
            raise ValueError("models and extensions must be explicitly pinned")
        if (
            not self.compute_kit_root.is_absolute()
            or not self.compute_kit_root.is_dir()
            or self.compute_kit_root.is_symlink()
            or not _valid_digest(self.compute_kit_tree_sha256)
            or not os.access(self.compute_kit_python.path, os.X_OK)
        ):
            raise ValueError("compute kit pin is invalid")
        if {pin.path.name for pin in self.models} != {"models.json", "models-store.json"}:
            raise ValueError("exact models.json and models-store.json pins are required")
        if (
            not self.settings.owner_only
            or not self.credential.owner_only
            or any(not pin.owner_only for pin in self.models)
            or (
                self.context_capability_receipt is not None
                and not self.context_capability_receipt.owner_only
            )
        ):
            raise ValueError("settings, model, credential, and capability pins must be owner-held")
        if tuple(sorted(set(self.expected_tool_names))) != self.expected_tool_names:
            raise ValueError("tool names must be sorted and unique")
        if not self.expected_tool_names:
            raise ValueError("tool allowlist must not be empty")
        if (
            tuple(sorted(set(self.required_extension_commands)))
            != self.required_extension_commands
        ):
            raise ValueError("extension probe commands must be sorted and unique")
        if not self.required_extension_commands:
            raise ValueError("at least one zero-model extension probe command is required")
        if tool_allowlist_sha256(self.expected_tool_names) != self.expected_tool_allowlist_sha256:
            raise ValueError("tool allowlist digest mismatch")
        for path in (
            self.pi_installation_root,
            self.pi_config_dir,
            self.workspace,
            self.session_dir,
            self.evidence_dir,
        ):
            if not path.is_absolute() or not path.is_dir():
                raise ValueError("required runtime directory is unavailable")
        if self.settings.path != self.pi_config_dir / "settings.json":
            raise ValueError("settings pin is outside the isolated Pi config")
        if self.credential.path != self.pi_config_dir / "auth.json":
            raise ValueError("credential pin is outside the isolated Pi config")
        if any(pin.path.parent != self.pi_config_dir for pin in self.models):
            raise ValueError("model pins are outside the isolated Pi config")
        if not self.base_url.startswith("https://"):
            raise ValueError("provider base URL must be HTTPS")
        positive_numbers = (
            self.context_window_tokens,
            self.maximum_output_tokens,
            self.jsonl_line_limit_bytes,
            self.stdout_limit_bytes,
            self.stderr_limit_bytes,
            self.event_frame_cap,
            self.context_check_cap,
            self.tool_call_cap,
            self.s0_tool_call_cap,
            self.s1_tool_call_cap,
            self.host_phase_prompt_cap,
            self.host_context_steer_cap,
            self.provider_request_attempt_cap,
            self.input_token_count_request_cap,
            self.single_tool_result_cap_bytes,
            self.cumulative_tool_result_cap_bytes,
            self.prompt_cap_bytes,
        )
        if any(type(value) is not int or value <= 0 for value in positive_numbers):
            raise ValueError("runtime limits must be positive integers")
        if self.single_tool_result_cap_bytes > self.cumulative_tool_result_cap_bytes:
            raise ValueError("single tool result cap exceeds cumulative cap")
        if (
            self.s0_tool_call_cap > self.tool_call_cap
            or self.s1_tool_call_cap > self.tool_call_cap
        ):
            raise ValueError("phase tool-call cap exceeds cumulative cap")
        if self.host_phase_prompt_cap != 2 or self.host_context_steer_cap != 2:
            raise ValueError("persistent two-phase prompt/steer cap drift")
        if self.provider_request_attempt_cap < (
            self.host_phase_prompt_cap
            + self.tool_call_cap
            + self.host_context_steer_cap
        ):
            raise ValueError("provider request cap is below the structural upper bound")
        if self.input_token_count_request_cap < (
            self.host_phase_prompt_cap
            + self.tool_call_cap
            + self.host_context_steer_cap
        ):
            raise ValueError("input-token-count request cap is below the structural upper bound")
        if self.context_thresholds.hard_stop_tokens > self.context_window_tokens:
            raise ValueError("context thresholds exceed configured window")
        if self.context_capability_trusted and self.context_capability_receipt is None:
            raise ValueError("trusted context capability requires a pinned receipt")
        if not self.context_capability_trusted and self.context_capability_receipt is not None:
            raise ValueError("untrusted context capability cannot carry a trusted receipt pin")
        if (
            self.s0_phase_timeout_seconds <= 0
            or self.s1_phase_timeout_seconds <= 0
            or self.life_wall_timeout_seconds <= 0
            or self.response_timeout_seconds <= 0
        ):
            raise ValueError("runtime timeouts must be positive")
        if self.life_wall_timeout_seconds > (
            self.s0_phase_timeout_seconds + self.s1_phase_timeout_seconds
        ):
            raise ValueError("life wall timeout exceeds the sum of phase budgets")
        self.assert_runtime_identity()

    @property
    def argv(self) -> tuple[str, ...]:
        extension_arguments = tuple(
            argument
            for pin in self.extensions
            for argument in ("--extension", str(pin.path))
        )
        return (
            str(self.node.path),
            str(self.pi_entrypoint),
            "--mode", "rpc",
            "--name", f"pmw-frontier-{self.run_id}",
            "--session-dir", str(self.session_dir),
            "--provider", self.provider,
            "--model", self.model,
            "--thinking", self.thinking,
            "--no-builtin-tools",
            "--tools", ",".join(self.expected_tool_names),
            "--no-extensions",
            *extension_arguments,
            "--no-skills",
            "--no-prompt-templates",
            "--no-themes",
            "--no-context-files",
        )

    @property
    def provider_transport_audit_path(self) -> Path:
        return self.evidence_dir / f"{self.run_id}.provider-transport.jsonl"

    @property
    def input_token_count_audit_path(self) -> Path:
        return self.evidence_dir / f"{self.run_id}.input-token-count.jsonl"

    @property
    def provider_transport_campaign_id(self) -> str:
        value = self.environment_overlay.get("PMW_CAMPAIGN_ID")
        if type(value) is str and value:
            return value
        # Unit transports which never load the production extension still use
        # a stable binding. Launch validation requires the real campaign value.
        return f"unbound-test-{self.run_id}"

    def environment(self) -> dict[str, str]:
        base = {
            "PATH": self.path_value,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PI_CODING_AGENT_DIR": str(self.pi_config_dir),
            "PI_CODING_AGENT_SESSION_DIR": str(self.session_dir),
            "PI_OFFLINE": "1",
            "PI_SKIP_VERSION_CHECK": "1",
            "PI_TELEMETRY": "0",
        }
        if set(base) != BASE_ENVIRONMENT_KEYS:
            raise RpcFailure("HOST_RUNTIME_ERROR", "base environment contract drift")
        return {**base, **self.environment_overlay}

    @property
    def environment_overlay_sha256(self) -> str:
        return _environment_overlay_sha256(self.environment_overlay)

    def assert_runtime_identity(self) -> None:
        """Recheck every frozen executable/config/tool input before each prompt."""

        try:
            self.node.verify()
            self.settings.verify()
            for pin in (
                *self.models, self.credential, *self.extensions,
                self.compute_kit_manifest, self.compute_kit_python,
            ):
                pin.verify()
            if not os.access(self.compute_kit_python.path, os.X_OK):
                raise ValueError("compute kit Python is not executable")
            if self.pi_entrypoint.is_symlink() or not self.pi_entrypoint.is_file():
                raise ValueError("Pi entrypoint drift")
            if sha256_tree(self.pi_installation_root) != self.pi_installation_tree_sha256:
                raise ValueError("Pi installation tree drift")
            if sha256_tree(self.compute_kit_root) != self.compute_kit_tree_sha256:
                raise ValueError("compute kit tree drift")
            if _strict_json_file(self.settings.path) != EXPECTED_RUNTIME_POLICY_SETTINGS:
                raise ValueError("Pi retry/compaction settings drift")
            if (
                tool_allowlist_sha256(self.expected_tool_names)
                != self.expected_tool_allowlist_sha256
            ):
                raise ValueError("tool allowlist drift")
            if self.context_capability_receipt is not None:
                self.context_capability_receipt.verify()
            if any(
                (self.workspace / relative).exists()
                for relative in (".pi/settings.json", ".pi/models.json", ".pi/auth.json")
            ):
                raise ValueError("workspace-local Pi policy override exists")
        except (OSError, ValueError) as exc:
            raise RpcFailure("RUNTIME_ARTIFACT_DRIFT", str(exc)) from exc

    def assert_launch_inputs(self) -> None:
        """Check ephemeral launch descriptors immediately before the sole spawn."""

        for descriptor in self.pass_fds:
            try:
                os.fstat(descriptor)
            except OSError as exc:
                raise RpcFailure("LAUNCH_INPUT_DRIFT", f"closed pass fd {descriptor}") from exc
            if os.get_inheritable(descriptor):
                raise RpcFailure(
                    "LAUNCH_INPUT_DRIFT",
                    f"pass fd {descriptor} unexpectedly inheritable in host",
                )


class RpcPeer(Protocol):
    async def start(self) -> None: ...

    async def call(
        self,
        command: str,
        body: Mapping[str, object] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, object]: ...

    async def next_event(self, *, timeout: float) -> dict[str, object]: ...

    async def terminate_group(self) -> None: ...

    async def close(self) -> None: ...

    def observation(self) -> dict[str, object]: ...


class PiRpcProcess:
    """Real Pi transport. Exactly one background task ever reads stdout."""

    def __init__(self, config: PiSessionConfig) -> None:
        self.config = config
        self.process: asyncio.subprocess.Process | None = None
        self.events_path = config.evidence_dir / f"{config.run_id}.frames.jsonl"
        self.stderr_path = config.evidence_dir / f"{config.run_id}.stderr.txt"
        self._events_stream: Any = None
        self._stderr_stream: Any = None
        self._reader_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._event_queue: asyncio.Queue[dict[str, object] | RpcFailure] = asyncio.Queue()
        self._pending: dict[str, tuple[str, asyncio.Future[dict[str, object]]]] = {}
        self._send_lock = asyncio.Lock()
        self._request_count = 0
        self._frame_count = 0
        self._stdout_bytes = 0
        self._stderr_bytes = 0
        self._stderr_truncated = False
        self._spawn_attempted = False
        self._process_group_id: int | None = None
        self._launch_cleanup_done = False
        self._launch_cleanup_count = 0
        self._group_cleanup_attempted = False
        self._group_cleanup_complete = False
        self._descendant_group_cleanup_attempted = False
        self._descendant_process_groups: tuple[int, ...] = ()
        self._descendant_group_cleanup_complete = True

    async def start(self) -> None:
        if self._spawn_attempted:
            raise RpcFailure("PROCESS_SPAWN_ALREADY_ATTEMPTED")
        self._spawn_attempted = True
        spawn_failure: BaseException | None = None
        cleanup_failure: BaseException | None = None
        try:
            self.config.assert_runtime_identity()
            self._events_stream = self.events_path.open("wb")
            self._stderr_stream = self.stderr_path.open("wb")
            os.chmod(self.events_path, 0o600)
            os.chmod(self.stderr_path, 0o600)
            self.config.assert_launch_inputs()
            self.process = await asyncio.create_subprocess_exec(
                *self.config.argv,
                cwd=self.config.workspace,
                env=self.config.environment(),
                pass_fds=self.config.pass_fds,
                close_fds=True,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=self.config.jsonl_line_limit_bytes + 1,
                start_new_session=True,
            )
            # start_new_session makes the child PID the new session and process
            # group ID. Retain it independently of the leader's later status so
            # an exited leader cannot hide surviving tool descendants.
            self._process_group_id = self.process.pid
        except BaseException as exc:  # cleanup must also run on cancellation
            spawn_failure = exc
        finally:
            try:
                self._run_post_spawn_cleanup()
            except BaseException as exc:  # preserve cleanup evidence below
                cleanup_failure = exc

        if spawn_failure is not None or cleanup_failure is not None:
            termination_failure: RpcFailure | None = None
            if self.process is not None:
                try:
                    await self.terminate_group()
                except RpcFailure as exc:
                    termination_failure = exc
            self._close_capture_streams()
            if termination_failure is not None:
                raise RpcFailure(
                    "PROCESS_GROUP_CLEANUP_FAILED",
                    (
                        f"{termination_failure.detail}; "
                        f"spawn={spawn_failure!r}; cleanup={cleanup_failure!r}"
                    ),
                ) from termination_failure
            if cleanup_failure is not None:
                raise RpcFailure(
                    "POST_SPAWN_CLEANUP_FAILED", repr(cleanup_failure)
                ) from cleanup_failure
            if isinstance(spawn_failure, asyncio.CancelledError):
                raise spawn_failure
            assert spawn_failure is not None
            if isinstance(spawn_failure, RpcFailure):
                raise spawn_failure
            raise RpcFailure("PROCESS_SPAWN_FAILED", repr(spawn_failure)) from spawn_failure

        assert self.process is not None
        self._reader_task = asyncio.create_task(self._reader_loop())
        self._stderr_task = asyncio.create_task(self._stderr_loop())

    def _run_post_spawn_cleanup(self) -> None:
        if self._launch_cleanup_done:
            return
        self._launch_cleanup_done = True
        self._launch_cleanup_count += 1
        cleanup = self.config.post_spawn_cleanup
        if cleanup is None:
            return
        result = cleanup()
        if inspect.isawaitable(result):
            close = getattr(result, "close", None)
            if callable(close):
                close()
            raise TypeError("post_spawn_cleanup must be synchronous")
        if result is not None:
            raise TypeError("post_spawn_cleanup must return None")

    def _close_capture_streams(self) -> None:
        for stream in (self._events_stream, self._stderr_stream):
            if stream is not None and not stream.closed:
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()

    async def _reader_loop(self) -> None:
        assert self.process is not None and self.process.stdout is not None
        failure: RpcFailure | None = None
        try:
            while True:
                try:
                    raw = await self.process.stdout.readline()
                except ValueError as exc:
                    raise RpcFailure("RPC_LINE_LIMIT") from exc
                if not raw:
                    raise RpcFailure("RPC_EOF", f"returncode={self.process.returncode}")
                if not raw.endswith(b"\n") or len(raw) > self.config.jsonl_line_limit_bytes:
                    raise RpcFailure("RPC_MALFORMED_FRAME")
                self._frame_count += 1
                if self._frame_count > self.config.event_frame_cap:
                    raise RpcFailure("RPC_FRAME_LIMIT")
                self._stdout_bytes += len(raw)
                if self._stdout_bytes > self.config.stdout_limit_bytes:
                    raise RpcFailure("RPC_STDOUT_LIMIT")
                self._events_stream.write(raw)
                self._events_stream.flush()
                try:
                    frame = json.loads(raw)
                except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
                    raise RpcFailure("RPC_MALFORMED_JSON") from exc
                if type(frame) is not dict or type(frame.get("type")) is not str:
                    raise RpcFailure("RPC_MALFORMED_JSON")
                if frame["type"] == "response":
                    request_id = frame.get("id")
                    pending = self._pending.pop(str(request_id), None)
                    if pending is None:
                        raise RpcFailure("RPC_RESPONSE_MISMATCH", "unknown request id")
                    command, future = pending
                    if frame.get("command") != command:
                        raise RpcFailure("RPC_RESPONSE_MISMATCH", command)
                    if not future.done():
                        future.set_result(frame)
                else:
                    await self._event_queue.put(frame)
        except RpcFailure as exc:
            failure = exc
        except Exception as exc:  # noqa: BLE001
            failure = RpcFailure("RPC_READER_FAILURE", repr(exc))
        finally:
            assert failure is not None
            for _command, future in self._pending.values():
                if not future.done():
                    future.set_exception(failure)
            self._pending.clear()
            await self._event_queue.put(failure)

    async def _stderr_loop(self) -> None:
        assert self.process is not None and self.process.stderr is not None
        while True:
            chunk = await self.process.stderr.read(65_536)
            if not chunk:
                return
            self._stderr_bytes += len(chunk)
            room = max(0, self.config.stderr_limit_bytes - self._stderr_stream.tell())
            if room:
                self._stderr_stream.write(chunk[:room])
                self._stderr_stream.flush()
            if len(chunk) > room:
                self._stderr_truncated = True

    async def call(
        self,
        command: str,
        body: Mapping[str, object] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, object]:
        if self.process is None or self.process.stdin is None:
            raise RpcFailure("PROCESS_NOT_RUNNING")
        async with self._send_lock:
            self._request_count += 1
            request_id = f"{self.config.run_id}:{self._request_count}:{command}"
            request: dict[str, object] = {"id": request_id, "type": command}
            if body:
                request.update(body)
            future: asyncio.Future[dict[str, object]] = asyncio.get_running_loop().create_future()
            self._pending[request_id] = (command, future)
            try:
                self.process.stdin.write(canonical_json(request) + b"\n")
                await asyncio.wait_for(
                    self.process.stdin.drain(),
                    timeout or self.config.response_timeout_seconds,
                )
            except (asyncio.TimeoutError, BrokenPipeError, ConnectionError) as exc:
                self._pending.pop(request_id, None)
                raise RpcFailure("RPC_WRITE_FAILED", repr(exc)) from exc
        try:
            return await asyncio.wait_for(
                future, timeout or self.config.response_timeout_seconds
            )
        except asyncio.TimeoutError as exc:
            self._pending.pop(request_id, None)
            raise RpcFailure("RPC_RESPONSE_TIMEOUT", command) from exc

    async def next_event(self, *, timeout: float) -> dict[str, object]:
        try:
            item = await asyncio.wait_for(self._event_queue.get(), timeout)
        except asyncio.TimeoutError as exc:
            raise RpcFailure("RPC_EVENT_TIMEOUT") from exc
        if isinstance(item, RpcFailure):
            raise item
        return item

    def _process_group_exists(self) -> bool:
        group_id = self._process_group_id
        if group_id is None:
            return False
        if group_id == os.getpgrp():
            raise RpcFailure("PROCESS_GROUP_IDENTITY_FAILURE", "refusing to signal host group")
        try:
            os.killpg(group_id, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def _discover_descendant_process_groups(self) -> tuple[int, ...]:
        """Snapshot detached tool groups while they are still Pi descendants."""

        if self.process is None or self.process.returncode is not None:
            return ()
        try:
            completed = subprocess.run(
                ["/bin/ps", "-axo", "pid=,ppid=,pgid="],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
                check=False,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RpcFailure("PROCESS_GROUP_DISCOVERY_FAILED", repr(exc)) from exc
        if completed.returncode != 0 or len(completed.stdout) > 16_777_216:
            raise RpcFailure(
                "PROCESS_GROUP_DISCOVERY_FAILED",
                f"ps-returncode={completed.returncode}",
            )
        children: dict[int, list[tuple[int, int]]] = {}
        try:
            for raw in completed.stdout.decode("ascii", errors="strict").splitlines():
                fields = raw.split()
                if len(fields) != 3:
                    raise ValueError("malformed ps row")
                pid, parent, group = map(int, fields)
                if pid <= 0 or parent < 0 or group <= 0:
                    raise ValueError("invalid ps identity")
                children.setdefault(parent, []).append((pid, group))
        except (UnicodeError, ValueError) as exc:
            raise RpcFailure("PROCESS_GROUP_DISCOVERY_FAILED", repr(exc)) from exc
        root_pid = self.process.pid
        root_group = self._process_group_id
        pending = [root_pid]
        seen = {root_pid}
        groups: set[int] = set()
        while pending:
            parent = pending.pop()
            for pid, group in children.get(parent, ()):
                if pid in seen:
                    continue
                seen.add(pid)
                pending.append(pid)
                if group != root_group:
                    groups.add(group)
        host_group = os.getpgrp()
        if host_group in groups:
            raise RpcFailure(
                "PROCESS_GROUP_IDENTITY_FAILURE",
                "refusing to signal a detached descendant in the host group",
            )
        return tuple(sorted(groups))

    @staticmethod
    def _external_group_exists(group_id: int) -> bool:
        try:
            os.killpg(group_id, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    @staticmethod
    def _signal_external_groups(groups: tuple[int, ...], selected_signal: int) -> None:
        for group_id in groups:
            try:
                os.killpg(group_id, selected_signal)
            except ProcessLookupError:
                pass
            except PermissionError as exc:
                raise RpcFailure("PROCESS_GROUP_CLEANUP_FAILED", repr(exc)) from exc

    async def _wait_for_group_exit(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while self._process_group_exists():
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(min(0.025, max(0.001, deadline - time.monotonic())))
        return True

    async def terminate_group(self) -> None:
        if self._process_group_id is None:
            return
        self._group_cleanup_attempted = True
        descendant_groups = await asyncio.to_thread(
            self._discover_descendant_process_groups
        )
        self._descendant_group_cleanup_attempted = bool(descendant_groups)
        self._descendant_process_groups = descendant_groups
        self._signal_external_groups(descendant_groups, signal.SIGTERM)
        group_exists = self._process_group_exists()
        if group_exists:
            try:
                os.killpg(self._process_group_id, signal.SIGTERM)
            except ProcessLookupError:
                group_exists = False
            except PermissionError as exc:
                raise RpcFailure("PROCESS_GROUP_CLEANUP_FAILED", repr(exc)) from exc

        if group_exists and not await self._wait_for_group_exit(
            self.config.shutdown_grace_seconds
        ):
            try:
                os.killpg(self._process_group_id, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except PermissionError as exc:
                raise RpcFailure("PROCESS_GROUP_CLEANUP_FAILED", repr(exc)) from exc
            if not await self._wait_for_group_exit(self.config.shutdown_grace_seconds):
                raise RpcFailure(
                    "PROCESS_GROUP_CLEANUP_FAILED",
                    f"process group {self._process_group_id} survived SIGKILL",
                )

        descendant_deadline = time.monotonic() + self.config.shutdown_grace_seconds
        while (
            any(self._external_group_exists(group) for group in descendant_groups)
            and time.monotonic() < descendant_deadline
        ):
            await asyncio.sleep(0.025)
        surviving_descendants = tuple(
            group
            for group in descendant_groups
            if self._external_group_exists(group)
        )
        if surviving_descendants:
            self._signal_external_groups(surviving_descendants, signal.SIGKILL)
            kill_deadline = time.monotonic() + self.config.shutdown_grace_seconds
            while (
                any(
                    self._external_group_exists(group)
                    for group in surviving_descendants
                )
                and time.monotonic() < kill_deadline
            ):
                await asyncio.sleep(0.025)
        self._descendant_group_cleanup_complete = not any(
            self._external_group_exists(group) for group in descendant_groups
        )
        if not self._descendant_group_cleanup_complete:
            raise RpcFailure(
                "PROCESS_GROUP_CLEANUP_FAILED",
                "detached descendant process group survived SIGKILL",
            )

        # Reap the known leader independently of group existence. The leader
        # may already have exited while descendants retained its process group.
        if self.process is not None and self.process.returncode is None:
            try:
                await asyncio.wait_for(
                    asyncio.shield(self.process.wait()),
                    self.config.shutdown_grace_seconds,
                )
            except asyncio.TimeoutError as exc:
                raise RpcFailure("PROCESS_GROUP_CLEANUP_FAILED", "leader not reaped") from exc
        self._group_cleanup_complete = not self._process_group_exists()
        if not self._group_cleanup_complete:
            raise RpcFailure("PROCESS_GROUP_CLEANUP_FAILED", "group still exists")

    async def _wait_for_graceful_leader_exit(self) -> None:
        if self.process is None or self.process.returncode is not None:
            return
        try:
            await asyncio.wait_for(
                asyncio.shield(self.process.wait()),
                self.config.shutdown_grace_seconds,
            )
        except asyncio.TimeoutError:
            return

    async def close(self) -> None:
        cleanup_failure: BaseException | None = None
        try:
            if self.process is not None and self.process.stdin is not None:
                try:
                    self.process.stdin.close()
                    await self.process.stdin.wait_closed()
                except (BrokenPipeError, ConnectionError):
                    pass
            await self._wait_for_graceful_leader_exit()
            # Always inspect the process group, including after a clean leader
            # exit. Tool children may retain the original group and inherited
            # resources.
            await self.terminate_group()
        except BaseException as exc:
            cleanup_failure = exc
        finally:
            for task in (self._reader_task, self._stderr_task):
                if task is not None and not task.done():
                    task.cancel()
                    try:
                        await task
                    except asyncio.CancelledError:
                        pass
            self._close_capture_streams()
        if cleanup_failure is not None:
            raise cleanup_failure

    def observation(self) -> dict[str, object]:
        return {
            "pid": self.process.pid if self.process is not None else None,
            "returncode": self.process.returncode if self.process is not None else None,
            "frame_count": self._frame_count,
            "stdout_bytes": self._stdout_bytes,
            "stderr_bytes": self._stderr_bytes,
            "stderr_truncated": self._stderr_truncated,
            "single_stdout_reader": True,
            "process_group_id": self._process_group_id,
            "process_group_cleanup_attempted": self._group_cleanup_attempted,
            "process_group_cleanup_complete": self._group_cleanup_complete,
            "descendant_group_cleanup_attempted": (
                self._descendant_group_cleanup_attempted
            ),
            "descendant_process_groups": list(self._descendant_process_groups),
            "descendant_group_cleanup_complete": (
                self._descendant_group_cleanup_complete
            ),
            "post_spawn_cleanup_required": self.config.post_spawn_cleanup is not None,
            "post_spawn_cleanup_done": self._launch_cleanup_done,
            "post_spawn_cleanup_count": self._launch_cleanup_count,
            "events_sha256": sha256_file(self.events_path) if self.events_path.exists() else None,
            "stderr_sha256": sha256_file(self.stderr_path) if self.stderr_path.exists() else None,
        }


def _response_data(response: Mapping[str, object], command: str) -> dict[str, object]:
    if response.get("success") is not True or type(response.get("data")) is not dict:
        raise RpcFailure("RPC_COMMAND_REJECTED", command)
    return response["data"]  # type: ignore[return-value]


def _provider_failure(frame: Mapping[str, object]) -> RpcFailure | None:
    if frame.get("type") != "message_end":
        return None
    message = frame.get("message")
    if type(message) is not dict or message.get("role") != "assistant":
        return None
    error = message.get("errorMessage")
    stop_reason = message.get("stopReason")
    if type(error) is not str or not error:
        if stop_reason == "error":
            return RpcFailure("PROVIDER_TERMINAL_ERROR", "assistant stopReason=error")
        return None
    lowered = error.casefold()
    if any(marker in lowered for marker in (
        "usage_limit_reached", "usage limit reached", "insufficient_quota", "quota exceeded"
    )):
        return RpcFailure("PROVIDER_QUOTA_EXHAUSTED", error)
    if any(marker in lowered for marker in (
        "context window", "maximum context length", "context_length_exceeded", "too many tokens"
    )):
        return RpcFailure("PROVIDER_CONTEXT_LIMIT", error)
    return RpcFailure("PROVIDER_TERMINAL_ERROR", error)


def _context_input_hard_gate(
    frame: Mapping[str, object],
) -> dict[str, object] | None:
    """Parse the extension's fail-closed input gate evidence.

    Other custom entries are intentionally ignored.  Once the reserved custom
    type is observed, however, every field is validated so another extension
    cannot accidentally turn a malformed record into a trusted hard stop.
    """

    if frame.get("type") != "entry_appended":
        return None
    entry = frame.get("entry")
    if type(entry) is not dict or entry.get("customType") != CONTEXT_INPUT_HARD_GATE_ENTRY_TYPE:
        return None
    if entry.get("type") != "custom":
        raise RpcFailure("CONTEXT_UNTRUSTED", "hard gate entry type")
    data = entry.get("data")
    if type(data) is not dict or set(data) != CONTEXT_INPUT_HARD_GATE_FIELDS:
        raise RpcFailure("CONTEXT_UNTRUSTED", "hard gate data fields")

    status = data.get("status")
    stage = data.get("stage")
    reason = data.get("reason_code")
    observed = data.get("observed_utf8_bytes")
    upper_bound = data.get("conservative_token_upper_bound")
    if (
        data.get("schema") != CONTEXT_INPUT_HARD_GATE_SCHEMA
        or type(status) is not str
        or status not in {"HARD_STOP", "UNTRUSTED"}
        or type(stage) is not str
        or stage not in {"CONTEXT_ENVELOPE", "PROVIDER_PAYLOAD", "INPUT_TOKEN_COUNT"}
        or type(reason) is not str
        or CONTEXT_INPUT_REASON_RE.fullmatch(reason) is None
        or data.get("maximum_input_tokens") != CONTEXT_INPUT_MAXIMUM_TOKENS
        or data.get("structural_margin_bytes") is not None
        or (observed is not None and (type(observed) is not int or observed < 0))
        or (
            upper_bound is not None
            and (type(upper_bound) is not int or upper_bound < 0)
        )
    ):
        raise RpcFailure("CONTEXT_UNTRUSTED", "hard gate data semantics")

    if status == "HARD_STOP":
        exact_limit = (
            stage == "INPUT_TOKEN_COUNT"
            and reason == "PROVIDER_EXACT_INPUT_LIMIT_REACHED"
            and observed is None
            and type(upper_bound) is int
            and upper_bound >= CONTEXT_INPUT_MAXIMUM_TOKENS
        )
        count_cap = (
            stage == "INPUT_TOKEN_COUNT"
            and reason == "INPUT_TOKEN_COUNT_REQUEST_CAP_REACHED"
            and observed is None
            and upper_bound is None
        )
        if not exact_limit and not count_cap:
            raise RpcFailure("CONTEXT_UNTRUSTED", "hard gate stop semantics")
    elif observed is not None or upper_bound is not None:
        raise RpcFailure("CONTEXT_UNTRUSTED", "untrusted gate bounds")

    # Copy only the closed, validated data surface into the final receipt.
    return {field: data[field] for field in sorted(CONTEXT_INPUT_HARD_GATE_FIELDS)}


def _failure_classification(code: str) -> str:
    if code == "CONTEXT_UNTRUSTED":
        return "CONTEXT_SAFETY_UNTRUSTED"
    if code == "CONTEXT_HARD_STOP":
        return "CONTEXT_SAFETY_HARD_STOP"
    if code == "CONTEXT_HARD_GATE":
        return "CONTEXT_HARD_GATE"
    if code == "PROVIDER_QUOTA_EXHAUSTED":
        return "MODEL_QUOTA_EXHAUSTED"
    if code == "PROVIDER_CONTEXT_LIMIT":
        return "CONTEXT_LIMIT_FAILURE"
    if code == "PROVIDER_TERMINAL_ERROR":
        return "PROVIDER_TERMINAL_FAILURE"
    if code in {"TOOL_CALL_LIMIT", "TOOL_OUTPUT_LIMIT"}:
        return code
    if code in {"PHASE_TIMEOUT", "LIFE_WALL_TIMEOUT"}:
        return code
    if code in {"WORKSPACE_RESOURCE_LIMIT", "WORKSPACE_AUDIT_FAILED"}:
        return code
    if code in {"PROMPT_REJECTED", "PHASE_SEQUENCE_VIOLATION"}:
        return code
    if code in {
        "PROVIDER_REQUEST_BUDGET_EXCEEDED",
        "PROVIDER_EVENT_SEQUENCE_INVALID",
        "PROVIDER_ACCOUNTING_AUDIT_FAILED",
        "INPUT_TOKEN_COUNT_REQUEST_BUDGET_EXCEEDED",
        "INPUT_TOKEN_COUNT_ACCOUNTING_AUDIT_FAILED",
        "INPUT_TOKEN_COUNT_ACCOUNTING_MISMATCH",
    }:
        return code
    if code == "RUNTIME_POLICY_VIOLATION" or code == "RUNTIME_ARTIFACT_DRIFT":
        return code
    return "RUNTIME_FAILURE"


class PersistentPiSession:
    """One process, one session id, exactly S0 then S1, with no replacement."""

    def __init__(
        self,
        config: PiSessionConfig,
        *,
        rpc_factory: Callable[[PiSessionConfig], RpcPeer] = PiRpcProcess,
    ) -> None:
        self.config = config
        self.rpc = rpc_factory(config)
        self.context_machine = ContextSafetyMachine(config.context_thresholds)
        self.session_id: str | None = None
        self._started = False
        self._closed = False
        self._terminated = False
        self._next_phase_index = 0
        self._prompt_count = 0
        self._provider_request_attempt_count = 0
        self._provider_response_count = 0
        self._provider_error_response_count = 0
        self._provider_request_open = False
        self._phase_provider_request_attempts: Counter[str] = Counter()
        self._phase_provider_responses: Counter[str] = Counter()
        self._provider_transport_accounting: dict[str, object] = {
            "schema": "PMW_PI_PROVIDER_TRANSPORT_ACCOUNTING_1",
            "provider_request_measurement_point": (
                PROVIDER_REQUEST_MEASUREMENT_POINT
            ),
            "audit_path": str(config.provider_transport_audit_path),
            "audit_sha256": None,
            "audit_record_count": 0,
            "audit_chain_head": None,
            "provider_request_attempts": 0,
            "provider_responses": 0,
            "provider_error_responses": 0,
            "unmatched_provider_request_attempts": 0,
            "budget_blocked_count": 0,
            "phase_provider_request_attempts": {"S0": 0, "S1": 0},
            "phase_provider_responses": {"S0": 0, "S1": 0},
            "complete": False,
        }
        self._provider_transport_audit_error: dict[str, str] | None = None
        self._input_token_count_accounting: dict[str, object] = {
            "schema": "PMW_PI_INPUT_TOKEN_COUNT_ACCOUNTING_1",
            "input_token_count_measurement_point": (
                INPUT_TOKEN_COUNT_MEASUREMENT_POINT
            ),
            "count_endpoint": INPUT_TOKEN_COUNT_ENDPOINT,
            "audit_path": str(config.input_token_count_audit_path),
            "audit_sha256": None,
            "audit_record_count": 0,
            "audit_chain_head": None,
            "input_token_count_request_attempts": 0,
            "input_token_count_responses": 0,
            "successful_input_token_count_responses": 0,
            "invalid_input_token_count_responses": 0,
            "input_token_count_request_errors": 0,
            "generation_usage_mismatches": 0,
            "unmatched_input_token_count_request_attempts": 0,
            "budget_blocked_count": 0,
            "phase_input_token_count_request_attempts": {"S0": 0, "S1": 0},
            "phase_input_token_count_responses": {"S0": 0, "S1": 0},
            "phase_successful_input_token_count_responses": {"S0": 0, "S1": 0},
            "complete": False,
        }
        self._input_token_count_audit_error: dict[str, str] | None = None
        self._phase_receipts: list[dict[str, object]] = []
        self._phase_wall_timings: list[dict[str, object]] = []
        self._life_wall_started_monotonic: float | None = None
        self._life_wall_deadline_monotonic: float | None = None
        self._life_research_ended_monotonic: float | None = None
        self._life_wall_watchdog_task: asyncio.Task[None] | None = None
        self._life_wall_deadline_triggered = False
        self._life_wall_trigger: str | None = None
        self._life_wall_cleanup_failure: dict[str, str] | None = None
        self._event_count = 0
        self._event_counts: Counter[str] = Counter()
        self._tool_names: Counter[str] = Counter()
        self._tool_calls = 0
        self._phase_tool_calls: Counter[str] = Counter()
        self._tool_result_bytes = 0
        self._context_checks: list[dict[str, object]] = []
        self._context_input_hard_gate: dict[str, object] | None = None
        self._steer_counts: Counter[str] = Counter()
        self._profile_receipt: dict[str, object] | None = None
        self._workspace_audit_count = 0
        self._workspace_failure: RpcFailure | None = None
        self._workspace_watch_task: asyncio.Task[None] | None = None
        self._termination_lock = asyncio.Lock()

    def _workspace_failure_from(self, error: WorkspaceQuotaError) -> RpcFailure:
        limit_codes = {
            "WORKSPACE_ENTRY_LIMIT_EXCEEDED",
            "WORKSPACE_FILE_SIZE_EXCEEDED",
            "WORKSPACE_TOTAL_BYTES_EXCEEDED",
            "WORKSPACE_QUOTA_LATCHED",
        }
        return RpcFailure(
            "WORKSPACE_RESOURCE_LIMIT"
            if error.code in limit_codes
            else "WORKSPACE_AUDIT_FAILED",
            f"{error.code}: {error.detail}",
        )

    async def _audit_workspace(self, trigger: str) -> dict[str, object] | None:
        quota = self.config.workspace_quota
        if quota is None:
            return None
        try:
            row = await asyncio.to_thread(
                quota.audit,
                life_id=self.config.run_id,
                trigger=trigger,
            )
        except WorkspaceQuotaError as exc:
            failure = self._workspace_failure_from(exc)
            if self._workspace_failure is None:
                self._workspace_failure = failure
            raise failure from exc
        self._workspace_audit_count += 1
        return row

    async def _workspace_watch(self, trigger: str) -> None:
        quota = self.config.workspace_quota
        assert quota is not None
        try:
            while True:
                await asyncio.sleep(quota.audit_interval_seconds)
                await self._audit_workspace(trigger)
        except asyncio.CancelledError:
            raise
        except RpcFailure as exc:
            if self._workspace_failure is None:
                self._workspace_failure = exc
            await self._emergency_stop()

    async def _start_workspace_watch(self, tool_name: str) -> None:
        if self.config.workspace_quota is None:
            return
        if self._workspace_watch_task is not None:
            raise RpcFailure("WORKSPACE_AUDIT_FAILED", "overlapping tool watchdog")
        normalized = re.sub(r"[^A-Za-z0-9._-]", "_", tool_name)[:96].upper()
        self._workspace_watch_task = asyncio.create_task(
            self._workspace_watch(f"TOOL_ACTIVE_POLL:{normalized}"),
            name=f"pmw-workspace-quota-{self.config.run_id}",
        )

    async def _stop_workspace_watch(self) -> None:
        task = self._workspace_watch_task
        self._workspace_watch_task = None
        if task is None:
            return
        if not task.done():
            task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        if self._workspace_failure is not None:
            raise self._workspace_failure

    @staticmethod
    def _seconds_to_ms(value: float) -> int:
        return int(round(value * 1_000))

    def _wall_elapsed_ms(self, at: float | None = None) -> int | None:
        if self._life_wall_started_monotonic is None:
            return None
        observed = time.monotonic() if at is None else at
        return max(
            0,
            self._seconds_to_ms(observed - self._life_wall_started_monotonic),
        )

    def _mark_life_wall_timeout(self, trigger: str) -> None:
        if not self._life_wall_deadline_triggered:
            self._life_wall_deadline_triggered = True
            self._life_wall_trigger = trigger
        if self._life_research_ended_monotonic is None:
            self._life_research_ended_monotonic = time.monotonic()

    async def _life_wall_watchdog(self) -> None:
        assert self._life_wall_deadline_monotonic is not None
        try:
            remaining = self._life_wall_deadline_monotonic - time.monotonic()
            if remaining > 0:
                await asyncio.sleep(remaining)
            self._mark_life_wall_timeout("MONOTONIC_WATCHDOG")
            try:
                await self._emergency_stop()
            except BaseException as exc:  # retain cleanup evidence; timeout remains primary
                self._life_wall_cleanup_failure = {
                    "code": getattr(exc, "code", "LIFE_WALL_CLEANUP_FAILED"),
                    "detail": str(getattr(exc, "detail", repr(exc)))[:2_000],
                }
        except asyncio.CancelledError:
            raise

    def _arm_life_wall_deadline(self) -> None:
        if self._life_wall_started_monotonic is not None:
            raise RpcFailure("PHASE_SEQUENCE_VIOLATION", "duplicate S0 wall timer")
        started = time.monotonic()
        self._life_wall_started_monotonic = started
        self._life_wall_deadline_monotonic = (
            started + self.config.life_wall_timeout_seconds
        )
        self._life_wall_watchdog_task = asyncio.create_task(
            self._life_wall_watchdog(),
            name=f"pmw-life-wall-{self.config.run_id}",
        )

    async def _stop_life_wall_watchdog(self) -> None:
        task = self._life_wall_watchdog_task
        self._life_wall_watchdog_task = None
        if task is None or task is asyncio.current_task():
            return
        if not task.done():
            task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    async def _expire_life_wall(self, trigger: str) -> None:
        self._mark_life_wall_timeout(trigger)
        try:
            await self._emergency_stop()
        except RpcFailure as exc:
            self._life_wall_cleanup_failure = {
                "code": exc.code,
                "detail": exc.detail,
            }

    def _life_wall_summary(self) -> dict[str, object]:
        budget_ms = self._seconds_to_ms(self.config.life_wall_timeout_seconds)
        if self._life_wall_started_monotonic is None:
            return {
                "schema": "PMW_PI_LIFE_WALL_CLOCK_1",
                "clock": "MONOTONIC",
                "timer_start_boundary": "IMMEDIATELY_BEFORE_S0_PHASE_EXECUTION",
                "timer_end_boundary": "S1_PHASE_RECEIPT_OR_EARLIER_TERMINAL_FAILURE",
                "post_terminal_cleanup_excluded": True,
                "budget_ms": budget_ms,
                "timer_armed": False,
                "deadline_triggered": False,
                "trigger": None,
                "elapsed_ms": None,
                "remaining_ms": None,
                "within_budget": None,
                "watchdog_cleanup_failure": self._life_wall_cleanup_failure,
                "phase_timings": list(self._phase_wall_timings),
            }
        ended = self._life_research_ended_monotonic
        if ended is None:
            ended = time.monotonic()
        elapsed_ms = self._wall_elapsed_ms(ended)
        assert elapsed_ms is not None
        return {
            "schema": "PMW_PI_LIFE_WALL_CLOCK_1",
            "clock": "MONOTONIC",
            "timer_start_boundary": "IMMEDIATELY_BEFORE_S0_PHASE_EXECUTION",
            "timer_end_boundary": "S1_PHASE_RECEIPT_OR_EARLIER_TERMINAL_FAILURE",
            "post_terminal_cleanup_excluded": True,
            "budget_ms": budget_ms,
            "timer_armed": True,
            "deadline_triggered": self._life_wall_deadline_triggered,
            "trigger": self._life_wall_trigger,
            "elapsed_ms": elapsed_ms,
            "remaining_ms": max(0, budget_ms - elapsed_ms),
            "within_budget": (
                not self._life_wall_deadline_triggered and elapsed_ms <= budget_ms
            ),
            "watchdog_cleanup_failure": self._life_wall_cleanup_failure,
            "phase_timings": list(self._phase_wall_timings),
        }

    async def start(self) -> dict[str, object]:
        if self._started:
            raise RpcFailure("SESSION_ALREADY_STARTED")
        await self._audit_workspace("SESSION_START_PRESPAWN")
        await self.rpc.start()
        self._started = True
        # The real transport performs its identity check inside the spawn
        # try/finally boundary. Recheck after it returns as defense in depth;
        # doing this before rpc.start() could bypass release of one-shot launch
        # inputs when the identity check itself fails.
        self.config.assert_runtime_identity()
        await self._audit_workspace("SESSION_PROFILE_POSTSPAWN")
        state = _response_data(await self.rpc.call("get_state"), "get_state")
        self._validate_state(state, require_idle=True)
        self.session_id = str(state["sessionId"])

        # Pi's get_commands surface enumerates slash/extension commands, not
        # model-callable tools. This zero-generation query proves that each
        # pinned extension loaded its explicit probe command; the callable tool
        # set remains the separately frozen CLI allowlist and digest.
        commands = _response_data(await self.rpc.call("get_commands"), "get_commands")
        rows = commands.get("commands")
        observed_commands = {
            str(row.get("name"))
            for row in rows
            if type(row) is dict
            and type(row.get("name")) is str
            and row.get("source") == "extension"
        } if type(rows) is list else set()
        missing_commands = set(self.config.required_extension_commands) - observed_commands
        if missing_commands:
            raise RpcFailure(
                "EXTENSION_COMMAND_PROBE_FAILED",
                ",".join(sorted(missing_commands)),
            )

        # ``PiRpcProcess.start()`` proves only that the child was spawned.  The
        # append-only provider audit is opened by frontier-tools at extension
        # module load, so reading it before a successful zero-model RPC/probe
        # races child initialization.  A valid get_state followed by the
        # required extension commands is the first point at which the audit is
        # required to exist.
        self._refresh_provider_transport_audit()

        stats = _response_data(await self.rpc.call("get_session_stats"), "get_session_stats")
        self._require_session(stats)
        zero_model_fields = (
            "userMessages", "assistantMessages", "toolCalls", "toolResults"
        )
        if any(
            type(stats.get(field)) is not int or stats.get(field) != 0
            for field in zero_model_fields
        ):
            raise RpcFailure("PROFILE_PROBE_NOT_ZERO_MODEL")
        entries = _response_data(await self.rpc.call("get_entries"), "get_entries")
        self._validate_entries(entries)
        self.config.assert_runtime_identity()

        self._profile_receipt = {
            "schema": "PMW_PI_PERSISTENT_PROFILE_PROBE_1",
            "status": "PASS",
            "zero_model_calls": True,
            "session_id": self.session_id,
            "state": state,
            "extension_probe_semantics": (
                "GET_COMMANDS_LOAD_PROBE_NOT_MODEL_TOOL_ENUMERATION"
            ),
            "required_extension_commands": list(
                self.config.required_extension_commands
            ),
            "required_extension_probe_commands": list(
                self.config.required_extension_commands
            ),
            "tool_allowlist_sha256": self.config.expected_tool_allowlist_sha256,
            "runtime_identity": self._runtime_identity(),
            "workspace_quota": (
                self.config.workspace_quota.summary(life_id=self.config.run_id)
                if self.config.workspace_quota is not None
                else None
            ),
            "provider_transport_accounting": dict(
                self._provider_transport_accounting
            ),
            "input_token_count_accounting": dict(
                self._input_token_count_accounting
            ),
        }
        atomic_json(
            self.config.evidence_dir / f"{self.config.run_id}.profile.json",
            self._profile_receipt,
        )
        return self._profile_receipt

    def _validate_state(self, state: Mapping[str, object], *, require_idle: bool) -> None:
        model = state.get("model")
        valid = (
            type(model) is dict
            and model.get("provider") == self.config.provider
            and model.get("api") == self.config.api
            and model.get("id") == self.config.model
            and type(model.get("baseUrl")) is str
            and str(model["baseUrl"]).rstrip("/") == self.config.base_url.rstrip("/")
            and model.get("contextWindow") == self.config.context_window_tokens
            and model.get("maxTokens") == self.config.maximum_output_tokens
            and state.get("thinkingLevel") == self.config.thinking
            and state.get("autoCompactionEnabled") is False
            and state.get("isCompacting") is False
            and type(state.get("sessionId")) is str
            and bool(state.get("sessionId"))
        )
        if require_idle:
            valid = valid and state.get("isStreaming") is False
        if not valid:
            raise RpcFailure("RUNTIME_PROFILE_MISMATCH")
        if self.session_id is not None and state.get("sessionId") != self.session_id:
            raise RpcFailure("SESSION_ID_CHANGED")

    def _require_session(self, data: Mapping[str, object]) -> None:
        if self.session_id is None or data.get("sessionId") != self.session_id:
            raise RpcFailure("SESSION_ID_CHANGED")

    def _validate_entries(self, data: Mapping[str, object]) -> None:
        rows = data.get("entries")
        if type(rows) is not list:
            raise RpcFailure("SESSION_ENTRIES_INVALID")
        model_changes = []
        for row in rows:
            if type(row) is not dict:
                raise RpcFailure("SESSION_ENTRIES_INVALID")
            if row.get("type") in FORBIDDEN_ENTRY_TYPES:
                raise RpcFailure("RUNTIME_POLICY_VIOLATION", str(row.get("type")))
            if row.get("type") == "model_change":
                model_changes.append(row)
        if len(model_changes) > 1 or any(
            row.get("provider") != self.config.provider
            or row.get("modelId") != self.config.model
            for row in model_changes
        ):
            raise RpcFailure("RUNTIME_POLICY_VIOLATION", "model history drift")

    async def run_phase(self, phase: str, prompt: str) -> dict[str, object]:
        expected = ("S0", "S1")
        if not self._started or self._closed:
            raise RpcFailure("SESSION_NOT_RUNNING")
        if self._next_phase_index >= len(expected) or phase != expected[self._next_phase_index]:
            raise RpcFailure("PHASE_SEQUENCE_VIOLATION", phase)
        prompt_bytes = prompt.encode("utf-8")
        if not prompt_bytes or len(prompt_bytes) > self.config.prompt_cap_bytes:
            raise RpcFailure("PROMPT_SIZE_INVALID", phase)

        # The zero-model profile probe is intentionally outside this budget.
        # Arm immediately before any S0 phase work, then retain the same
        # monotonic deadline while the process sits idle at the host barrier.
        if phase == "S0":
            self._arm_life_wall_deadline()
        if (
            self._life_wall_started_monotonic is None
            or self._life_wall_deadline_monotonic is None
        ):
            raise RpcFailure("PHASE_SEQUENCE_VIOLATION", "life wall timer absent")

        phase_started_monotonic = time.monotonic()
        phase_cap_seconds = (
            self.config.s0_phase_timeout_seconds
            if phase == "S0"
            else self.config.s1_phase_timeout_seconds
        )
        phase_deadline = min(
            phase_started_monotonic + phase_cap_seconds,
            self._life_wall_deadline_monotonic,
        )
        life_elapsed_ms = self._wall_elapsed_ms(phase_started_monotonic)
        assert life_elapsed_ms is not None
        life_budget_ms = self._seconds_to_ms(
            self.config.life_wall_timeout_seconds
        )
        wall_timing: dict[str, object] = {
            "phase": phase,
            "phase_budget_ms": self._seconds_to_ms(phase_cap_seconds),
            "life_elapsed_ms_at_start": life_elapsed_ms,
            "life_remaining_ms_at_start": max(0, life_budget_ms - life_elapsed_ms),
            "effective_budget_ms_at_start": max(
                0,
                self._seconds_to_ms(phase_deadline - phase_started_monotonic),
            ),
            "outcome": "RUNNING",
            "elapsed_ms": None,
            "life_elapsed_ms_at_end": None,
            "failure_code": None,
        }
        self._phase_wall_timings.append(wall_timing)

        if (
            self._life_wall_deadline_triggered
            or phase_started_monotonic >= self._life_wall_deadline_monotonic
        ):
            wall_timing["outcome"] = "LIFE_WALL_TIMEOUT"
            wall_timing["elapsed_ms"] = 0
            wall_timing["life_elapsed_ms_at_end"] = life_elapsed_ms
            wall_timing["failure_code"] = "LIFE_WALL_TIMEOUT"
            await self._expire_life_wall(f"{phase}_ENTRY")
            raise RpcFailure("LIFE_WALL_TIMEOUT", phase)

        try:
            return await asyncio.wait_for(
                self._run_phase_body(
                    phase,
                    prompt,
                    phase_deadline=phase_deadline,
                    phase_started_monotonic=phase_started_monotonic,
                    wall_timing=wall_timing,
                ),
                timeout=max(0.001, phase_deadline - time.monotonic()),
            )
        except asyncio.TimeoutError as exc:
            now = time.monotonic()
            life_expired = (
                self._life_wall_deadline_triggered
                or now >= self._life_wall_deadline_monotonic
            )
            code = "LIFE_WALL_TIMEOUT" if life_expired else "PHASE_TIMEOUT"
            wall_timing["outcome"] = code
            wall_timing["elapsed_ms"] = self._seconds_to_ms(
                now - phase_started_monotonic
            )
            wall_timing["life_elapsed_ms_at_end"] = self._wall_elapsed_ms(now)
            wall_timing["failure_code"] = code
            if life_expired:
                await self._expire_life_wall(f"{phase}_EFFECTIVE_DEADLINE")
            else:
                if self._life_research_ended_monotonic is None:
                    self._life_research_ended_monotonic = now
                await self._stop_life_wall_watchdog()
                await self._emergency_stop()
            raise RpcFailure(code, phase) from exc
        except RpcFailure as exc:
            now = time.monotonic()
            life_expired = (
                self._life_wall_deadline_triggered
                or now >= self._life_wall_deadline_monotonic
            )
            phase_expired = now >= phase_deadline
            if life_expired and exc.code != "LIFE_WALL_TIMEOUT":
                effective = RpcFailure("LIFE_WALL_TIMEOUT", phase)
            elif phase_expired and exc.code != "PHASE_TIMEOUT":
                effective = RpcFailure("PHASE_TIMEOUT", phase)
            else:
                effective = exc
            wall_timing["outcome"] = "FAILED"
            wall_timing["elapsed_ms"] = self._seconds_to_ms(
                now - phase_started_monotonic
            )
            wall_timing["life_elapsed_ms_at_end"] = self._wall_elapsed_ms(now)
            wall_timing["failure_code"] = effective.code
            if life_expired:
                await self._expire_life_wall(f"{phase}_RPC_FAILURE_AT_DEADLINE")
            else:
                if self._life_research_ended_monotonic is None:
                    self._life_research_ended_monotonic = now
                await self._stop_life_wall_watchdog()
                if effective.code == "PHASE_TIMEOUT":
                    await self._emergency_stop()
            raise effective
        except asyncio.CancelledError:
            now = time.monotonic()
            wall_timing["outcome"] = "CANCELLED"
            wall_timing["elapsed_ms"] = self._seconds_to_ms(
                now - phase_started_monotonic
            )
            wall_timing["life_elapsed_ms_at_end"] = self._wall_elapsed_ms(now)
            wall_timing["failure_code"] = "CANCELLED"
            if self._life_research_ended_monotonic is None:
                self._life_research_ended_monotonic = now
            await self._stop_life_wall_watchdog()
            raise
        except Exception:
            now = time.monotonic()
            wall_timing["outcome"] = "FAILED"
            wall_timing["elapsed_ms"] = self._seconds_to_ms(
                now - phase_started_monotonic
            )
            wall_timing["life_elapsed_ms_at_end"] = self._wall_elapsed_ms(now)
            wall_timing["failure_code"] = "HOST_RUNTIME_ERROR"
            if self._life_research_ended_monotonic is None:
                self._life_research_ended_monotonic = now
            await self._stop_life_wall_watchdog()
            raise

    async def _run_phase_body(
        self,
        phase: str,
        prompt: str,
        *,
        phase_deadline: float,
        phase_started_monotonic: float,
        wall_timing: dict[str, object],
    ) -> dict[str, object]:
        prompt_bytes = prompt.encode("utf-8")

        await self._audit_workspace(f"{phase}_PROMPT_PRE")
        self.config.assert_runtime_identity()
        state_before = _response_data(await self.rpc.call("get_state"), "get_state")
        self._validate_state(state_before, require_idle=True)
        self._refresh_provider_transport_audit()
        if (
            self._provider_transport_accounting["budget_blocked_count"] != 0
            or self._provider_transport_accounting["provider_request_attempts"]
            >= self.config.provider_request_attempt_cap
        ):
            raise RpcFailure("PROVIDER_REQUEST_BUDGET_EXCEEDED", phase)
        if (
            self._input_token_count_accounting["budget_blocked_count"] != 0
            or self._input_token_count_accounting[
                "input_token_count_request_attempts"
            ] >= self.config.input_token_count_request_cap
        ):
            raise RpcFailure("INPUT_TOKEN_COUNT_REQUEST_BUDGET_EXCEEDED", phase)
        phase_started_at = utc_now()
        counters_before = self._counter_snapshot()
        phase_digest = hashlib.sha256(b"PMW_PI_PHASE_EVENTS_1\0")
        phase_event_count = 0
        if self._prompt_count >= self.config.host_phase_prompt_cap:
            raise RpcFailure("PHASE_SEQUENCE_VIOLATION", "third prompt")
        if (
            self._provider_request_attempt_count
            >= self.config.provider_request_attempt_cap
        ):
            raise RpcFailure("PROVIDER_REQUEST_BUDGET_EXCEEDED", phase)
        self._prompt_count += 1
        response = await self.rpc.call("prompt", {"message": prompt})
        if response.get("success") is not True:
            raise RpcFailure("PROMPT_REJECTED", str(response.get("error", "")))

        while True:
            remaining = phase_deadline - time.monotonic()
            if remaining <= 0:
                raise RpcFailure("PHASE_TIMEOUT", phase)
            try:
                frame = await self.rpc.next_event(timeout=remaining)
            except RpcFailure:
                if self._workspace_failure is not None:
                    raise self._workspace_failure
                raise
            encoded = canonical_json(frame)
            phase_digest.update(len(encoded).to_bytes(8, "big"))
            phase_digest.update(encoded)
            phase_event_count += 1
            self._record_event(frame, phase=phase)
            event_type = str(frame["type"])
            try:
                context_input_gate = _context_input_hard_gate(frame)
            except RpcFailure:
                self._context_input_hard_gate = {
                    "schema": "PMW_CONTEXT_INPUT_HARD_GATE_HOST_OBSERVATION_1",
                    "status": "MALFORMED",
                    "reason_code": "MALFORMED_RESERVED_ENTRY",
                }
                await self._emergency_stop()
                raise
            if context_input_gate is not None:
                if self._context_input_hard_gate is not None:
                    await self._emergency_stop()
                    raise RpcFailure("CONTEXT_UNTRUSTED", "duplicate hard gate")
                self._context_input_hard_gate = context_input_gate
                await self._emergency_stop()
                if context_input_gate["status"] == "HARD_STOP":
                    raise RpcFailure(
                        "CONTEXT_HARD_GATE",
                        str(context_input_gate["reason_code"]),
                    )
                raise RpcFailure(
                    "CONTEXT_UNTRUSTED",
                    str(context_input_gate["reason_code"]),
                )
            if self._workspace_failure is not None:
                raise self._workspace_failure
            if event_type.startswith(FORBIDDEN_EVENT_PREFIXES):
                raise RpcFailure("RUNTIME_POLICY_VIOLATION", event_type)

            deferred_cap_failure: RpcFailure | None = None
            if event_type == "tool_execution_start":
                self._tool_calls += 1
                self._phase_tool_calls[phase] += 1
                tool_name = frame.get("toolName")
                if type(tool_name) is str:
                    self._tool_names[tool_name] += 1
                normalized_tool = (
                    re.sub(r"[^A-Za-z0-9._-]", "_", tool_name)[:96].upper()
                    if type(tool_name) is str
                    else "UNKNOWN"
                )
                await self._audit_workspace(
                    f"TOOL_START_PRE:{normalized_tool}"
                )
                await self._start_workspace_watch(
                    tool_name if type(tool_name) is str else "unknown"
                )
                phase_cap = (
                    self.config.s0_tool_call_cap
                    if phase == "S0"
                    else self.config.s1_tool_call_cap
                )
                if self._phase_tool_calls[phase] > phase_cap:
                    deferred_cap_failure = RpcFailure(
                        "TOOL_CALL_LIMIT", f"{phase}_PHASE_CAP"
                    )
                elif self._tool_calls > self.config.tool_call_cap:
                    deferred_cap_failure = RpcFailure(
                        "TOOL_CALL_LIMIT", "CUMULATIVE_CAP"
                    )
            elif event_type == "tool_execution_end":
                await self._stop_workspace_watch()
                ended_tool = frame.get("toolName")
                normalized_tool = (
                    re.sub(r"[^A-Za-z0-9._-]", "_", ended_tool)[:96].upper()
                    if type(ended_tool) is str
                    else "UNKNOWN"
                )
                await self._audit_workspace(
                    f"TOOL_END_POST:{normalized_tool}"
                )
                result_bytes = len(canonical_json(frame.get("result")))
                self._tool_result_bytes += result_bytes
                if (
                    result_bytes > self.config.single_tool_result_cap_bytes
                    or self._tool_result_bytes > self.config.cumulative_tool_result_cap_bytes
                ):
                    deferred_cap_failure = RpcFailure("TOOL_OUTPUT_LIMIT")

            if event_type in {"message_end", "tool_execution_end"}:
                await self._context_check(phase=phase, trigger=event_type)
            if deferred_cap_failure is not None:
                raise deferred_cap_failure
            provider_failure = _provider_failure(frame)
            if provider_failure is not None:
                raise provider_failure
            if event_type == "agent_settled":
                await self._stop_workspace_watch()
                await self._audit_workspace(f"{phase}_SETTLED_POST")
                self._refresh_provider_transport_audit()
                if self._provider_transport_accounting["budget_blocked_count"] != 0:
                    await self._emergency_stop()
                    raise RpcFailure(
                        "PROVIDER_REQUEST_BUDGET_EXCEEDED",
                        "pre-HTTP hook blocked the next request",
                    )
                if self._input_token_count_accounting["budget_blocked_count"] != 0:
                    await self._emergency_stop()
                    raise RpcFailure(
                        "INPUT_TOKEN_COUNT_REQUEST_BUDGET_EXCEEDED",
                        "pre-generation count hook blocked the next request",
                    )
                count_attempts = self._input_token_count_accounting[
                    "input_token_count_request_attempts"
                ]
                generation_attempts = self._provider_transport_accounting[
                    "provider_request_attempts"
                ]
                if (
                    self._input_token_count_accounting[
                        "successful_input_token_count_responses"
                    ] != count_attempts
                    or self._input_token_count_accounting[
                        "input_token_count_request_errors"
                    ] != 0
                    or self._input_token_count_accounting[
                        "generation_usage_mismatches"
                    ] != 0
                    or self._input_token_count_accounting[
                        "unmatched_input_token_count_request_attempts"
                    ] != 0
                    or count_attempts != generation_attempts
                ):
                    await self._emergency_stop()
                    raise RpcFailure(
                        "INPUT_TOKEN_COUNT_ACCOUNTING_MISMATCH",
                        "settled phase count/generation alignment failed",
                    )
                break

        state_after = _response_data(await self.rpc.call("get_state"), "get_state")
        self._validate_state(state_after, require_idle=True)
        stats_after = _response_data(
            await self.rpc.call("get_session_stats"), "get_session_stats"
        )
        self._require_session(stats_after)
        entries_after = _response_data(await self.rpc.call("get_entries"), "get_entries")
        self._validate_entries(entries_after)
        self.config.assert_runtime_identity()
        await self._audit_workspace(f"{phase}_RECEIPT_POST")

        phase_ended_monotonic = time.monotonic()
        if (
            self._life_wall_deadline_triggered
            or (
                self._life_wall_deadline_monotonic is not None
                and phase_ended_monotonic >= self._life_wall_deadline_monotonic
            )
        ):
            raise RpcFailure("LIFE_WALL_TIMEOUT", phase)
        wall_timing["outcome"] = "COMPLETED"
        wall_timing["elapsed_ms"] = self._seconds_to_ms(
            phase_ended_monotonic - phase_started_monotonic
        )
        wall_timing["life_elapsed_ms_at_end"] = self._wall_elapsed_ms(
            phase_ended_monotonic
        )
        if phase == "S1":
            self._life_research_ended_monotonic = phase_ended_monotonic
            await self._stop_life_wall_watchdog()

        self._next_phase_index += 1
        receipt = {
            "schema": "PMW_PI_PERSISTENT_PHASE_RECEIPT_1",
            "authority": "OBSERVATIONAL_RUNTIME_ONLY",
            "run_id": self.config.run_id,
            "phase": phase,
            "started_at": phase_started_at,
            "ended_at": utc_now(),
            "session_id": self.session_id,
            "prompt_sha256": sha256_bytes(prompt_bytes),
            "prompt_bytes": len(prompt_bytes),
            "prompt_ordinal": self._prompt_count,
            "agent_settled": True,
            "phase_event_count": phase_event_count,
            "phase_events_sha256": phase_digest.hexdigest(),
            "counters_before": counters_before,
            "counters_after": self._counter_snapshot(),
            "state_before_message_count": state_before.get("messageCount"),
            "state_after_message_count": state_after.get("messageCount"),
            "session_stats": stats_after,
            "wall_timing": dict(wall_timing),
            "provider_transport_accounting": dict(
                self._provider_transport_accounting
            ),
            "input_token_count_accounting": dict(
                self._input_token_count_accounting
            ),
        }
        path = self.config.evidence_dir / f"{self.config.run_id}.{phase.lower()}.json"
        atomic_json(path, receipt)
        receipt["receipt_sha256"] = sha256_file(path)
        self._phase_receipts.append(receipt)
        return receipt

    def _record_event(self, frame: Mapping[str, object], *, phase: str) -> None:
        event_type = frame.get("type")
        if type(event_type) is not str:
            raise RpcFailure("RPC_MALFORMED_EVENT")
        self._event_count += 1
        if self._event_count > self.config.event_frame_cap:
            raise RpcFailure("RPC_FRAME_LIMIT")
        self._event_counts[event_type] += 1
        if event_type == "turn_start":
            if self._provider_request_open:
                raise RpcFailure(
                    "PROVIDER_EVENT_SEQUENCE_INVALID", "overlapping turn_start"
                )
            self._provider_request_attempt_count += 1
            self._phase_provider_request_attempts[phase] += 1
            self._provider_request_open = True
            if (
                self._provider_request_attempt_count
                > self.config.provider_request_attempt_cap
            ):
                raise RpcFailure("PROVIDER_REQUEST_BUDGET_EXCEEDED", phase)
        elif event_type == "message_end":
            message = frame.get("message")
            if type(message) is dict and message.get("role") == "assistant":
                if not self._provider_request_open:
                    raise RpcFailure(
                        "PROVIDER_EVENT_SEQUENCE_INVALID",
                        "assistant response without turn_start",
                    )
                self._provider_response_count += 1
                self._phase_provider_responses[phase] += 1
                self._provider_request_open = False
                if message.get("stopReason") == "error" or (
                    type(message.get("errorMessage")) is str
                    and bool(message.get("errorMessage"))
                ):
                    self._provider_error_response_count += 1
        elif event_type in {"turn_end", "agent_settled"} and self._provider_request_open:
            raise RpcFailure(
                "PROVIDER_EVENT_SEQUENCE_INVALID",
                f"{event_type} before assistant response",
            )

    async def _context_check(self, *, phase: str, trigger: str) -> None:
        if len(self._context_checks) >= self.config.context_check_cap:
            raise RpcFailure("CONTEXT_CHECK_LIMIT")
        response = await self.rpc.call("get_session_stats")
        try:
            stats = _response_data(response, "get_session_stats")
            self._require_session(stats)
            usage = stats.get("contextUsage")
            if type(usage) is not dict:
                raise ValueError("missing contextUsage")
            used = usage.get("tokens")
            window = usage.get("contextWindow")
            if type(used) is not int or used < 0:
                raise ValueError("invalid context tokens")
            if type(window) is not int or window != self.config.context_window_tokens:
                raise ValueError("context window mismatch")
            status = classify_context(
                used_tokens=used,
                context_window_tokens=window,
                capability_receipt_trusted=self.config.context_capability_trusted,
                thresholds=self.config.context_thresholds,
            )
            observation = ContextObservation(
                status,
                used,
                window,
                self.config.context_capability_trusted,
                self.config.context_thresholds,
            )
        except (RpcFailure, ValueError, TypeError):
            used = None
            window = None
            status = ContextStatus.UNTRUSTED
            observation = ContextObservation(status, None, None, False, None)

        decision = self.context_machine.observe(observation)
        row = {
            "ordinal": len(self._context_checks) + 1,
            "phase": phase,
            "trigger": trigger,
            "used_tokens": used,
            "context_window_tokens": window,
            "observed_status": status.value,
            "effective_status": decision.effective_status.value,
            "action": decision.action.value,
        }
        self._context_checks.append(row)

        if decision.action is HostAction.STEER_CHECKPOINT:
            await self._send_frozen_steer("CHECKPOINT", CHECKPOINT_STEER_TEXT)
        elif decision.action is HostAction.STEER_FINALIZE:
            await self._send_frozen_steer("FINALIZE", FINALIZE_STEER_TEXT)
        elif decision.effective_status is ContextStatus.UNTRUSTED:
            await self._emergency_stop()
            raise RpcFailure("CONTEXT_UNTRUSTED")
        elif decision.effective_status is ContextStatus.HARD_STOP:
            await self._emergency_stop()
            raise RpcFailure("CONTEXT_HARD_STOP")

    async def _send_frozen_steer(self, kind: str, message: str) -> None:
        self._refresh_provider_transport_audit()
        if (
            self._input_token_count_accounting["budget_blocked_count"] != 0
            or self._input_token_count_accounting[
                "input_token_count_request_attempts"
            ] >= self.config.input_token_count_request_cap
        ):
            raise RpcFailure(
                "INPUT_TOKEN_COUNT_REQUEST_BUDGET_EXCEEDED", "context steer cap"
            )
        if sum(self._steer_counts.values()) >= self.config.host_context_steer_cap:
            raise RpcFailure("PROVIDER_REQUEST_BUDGET_EXCEEDED", "context steer cap")
        response = await self.rpc.call("steer", {"message": message})
        if response.get("success") is not True:
            raise RpcFailure("CONTEXT_STEER_REJECTED", kind)
        self._steer_counts[kind] += 1

    def _refresh_provider_transport_audit(self) -> None:
        try:
            self._provider_transport_accounting = read_provider_transport_audit(
                self.config.provider_transport_audit_path,
                life_id=self.config.run_id,
                campaign_id=self.config.provider_transport_campaign_id,
                request_cap=self.config.provider_request_attempt_cap,
            )
            self._provider_transport_audit_error = None
        except RpcFailure as exc:
            self._provider_transport_accounting = {
                **self._provider_transport_accounting,
                "complete": False,
            }
            self._provider_transport_audit_error = {
                "code": exc.code,
                "detail": exc.detail,
            }
            raise
        try:
            overlay = self.config.environment_overlay
            self._input_token_count_accounting = read_input_token_count_audit(
                self.config.input_token_count_audit_path,
                life_id=self.config.run_id,
                campaign_id=self.config.provider_transport_campaign_id,
                request_cap=self.config.input_token_count_request_cap,
                credential_file_sha256=self.config.credential.sha256,
                tls_ca_bundle_sha256=str(
                    overlay.get("PMW_INPUT_COUNT_TLS_CA_BUNDLE_SHA256", "")
                ),
                http_proxy=str(overlay.get("HTTP_PROXY", "")),
                https_proxy=str(overlay.get("HTTPS_PROXY", "")),
                no_proxy=str(overlay.get("NO_PROXY", "")),
            )
            self._input_token_count_audit_error = None
        except RpcFailure as exc:
            self._input_token_count_accounting = {
                **self._input_token_count_accounting,
                "complete": False,
            }
            self._input_token_count_audit_error = {
                "code": exc.code,
                "detail": exc.detail,
            }
            raise

    async def _emergency_stop(self) -> None:
        async with self._termination_lock:
            if self._terminated:
                return
            watcher = self._workspace_watch_task
            if watcher is not None and watcher is not asyncio.current_task():
                self._workspace_watch_task = None
                if not watcher.done():
                    watcher.cancel()
                try:
                    await watcher
                except asyncio.CancelledError:
                    pass
            try:
                # Pi propagates abort to the active extension tool.  For the
                # foreground bash tool that handler first terminates its own
                # detached process group; the host then terminates the Pi
                # process group below.  This order avoids orphaning the shell.
                await self.rpc.call(
                    "abort", timeout=min(self.config.response_timeout_seconds, 5)
                )
            except RpcFailure:
                pass
            await self.rpc.terminate_group()
            self._terminated = True

    def _counter_snapshot(self) -> dict[str, object]:
        return {
            "events": self._event_count,
            "host_phase_prompts": self._prompt_count,
            "host_context_steers": sum(self._steer_counts.values()),
            "logical_provider_turn_starts": self._provider_request_attempt_count,
            "logical_assistant_responses": self._provider_response_count,
            "logical_assistant_error_responses": self._provider_error_response_count,
            "unmatched_logical_provider_turns": (
                self._provider_request_attempt_count - self._provider_response_count
            ),
            "phase_logical_provider_turn_starts": {
                phase: self._phase_provider_request_attempts[phase]
                for phase in ("S0", "S1")
            },
            "phase_logical_assistant_responses": {
                phase: self._phase_provider_responses[phase]
                for phase in ("S0", "S1")
            },
            "provider_transport": dict(self._provider_transport_accounting),
            "input_token_count_transport": dict(
                self._input_token_count_accounting
            ),
            "tool_calls": self._tool_calls,
            "phase_tool_calls": {
                phase: self._phase_tool_calls[phase] for phase in ("S0", "S1")
            },
            "tool_result_bytes": self._tool_result_bytes,
            "context_checks": len(self._context_checks),
            "context_input_hard_gate_events": int(
                self._context_input_hard_gate is not None
            ),
            "checkpoint_steers": self._steer_counts["CHECKPOINT"],
            "finalize_steers": self._steer_counts["FINALIZE"],
            "workspace_audits": self._workspace_audit_count,
        }

    def _runtime_identity(self) -> dict[str, object]:
        return {
            "argv": list(self.config.argv),
            "cwd": str(self.config.workspace),
            "node_sha256": self.config.node.sha256,
            "pi_installation_tree_sha256": self.config.pi_installation_tree_sha256,
            "settings_sha256": self.config.settings.sha256,
            "model_files": [
                {"name": pin.path.name, "sha256": pin.sha256}
                for pin in self.config.models
            ],
            "credential_sha256": self.config.credential.sha256,
            "extensions": [
                {"path": str(pin.path), "sha256": pin.sha256}
                for pin in self.config.extensions
            ],
            "compute_kit": {
                "root": str(self.config.compute_kit_root),
                "tree_sha256": self.config.compute_kit_tree_sha256,
                "manifest_path": str(self.config.compute_kit_manifest.path),
                "manifest_sha256": self.config.compute_kit_manifest.sha256,
                "python_path": str(self.config.compute_kit_python.path),
                "python_sha256": self.config.compute_kit_python.sha256,
            },
            "tool_names": list(self.config.expected_tool_names),
            "tool_allowlist_sha256": self.config.expected_tool_allowlist_sha256,
            "environment_overlay_sha256": self.config.environment_overlay_sha256,
            "environment_overlay_entry_count": len(self.config.environment_overlay),
            "pass_fd_count": len(self.config.pass_fds),
            "post_spawn_cleanup_required": self.config.post_spawn_cleanup is not None,
            "tool_call_caps": {
                "S0": self.config.s0_tool_call_cap,
                "S1": self.config.s1_tool_call_cap,
                "cumulative": self.config.tool_call_cap,
            },
            "provider_request_accounting_caps": {
                "host_phase_prompts": self.config.host_phase_prompt_cap,
                "host_context_steers": self.config.host_context_steer_cap,
                "provider_request_attempts": (
                    self.config.provider_request_attempt_cap
                ),
                "basis": (
                    "HOST_PHASE_PROMPTS_PLUS_TOOL_CONTINUATIONS_PLUS_HOST_CONTEXT_STEERS"
                ),
                "measurement_point": PROVIDER_REQUEST_MEASUREMENT_POINT,
                "cap_enforcement": PROVIDER_REQUEST_CAP_ENFORCEMENT,
                "pre_http_attempt_hook": "before_provider_request",
                "transport_response_hook": "after_provider_response",
                "logical_attempt_event": "turn_start",
                "logical_completion_event": "assistant_message_end",
            },
            "input_token_count_request_accounting_caps": {
                "input_token_count_request_attempts": (
                    self.config.input_token_count_request_cap
                ),
                "measurement_point": INPUT_TOKEN_COUNT_MEASUREMENT_POINT,
                "count_endpoint": INPUT_TOKEN_COUNT_ENDPOINT,
                "cap_enforcement": INPUT_TOKEN_COUNT_CAP_ENFORCEMENT,
                "pre_generation_hook": "before_provider_request",
                "independent_from_generation_attempt_cap": True,
            },
            "provider_transport_audit_path": str(
                self.config.provider_transport_audit_path
            ),
            "input_token_count_audit_path": str(
                self.config.input_token_count_audit_path
            ),
            "phase_timeout_seconds": {
                "S0": self.config.s0_phase_timeout_seconds,
                "S1": self.config.s1_phase_timeout_seconds,
            },
            "life_wall_timeout_seconds": self.config.life_wall_timeout_seconds,
            "life_wall_clock_basis": "MONOTONIC_ACROSS_S0_BARRIER_AND_S1",
            "context_capability_receipt_sha256": (
                self.config.context_capability_receipt.sha256
                if self.config.context_capability_receipt is not None
                else None
            ),
            "provider": self.config.provider,
            "api": self.config.api,
            "base_url": self.config.base_url.rstrip("/"),
            "model": self.config.model,
            "thinking": self.config.thinking,
            "automatic_retry": False,
            "automatic_compaction": False,
            "host_summary": False,
            "replacement": False,
            "workspace_quota": (
                self.config.workspace_quota.limits.record()
                if self.config.workspace_quota is not None
                else None
            ),
        }

    async def finish(
        self,
        *,
        classification: str = "COMPLETED_TWO_PHASE",
        failure: dict[str, str] | None = None,
    ) -> dict[str, object]:
        if self._closed:
            raise RpcFailure("SESSION_ALREADY_CLOSED")
        if failure is None and self._next_phase_index != 2:
            raise RpcFailure("PHASE_SEQUENCE_VIOLATION", "finish before S0 and S1")
        if (
            self._life_wall_started_monotonic is not None
            and self._life_research_ended_monotonic is None
        ):
            now = time.monotonic()
            if (
                self._life_wall_deadline_triggered
                or (
                    self._life_wall_deadline_monotonic is not None
                    and now >= self._life_wall_deadline_monotonic
                )
            ):
                self._mark_life_wall_timeout("SESSION_FINISH_ENTRY")
            else:
                self._life_research_ended_monotonic = now
        await self._stop_life_wall_watchdog()
        effective_classification = classification
        effective_failure = failure
        if self._life_wall_deadline_triggered:
            effective_classification = "LIFE_WALL_TIMEOUT"
            effective_failure = {
                "code": "LIFE_WALL_TIMEOUT",
                "detail": str(self._life_wall_trigger or "MONOTONIC_DEADLINE"),
            }
        try:
            await self._stop_workspace_watch()
            await self._audit_workspace("SESSION_FINISH_PRE_CLOSE")
        except RpcFailure as exc:
            effective_failure = {"code": exc.code, "detail": exc.detail}
            effective_classification = _failure_classification(exc.code)
        try:
            if effective_failure is None:
                state = _response_data(await self.rpc.call("get_state"), "get_state")
                self._validate_state(state, require_idle=True)
                entries = _response_data(await self.rpc.call("get_entries"), "get_entries")
                self._validate_entries(entries)
                self.config.assert_runtime_identity()
        except RpcFailure as exc:
            effective_failure = {"code": exc.code, "detail": exc.detail}
            effective_classification = _failure_classification(exc.code)
        except Exception as exc:  # noqa: BLE001
            effective_failure = {
                "code": "HOST_RUNTIME_ERROR",
                "detail": repr(exc)[:2_000],
            }
            effective_classification = "RUNTIME_FAILURE"

        try:
            await self.rpc.close()
        except RpcFailure as exc:
            effective_failure = {"code": exc.code, "detail": exc.detail}
            effective_classification = _failure_classification(exc.code)
        except Exception as exc:  # noqa: BLE001
            effective_failure = {
                "code": "PROCESS_CLOSE_FAILED",
                "detail": repr(exc)[:2_000],
            }
            effective_classification = "RUNTIME_FAILURE"
        finally:
            self._closed = True

        try:
            self._refresh_provider_transport_audit()
            if self._provider_transport_accounting["budget_blocked_count"] != 0:
                effective_failure = {
                    "code": "PROVIDER_REQUEST_BUDGET_EXCEEDED",
                    "detail": "transport hook blocked the next request",
                }
                effective_classification = "PROVIDER_REQUEST_BUDGET_EXCEEDED"
            if self._input_token_count_accounting["budget_blocked_count"] != 0:
                effective_failure = {
                    "code": "INPUT_TOKEN_COUNT_REQUEST_BUDGET_EXCEEDED",
                    "detail": "count hook blocked the next request",
                }
                effective_classification = (
                    "INPUT_TOKEN_COUNT_REQUEST_BUDGET_EXCEEDED"
                )
        except RpcFailure as exc:
            if effective_failure is None:
                effective_failure = {"code": exc.code, "detail": exc.detail}
                effective_classification = _failure_classification(exc.code)

        try:
            await self._audit_workspace("SESSION_FINISH_POST_CLOSE")
        except RpcFailure as exc:
            effective_failure = {"code": exc.code, "detail": exc.detail}
            effective_classification = _failure_classification(exc.code)

        if self._life_wall_deadline_triggered:
            if (
                effective_failure is not None
                and effective_failure.get("code") != "LIFE_WALL_TIMEOUT"
                and self._life_wall_cleanup_failure is None
            ):
                self._life_wall_cleanup_failure = dict(effective_failure)
            effective_classification = "LIFE_WALL_TIMEOUT"
            effective_failure = {
                "code": "LIFE_WALL_TIMEOUT",
                "detail": str(self._life_wall_trigger or "MONOTONIC_DEADLINE"),
            }

        result = {
            "schema": "PMW_PI_PERSISTENT_TWO_PHASE_RECEIPT_1",
            "authority": "OBSERVATIONAL_RUNTIME_ONLY",
            "run_id": self.config.run_id,
            "classification": effective_classification,
            "failure": effective_failure,
            "session_id": self.session_id,
            "same_session_across_phases": (
                len(self._phase_receipts) == 2
                and all(row["session_id"] == self.session_id for row in self._phase_receipts)
            ),
            "prompt_count": self._prompt_count,
            "host_phase_prompt_count": self._prompt_count,
            "host_context_steer_count": sum(self._steer_counts.values()),
            "provider_request_measurement_point": (
                PROVIDER_REQUEST_MEASUREMENT_POINT
            ),
            "provider_request_attempt_count": self._provider_transport_accounting[
                "provider_request_attempts"
            ],
            "provider_response_count": self._provider_transport_accounting[
                "provider_responses"
            ],
            "provider_error_response_count": self._provider_transport_accounting[
                "provider_error_responses"
            ],
            "unmatched_provider_request_attempt_count": self._provider_transport_accounting[
                "unmatched_provider_request_attempts"
            ],
            "logical_provider_turn_start_count": self._provider_request_attempt_count,
            "logical_assistant_response_count": self._provider_response_count,
            "logical_assistant_error_response_count": (
                self._provider_error_response_count
            ),
            "unmatched_logical_provider_turn_count": (
                self._provider_request_attempt_count - self._provider_response_count
            ),
            "provider_accounting_complete": self._provider_transport_accounting[
                "complete"
            ] is True,
            "provider_transport_accounting": dict(
                self._provider_transport_accounting
            ),
            "provider_transport_audit_error": self._provider_transport_audit_error,
            "input_token_count_request_measurement_point": (
                INPUT_TOKEN_COUNT_MEASUREMENT_POINT
            ),
            "input_token_count_request_attempt_count": (
                self._input_token_count_accounting[
                    "input_token_count_request_attempts"
                ]
            ),
            "input_token_count_response_count": self._input_token_count_accounting[
                "input_token_count_responses"
            ],
            "successful_input_token_count_response_count": (
                self._input_token_count_accounting[
                    "successful_input_token_count_responses"
                ]
            ),
            "invalid_input_token_count_response_count": (
                self._input_token_count_accounting[
                    "invalid_input_token_count_responses"
                ]
            ),
            "input_token_count_request_error_count": (
                self._input_token_count_accounting[
                    "input_token_count_request_errors"
                ]
            ),
            "input_token_count_generation_usage_mismatch_count": (
                self._input_token_count_accounting["generation_usage_mismatches"]
            ),
            "unmatched_input_token_count_request_attempt_count": (
                self._input_token_count_accounting[
                    "unmatched_input_token_count_request_attempts"
                ]
            ),
            "input_token_count_accounting_complete": (
                self._input_token_count_accounting["complete"] is True
            ),
            "input_token_count_accounting": dict(
                self._input_token_count_accounting
            ),
            "input_token_count_audit_error": self._input_token_count_audit_error,
            "phase_order": [row["phase"] for row in self._phase_receipts],
            "profile_probe": self._profile_receipt,
            "phase_receipts": self._phase_receipts,
            "event_counts": dict(sorted(self._event_counts.items())),
            "tool_event_counts": dict(sorted(self._tool_names.items())),
            "cumulative": self._counter_snapshot(),
            "context_checks": self._context_checks,
            "context_input_hard_gate": self._context_input_hard_gate,
            "frozen_steer_sha256": {
                "CHECKPOINT": sha256_bytes(CHECKPOINT_STEER_TEXT.encode("utf-8")),
                "FINALIZE": sha256_bytes(FINALIZE_STEER_TEXT.encode("utf-8")),
            },
            "abort_then_terminate": self._terminated,
            "life_wall_clock": self._life_wall_summary(),
            "runtime_identity": self._runtime_identity(),
            "process": self.rpc.observation(),
            "workspace_quota": (
                self.config.workspace_quota.summary(life_id=self.config.run_id)
                if self.config.workspace_quota is not None
                else None
            ),
        }
        atomic_json(
            self.config.evidence_dir / f"{self.config.run_id}.final.json", result
        )
        return result

    async def run(self, s0_prompt: str, s1_prompt: str) -> dict[str, object]:
        failure: dict[str, str] | None = None
        classification = "COMPLETED_TWO_PHASE"
        try:
            await self.start()
            await self.run_phase("S0", s0_prompt)
            await self.run_phase("S1", s1_prompt)
        except RpcFailure as exc:
            failure = {"code": exc.code, "detail": exc.detail}
            classification = _failure_classification(exc.code)
            if self._started and not self._terminated:
                await self._emergency_stop()
        except Exception as exc:  # noqa: BLE001
            failure = {"code": "HOST_RUNTIME_ERROR", "detail": repr(exc)[:2_000]}
            classification = "RUNTIME_FAILURE"
            if self._started and not self._terminated:
                await self._emergency_stop()
        if not self._started:
            # No process exists; still emit a bounded observational final result.
            self._started = True
        return await self.finish(classification=classification, failure=failure)
