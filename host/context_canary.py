"""Fail-closed controller for the one OpenAI Codex OAuth context canary.

The canary uses the same ChatGPT-account OAuth provider and Pi RPC path as a
research life.  This module owns the local authorization boundary, durable
single-attempt marker, and redacted lower-bound receipt.  Preflight is entirely
offline.  Only :func:`run_context_canary` may start the supplied transport.

The OAuth file is pinned in memory across the request so a token refresh is a
contract failure.  Its digest and tokens are never written to a receipt; the
only credential-derived public identifier is a domain-separated account-ID
hash.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import tempfile
from typing import Any, Mapping

from host.context_probe import (
    CANARY_CAPABILITY,
    CANARY_MAXIMUM_PROXY_CONNECT_REQUESTS,
    CANARY_MAXIMUM_INPUT_TOKENS,
    CANARY_MINIMUM_INPUT_TOKENS,
    CANARY_NO_PROXY,
    CANARY_POSTHOC_OUTPUT_TOKEN_LIMIT,
    CANARY_PROBE_THINKING_LEVEL,
    CANARY_PROVIDER_APPLICATION_METHOD,
    CANARY_PROVIDER_APPLICATION_ORIGIN,
    CANARY_PROVIDER_APPLICATION_PATH,
    CANARY_PROVIDER_REASONING_EFFORT,
    CANARY_PROXY_CONNECT_METHOD,
    CANARY_PROXY_CONNECT_ORIGIN,
    CANARY_PROXY_CONNECT_PATH,
    CANARY_TRANSPORT,
    CANARY_THINKING_LEVEL_MAPPING,
    CONFIGURED_CONTEXT_WINDOW_TOKENS,
    MEASUREMENT_AUTHORITY,
    M01_MAXIMUM_WALL_SECONDS,
    OAUTH_MINIMUM_VALIDITY_SECONDS,
    OAUTH_VALIDITY_SAFETY_SECONDS,
    OPENAI_CODEX_BASE_URL,
    OPERATIONAL_INPUT_CAP_TOKENS,
    ContextProbeSpec,
    ContextProbeTransport,
    PiOAuthContextProbeTransport,
    build_probe_prompt,
    canary_runtime_pins,
    openai_codex_credential_identity,
    validate_oauth_sse_profile,
    validate_probe_observation,
    validate_transport_audit,
)


APPARATUS_PATHS = (
    "extension/context-canary-audit.ts",
    "extension/context-status.ts",
    "host/context_canary.py",
    "host/context_probe.py",
    "host/context_status.py",
    "schemas/context-canary-consent.schema.json",
    "scripts/build_context_safety.py",
    "scripts/context_canary.py",
    "scripts/readiness.py",
)
CONSENT_SCHEMA = "PMW_OPENAI_CODEX_OAUTH_CONTEXT_CANARY_CONSENT_5"
ATTEMPT_SCHEMA = "PMW_PI_CONTEXT_CAPABILITY_PROBE_ATTEMPT_5"
REPORT_SCHEMA = "PMW_PI_CONTEXT_CAPABILITY_PROBE_5"
FAILURE_STAGES = frozenset({
    "TRANSPORT_EXECUTION_FAILURE",
    "OBSERVATION_CONTRACT_FAILURE",
    "TRANSPORT_AUDIT_FAILURE",
    "RECEIPT_BOUNDARY_FAILURE",
})
# A failed/malformed trace is not constrained by the valid EVENT_3 maximum of
# 40 rows.  This larger cap applies only to best-effort failure metadata; the
# raw owner-held file remains authoritative and no malformed trace is admitted.
MAXIMUM_FAILURE_AUDIT_EVENT_COUNT = 264
PASS_ATTEMPT_FIELDS = frozenset({
    "schema",
    "status",
    "capability",
    "probe_thinking_level",
    "provider_reasoning_effort",
    "thinking_level_mapping",
    "report_sha256",
    "account_id_sha256",
    "pi_settings_sha256",
    "node_file_sha256",
    "pi_installation_tree_sha256",
    "pi_models_sha256",
    "pi_models_store_sha256",
    "transport_audit_extension_sha256",
    "transport_audit_sha256",
    "canary_consent_sha256",
    "apparatus_sha256",
    "campaign_git_head",
    "campaign_git_tree",
    "prompt_or_sentinel_material_persisted",
})
PASS_REPORT_FIELDS = frozenset({
    "schema",
    "status",
    "generated_at",
    "provider",
    "model",
    "api",
    "base_url",
    "auth_type",
    "account_id_sha256",
    "pi_settings_sha256",
    "node_file_sha256",
    "pi_installation_tree_sha256",
    "pi_models_sha256",
    "pi_models_store_sha256",
    "transport_audit_extension_sha256",
    "canary_consent_sha256",
    "apparatus_sha256",
    "runtime_maximum_output_tokens",
    "probe_thinking_level",
    "thinking_level_mapping",
    "oauth_minimum_validity_seconds_at_preflight",
    "oauth_refresh_during_canary",
    "capability",
    "generation_transport",
    "measurement_authority",
    "claim_scope",
    "one_million_context_claimed",
    "provider_evidence_sha256",
    "observed_input_tokens",
    "provider_reported_output_tokens",
    "provider_reported_total_tokens",
    "posthoc_output_token_limit",
    "posthoc_output_token_limit_passed",
    "configured_context_window_tokens",
    "operational_input_cap_tokens",
    "sentinel_count",
    "all_sentinels_exact",
    "sentinels",
    "input_token_count_request_count",
    "model_call_count",
    "provider_response_count",
    "retry_count",
    "tool_call_count",
    "cache_read_tokens",
    "cache_write_tokens",
    "automatic_compaction",
    "session_reuse",
    "isolated_owner_only_cwd",
    "campaign_project_pi_absent",
    "transport_audit_schema",
    "transport_audit_sha256",
    "before_provider_request_count",
    "provider_reasoning_effort",
    "provider_reasoning_effort_validated",
    "after_provider_response_count",
    "raw_http_event_count",
    "raw_http_request_count",
    "provider_application_request_count",
    "provider_application_send_headers_count",
    "provider_application_response_headers_count",
    "provider_application_response_status",
    "provider_application_post_response_error_count",
    "provider_application_method",
    "provider_application_origin",
    "provider_application_path",
    "proxy_connect_request_count",
    "proxy_connect_send_headers_count",
    "proxy_connect_response_headers_count",
    "proxy_connect_request_error_count",
    "proxy_connect_request_maximum",
    "proxy_connect_method",
    "proxy_connect_origin",
    "proxy_connect_path",
    "disallowed_raw_http_request_count",
    "campaign_state_unchanged",
    "campaign_git_head",
    "campaign_git_tree",
    "manifest_sha256",
})


class ContextCanaryError(RuntimeError):
    """A local authorization, state, or receipt contract violation."""


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ContextCanaryError("value is not canonical JSON") from exc


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1_048_576):
            digest.update(chunk)
    return digest.hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _strict_json(
    path: Path, *, maximum_bytes: int = 1_048_576
) -> tuple[dict[str, Any], bytes]:
    try:
        metadata = path.lstat()
        if (
            path.is_symlink()
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != os.getuid()
        ):
            raise ContextCanaryError("control JSON file identity is invalid")
        if not 0 < metadata.st_size <= maximum_bytes:
            raise ContextCanaryError("control JSON exceeds its byte contract")
        raw = path.read_bytes()
        if len(raw) != metadata.st_size:
            raise ContextCanaryError("control JSON changed while being read")
    except ContextCanaryError:
        raise
    except OSError as exc:
        raise ContextCanaryError("control JSON is unavailable") from exc

    def pairs(rows: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in rows:
            if key in result:
                raise ContextCanaryError("control JSON contains a duplicate key")
            result[key] = value
        return result

    try:
        value = json.loads(raw, object_pairs_hook=pairs)
    except ContextCanaryError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ContextCanaryError("control JSON is invalid") from exc
    if type(value) is not dict:
        raise ContextCanaryError("control JSON must contain an object")
    _canonical(value)
    return value, raw


def _atomic_json(path: Path, value: object) -> None:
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
            stream.write(_canonical(value) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        replaced = True
        directory_descriptor = os.open(
            path.parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
        )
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


def _exclusive_json(path: Path, value: object) -> None:
    """Durably create one JSON file without replacing a rival attempt."""

    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    except FileExistsError as exc:
        raise ContextCanaryError("context canary attempt already exists") from exc
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(_canonical(value) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        directory_descriptor = os.open(
            path.parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
        )
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    except BaseException:
        # Even a partial marker consumes the one-attempt authorization.
        raise


def _best_effort_failure_audit_binding(path: Path) -> dict[str, object]:
    """Bind a partial raw audit without allowing diagnostics to mask failure."""

    descriptor: int | None = None
    try:
        metadata = path.lstat()
        if (
            path.is_symlink()
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != os.getuid()
            or metadata.st_mode & 0o077
            or not 0 <= metadata.st_size <= 65_536
        ):
            return {}
        descriptor = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_dev != metadata.st_dev
            or opened.st_ino != metadata.st_ino
            or opened.st_size != metadata.st_size
        ):
            return {}
        chunks: list[bytes] = []
        remaining = 65_537
        while remaining > 0:
            chunk = os.read(descriptor, min(remaining, 65_537))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        final = os.fstat(descriptor)
        if (
            len(raw) > 65_536
            or final.st_dev != opened.st_dev
            or final.st_ino != opened.st_ino
            or final.st_size != opened.st_size
            or len(raw) != opened.st_size
        ):
            return {}
        event_count = sum(bool(line) for line in raw.splitlines())
        if event_count > MAXIMUM_FAILURE_AUDIT_EVENT_COUNT:
            return {}
        return {
            "failure_transport_audit_sha256": _sha256(raw),
            "failure_transport_audit_event_count": event_count,
        }
    except (OSError, ValueError):
        return {}
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass


def _require_owner_directory(path: Path, *, empty: bool) -> None:
    try:
        metadata = path.lstat()
        if (
            path.is_symlink()
            or not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_mode & 0o077
        ):
            raise ContextCanaryError("canary temporary directory is not owner-only")
        if empty and any(path.iterdir()):
            raise ContextCanaryError("canary working directory is not empty")
    except ContextCanaryError:
        raise
    except OSError as exc:
        raise ContextCanaryError("canary temporary directory is unavailable") from exc


def _git(root: Path, *arguments: str) -> bytes:
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise ContextCanaryError("local Git is unavailable") from exc
    if completed.returncode != 0:
        raise ContextCanaryError("local Git campaign observation failed")
    return completed.stdout


def context_apparatus_sha256(root: Path) -> str:
    """Hash every source file that can admit, execute, or validate the canary."""

    resolved = root.resolve(strict=True)
    digest = hashlib.sha256()
    try:
        for relative_text in APPARATUS_PATHS:
            path = resolved / relative_text
            raw = path.read_bytes()
            relative = relative_text.encode("utf-8")
            digest.update(len(relative).to_bytes(8, "big"))
            digest.update(relative)
            digest.update(len(raw).to_bytes(8, "big"))
            digest.update(raw)
    except OSError as exc:
        raise ContextCanaryError("context canary apparatus is unavailable") from exc
    return digest.hexdigest()


@dataclass(frozen=True)
class ContextCanarySpec:
    campaign_root: Path
    campaign_id: str
    manifest_path: Path
    projection_path: Path
    consent_path: Path
    report_path: Path
    attempt_path: Path
    transport_audit_path: Path
    node_path: Path
    pi_path: Path
    pi_config_dir: Path
    provider: str
    model: str
    api: str
    base_url: str
    context_window_tokens: int
    operational_input_cap_tokens: int
    runtime_maximum_output_tokens: int
    minimum_input_tokens: int
    maximum_input_tokens: int
    http_proxy: str
    https_proxy: str
    no_proxy: str

    def __post_init__(self) -> None:
        root = self.campaign_root.resolve(strict=True)
        if not (root / ".git").exists() or not self.campaign_id:
            raise ValueError("canary campaign identity is invalid")
        for path in (
            self.manifest_path,
            self.projection_path,
            self.consent_path,
            self.report_path,
            self.attempt_path,
            self.transport_audit_path,
            self.node_path,
            self.pi_path,
            self.pi_config_dir,
        ):
            if not path.is_absolute():
                raise ValueError("canary paths must be absolute")
        if len({
            self.consent_path,
            self.report_path,
            self.attempt_path,
            self.transport_audit_path,
        }) != 4:
            raise ValueError("canary control paths must be distinct")
        if (
            self.provider != "openai-codex"
            or self.model != "gpt-5.6-sol"
            or self.api != "openai-codex-responses"
        ):
            raise ValueError(
                "canary requires gpt-5.6-sol over OpenAI Codex OAuth Responses"
            )
        if self.base_url.rstrip("/") != OPENAI_CODEX_BASE_URL:
            raise ValueError("canary base URL drift")
        if self.context_window_tokens != CONFIGURED_CONTEXT_WINDOW_TOKENS:
            raise ValueError("canary configured context window drift")
        if self.operational_input_cap_tokens != OPERATIONAL_INPUT_CAP_TOKENS:
            raise ValueError("canary operational input cap drift")
        if self.runtime_maximum_output_tokens != 128_000:
            raise ValueError("canary runtime output ceiling drift")
        if (
            self.minimum_input_tokens,
            self.maximum_input_tokens,
        ) != (CANARY_MINIMUM_INPUT_TOKENS, CANARY_MAXIMUM_INPUT_TOKENS):
            raise ValueError("canary observed-input interval drift")
        if (
            self.http_proxy != CANARY_PROXY_CONNECT_ORIGIN
            or self.https_proxy != CANARY_PROXY_CONNECT_ORIGIN
            or self.no_proxy != CANARY_NO_PROXY
        ):
            raise ValueError("canary proxy routing drift")

    @classmethod
    def from_manifest(cls, campaign_root: Path) -> "ContextCanarySpec":
        root = campaign_root.resolve(strict=True)
        manifest_path = root / "campaign.json"
        manifest, _raw = _strict_json(manifest_path)
        runtime = manifest.get("runtime")
        portfolio = manifest.get("portfolio")
        if type(runtime) is not dict or type(portfolio) is not dict:
            raise ContextCanaryError("campaign runtime or portfolio is malformed")
        required = {
            "node_path",
            "pi_resolved_cli_path",
            "pi_config_dir",
            "provider",
            "model",
            "api",
            "base_url",
            "context_window_tokens",
            "maximum_input_tokens",
            "maximum_output_tokens",
            "minimum_capability_probe_input_tokens",
            "maximum_capability_probe_input_tokens",
            "http_proxy",
            "https_proxy",
            "no_proxy",
            "thinking",
            "provider_reasoning_effort",
            "thinking_level_mapping",
            "context_capability_receipt_path",
            "context_capability_attempt_path",
            "context_canary_consent_path",
            "context_canary_transport_audit_path",
        }
        if not required <= set(runtime):
            raise ContextCanaryError("campaign runtime lacks OAuth canary fields")
        if (
            runtime.get("thinking") != CANARY_PROBE_THINKING_LEVEL
            or runtime.get("provider_reasoning_effort")
            != CANARY_PROVIDER_REASONING_EFFORT
            or runtime.get("thinking_level_mapping")
            != CANARY_THINKING_LEVEL_MAPPING
        ):
            raise ContextCanaryError("campaign runtime reasoning mapping drifted")
        projection_value = portfolio.get("projection_path")
        if type(projection_value) is not str or not projection_value:
            raise ContextCanaryError("campaign portfolio projection is malformed")

        def absolute(value: object, label: str) -> Path:
            path = Path(str(value))
            if not path.is_absolute():
                path = root / path
            if label in {"receipt", "attempt", "consent", "transport audit"}:
                try:
                    path.resolve().relative_to(root)
                except (OSError, ValueError) as exc:
                    raise ContextCanaryError(f"{label} path escapes campaign") from exc
            return path

        return cls(
            campaign_root=root,
            campaign_id=str(manifest.get("experiment_id", "")),
            manifest_path=manifest_path,
            projection_path=absolute(projection_value, "projection"),
            consent_path=absolute(runtime["context_canary_consent_path"], "consent"),
            report_path=absolute(runtime["context_capability_receipt_path"], "receipt"),
            attempt_path=absolute(runtime["context_capability_attempt_path"], "attempt"),
            transport_audit_path=absolute(
                runtime["context_canary_transport_audit_path"],
                "transport audit",
            ),
            node_path=absolute(runtime["node_path"], "node"),
            pi_path=absolute(runtime["pi_resolved_cli_path"], "pi"),
            pi_config_dir=absolute(runtime["pi_config_dir"], "config"),
            provider=str(runtime["provider"]),
            model=str(runtime["model"]),
            api=str(runtime["api"]),
            base_url=str(runtime["base_url"]),
            context_window_tokens=runtime["context_window_tokens"],
            operational_input_cap_tokens=runtime["maximum_input_tokens"],
            runtime_maximum_output_tokens=runtime["maximum_output_tokens"],
            minimum_input_tokens=runtime["minimum_capability_probe_input_tokens"],
            maximum_input_tokens=runtime["maximum_capability_probe_input_tokens"],
            http_proxy=str(runtime["http_proxy"]),
            https_proxy=str(runtime["https_proxy"]),
            no_proxy=str(runtime["no_proxy"]),
        )


@dataclass(frozen=True)
class _Boundary:
    git_head: str
    git_tree: str
    manifest_sha256: str
    projection_sha256: str
    apparatus_sha256: str
    account_id_sha256: str
    credential_file_sha256: str  # In-memory TOCTOU pin; never serialized.
    credential_expires_at_milliseconds: int  # Never serialized.
    pi_settings_sha256: str
    node_file_sha256: str
    pi_installation_tree_sha256: str
    pi_models_sha256: str
    pi_models_store_sha256: str
    transport_audit_extension_sha256: str
    canary_consent_sha256: str


def _committed_boundary(
    spec: ContextCanarySpec,
    *,
    minimum_oauth_validity_seconds: int,
    require_consent: bool = True,
) -> _Boundary:
    project_pi = spec.campaign_root / ".pi"
    if project_pi.exists() or project_pi.is_symlink():
        raise ContextCanaryError("campaign project-level .pi override is forbidden")
    tracked_status = _git(
        spec.campaign_root,
        "status",
        "--porcelain",
        "--untracked-files=no",
    ).decode("utf-8", errors="strict")
    if tracked_status:
        raise ContextCanaryError("campaign tracked worktree is not clean")
    head = _git(spec.campaign_root, "rev-parse", "HEAD").decode().strip()
    tree = _git(spec.campaign_root, "rev-parse", "HEAD^{tree}").decode().strip()
    committed_manifest = _git(spec.campaign_root, "show", f"{head}:campaign.json")
    try:
        manifest_raw = spec.manifest_path.read_bytes()
        projection_raw = spec.projection_path.read_bytes()
    except OSError as exc:
        raise ContextCanaryError("committed campaign input is unavailable") from exc
    if committed_manifest != manifest_raw:
        raise ContextCanaryError("campaign manifest is not the committed HEAD bytes")
    try:
        projection_relative = spec.projection_path.resolve(strict=True).relative_to(
            spec.campaign_root.resolve(strict=True)
        ).as_posix()
    except (OSError, ValueError) as exc:
        raise ContextCanaryError("portfolio projection escapes campaign") from exc
    committed_projection = _git(
        spec.campaign_root,
        "show",
        f"{head}:{projection_relative}",
    )
    if committed_projection != projection_raw:
        raise ContextCanaryError("portfolio projection is not the committed HEAD bytes")
    for relative in APPARATUS_PATHS:
        try:
            committed_apparatus = _git(
                spec.campaign_root, "show", f"{head}:{relative}"
            )
            working_apparatus = (spec.campaign_root / relative).read_bytes()
        except OSError as exc:
            raise ContextCanaryError(
                "context canary apparatus is not committed"
            ) from exc
        if committed_apparatus != working_apparatus:
            raise ContextCanaryError(
                "context canary apparatus is not the committed HEAD bytes"
            )
    try:
        identity = openai_codex_credential_identity(
            spec.pi_config_dir,
            minimum_validity_seconds=minimum_oauth_validity_seconds,
        )
        settings_sha256 = validate_oauth_sse_profile(spec.pi_config_dir)
        runtime_pins = canary_runtime_pins(
            spec.node_path,
            spec.pi_path,
            spec.pi_config_dir,
            spec.campaign_root / "extension" / "context-canary-audit.ts",
        )
    except Exception as exc:
        raise ContextCanaryError("OpenAI Codex OAuth profile is not ready") from exc
    apparatus_sha256 = context_apparatus_sha256(spec.campaign_root)
    if require_consent:
        consent, consent_raw = _strict_json(spec.consent_path)
    else:
        consent, consent_raw = {}, b""
    boundary = _Boundary(
        git_head=head,
        git_tree=tree,
        manifest_sha256=_sha256(manifest_raw),
        projection_sha256=_sha256(projection_raw),
        apparatus_sha256=apparatus_sha256,
        account_id_sha256=identity.account_id_sha256,
        credential_file_sha256=identity.credential_file_sha256,
        credential_expires_at_milliseconds=identity.expires_at_milliseconds,
        pi_settings_sha256=settings_sha256,
        node_file_sha256=runtime_pins.node_file_sha256,
        pi_installation_tree_sha256=(
            runtime_pins.pi_installation_tree_sha256
        ),
        pi_models_sha256=runtime_pins.pi_models_sha256,
        pi_models_store_sha256=runtime_pins.pi_models_store_sha256,
        transport_audit_extension_sha256=(
            runtime_pins.transport_audit_extension_sha256
        ),
        canary_consent_sha256=_sha256(consent_raw),
    )
    if require_consent:
        _validate_consent(spec, consent, boundary)
    return boundary


def context_canary_consent_template(
    spec: ContextCanarySpec,
    *,
    acknowledges_chatgpt_account_usage: bool = False,
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> dict[str, object]:
    """Build, but never persist, an exact zero-network OAuth consent template."""

    issued = issued_at or datetime.now(timezone.utc)
    expires = expires_at or issued + timedelta(hours=4)
    if (
        issued.tzinfo is None
        or expires.tzinfo is None
        or expires <= issued
        or type(acknowledges_chatgpt_account_usage) is not bool
    ):
        raise ContextCanaryError("context canary consent template timing is invalid")
    if (
        spec.report_path.exists()
        or spec.attempt_path.exists()
        or spec.transport_audit_path.exists()
        or spec.transport_audit_path.is_symlink()
    ):
        raise ContextCanaryError("context canary authorization is already consumed")
    boundary = _committed_boundary(
        spec,
        minimum_oauth_validity_seconds=OAUTH_MINIMUM_VALIDITY_SECONDS,
        require_consent=False,
    )
    return {
        "schema": CONSENT_SCHEMA,
        "campaign_id": spec.campaign_id,
        "authorization_kind": "OAUTH_CONTEXT_CAPABILITY_CANARY_ONLY",
        "capability": CANARY_CAPABILITY,
        "claim_scope": "OBSERVED_ACCEPTED_INPUT_LOWER_BOUND_ONLY",
        "provider": spec.provider,
        "model": spec.model,
        "api": spec.api,
        "base_url": spec.base_url.rstrip("/"),
        "generation_transport": CANARY_TRANSPORT,
        "measurement_authority": MEASUREMENT_AUTHORITY,
        "probe_thinking_level": CANARY_PROBE_THINKING_LEVEL,
        "provider_reasoning_effort": CANARY_PROVIDER_REASONING_EFFORT,
        "thinking_level_mapping": CANARY_THINKING_LEVEL_MAPPING,
        "campaign_git_head": boundary.git_head,
        "campaign_git_tree": boundary.git_tree,
        "manifest_sha256": boundary.manifest_sha256,
        "apparatus_sha256": boundary.apparatus_sha256,
        "account_id_sha256": boundary.account_id_sha256,
        "pi_settings_sha256": boundary.pi_settings_sha256,
        "node_file_sha256": boundary.node_file_sha256,
        "pi_installation_tree_sha256": boundary.pi_installation_tree_sha256,
        "pi_models_sha256": boundary.pi_models_sha256,
        "pi_models_store_sha256": boundary.pi_models_store_sha256,
        "transport_audit_extension_sha256": (
            boundary.transport_audit_extension_sha256
        ),
        "configured_context_window_tokens": spec.context_window_tokens,
        "operational_input_cap_tokens": spec.operational_input_cap_tokens,
        "minimum_observed_input_tokens": spec.minimum_input_tokens,
        "maximum_observed_input_tokens": spec.maximum_input_tokens,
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
        "proxy_connect_request_maximum": CANARY_MAXIMUM_PROXY_CONNECT_REQUESTS,
        "proxy_connect_method": CANARY_PROXY_CONNECT_METHOD,
        "proxy_connect_origin": CANARY_PROXY_CONNECT_ORIGIN,
        "proxy_connect_path": CANARY_PROXY_CONNECT_PATH,
        "acknowledges_chatgpt_account_usage": (
            acknowledges_chatgpt_account_usage
        ),
        "issued_at": issued.astimezone(timezone.utc).isoformat().replace(
            "+00:00", "Z"
        ),
        "expires_at": expires.astimezone(timezone.utc).isoformat().replace(
            "+00:00", "Z"
        ),
    }


def _timestamp(value: object, label: str) -> datetime:
    if type(value) is not str:
        raise ContextCanaryError(f"{label} timestamp is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ContextCanaryError(f"{label} timestamp is invalid") from exc
    if parsed.tzinfo is None:
        raise ContextCanaryError(f"{label} timestamp lacks a timezone")
    return parsed


def _validate_consent(
    spec: ContextCanarySpec,
    consent: Mapping[str, object],
    boundary: _Boundary,
) -> None:
    exact = {
        "schema",
        "campaign_id",
        "authorization_kind",
        "capability",
        "claim_scope",
        "provider",
        "model",
        "api",
        "base_url",
        "generation_transport",
        "measurement_authority",
        "probe_thinking_level",
        "provider_reasoning_effort",
        "thinking_level_mapping",
        "campaign_git_head",
        "campaign_git_tree",
        "manifest_sha256",
        "apparatus_sha256",
        "account_id_sha256",
        "pi_settings_sha256",
        "node_file_sha256",
        "pi_installation_tree_sha256",
        "pi_models_sha256",
        "pi_models_store_sha256",
        "transport_audit_extension_sha256",
        "configured_context_window_tokens",
        "operational_input_cap_tokens",
        "minimum_observed_input_tokens",
        "maximum_observed_input_tokens",
        "maximum_input_token_count_requests",
        "maximum_model_calls",
        "posthoc_maximum_output_tokens",
        "retry_count",
        "oauth_refresh_permitted",
        "provider_application_request_cap",
        "provider_application_method",
        "provider_application_origin",
        "provider_application_path",
        "proxy_connect_request_minimum",
        "proxy_connect_request_maximum",
        "proxy_connect_method",
        "proxy_connect_origin",
        "proxy_connect_path",
        "acknowledges_chatgpt_account_usage",
        "issued_at",
        "expires_at",
    }
    issued = _timestamp(consent.get("issued_at"), "consent issued_at")
    expires = _timestamp(consent.get("expires_at"), "consent expires_at")
    now = datetime.now(timezone.utc)
    if (
        set(consent) != exact
        or consent.get("schema") != CONSENT_SCHEMA
        or consent.get("campaign_id") != spec.campaign_id
        or consent.get("authorization_kind")
        != "OAUTH_CONTEXT_CAPABILITY_CANARY_ONLY"
        or consent.get("capability") != CANARY_CAPABILITY
        or consent.get("claim_scope")
        != "OBSERVED_ACCEPTED_INPUT_LOWER_BOUND_ONLY"
        or consent.get("provider") != spec.provider
        or consent.get("model") != spec.model
        or consent.get("api") != spec.api
        or consent.get("base_url") != spec.base_url.rstrip("/")
        or consent.get("generation_transport") != CANARY_TRANSPORT
        or consent.get("measurement_authority") != MEASUREMENT_AUTHORITY
        or consent.get("probe_thinking_level") != CANARY_PROBE_THINKING_LEVEL
        or consent.get("provider_reasoning_effort")
        != CANARY_PROVIDER_REASONING_EFFORT
        or consent.get("thinking_level_mapping")
        != CANARY_THINKING_LEVEL_MAPPING
        or consent.get("campaign_git_head") != boundary.git_head
        or consent.get("campaign_git_tree") != boundary.git_tree
        or consent.get("manifest_sha256") != boundary.manifest_sha256
        or consent.get("apparatus_sha256") != boundary.apparatus_sha256
        or consent.get("account_id_sha256") != boundary.account_id_sha256
        or consent.get("pi_settings_sha256") != boundary.pi_settings_sha256
        or consent.get("node_file_sha256") != boundary.node_file_sha256
        or consent.get("pi_installation_tree_sha256")
        != boundary.pi_installation_tree_sha256
        or consent.get("pi_models_sha256") != boundary.pi_models_sha256
        or consent.get("pi_models_store_sha256")
        != boundary.pi_models_store_sha256
        or consent.get("transport_audit_extension_sha256")
        != boundary.transport_audit_extension_sha256
        or consent.get("configured_context_window_tokens")
        != spec.context_window_tokens
        or consent.get("operational_input_cap_tokens")
        != spec.operational_input_cap_tokens
        or consent.get("minimum_observed_input_tokens")
        != spec.minimum_input_tokens
        or consent.get("maximum_observed_input_tokens")
        != spec.maximum_input_tokens
        or type(consent.get("maximum_input_token_count_requests")) is not int
        or consent.get("maximum_input_token_count_requests") != 0
        or type(consent.get("maximum_model_calls")) is not int
        or consent.get("maximum_model_calls") != 1
        or type(consent.get("posthoc_maximum_output_tokens")) is not int
        or consent.get("posthoc_maximum_output_tokens")
        != CANARY_POSTHOC_OUTPUT_TOKEN_LIMIT
        or type(consent.get("retry_count")) is not int
        or consent.get("retry_count") != 0
        or consent.get("oauth_refresh_permitted") is not False
        or type(consent.get("provider_application_request_cap")) is not int
        or consent.get("provider_application_request_cap") != 1
        or consent.get("provider_application_method")
        != CANARY_PROVIDER_APPLICATION_METHOD
        or consent.get("provider_application_origin")
        != CANARY_PROVIDER_APPLICATION_ORIGIN
        or consent.get("provider_application_path")
        != CANARY_PROVIDER_APPLICATION_PATH
        or type(consent.get("proxy_connect_request_minimum")) is not int
        or consent.get("proxy_connect_request_minimum") != 1
        or type(consent.get("proxy_connect_request_maximum")) is not int
        or consent.get("proxy_connect_request_maximum")
        != CANARY_MAXIMUM_PROXY_CONNECT_REQUESTS
        or consent.get("proxy_connect_method") != CANARY_PROXY_CONNECT_METHOD
        or consent.get("proxy_connect_origin") != CANARY_PROXY_CONNECT_ORIGIN
        or consent.get("proxy_connect_path") != CANARY_PROXY_CONNECT_PATH
        or consent.get("acknowledges_chatgpt_account_usage") is not True
        or issued > now
        or expires <= issued
        or expires <= now
    ):
        raise ContextCanaryError("OAuth account-usage consent is invalid or stale")


def preflight_context_canary(spec: ContextCanarySpec) -> dict[str, object]:
    """Validate the exact OAuth boundary without network or file creation."""

    if (
        spec.report_path.exists()
        or spec.attempt_path.exists()
        or spec.transport_audit_path.exists()
        or spec.transport_audit_path.is_symlink()
    ):
        raise ContextCanaryError(
            "context canary already has an attempt, receipt, or transport audit"
        )
    boundary = _committed_boundary(
        spec,
        minimum_oauth_validity_seconds=OAUTH_MINIMUM_VALIDITY_SECONDS,
    )
    return {
        "schema": "PMW_CONTEXT_CANARY_PREFLIGHT_1",
        "status": "READY_FOR_ONE_OAUTH_CANARY",
        "zero_network_calls": True,
        "zero_model_calls": True,
        "campaign_id": spec.campaign_id,
        "campaign_git_head": boundary.git_head,
        "campaign_git_tree": boundary.git_tree,
        "manifest_sha256": boundary.manifest_sha256,
        "projection_sha256": boundary.projection_sha256,
        "apparatus_sha256": boundary.apparatus_sha256,
        "account_id_sha256": boundary.account_id_sha256,
        "pi_settings_sha256": boundary.pi_settings_sha256,
        "node_file_sha256": boundary.node_file_sha256,
        "pi_installation_tree_sha256": boundary.pi_installation_tree_sha256,
        "pi_models_sha256": boundary.pi_models_sha256,
        "pi_models_store_sha256": boundary.pi_models_store_sha256,
        "transport_audit_extension_sha256": (
            boundary.transport_audit_extension_sha256
        ),
        "canary_consent_sha256": boundary.canary_consent_sha256,
        "oauth_minimum_validity_seconds": OAUTH_MINIMUM_VALIDITY_SECONDS,
        "oauth_refresh_permitted": False,
        "input_token_count_request_cap": 0,
        "model_call_cap": 1,
        "retry_count_cap": 0,
        "probe_thinking_level": CANARY_PROBE_THINKING_LEVEL,
        "provider_reasoning_effort": CANARY_PROVIDER_REASONING_EFFORT,
        "thinking_level_mapping": CANARY_THINKING_LEVEL_MAPPING,
        "claim_scope": "OBSERVED_ACCEPTED_INPUT_LOWER_BOUND_ONLY",
        "one_million_context_claimed": False,
    }


def _attempt(
    boundary: _Boundary,
    *,
    status: str,
    report_sha256: str | None = None,
    transport_audit_sha256: str | None = None,
    failure_stage: str | None = None,
    failure_transport_audit_sha256: str | None = None,
    failure_transport_audit_event_count: int | None = None,
) -> dict[str, object]:
    if failure_stage is not None and failure_stage not in FAILURE_STAGES:
        raise ContextCanaryError("context canary failure stage is invalid")
    if (failure_transport_audit_sha256 is None) != (
        failure_transport_audit_event_count is None
    ):
        raise ContextCanaryError("context canary failure audit binding is partial")
    if failure_transport_audit_sha256 is not None and (
        len(failure_transport_audit_sha256) != 64
        or any(c not in "0123456789abcdef" for c in failure_transport_audit_sha256)
        or type(failure_transport_audit_event_count) is not int
        or not 0 <= failure_transport_audit_event_count <= (
            MAXIMUM_FAILURE_AUDIT_EVENT_COUNT
        )
    ):
        raise ContextCanaryError("context canary failure audit binding is invalid")
    value: dict[str, object] = {
        "schema": ATTEMPT_SCHEMA,
        "status": status,
        "capability": CANARY_CAPABILITY,
        "probe_thinking_level": CANARY_PROBE_THINKING_LEVEL,
        "provider_reasoning_effort": CANARY_PROVIDER_REASONING_EFFORT,
        "thinking_level_mapping": CANARY_THINKING_LEVEL_MAPPING,
        "account_id_sha256": boundary.account_id_sha256,
        "pi_settings_sha256": boundary.pi_settings_sha256,
        "node_file_sha256": boundary.node_file_sha256,
        "pi_installation_tree_sha256": boundary.pi_installation_tree_sha256,
        "pi_models_sha256": boundary.pi_models_sha256,
        "pi_models_store_sha256": boundary.pi_models_store_sha256,
        "transport_audit_extension_sha256": (
            boundary.transport_audit_extension_sha256
        ),
        "canary_consent_sha256": boundary.canary_consent_sha256,
        "apparatus_sha256": boundary.apparatus_sha256,
        "campaign_git_head": boundary.git_head,
        "campaign_git_tree": boundary.git_tree,
        "prompt_or_sentinel_material_persisted": False,
    }
    if report_sha256 is not None:
        value["report_sha256"] = report_sha256
    if transport_audit_sha256 is not None:
        value["transport_audit_sha256"] = transport_audit_sha256
    if failure_stage is not None:
        value["failure_stage"] = failure_stage
    if (
        failure_transport_audit_sha256 is not None
        and failure_transport_audit_event_count is not None
    ):
        value["failure_transport_audit_sha256"] = (
            failure_transport_audit_sha256
        )
        value["failure_transport_audit_event_count"] = (
            failure_transport_audit_event_count
        )
    return value


async def run_context_canary_async(
    spec: ContextCanarySpec,
    transport: ContextProbeTransport | None = None,
) -> dict[str, object]:
    """Consume the one authorized OAuth canary and return a redacted receipt."""

    preflight_context_canary(spec)
    boundary = _committed_boundary(
        spec,
        minimum_oauth_validity_seconds=OAUTH_MINIMUM_VALIDITY_SECONDS,
    )
    sentinels = tuple(
        f"pmw-frontier-context-{index}-{secrets.token_hex(24)}"
        for index in range(1, 4)
    )
    # This durable marker is the no-retry boundary.  Any later failure consumes
    # the authorization permanently.
    _exclusive_json(spec.attempt_path, _attempt(boundary, status="STARTED"))
    prompt = ""
    failure_persisted = False

    def persist_failure(stage: str) -> None:
        nonlocal failure_persisted
        audit_binding = _best_effort_failure_audit_binding(
            spec.transport_audit_path
        )
        _atomic_json(
            spec.attempt_path,
            _attempt(
                boundary,
                status="FAIL",
                failure_stage=stage,
                **audit_binding,
            ),
        )
        failure_persisted = True

    try:
        with tempfile.TemporaryDirectory(
            prefix="pmw-oauth-context-canary-"
        ) as temporary_text:
            temporary_root = Path(temporary_text)
            os.chmod(temporary_root, 0o700)
            isolated_cwd = temporary_root / "cwd"
            isolated_cwd.mkdir(mode=0o700)
            _require_owner_directory(isolated_cwd, empty=True)
            spec.transport_audit_path.parent.mkdir(
                mode=0o700, parents=True, exist_ok=True
            )
            _require_owner_directory(
                spec.transport_audit_path.parent, empty=False
            )
            descriptor = os.open(
                spec.transport_audit_path,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0),
                0o600,
            )
            os.close(descriptor)
            audit_nonce_sha256 = _sha256(secrets.token_bytes(32))
            probe_spec = ContextProbeSpec(
                node_path=spec.node_path,
                pi_path=spec.pi_path,
                pi_config_dir=spec.pi_config_dir,
                working_directory=isolated_cwd,
                transport_audit_extension_path=(
                    spec.campaign_root
                    / "extension"
                    / "context-canary-audit.ts"
                ),
                transport_audit_path=spec.transport_audit_path,
                transport_audit_nonce_sha256=audit_nonce_sha256,
                provider=spec.provider,
                model=spec.model,
                api=spec.api,
                base_url=spec.base_url,
                credential_file_sha256=boundary.credential_file_sha256,
                account_id_sha256=boundary.account_id_sha256,
                settings_file_sha256=boundary.pi_settings_sha256,
                node_file_sha256=boundary.node_file_sha256,
                pi_installation_tree_sha256=(
                    boundary.pi_installation_tree_sha256
                ),
                pi_models_sha256=boundary.pi_models_sha256,
                pi_models_store_sha256=boundary.pi_models_store_sha256,
                transport_audit_extension_sha256=(
                    boundary.transport_audit_extension_sha256
                ),
                context_window_tokens=spec.context_window_tokens,
                operational_input_cap_tokens=spec.operational_input_cap_tokens,
                runtime_maximum_output_tokens=spec.runtime_maximum_output_tokens,
                minimum_input_tokens=spec.minimum_input_tokens,
                maximum_input_tokens=spec.maximum_input_tokens,
                http_proxy=spec.http_proxy,
                https_proxy=spec.https_proxy,
                no_proxy=spec.no_proxy,
            )
            prompt = build_probe_prompt(
                sentinels,
                filler_token_units=probe_spec.filler_token_units,
            )
            try:
                observation = await (
                    transport or PiOAuthContextProbeTransport()
                ).run(probe_spec, prompt)
            except Exception as exc:
                persist_failure("TRANSPORT_EXECUTION_FAILURE")
                raise ContextCanaryError(
                    "context canary transport execution failed closed"
                ) from exc
            try:
                facts = validate_probe_observation(
                    probe_spec, sentinels, observation
                )
            except Exception as exc:
                persist_failure("OBSERVATION_CONTRACT_FAILURE")
                raise ContextCanaryError(
                    "context canary observation contract failed closed"
                ) from exc
            try:
                audit_facts = validate_transport_audit(probe_spec)
                _require_owner_directory(isolated_cwd, empty=True)
            except Exception as exc:
                persist_failure("TRANSPORT_AUDIT_FAILURE")
                raise ContextCanaryError(
                    "context canary transport audit failed closed"
                ) from exc
    except Exception as exc:
        # Setup and spawn failures that precede the explicit stages above are
        # transport failures.  Provider exception text can contain secrets, so
        # only the stable stage is persisted.
        if not failure_persisted:
            persist_failure("TRANSPORT_EXECUTION_FAILURE")
        raise ContextCanaryError("context canary failed closed") from exc
    finally:
        prompt = ""
        sentinels = ("", "", "")

    try:
        # The initial 26,400-second requirement budgets a 7,200-second canary,
        # then leaves the 15,600-second M01 wall bound plus 3,600-second margin.
        after = _committed_boundary(
            spec,
            minimum_oauth_validity_seconds=(
                M01_MAXIMUM_WALL_SECONDS + OAUTH_VALIDITY_SAFETY_SECONDS
            ),
        )
        if after != boundary:
            raise ContextCanaryError(
                "campaign, OAuth credential, or authorization changed during canary"
            )
        report = {
            "schema": REPORT_SCHEMA,
            "status": "PASS",
            "generated_at": _utc_now(),
            "provider": spec.provider,
            "model": spec.model,
            "api": spec.api,
            "base_url": spec.base_url.rstrip("/"),
            "auth_type": "oauth",
            "account_id_sha256": boundary.account_id_sha256,
            "pi_settings_sha256": boundary.pi_settings_sha256,
            "node_file_sha256": boundary.node_file_sha256,
            "pi_installation_tree_sha256": (
                boundary.pi_installation_tree_sha256
            ),
            "pi_models_sha256": boundary.pi_models_sha256,
            "pi_models_store_sha256": boundary.pi_models_store_sha256,
            "transport_audit_extension_sha256": (
                boundary.transport_audit_extension_sha256
            ),
            "canary_consent_sha256": boundary.canary_consent_sha256,
            "apparatus_sha256": boundary.apparatus_sha256,
            "runtime_maximum_output_tokens": spec.runtime_maximum_output_tokens,
            "probe_thinking_level": CANARY_PROBE_THINKING_LEVEL,
            "thinking_level_mapping": CANARY_THINKING_LEVEL_MAPPING,
            "oauth_minimum_validity_seconds_at_preflight": (
                OAUTH_MINIMUM_VALIDITY_SECONDS
            ),
            "oauth_refresh_during_canary": False,
            **facts,
            "isolated_owner_only_cwd": True,
            "campaign_project_pi_absent": True,
            **audit_facts,
            "campaign_state_unchanged": True,
            "campaign_git_head": boundary.git_head,
            "campaign_git_tree": boundary.git_tree,
            "manifest_sha256": boundary.manifest_sha256,
        }
        _atomic_json(spec.report_path, report)
        report_sha256 = _sha256_file(spec.report_path)
        _atomic_json(
            spec.attempt_path,
            _attempt(
                boundary,
                status="PASS",
                report_sha256=report_sha256,
                transport_audit_sha256=str(
                    audit_facts["transport_audit_sha256"]
                ),
            ),
        )
        return report
    except Exception as exc:
        try:
            if spec.report_path.exists():
                spec.report_path.unlink()
        finally:
            _atomic_json(
                spec.attempt_path,
                _attempt(
                    boundary,
                    status="FAIL",
                    failure_stage="RECEIPT_BOUNDARY_FAILURE",
                    **_best_effort_failure_audit_binding(
                        spec.transport_audit_path
                    ),
                ),
            )
        raise ContextCanaryError("context canary receipt failed closed") from exc


def run_context_canary(
    spec: ContextCanarySpec,
    transport: ContextProbeTransport | None = None,
) -> dict[str, object]:
    """Synchronous entry point; do not call inside an active event loop."""

    return asyncio.run(run_context_canary_async(spec, transport))


__all__ = [
    "APPARATUS_PATHS",
    "ATTEMPT_SCHEMA",
    "CONSENT_SCHEMA",
    "PASS_ATTEMPT_FIELDS",
    "PASS_REPORT_FIELDS",
    "REPORT_SCHEMA",
    "ContextCanaryError",
    "ContextCanarySpec",
    "context_apparatus_sha256",
    "context_canary_consent_template",
    "preflight_context_canary",
    "run_context_canary",
    "run_context_canary_async",
]
