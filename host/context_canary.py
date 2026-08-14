"""Fail-closed controller for the one charged long-context canary.

The transport in :mod:`host.context_probe` owns the direct provider exchange.
This module owns the surrounding campaign boundary: clean committed sources,
one explicit billing consent, a durable no-retry attempt marker, redacted
receipts, and a proof that tracked campaign state did not change.

Importing this module, constructing a specification, and running preflight are
all zero-network operations.  Only :func:`run_context_canary` may call the
supplied transport, and it does so at most once after every local check passes.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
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
    ContextProbeSpec,
    ContextProbeTransport,
    DirectOpenAIContextProbeTransport,
    build_probe_prompt,
    direct_openai_credential_sha256,
    validate_probe_observation,
    verify_tls_ca_bundle,
)


APPARATUS_PATHS = (
    "extension/context-status.ts",
    "host/context_canary.py",
    "host/context_probe.py",
    "host/context_status.py",
    "schemas/context-canary-consent.schema.json",
    "scripts/build_context_safety.py",
    "scripts/context_canary.py",
    "scripts/readiness.py",
)
CONSENT_SCHEMA = "PMW_DIRECT_OPENAI_CONTEXT_CANARY_CONSENT_1"
ATTEMPT_SCHEMA = "PMW_PI_CONTEXT_CAPABILITY_PROBE_ATTEMPT_1"
REPORT_SCHEMA = "PMW_PI_CONTEXT_CAPABILITY_PROBE_1"
PASS_ATTEMPT_FIELDS = frozenset({
    "schema", "status", "report_sha256", "credential_file_sha256",
    "billing_consent_sha256", "apparatus_sha256", "tls_ca_bundle_path",
    "tls_ca_bundle_sha256", "campaign_git_head", "campaign_git_tree",
    "prompt_or_sentinel_material_persisted",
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


def _strict_json(path: Path, *, maximum_bytes: int = 1_048_576) -> tuple[dict[str, Any], bytes]:
    try:
        metadata = path.lstat()
        if path.is_symlink() or not stat.S_ISREG(metadata.st_mode):
            raise ContextCanaryError("control JSON must be a regular non-symlink file")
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
    """Durably create one JSON file without ever replacing a rival attempt."""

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
        # A partially created marker still blocks retries.  Do not unlink it.
        raise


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
    for relative_text in APPARATUS_PATHS:
        path = resolved / relative_text
        raw = path.read_bytes()
        relative = relative_text.encode("utf-8")
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        digest.update(len(raw).to_bytes(8, "big"))
        digest.update(raw)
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
    pi_path: Path
    pi_config_dir: Path
    provider: str
    model: str
    api: str
    base_url: str
    context_window_tokens: int
    runtime_maximum_output_tokens: int
    minimum_input_tokens: int
    maximum_input_tokens: int
    http_proxy: str
    https_proxy: str
    no_proxy: str
    tls_ca_bundle_path: Path
    tls_ca_bundle_sha256: str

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
        ):
            if not path.is_absolute():
                raise ValueError("canary control paths must be absolute")
        if self.report_path == self.attempt_path or self.report_path == self.consent_path:
            raise ValueError("canary control paths must be distinct")
        if self.attempt_path == self.consent_path:
            raise ValueError("canary control paths must be distinct")
        if self.provider != "openai" or self.api != "openai-responses":
            raise ValueError("canary requires direct OpenAI Responses")
        if self.base_url.rstrip("/") != "https://api.openai.com/v1":
            raise ValueError("canary base URL drift")
        if self.context_window_tokens != 1_050_000:
            raise ValueError("canary context window drift")
        if self.runtime_maximum_output_tokens != 128_000:
            raise ValueError("canary runtime output ceiling drift")
        if (self.minimum_input_tokens, self.maximum_input_tokens) != (895_000, 905_000):
            raise ValueError("canary observed-input interval drift")
        if (
            not self.tls_ca_bundle_path.is_absolute()
            or len(self.tls_ca_bundle_sha256) != 64
            or any(
                character not in "0123456789abcdef"
                for character in self.tls_ca_bundle_sha256
            )
        ):
            raise ValueError("canary TLS CA identity is invalid")

    @classmethod
    def from_manifest(cls, campaign_root: Path) -> "ContextCanarySpec":
        root = campaign_root.resolve(strict=True)
        manifest_path = root / "campaign.json"
        manifest, _raw = _strict_json(manifest_path)
        runtime = manifest.get("runtime")
        if type(runtime) is not dict:
            raise ContextCanaryError("campaign runtime is malformed")
        required = {
            "pi_resolved_cli_path",
            "pi_config_dir",
            "provider",
            "model",
            "api",
            "base_url",
            "context_window_tokens",
            "maximum_output_tokens",
            "minimum_capability_probe_input_tokens",
            "maximum_capability_probe_input_tokens",
            "http_proxy",
            "https_proxy",
            "no_proxy",
            "tls_ca_bundle_path",
            "tls_ca_bundle_sha256",
            "context_capability_receipt_path",
            "context_capability_attempt_path",
            "context_canary_consent_path",
        }
        if not required <= set(runtime):
            raise ContextCanaryError("campaign runtime lacks canary fields")

        def absolute(value: object, label: str) -> Path:
            path = Path(str(value))
            if not path.is_absolute():
                path = root / path
            if label in {"receipt", "attempt", "consent"}:
                try:
                    path.resolve().relative_to(root)
                except (OSError, ValueError) as exc:
                    raise ContextCanaryError(f"{label} path escapes campaign") from exc
            return path

        return cls(
            campaign_root=root,
            campaign_id=str(manifest.get("experiment_id", "")),
            manifest_path=manifest_path,
            projection_path=root / str(manifest["portfolio"]["projection_path"]),
            consent_path=absolute(runtime["context_canary_consent_path"], "consent"),
            report_path=absolute(runtime["context_capability_receipt_path"], "receipt"),
            attempt_path=absolute(runtime["context_capability_attempt_path"], "attempt"),
            pi_path=absolute(runtime["pi_resolved_cli_path"], "pi"),
            pi_config_dir=absolute(runtime["pi_config_dir"], "config"),
            provider=str(runtime["provider"]),
            model=str(runtime["model"]),
            api=str(runtime["api"]),
            base_url=str(runtime["base_url"]),
            context_window_tokens=runtime["context_window_tokens"],
            runtime_maximum_output_tokens=runtime["maximum_output_tokens"],
            minimum_input_tokens=runtime["minimum_capability_probe_input_tokens"],
            maximum_input_tokens=runtime["maximum_capability_probe_input_tokens"],
            http_proxy=str(runtime["http_proxy"]),
            https_proxy=str(runtime["https_proxy"]),
            no_proxy=str(runtime["no_proxy"]),
            tls_ca_bundle_path=absolute(runtime["tls_ca_bundle_path"], "TLS CA bundle"),
            tls_ca_bundle_sha256=str(runtime["tls_ca_bundle_sha256"]),
        )


@dataclass(frozen=True)
class _Boundary:
    git_head: str
    git_tree: str
    manifest_sha256: str
    projection_sha256: str
    apparatus_sha256: str
    credential_file_sha256: str
    tls_ca_bundle_path: str
    tls_ca_bundle_sha256: str
    billing_consent_sha256: str


def _committed_boundary(spec: ContextCanarySpec) -> _Boundary:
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
    committed_manifest = _git(
        spec.campaign_root,
        "show",
        f"{head}:campaign.json",
    )
    manifest_raw = spec.manifest_path.read_bytes()
    if committed_manifest != manifest_raw:
        raise ContextCanaryError("campaign manifest is not the committed HEAD bytes")
    projection_raw = spec.projection_path.read_bytes()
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
    credential_sha256 = direct_openai_credential_sha256(spec.pi_config_dir)
    verify_tls_ca_bundle(spec.tls_ca_bundle_path, spec.tls_ca_bundle_sha256)
    apparatus_sha256 = context_apparatus_sha256(spec.campaign_root)
    consent, consent_raw = _strict_json(spec.consent_path)
    boundary = _Boundary(
        git_head=head,
        git_tree=tree,
        manifest_sha256=_sha256(manifest_raw),
        projection_sha256=_sha256(projection_raw),
        apparatus_sha256=apparatus_sha256,
        credential_file_sha256=credential_sha256,
        tls_ca_bundle_path=str(spec.tls_ca_bundle_path),
        tls_ca_bundle_sha256=spec.tls_ca_bundle_sha256,
        billing_consent_sha256=_sha256(consent_raw),
    )
    _validate_consent(spec, consent, boundary)
    return boundary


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
        "provider",
        "model",
        "api",
        "base_url",
        "campaign_git_head",
        "campaign_git_tree",
        "manifest_sha256",
        "apparatus_sha256",
        "credential_file_sha256",
        "tls_ca_bundle_path",
        "tls_ca_bundle_sha256",
        "maximum_input_token_count_requests",
        "maximum_model_calls",
        "maximum_output_tokens",
        "retry_count",
        "acknowledges_provider_usage_billing",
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
        or consent.get("authorization_kind") != "CONTEXT_CAPABILITY_CANARY_ONLY"
        or consent.get("provider") != spec.provider
        or consent.get("model") != spec.model
        or consent.get("api") != spec.api
        or consent.get("base_url") != spec.base_url.rstrip("/")
        or consent.get("campaign_git_head") != boundary.git_head
        or consent.get("campaign_git_tree") != boundary.git_tree
        or consent.get("manifest_sha256") != boundary.manifest_sha256
        or consent.get("apparatus_sha256") != boundary.apparatus_sha256
        or consent.get("credential_file_sha256") != boundary.credential_file_sha256
        or consent.get("tls_ca_bundle_path") != boundary.tls_ca_bundle_path
        or consent.get("tls_ca_bundle_sha256") != boundary.tls_ca_bundle_sha256
        or type(consent.get("maximum_input_token_count_requests")) is not int
        or consent.get("maximum_input_token_count_requests") != 1
        or type(consent.get("maximum_model_calls")) is not int
        or consent.get("maximum_model_calls") != 1
        or type(consent.get("maximum_output_tokens")) is not int
        or consent.get("maximum_output_tokens") != 256
        or type(consent.get("retry_count")) is not int
        or consent.get("retry_count") != 0
        or consent.get("acknowledges_provider_usage_billing") is not True
        or issued > now
        or expires <= issued
        or expires <= now
    ):
        raise ContextCanaryError("direct-provider billing consent is invalid or stale")


def preflight_context_canary(spec: ContextCanarySpec) -> dict[str, object]:
    """Validate the exact paid boundary without creating any runtime file."""

    if spec.report_path.exists() or spec.attempt_path.exists():
        raise ContextCanaryError("context canary already has an attempt or receipt")
    boundary = _committed_boundary(spec)
    return {
        "schema": "PMW_CONTEXT_CANARY_PREFLIGHT_1",
        "status": "READY_FOR_ONE_CHARGED_CANARY",
        "zero_network_calls": True,
        "zero_model_calls": True,
        "campaign_id": spec.campaign_id,
        "campaign_git_head": boundary.git_head,
        "campaign_git_tree": boundary.git_tree,
        "manifest_sha256": boundary.manifest_sha256,
        "projection_sha256": boundary.projection_sha256,
        "apparatus_sha256": boundary.apparatus_sha256,
        "credential_file_sha256": boundary.credential_file_sha256,
        "tls_ca_bundle_path": boundary.tls_ca_bundle_path,
        "tls_ca_bundle_sha256": boundary.tls_ca_bundle_sha256,
        "billing_consent_sha256": boundary.billing_consent_sha256,
        "input_token_count_request_cap": 1,
        "model_call_cap": 1,
        "retry_count_cap": 0,
    }


def _attempt(
    spec: ContextCanarySpec,
    boundary: _Boundary,
    *,
    status: str,
    report_sha256: str | None = None,
    failure_code: str | None = None,
) -> dict[str, object]:
    value: dict[str, object] = {
        "schema": ATTEMPT_SCHEMA,
        "status": status,
        "credential_file_sha256": boundary.credential_file_sha256,
        "billing_consent_sha256": boundary.billing_consent_sha256,
        "apparatus_sha256": boundary.apparatus_sha256,
        "tls_ca_bundle_path": boundary.tls_ca_bundle_path,
        "tls_ca_bundle_sha256": boundary.tls_ca_bundle_sha256,
        "campaign_git_head": boundary.git_head,
        "campaign_git_tree": boundary.git_tree,
        "prompt_or_sentinel_material_persisted": False,
    }
    if report_sha256 is not None:
        value["report_sha256"] = report_sha256
    if failure_code is not None:
        value["failure_code"] = failure_code
    return value


async def run_context_canary_async(
    spec: ContextCanarySpec,
    transport: ContextProbeTransport | None = None,
) -> dict[str, object]:
    """Consume the one authorized canary attempt and return its redacted report."""

    preflight_context_canary(spec)
    boundary = _committed_boundary(spec)
    sentinels = tuple(
        f"pmw-frontier-context-{index}-{secrets.token_hex(24)}"
        for index in range(1, 4)
    )
    probe_spec = ContextProbeSpec(
        pi_path=spec.pi_path,
        pi_config_dir=spec.pi_config_dir,
        provider=spec.provider,
        model=spec.model,
        api=spec.api,
        base_url=spec.base_url,
        credential_file_sha256=boundary.credential_file_sha256,
        context_window_tokens=spec.context_window_tokens,
        runtime_maximum_output_tokens=spec.runtime_maximum_output_tokens,
        minimum_input_tokens=spec.minimum_input_tokens,
        maximum_input_tokens=spec.maximum_input_tokens,
        http_proxy=spec.http_proxy,
        https_proxy=spec.https_proxy,
        no_proxy=spec.no_proxy,
        tls_ca_bundle_path=spec.tls_ca_bundle_path,
        tls_ca_bundle_sha256=spec.tls_ca_bundle_sha256,
    )
    prompt = build_probe_prompt(sentinels, filler_token_units=probe_spec.filler_token_units)
    # This marker is the durable non-retry boundary.  From here onward any
    # failure consumes the authorization permanently.
    _exclusive_json(spec.attempt_path, _attempt(spec, boundary, status="STARTED"))
    try:
        observation = await (transport or DirectOpenAIContextProbeTransport()).run(
            probe_spec,
            prompt,
        )
        facts = validate_probe_observation(probe_spec, sentinels, observation)
    except Exception as exc:
        # Keep one stable public code; raw provider errors can contain secrets.
        _atomic_json(
            spec.attempt_path,
            _attempt(
                spec,
                boundary,
                status="FAIL",
                failure_code="PROBE_EXECUTION_OR_CONTRACT_FAILURE",
            ),
        )
        raise ContextCanaryError("context canary failed closed") from exc
    finally:
        prompt = ""
        sentinels = ("", "", "")

    try:
        after = _committed_boundary(spec)
        if after != boundary:
            raise ContextCanaryError("campaign or authorization changed during canary")
        report = {
            "schema": REPORT_SCHEMA,
            "status": "PASS",
            "generated_at": _utc_now(),
            "provider": spec.provider,
            "model": spec.model,
            "api": spec.api,
            "base_url": spec.base_url.rstrip("/"),
            "credential_file_sha256": boundary.credential_file_sha256,
            "billing_consent_sha256": boundary.billing_consent_sha256,
            "apparatus_sha256": boundary.apparatus_sha256,
            "tls_ca_bundle_path": boundary.tls_ca_bundle_path,
            "tls_ca_bundle_sha256": boundary.tls_ca_bundle_sha256,
            "context_window_tokens": spec.context_window_tokens,
            "runtime_maximum_output_tokens": spec.runtime_maximum_output_tokens,
            "probe_maximum_output_tokens": 256,
            "probe_reasoning_effort": "none",
            **facts,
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
                spec,
                boundary,
                status="PASS",
                report_sha256=report_sha256,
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
                    spec,
                    boundary,
                    status="FAIL",
                    failure_code="RECEIPT_OR_BOUNDARY_FAILURE",
                ),
            )
        raise ContextCanaryError("context canary receipt failed closed") from exc


def run_context_canary(
    spec: ContextCanarySpec,
    transport: ContextProbeTransport | None = None,
) -> dict[str, object]:
    """Synchronous entry point; never call from an already-running event loop."""

    return asyncio.run(run_context_canary_async(spec, transport))


__all__ = [
    "APPARATUS_PATHS",
    "ATTEMPT_SCHEMA",
    "CONSENT_SCHEMA",
    "PASS_ATTEMPT_FIELDS",
    "REPORT_SCHEMA",
    "ContextCanaryError",
    "ContextCanarySpec",
    "context_apparatus_sha256",
    "preflight_context_canary",
    "run_context_canary",
    "run_context_canary_async",
]
