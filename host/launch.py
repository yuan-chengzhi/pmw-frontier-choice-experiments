"""One-shot authorization, launch, and settlement boundary for C0/M01--M04.

Nothing in this module performs provider or network I/O while an authorization
is built or inspected.  A charged action is reachable only through
``launch_authorized_treatment`` after a clean committed campaign, exact
owner-held billing consent, immutable authorization receipt, dormant runtime
assembly, and exclusive consumption marker all agree.

Every treatment authority is deliberately separate. C0 is a fixed-target
apparatus canary and cannot seed a research treatment. M01--M04 use the full
portfolio coordinator; M02 starts fresh because M01 lacked a settled snapshot,
while M03/M04 create fresh worlds with explicitly hash-bound wrapped evidence
from their settled predecessors rather than importing a world repository.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import inspect
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tempfile
from typing import Any, Callable, Mapping, NoReturn, Protocol

from host.context_authority import (
    CLAIM_SCOPE as CONTEXT_AUTHORITY_CLAIM_SCOPE,
    MAXIMUM_INPUT_TOKENS as CATALOG_MAXIMUM_INPUT_TOKENS,
    ContextAuthorityError,
    load_context_authority,
)
from host.context_probe import (
    OAUTH_MINIMUM_VALIDITY_SECONDS,
    openai_codex_credential_identity,
    validate_oauth_sse_profile,
)
from host.coordinator import FixedTargetCoordinator, TwoPhaseCoordinator
from host.predecessor_import import (
    ARTIFACT_SCHEMA as PREDECESSOR_ARTIFACT_SCHEMA,
    INDEX_SCHEMA as PREDECESSOR_INDEX_SCHEMA,
    PREDECESSORS,
    RECORD_SCHEMA as PREDECESSOR_RECORD_SCHEMA,
    PredecessorImportError,
    load_predecessor_import,
)
from host.pi_session import (
    FilePin,
    PROVIDER_REQUEST_CAP_ENFORCEMENT,
    PROVIDER_REQUEST_MEASUREMENT_POINT,
    sha256_tree,
)
from host.sandboxing import runtime_cache_environment_bindings
from host.tool_authority import REMOTE_ACTIONS

PREDECESSOR_SCHEMAS = frozenset({
    PREDECESSOR_RECORD_SCHEMA,
    PREDECESSOR_ARTIFACT_SCHEMA,
    PREDECESSOR_INDEX_SCHEMA,
})


AUTHORIZATION_SCHEMA = "PMW_FRONTIER_LAUNCH_AUTHORIZATION_6"
CONSENT_SCHEMA = "PMW_FRONTIER_RESEARCH_ACCOUNT_CONSENT_6"
CONSUMPTION_SCHEMA = "PMW_FRONTIER_LAUNCH_CONSUMPTION_5"
SETTLEMENT_SCHEMA = "PMW_FRONTIER_TREATMENT_SETTLEMENT_5"
EMERGENCY_FINISH_TIMEOUT_SECONDS = 150.0

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
LIFE_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
TARGET_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,127}$")
SNAPSHOT_RE = re.compile(r"^snapshot/sha256/[0-9a-f]{64}$")
ADMISSION_RE = re.compile(r"^admission/sha256/[0-9a-f]{64}$")

FROZEN_LIMITS = {
    "context_tokens": 1_050_000,
    "host_context_steers": 2,
    "host_phase_prompts": 2,
    "input_tokens_per_provider_request": 360_000,
    "output_tokens_per_provider_request": 128_000,
    "provider_request_attempts": 516,
    "tool_calls": 512,
    "verifier_calls": 8,
    "wall_ms": 15_600_000,
}
FROZEN_MAXIMUM_ARTIFACT_BYTES = 67_108_864
FROZEN_MAXIMUM_RETAINED_ARTIFACT_BYTES_PER_LIFE = 67_108_864
FROZEN_MAXIMUM_LONG_JOB_OUTPUT_BYTES_PER_JOB = 67_108_864
FROZEN_MAXIMUM_RETAINED_LONG_JOB_OUTPUT_BYTES_PER_LIFE = 67_108_864
FROZEN_MAXIMUM_VERIFIER_OUTPUT_BYTES_PER_CALL = 4_194_304
FROZEN_MAXIMUM_RETAINED_VERIFIER_OUTPUT_BYTES_PER_LIFE = 33_554_432
FROZEN_MAXIMUM_BASH_RETAINED_OUTPUT_BYTES_PER_CALL = 1_048_576
FROZEN_MAXIMUM_RETAINED_TOOL_OUTPUT_BYTES_PER_LIFE = 67_108_864
FROZEN_MAXIMUM_BASH_TOOL_RESULT_BYTES = 32_768
FROZEN_BASH_PROJECTION_BYTES_PER_STREAM = 4_096
FROZEN_MAXIMUM_OUTPUT_READ_SLICE_BYTES = 16_384
FROZEN_MAXIMUM_OUTPUT_READ_TOOL_RESULT_BYTES = 32_768
FROZEN_TOOL_RESULT_CONTEXT_RESERVE_TOKENS = 8_192
FROZEN_TOOL_RESULT_HARD_STOP_TOKENS = 360_000
FROZEN_MAXIMUM_WORKSPACE_TOTAL_BYTES_PER_LIFE = 4_294_967_296
FROZEN_MAXIMUM_WORKSPACE_ENTRIES_PER_LIFE = 100_000
FROZEN_MAXIMUM_WORKSPACE_FILE_BYTES = 67_108_864
FROZEN_MAXIMUM_WORKSPACE_DEPTH = 256
FROZEN_WORKSPACE_AUDIT_INTERVAL_MILLISECONDS = 500
FROZEN_MAXIMUM_RUNTIME_CACHE_TOTAL_BYTES_PER_LIFE = 1_073_741_824
FROZEN_MAXIMUM_RUNTIME_CACHE_ENTRIES_PER_LIFE = 100_000
FROZEN_MAXIMUM_RUNTIME_CACHE_FILE_BYTES = 67_108_864
FROZEN_MAXIMUM_RUNTIME_CACHE_DEPTH = 256
FROZEN_RUNTIME_CACHE_AUDIT_INTERVAL_MILLISECONDS = 500
FROZEN_WEB_ACTION_TOTAL_TIMEOUT_MILLISECONDS = 180_000
FROZEN_SUBMIT_ARTIFACT_HOST_TIMEOUT_MILLISECONDS = 510_000
FROZEN_BROKER_QUIESCENCE_TIMEOUT_MILLISECONDS = 555_000
FROZEN_REMOTE_ACTION_DEADLINES_MILLISECONDS = {
    action: (
        540_000 if action == "submit_artifact"
        else 195_000 if action in {"web_fetch", "web_download"}
        else 75_000 if action == "long_job_status"
        else 45_000 if action == "web_search"
        else 30_000
    )
    for action in sorted(REMOTE_ACTIONS)
}
FROZEN_WORKSPACE_LIMIT_RECORD = {
    "maximum_total_bytes": FROZEN_MAXIMUM_WORKSPACE_TOTAL_BYTES_PER_LIFE,
    "maximum_entries": FROZEN_MAXIMUM_WORKSPACE_ENTRIES_PER_LIFE,
    "maximum_file_bytes": FROZEN_MAXIMUM_WORKSPACE_FILE_BYTES,
    "maximum_depth": FROZEN_MAXIMUM_WORKSPACE_DEPTH,
    "audit_interval_seconds": 0.5,
    "byte_semantics": "SUM_OF_LOGICAL_REGULAR_FILE_SIZES",
    "entry_semantics": "ALL_NON_ROOT_FILESYSTEM_ENTRIES",
    "symlink_semantics": "FROZEN_EXTERNAL_LEAN_PACKAGE_LINKS_ONLY_NOT_FOLLOWED",
}
FROZEN_RUNTIME_CACHE_LIMIT_RECORD = {
    "maximum_total_bytes": FROZEN_MAXIMUM_RUNTIME_CACHE_TOTAL_BYTES_PER_LIFE,
    "maximum_entries": FROZEN_MAXIMUM_RUNTIME_CACHE_ENTRIES_PER_LIFE,
    "maximum_file_bytes": FROZEN_MAXIMUM_RUNTIME_CACHE_FILE_BYTES,
    "maximum_depth": FROZEN_MAXIMUM_RUNTIME_CACHE_DEPTH,
    "audit_interval_seconds": 0.5,
    "byte_semantics": "CONSERVATIVE_LOGICAL_REGULAR_FILE_SIZE_UPPER_BOUND",
    "entry_semantics": "STABLE_AND_CHURN_OBSERVED_NON_ROOT_ENTRIES",
    "symlink_semantics": "UNTRUSTED_EPHEMERAL_CACHE_LINKS_RECORDED_NOT_FOLLOWED",
    "churn_semantics": "NOFOLLOW_FD_BOUND_BOUNDED_RETRY_CONSERVATIVE_ACCOUNTING",
}
FROZEN_PHASE_WALL_MS = {"S0": 2_400_000, "S1": 13_200_000}
FROZEN_PHASE_TOOL_CALL_CAPS = {"S0": 64, "S1": 512}
FROZEN_HOST_PHASE_PROMPTS_PER_LIFE = FROZEN_LIMITS["host_phase_prompts"]
FROZEN_HOST_CONTEXT_STEERS_PER_LIFE = FROZEN_LIMITS["host_context_steers"]
FROZEN_PROVIDER_REQUEST_ATTEMPTS_PER_LIFE = FROZEN_LIMITS[
    "provider_request_attempts"
]
FROZEN_PROVIDER_PROFILE = {
    "provider": "openai-codex",
    "model": "gpt-5.6-sol",
    "api": "openai-codex-responses",
    "base_url": "https://chatgpt.com/backend-api",
    "auth_type": "oauth",
    "transport": "sse",
    "thinking": "max",
    "provider_reasoning_effort": "max",
    "thinking_level_mapping": "PI_MAX_TO_PROVIDER_MAX_IDENTITY",
}
FROZEN_MODELS_CONFIG = {
    "providers": {
        "openai-codex": {
            "modelOverrides": {
                "gpt-5.6-sol": {
                    "contextWindow": 1_050_000,
                    "maxTokens": 128_000,
                    "thinkingLevelMap": {"max": "max"},
                }
            }
        }
    }
}
CONTEXT_INPUT_GATE_METHOD = (
    "FULL_PAYLOAD_THEN_PROVIDER_BASELINE_PLUS_MONOTONE_SUFFIX_BOUND"
)
CONTEXT_INPUT_GATE_SEMANTICS = (
    "CONSERVATIVE_INPUT_UPPER_BOUND_MUST_BE_STRICTLY_LESS_THAN_"
    "OPERATIONAL_CAP_BEFORE_DISPATCH"
)
PROVIDER_USAGE_MEASUREMENT_AUTHORITY = "OPENAI_CODEX_PROVIDER_REPORTED_USAGE"
OAUTH_PROVIDER_USAGE_OBSERVATION_FIELDS = {
    "schema", "measurement_authority", "request_ordinal", "phase",
    "provider", "api", "model", "stop_reason",
    "provider_uncached_input_tokens", "provider_cache_read_tokens",
    "provider_cache_write_tokens", "provider_input_tokens",
    "provider_output_tokens", "provider_total_tokens",
    "assistant_message_sha256",
}
VERIFIER_APPARATUS_SCOPE = "MANIFEST_INTEGRITY_AND_OFFLINE_EXECUTION"
VERIFIER_APPARATUS_SUITE_LABEL = (
    "python -m unittest "
    "tests.test_aim60_red_team tests.test_aim60_verifier "
    "tests.test_contracts tests.test_dd39_red_team tests.test_dd39_verifier "
    "tests.test_erdos64_red_team tests.test_erdos64_verifier "
    "tests.test_experimental_portfolio tests.test_experimental_verifiers "
    "tests.test_prepare_activation tests.test_stretched_lr_red_team "
    "tests.test_stretched_lr_verifier"
)
VERIFIER_SMOKE_CONTRACT = (
    "CANONICAL_EMPTY_OBJECT_MUST_RETURN_AUTHORITATIVE_REJECTION"
)
AUDITED_PASS_CEILING = (
    "EXACT_FROZEN_PREDICATE_ACCEPTANCE_ELIGIBLE_FOR_STRICT_RESEARCH_REVIEW_"
    "NOT_AUTOMATIC_NOVELTY"
)
EXPERIMENTAL_PASS_CEILING = (
    "EXACT_FROZEN_PREDICATE_ACCEPTED_NOT_STRICT_RESEARCH_CONCLUSION"
)
AUDITED_RED_TEAM_RECEIPTS = {
    "degree-diameter-3-9-record": (
        "targets/degree-diameter-3-9-record/evidence/receipts/"
        "red-team-pmw-frontier-choice-2026-08-14.json"
    ),
    "erdos-64": (
        "targets/erdos-64/evidence/receipts/"
        "red-team-pmw-frontier-choice-2026-08-14.json"
    ),
    "frontier-stretched-lr": (
        "targets/frontier-stretched-lr/evidence/receipts/"
        "red-team-pmw-frontier-choice-2026-08-14.json"
    ),
}
TREATMENT_CONTRACTS: dict[str, dict[str, object]] = {
    "C0": {
        "mode": "C0_ONE_LIFE_FIXED_TARGET_APPARATUS_CANARY",
        "purpose": "ONE_LIFE_FIXED_TARGET_END_TO_END_APPARATUS_CANARY_EXCLUDED_FROM_SELECTION_ANALYSIS",
        "life_ids": ("c0-a",),
        "fixed_target_id": "degree-diameter-3-9-record",
        "authorization_path": ".launch/authorizations/C0.json",
        "run_root": "runs/C0",
    },
    "M01": {
        "mode": "M01_FOUR_LIFE_SEALED_CHOICE_LIVE_RESEARCH",
        "purpose": "FOUR_LIFE_SEALED_CHOICE_ACROSS_FOURTEEN_EXPERIMENTAL_ELIGIBLE_TARGETS_AND_LIVE_RESEARCH",
        "life_ids": ("m01-a", "m01-b", "m01-c", "m01-d"),
        "fixed_target_id": None,
        "authorization_path": ".launch/authorizations/M01.json",
        "run_root": "runs/M01",
    },
    "M02": {
        "mode": "M02_FOUR_LIFE_SEALED_CHOICE_LIVE_RESEARCH",
        "purpose": "FOUR_LIFE_SEALED_CHOICE_ACROSS_FOURTEEN_EXPERIMENTAL_ELIGIBLE_TARGETS_WITH_BOUNDED_TOOL_CONTEXT_AND_EXTERNAL_RUNTIME_CACHES",
        "life_ids": ("m02-a", "m02-b", "m02-c", "m02-d"),
        "fixed_target_id": None,
        "authorization_path": ".launch/authorizations/M02.json",
        "run_root": "runs/M02",
    },
    "M03": {
        "mode": "M03_FOUR_LIFE_SEALED_CHOICE_LIVE_RESEARCH",
        "purpose": "FOUR_LIFE_SEALED_CHOICE_ACROSS_FOURTEEN_EXPERIMENTAL_ELIGIBLE_TARGETS_WITH_RACE_TOLERANT_WORKSPACE_AUDITS_AND_FAIL_FAST_LATCH_ENFORCEMENT",
        "life_ids": ("m03-a", "m03-b", "m03-c", "m03-d"),
        "fixed_target_id": None,
        "authorization_path": ".launch/authorizations/M03.json",
        "run_root": "runs/M03",
    },
    "M04": {
        "mode": "M04_FOUR_LIFE_INFORMED_SELECTION_LIVE_RESEARCH",
        "purpose": "FOUR_LIFE_INFORMED_SELECTION_ACROSS_FOURTEEN_EXPERIMENTAL_ELIGIBLE_TARGETS_WITH_OPEN_SELECTION_SURFACE_AND_CHAINED_PREDECESSOR_EVIDENCE",
        "life_ids": ("m04-a", "m04-b", "m04-c", "m04-d"),
        "fixed_target_id": None,
        "authorization_path": ".launch/authorizations/M04.json",
        "run_root": "runs/M04",
    },
}
WAVE_RECEIPT_FIELDS = frozenset({
    "schema",
    "campaign_id",
    "started_at",
    "ended_at",
    "life_ids",
    "persistent_session_count",
    "retry_count",
    "replacement_count",
    "automatic_compaction",
    "host_summary",
    "profile_results",
    "s0_results",
    "barrier_release",
    "s1_results",
    "failures",
    "final_results",
    "life_wall_clocks",
    "phase_gate_final",
    "world_snapshot_ref",
    "world_audit",
})


class LaunchError(RuntimeError):
    """Stable fail-closed launch error with no provider-secret detail."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail[:2_000]
        super().__init__(f"{code}: {self.detail}" if self.detail else code)


class _ExclusivePersistenceError(RuntimeError):
    """An O_EXCL control path was created but its durable write failed."""

    def __init__(self, path: Path, intended_raw: bytes) -> None:
        self.path = path
        self.intended_raw = intended_raw
        super().__init__(path.name)


def _fail(code: str, detail: str = "") -> NoReturn:
    raise LaunchError(code, detail)


def _safe_exception_type_name(error: BaseException) -> str:
    try:
        name = getattr(type(error), "__name__", "BaseException")
        if type(name) is not str or not name:
            return "BaseException"
        name.encode("utf-8", errors="strict")
        return name[:200]
    except BaseException:
        return "BaseException"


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
        raise LaunchError("INVALID_CONTROL_VALUE") from exc


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _strict_json_raw(raw: bytes, *, label: str) -> dict[str, Any]:
    def pairs(rows: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in rows:
            if key in result:
                _fail("INVALID_CONTROL_JSON", f"{label}: duplicate key")
            result[key] = value
        return result

    def finite_float(encoded: str) -> float:
        selected = float(encoded)
        if not math.isfinite(selected):
            raise ValueError("non-finite float")
        return selected

    try:
        value = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_float=finite_float,
            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("constant")),
        )
    except LaunchError:
        raise
    except (UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise LaunchError("INVALID_CONTROL_JSON", label) from exc
    if type(value) is not dict:
        _fail("INVALID_CONTROL_JSON", label)
    _canonical(value)
    return value


def _read_regular(
    path: Path,
    *,
    label: str,
    maximum_bytes: int = 16_777_216,
    allow_empty: bool = False,
) -> bytes:
    try:
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            _fail("CONTROL_FILE_UNSAFE", label)
        minimum_bytes = 0 if allow_empty else 1
        if not minimum_bytes <= metadata.st_size <= maximum_bytes:
            _fail("CONTROL_FILE_SIZE_INVALID", label)
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
        )
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            raw = stream.read(maximum_bytes + 1)
        if len(raw) != metadata.st_size or len(raw) > maximum_bytes:
            _fail("CONTROL_FILE_CHANGED", label)
        return raw
    except LaunchError:
        raise
    except OSError as exc:
        raise LaunchError("CONTROL_FILE_UNAVAILABLE", label) from exc


def _read_json(path: Path, *, label: str) -> tuple[dict[str, Any], bytes]:
    raw = _read_regular(path, label=label)
    return _strict_json_raw(raw, label=label), raw


def _read_owner_json(path: Path, *, label: str) -> tuple[dict[str, Any], bytes]:
    value, raw = _read_json(path, label=label)
    metadata = path.lstat()
    if (
        metadata.st_uid != os.getuid()
        or metadata.st_nlink != 1
        or metadata.st_mode & 0o777 != 0o600
    ):
        _fail("OWNER_CONTROL_FILE_INVALID", label)
    return value, raw


def _exact(value: object, fields: set[str], *, code: str, label: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != fields:
        _fail(code, f"{label}: fields")
    return dict(value)


def _safe_relative(value: object, *, label: str) -> str:
    if type(value) is not str or not value or "\x00" in value or "\\" in value:
        _fail("INVALID_RELATIVE_PATH", label)
    pure = PurePosixPath(value)
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
        _fail("INVALID_RELATIVE_PATH", label)
    return pure.as_posix()


def _inside(root: Path, relative: str, *, label: str) -> Path:
    path = root.joinpath(*PurePosixPath(relative).parts)
    try:
        path.resolve(strict=False).relative_to(root.resolve(strict=True))
    except (OSError, RuntimeError, ValueError) as exc:
        raise LaunchError("INVALID_RELATIVE_PATH", label) from exc
    return path


def _timestamp(value: object, *, label: str) -> datetime:
    if type(value) is not str or not value.endswith("Z"):
        _fail("INVALID_TIMESTAMP", label)
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise LaunchError("INVALID_TIMESTAMP", label) from exc
    if parsed.tzinfo is None:
        _fail("INVALID_TIMESTAMP", label)
    return parsed


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _git(root: Path, *arguments: str, binary: bool = False) -> str | bytes:
    try:
        completed = subprocess.run(
            ["/usr/bin/git", "-C", str(root), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=30,
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LaunchError("CAMPAIGN_GIT_UNAVAILABLE") from exc
    if completed.returncode != 0:
        _fail("CAMPAIGN_GIT_UNAVAILABLE")
    if binary:
        return completed.stdout
    try:
        return completed.stdout.decode("utf-8", errors="strict").strip()
    except UnicodeError as exc:
        raise LaunchError("CAMPAIGN_GIT_UNAVAILABLE") from exc


def _exclusive_json(path: Path, value: object, *, code: str) -> bytes:
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(path.parent, 0o700)
    raw = _canonical(value) + b"\n"
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
    except FileExistsError as exc:
        raise LaunchError(code, path.name) from exc
    try:
        with os.fdopen(descriptor, "wb") as stream:
            written = stream.write(raw)
            if written != len(raw):
                raise OSError("short exclusive control write")
            stream.flush()
            os.fsync(stream.fileno())
        directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException as exc:
        # A partial authority or consumption marker remains terminal.  Never
        # unlink it and accidentally permit a second charged attempt.
        raise _ExclusivePersistenceError(path, raw) from exc
    return raw


@dataclass(frozen=True)
class LaunchSpec:
    campaign_root: Path
    treatment: str
    manifest_path: Path
    projection_path: Path
    credential_path: Path
    context_authority_path: Path
    context_safety_path: Path
    verifier_receipt_root: Path
    billing_consent_path: Path
    authorization_path: Path
    consumption_path: Path
    settlement_path: Path
    run_root: Path

    @classmethod
    def from_manifest(cls, campaign_root: Path, treatment: str) -> "LaunchSpec":
        try:
            root = campaign_root.resolve(strict=True)
            metadata = root.lstat()
        except OSError as exc:
            raise LaunchError("CAMPAIGN_ROOT_UNAVAILABLE") from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            _fail("CAMPAIGN_ROOT_UNSAFE")
        if treatment not in TREATMENT_CONTRACTS:
            _fail("UNKNOWN_TREATMENT", treatment)
        manifest_path = root / "campaign.json"
        manifest, _raw = _read_json(manifest_path, label="campaign manifest")
        try:
            portfolio = manifest["portfolio"]
            runtime = manifest["runtime"]
            authority = manifest["authority"]
            row = manifest["treatments"][treatment]
        except (KeyError, TypeError) as exc:
            raise LaunchError("CAMPAIGN_LAUNCH_CONTRACT_INVALID") from exc
        if not all(type(value) is dict for value in (portfolio, runtime, authority, row)):
            _fail("CAMPAIGN_LAUNCH_CONTRACT_INVALID")

        def campaign_path(value: object, label: str) -> Path:
            return _inside(root, _safe_relative(value, label=label), label=label)

        config_dir_value = runtime.get("pi_config_dir")
        if type(config_dir_value) is not str:
            _fail("CAMPAIGN_LAUNCH_CONTRACT_INVALID", "pi_config_dir")
        config_dir = Path(config_dir_value)
        if not config_dir.is_absolute():
            _fail("CAMPAIGN_LAUNCH_CONTRACT_INVALID", "pi_config_dir")
        return cls(
            campaign_root=root,
            treatment=treatment,
            manifest_path=manifest_path,
            projection_path=campaign_path(portfolio.get("projection_path"), "projection"),
            credential_path=config_dir / "auth.json",
            context_authority_path=campaign_path(
                runtime.get("context_authority_path"), "context authority"
            ),
            context_safety_path=campaign_path(
                runtime.get("context_safety_manifest_path"), "context safety"
            ),
            verifier_receipt_root=campaign_path(
                authority.get("verifier_receipt_directory"), "verifier receipts"
            ),
            billing_consent_path=root / ".launch" / "billing-consents" / f"{treatment}.json",
            authorization_path=campaign_path(row.get("authorization_path"), "authorization"),
            consumption_path=root / ".launch" / "consumptions" / f"{treatment}.json",
            settlement_path=root / ".launch" / "settlements" / f"{treatment}.json",
            run_root=campaign_path(row.get("run_root"), "run root"),
        )


def _snapshot_launch_spec(value: LaunchSpec) -> LaunchSpec:
    """Detach controller paths from the spec view exposed to factories."""

    return LaunchSpec(
        campaign_root=Path(value.campaign_root),
        treatment=str(value.treatment),
        manifest_path=Path(value.manifest_path),
        projection_path=Path(value.projection_path),
        credential_path=Path(value.credential_path),
        context_authority_path=Path(value.context_authority_path),
        context_safety_path=Path(value.context_safety_path),
        verifier_receipt_root=Path(value.verifier_receipt_root),
        billing_consent_path=Path(value.billing_consent_path),
        authorization_path=Path(value.authorization_path),
        consumption_path=Path(value.consumption_path),
        settlement_path=Path(value.settlement_path),
        run_root=Path(value.run_root),
    )


@dataclass(frozen=True)
class AuthorizationBoundary:
    campaign_id: str
    treatment: str
    mode: str
    purpose: str
    git_head: str
    git_tree: str
    manifest_sha256: str
    projection_sha256: str
    projection_source_sha256: str
    credential_sha256: str
    account_id_sha256: str
    oauth_expires_at_milliseconds: int
    pi_runtime_binding: Mapping[str, object]
    context_authority_binding: Mapping[str, object]
    context_safety_binding: Mapping[str, object]
    verifier_receipts: tuple[Mapping[str, object], ...]
    life_ids: tuple[str, ...]
    fixed_target_id: str | None
    budget: Mapping[str, object]
    isolation: Mapping[str, object]
    manifest: Mapping[str, object]
    projection: Mapping[str, object]


@dataclass(frozen=True)
class AuthorizedLaunch:
    boundary: AuthorizationBoundary
    authorization: Mapping[str, object]
    authorization_sha256: str


@dataclass(frozen=True)
class ConsumedSettlementSeed:
    """Immutable primitives sufficient to serialize a terminal settlement."""

    campaign_id: str
    treatment: str
    mode: str
    git_head: str
    git_tree: str
    manifest_sha256: str
    projection_sha256: str
    authorization_ref: str
    authorization_sha256: str
    life_ids: tuple[str, ...]
    fixed_target_id: str | None
    isolation_json: bytes
    budget_json: bytes
    consumed_at: str
    consumption_relative_path: str
    run_relative_path: str

    def isolation_value(self) -> dict[str, object]:
        value = json.loads(self.isolation_json.decode("utf-8"))
        if type(value) is not dict:
            _fail("POST_CONSUMPTION_SEED_INVALID", "isolation")
        return value

    def budget_value(self) -> dict[str, object]:
        value = json.loads(self.budget_json.decode("utf-8"))
        if type(value) is not dict:
            _fail("POST_CONSUMPTION_SEED_INVALID", "budget")
        return value


@dataclass(frozen=True)
class RuntimeAuditHandles:
    """Object identities captured before the charged runtime can mutate them."""

    world: object
    phase_gate: object
    authority: object
    sessions: tuple[object, ...]
    close: Callable[[], None]


def _snapshot_authorized_launch(value: AuthorizedLaunch) -> AuthorizedLaunch:
    """Return a detached, JSON-only copy of settlement-critical authority.

    ``frozen=True`` prevents rebinding dataclass fields but does not freeze the
    dictionaries nested inside them.  A coordinator factory receives an
    authorization view, so the launch controller must retain a distinct copy
    that cannot be reached through that view after authorization is consumed.
    """

    def clone_mapping(source: Mapping[str, object]) -> dict[str, object]:
        cloned = json.loads(_canonical(dict(source)).decode("utf-8"))
        if type(cloned) is not dict:
            _fail("LAUNCH_AUTHORIZATION_INVALID", "non-object authority snapshot")
        return cloned

    boundary = value.boundary
    verifier_receipts_value = json.loads(
        _canonical(list(boundary.verifier_receipts)).decode("utf-8")
    )
    if type(verifier_receipts_value) is not list or any(
        type(row) is not dict for row in verifier_receipts_value
    ):
        _fail("LAUNCH_AUTHORIZATION_INVALID", "verifier receipt snapshot")
    detached_boundary = AuthorizationBoundary(
        campaign_id=boundary.campaign_id,
        treatment=boundary.treatment,
        mode=boundary.mode,
        purpose=boundary.purpose,
        git_head=boundary.git_head,
        git_tree=boundary.git_tree,
        manifest_sha256=boundary.manifest_sha256,
        projection_sha256=boundary.projection_sha256,
        projection_source_sha256=boundary.projection_source_sha256,
        credential_sha256=boundary.credential_sha256,
        account_id_sha256=boundary.account_id_sha256,
        oauth_expires_at_milliseconds=boundary.oauth_expires_at_milliseconds,
        pi_runtime_binding=clone_mapping(boundary.pi_runtime_binding),
        context_authority_binding=clone_mapping(boundary.context_authority_binding),
        context_safety_binding=clone_mapping(boundary.context_safety_binding),
        verifier_receipts=tuple(verifier_receipts_value),
        life_ids=tuple(boundary.life_ids),
        fixed_target_id=boundary.fixed_target_id,
        budget=clone_mapping(boundary.budget),
        isolation=clone_mapping(boundary.isolation),
        manifest=clone_mapping(boundary.manifest),
        projection=clone_mapping(boundary.projection),
    )
    return AuthorizedLaunch(
        boundary=detached_boundary,
        authorization=clone_mapping(value.authorization),
        authorization_sha256=value.authorization_sha256,
    )


class RuntimeAssemblyLike(Protocol):
    run_root: Path
    campaign_id: str
    projection_sha256: str
    eligible_target_ids: tuple[str, ...]
    campaign_pin: object
    context_authority: FilePin
    context_safety_manifest: FilePin
    runtime_inputs: object
    world: object
    phase_gate: object
    authority: object
    broker: object
    workspace_quota: object
    runtime_cache_roots: Mapping[str, Path]
    runtime_cache_quota: object
    sessions: Mapping[str, object]
    configs: Mapping[str, object]
    live_launch_authorized: bool
    model_calls: int
    network_calls: int
    artifacts: object
    long_jobs: object
    verifiers: object
    resource_settlement: Mapping[str, object] | None

    def assert_zero_model_identity(self) -> None: ...
    def close(self) -> None: ...


class CoordinatorLike(Protocol):
    campaign_id: str
    projection_sha256: str
    world: object
    phase_gate: object
    broker: object
    sessions: Mapping[str, object]
    evidence_path: Path

    async def run(self) -> dict[str, object]: ...


def _binding(spec: LaunchSpec, path: Path, *, owner: bool, label: str) -> dict[str, object]:
    value, raw = (
        _read_owner_json(path, label=label)
        if owner
        else _read_json(path, label=label)
    )
    del value
    try:
        relative = path.resolve(strict=True).relative_to(spec.campaign_root).as_posix()
    except (OSError, ValueError) as exc:
        raise LaunchError("CONTROL_PATH_ESCAPE", label) from exc
    return {"path": relative, "sha256": _sha256(raw)}


def _audit_campaign(spec: LaunchSpec) -> tuple[dict[str, Any], bytes, str, str]:
    root = spec.campaign_root
    top = _git(root, "rev-parse", "--show-toplevel")
    if type(top) is not str or Path(top).resolve(strict=True) != root:
        _fail("CAMPAIGN_GIT_ROOT_MISMATCH")
    head = _git(root, "rev-parse", "HEAD")
    tree = _git(root, "rev-parse", "HEAD^{tree}")
    status = _git(root, "status", "--porcelain=v1", "--untracked-files=all")
    if (
        type(head) is not str
        or COMMIT_RE.fullmatch(head) is None
        or type(tree) is not str
        or COMMIT_RE.fullmatch(tree) is None
        or status != ""
    ):
        _fail("CAMPAIGN_NOT_CLEAN_COMMITTED")
    manifest, manifest_raw = _read_json(spec.manifest_path, label="campaign manifest")
    committed = _git(root, "show", f"{head}:campaign.json", binary=True)
    if committed != manifest_raw:
        _fail("CAMPAIGN_MANIFEST_NOT_COMMITTED")
    return manifest, manifest_raw, head, tree


def _validate_campaign_treatment(
    spec: LaunchSpec, manifest: Mapping[str, object]
) -> tuple[str, str, tuple[str, ...], str | None]:
    expected = TREATMENT_CONTRACTS[spec.treatment]
    if manifest.get("schema") != "PMW_FRONTIER_CHOICE_CAMPAIGN_5":
        _fail("CAMPAIGN_LAUNCH_CONTRACT_INVALID", "schema")
    campaign_id = manifest.get("experiment_id")
    runtime = manifest.get("runtime")
    treatments = manifest.get("treatments")
    lineage = manifest.get("lineage")
    if (
        type(campaign_id) is not str
        or not campaign_id
        or type(runtime) is not dict
        or type(treatments) is not dict
        or type(lineage) is not dict
    ):
        _fail("CAMPAIGN_LAUNCH_CONTRACT_INVALID", "sections")
    row = treatments.get(spec.treatment)
    if type(row) is not dict:
        _fail("CAMPAIGN_LAUNCH_CONTRACT_INVALID", spec.treatment)
    lives = row.get("life_ids")
    if type(lives) is not list or tuple(lives) != expected["life_ids"]:
        _fail("TREATMENT_CONTRACT_DRIFT", "life ids")
    life_ids = tuple(str(value) for value in lives)
    if any(LIFE_RE.fullmatch(value) is None for value in life_ids):
        _fail("TREATMENT_CONTRACT_DRIFT", "life grammar")
    if (
        row.get("purpose") != expected["purpose"]
        or row.get("fixed_target_id") != expected["fixed_target_id"]
        or row.get("authorization_path") != expected["authorization_path"]
        or row.get("run_root") != expected["run_root"]
        or row.get("fresh_world") is not True
    ):
        _fail("TREATMENT_CONTRACT_DRIFT")
    if spec.treatment == "C0":
        if row.get("may_seed_m01") is not False:
            _fail("C0_M01_ISOLATION_INVALID")
    else:
        if row.get("imports_c0_world") is not False:
            _fail("C0_M01_ISOLATION_INVALID")
        if spec.treatment in {"M02", "M03", "M04"} and (
            row.get("imports_m01_world") is not False
        ):
            _fail("M01_M02_ISOLATION_INVALID")
        if spec.treatment == "M03" and row.get("imports_m02_world") is not False:
            _fail("M02_M03_ISOLATION_INVALID")
        if spec.treatment == "M04" and (
            row.get("imports_m02_world") is not False
            or row.get("imports_m03_world") is not False
        ):
            _fail("M03_M04_ISOLATION_INVALID")
        if spec.treatment in PREDECESSORS:
            # Continuation treatments never import a predecessor world
            # repository; they seed explicitly wrapped predecessor evidence
            # under the owner-held lineage block validated here.
            pins = PREDECESSORS[spec.treatment]
            block = lineage.get(f"{spec.treatment.lower()}_predecessor")
            if (
                type(block) is not dict
                or block.get("predecessor_campaign_id")
                != pins["campaign_id"]
                or block.get("settlement_path") != pins["settlement_path"]
                or block.get("settlement_sha256")
                != pins["settlement_sha256"]
                or block.get("import_mechanism")
                != "HOST_WRAPPED_EVIDENCE_SEEDING_NOT_WORLD_REPOSITORY_REUSE"
            ):
                _fail("PREDECESSOR_LINEAGE_INVALID", spec.treatment)
    if not (
        lineage.get("new_campaign") is True
        and lineage.get("frankl_campaign_continuation") is False
        and lineage.get("frankl_world_inherited") is False
        and lineage.get("predecessor_snapshot_ref") is None
        and lineage.get("predecessor_admission_refs") == []
    ):
        _fail("FRESH_WORLD_BOUNDARY_INVALID")
    if runtime.get("runner_implemented") is not True:
        _fail("RUNNER_NOT_ENABLED_AT_CAMPAIGN_COMMIT")
    observed_profile = {
        key: runtime.get(key)
        for key in (
            "provider", "model", "api", "base_url", "auth_type", "transport",
            "provider_reasoning_effort", "thinking_level_mapping",
        )
    }
    observed_profile["thinking"] = runtime.get("thinking", "max")
    if observed_profile != FROZEN_PROVIDER_PROFILE:
        _fail("PROVIDER_PROFILE_DRIFT")
    if (
        runtime.get("context_window_tokens") != FROZEN_LIMITS["context_tokens"]
        or runtime.get("maximum_input_tokens")
        != FROZEN_LIMITS["input_tokens_per_provider_request"]
        or runtime.get("pre_generation_context_gate_method")
        != CONTEXT_INPUT_GATE_METHOD
        or runtime.get("provider_usage_post_response_required") is not True
        or runtime.get("backend_capacity_canary_required") is not False
        or runtime.get("backend_capacity_observed_before_launch") is not False
        or runtime.get("context_authority_claim_scope")
        != CONTEXT_AUTHORITY_CLAIM_SCOPE
        or runtime.get("provider_request_output_cap_enforced") is not False
        or runtime.get("context_window_semantics")
        != (
            "OPENAI_PUBLIC_MODEL_CATALOG_DECLARATION_RECORDED_AS_IDENTITY_"
            "OPERATIONAL_INPUT_CEILING_FROM_MEASURED_ACCOUNT_ROUTE_EVIDENCE"
        )
        or runtime.get("auth_type") != "oauth"
        or runtime.get("transport") != "sse"
        or runtime.get("maximum_output_tokens")
        != FROZEN_LIMITS["output_tokens_per_provider_request"]
        or runtime.get("automatic_compaction") is not False
        or runtime.get("automatic_retry") is not False
        or runtime.get("automatic_replacement") is not False
        or runtime.get("host_summary") is not False
        or runtime.get("persistent_session_turns") != 2
        or runtime.get("maximum_artifact_bytes_per_submission")
        != FROZEN_MAXIMUM_ARTIFACT_BYTES
        or runtime.get("maximum_retained_artifact_bytes_per_life")
        != FROZEN_MAXIMUM_RETAINED_ARTIFACT_BYTES_PER_LIFE
        or runtime.get("maximum_long_job_output_bytes_per_job")
        != FROZEN_MAXIMUM_LONG_JOB_OUTPUT_BYTES_PER_JOB
        or runtime.get("maximum_retained_long_job_output_bytes_per_life")
        != FROZEN_MAXIMUM_RETAINED_LONG_JOB_OUTPUT_BYTES_PER_LIFE
        or runtime.get("maximum_verifier_output_bytes_per_call")
        != FROZEN_MAXIMUM_VERIFIER_OUTPUT_BYTES_PER_CALL
        or runtime.get("maximum_retained_verifier_output_bytes_per_life")
        != FROZEN_MAXIMUM_RETAINED_VERIFIER_OUTPUT_BYTES_PER_LIFE
        or runtime.get("maximum_bash_retained_output_bytes_per_call")
        != FROZEN_MAXIMUM_BASH_RETAINED_OUTPUT_BYTES_PER_CALL
        or runtime.get("maximum_retained_tool_output_bytes_per_life")
        != FROZEN_MAXIMUM_RETAINED_TOOL_OUTPUT_BYTES_PER_LIFE
        or runtime.get("maximum_bash_tool_result_bytes")
        != FROZEN_MAXIMUM_BASH_TOOL_RESULT_BYTES
        or runtime.get("bash_projection_bytes_per_stream")
        != FROZEN_BASH_PROJECTION_BYTES_PER_STREAM
        or runtime.get("maximum_output_read_slice_bytes")
        != FROZEN_MAXIMUM_OUTPUT_READ_SLICE_BYTES
        or runtime.get("maximum_output_read_tool_result_bytes")
        != FROZEN_MAXIMUM_OUTPUT_READ_TOOL_RESULT_BYTES
        or runtime.get("tool_result_context_reserve_tokens")
        != FROZEN_TOOL_RESULT_CONTEXT_RESERVE_TOKENS
        or runtime.get("tool_result_hard_stop_tokens")
        != FROZEN_TOOL_RESULT_HARD_STOP_TOKENS
        or runtime.get("tool_result_projection_stage")
        != "BEFORE_SESSION_PERSISTENCE"
        or runtime.get("tool_output_retention_scope")
        != "LIFE_LOCAL_PROTECTED_WORKSPACE"
        or runtime.get("tool_output_capture_audit")
        != "APPEND_ONLY_HASH_CHAIN_OUTSIDE_WORKSPACE_EXACT_TERMINAL_RECONCILIATION"
        or runtime.get("maximum_workspace_total_bytes_per_life")
        != FROZEN_MAXIMUM_WORKSPACE_TOTAL_BYTES_PER_LIFE
        or runtime.get("maximum_workspace_entries_per_life")
        != FROZEN_MAXIMUM_WORKSPACE_ENTRIES_PER_LIFE
        or runtime.get("maximum_workspace_file_bytes")
        != FROZEN_MAXIMUM_WORKSPACE_FILE_BYTES
        or runtime.get("maximum_workspace_depth")
        != FROZEN_MAXIMUM_WORKSPACE_DEPTH
        or runtime.get("workspace_audit_interval_milliseconds")
        != FROZEN_WORKSPACE_AUDIT_INTERVAL_MILLISECONDS
        or runtime.get("workspace_churn_policy")
        != (
            "NOFOLLOW_LIVE_BOUNDED_RETRY_RECORDED_CHURN_STRICT_"
            "SETTLEMENT_RESCAN"
        )
        or runtime.get("runtime_cache_root_scope")
        != "LIFE_LOCAL_EXTERNAL_TO_AUDITED_WORKSPACE_AND_RUN_EVIDENCE"
        or runtime.get("runtime_cache_churn_policy")
        != "NOFOLLOW_FD_BOUND_BOUNDED_RETRY_CONSERVATIVE_ACCOUNTING"
        or runtime.get("maximum_runtime_cache_total_bytes_per_life")
        != FROZEN_MAXIMUM_RUNTIME_CACHE_TOTAL_BYTES_PER_LIFE
        or runtime.get("maximum_runtime_cache_entries_per_life")
        != FROZEN_MAXIMUM_RUNTIME_CACHE_ENTRIES_PER_LIFE
        or runtime.get("maximum_runtime_cache_file_bytes")
        != FROZEN_MAXIMUM_RUNTIME_CACHE_FILE_BYTES
        or runtime.get("maximum_runtime_cache_depth")
        != FROZEN_MAXIMUM_RUNTIME_CACHE_DEPTH
        or runtime.get("runtime_cache_audit_interval_milliseconds")
        != FROZEN_RUNTIME_CACHE_AUDIT_INTERVAL_MILLISECONDS
        or runtime.get("provider_effort_authority")
        != "PRE_HTTP_PAYLOAD_VALIDATION_AND_PINNED_MAX_IDENTITY_PROFILE"
        or runtime.get("web_action_total_timeout_milliseconds")
        != FROZEN_WEB_ACTION_TOTAL_TIMEOUT_MILLISECONDS
        or runtime.get("submit_artifact_host_timeout_milliseconds")
        != FROZEN_SUBMIT_ARTIFACT_HOST_TIMEOUT_MILLISECONDS
        or runtime.get("broker_quiescence_timeout_milliseconds")
        != FROZEN_BROKER_QUIESCENCE_TIMEOUT_MILLISECONDS
        or runtime.get("remote_action_deadlines_milliseconds")
        != FROZEN_REMOTE_ACTION_DEADLINES_MILLISECONDS
    ):
        _fail("RUNTIME_BUDGET_DRIFT")
    return campaign_id, str(expected["mode"]), life_ids, expected["fixed_target_id"]  # type: ignore[return-value]


def _projection_boundary(
    spec: LaunchSpec,
    manifest: Mapping[str, object],
    head: str,
) -> tuple[dict[str, Any], bytes, tuple[dict[str, Any], ...], dict[str, object]]:
    projection, raw = _read_json(spec.projection_path, label="active projection")
    relative = spec.projection_path.relative_to(spec.campaign_root).as_posix()
    if _git(spec.campaign_root, "show", f"{head}:{relative}", binary=True) != raw:
        _fail("PROJECTION_NOT_COMMITTED")
    portfolio = manifest.get("portfolio")
    authority = manifest.get("authority")
    if (
        type(portfolio) is not dict
        or type(authority) is not dict
        or projection.get("schema") != "PMW_NEUTRAL_EXPERIMENTAL_TARGET_PROJECTION_4"
        or projection.get("campaign_id") != manifest.get("experiment_id")
        or projection.get("selection_stage") != "experimental_eligible"
        or projection.get("projection_policy")
        != "EXPERIMENTAL_ELIGIBLE_AGENT_NEUTRAL_V4_OFFICIAL_CONTEXT"
        or projection.get("ordering") != "TARGET_ID_ASCENDING"
        or projection.get("excluded_fields") != portfolio.get("agent_visible_excluded_fields")
        or authority.get("all_target_candidate_paths_are_exact_executable") is not True
        or authority.get("lean_root_admission_implemented") is not False
        or authority.get("proof_assistant_level_semantics")
        != "PINNED_UPSTREAM_STATEMENT_METADATA_NOT_A_CURRENT_CLOSURE_PATH"
        or authority.get("machine_pass_claim")
        != "EXACT_FROZEN_PREDICATE_ACCEPTED"
        or authority.get("machine_pass_is_lean_root_closure") is not False
        or authority.get("machine_pass_is_strict_research_conclusion") is not False
        or authority.get("result_aggregation_policy") != "NO_UNTYPED_SOLVE_COUNT"
    ):
        _fail("PROJECTION_CONTRACT_INVALID")
    source = projection.get("source")
    targets = projection.get("targets")
    source_pins = manifest.get("source_pins")
    frontier = (
        source_pins.get("agent_math_frontier")
        if type(source_pins) is dict else None
    )
    if (
        type(source) is not dict
        or type(frontier) is not dict
        or source.get("repository") != "agent-math-frontier"
        or source.get("git_commit") != frontier.get("git_commit")
        or source.get("path") != frontier.get("experimental_portfolio_path")
        or source.get("sha256") != frontier.get("experimental_portfolio_sha256")
        or source.get("problem_catalog_path") != frontier.get("problems_path")
        or source.get("problem_catalog_sha256")
        != frontier.get("problem_catalog_canonical_sha256")
        or source.get("verifier_registry_path") != frontier.get("verifiers_path")
        or source.get("verifier_registry_sha256")
        != frontier.get("verifier_registry_canonical_sha256")
        or source.get("audited_active_portfolio_path")
        != frontier.get("audited_active_portfolio_path")
        or source.get("audited_active_portfolio_sha256")
        != frontier.get("audited_active_portfolio_sha256")
        or type(source.get("sha256")) is not str
        or SHA256_RE.fullmatch(str(source["sha256"])) is None
        or type(targets) is not list
        or not targets
        or projection.get("eligible_target_count") != len(targets)
        or len(targets) != portfolio.get("required_target_count")
        or any(type(row) is not dict for row in targets)
    ):
        _fail("PROJECTION_CONTRACT_INVALID")
    rows = tuple(dict(row) for row in targets)
    required_target_fields = {
        "target_id", "portfolio_role", "strict_stage", "hard_gates",
        "formalization_level", "claim_scope", "verification_mode",
        "problem_card_sha256", "target_card_ref", "target_card_sha256",
        "canonical_statement", "source_revision", "research_context",
        "success_condition", "partial_success_conditions",
        "verification_contract", "candidate_contract", "budget_contract",
        "stop_conditions", "risks",
    }
    if any(set(row) != required_target_fields for row in rows):
        _fail("PROJECTION_CONTRACT_INVALID", "target fields")
    target_ids = [row.get("target_id") for row in rows]
    if (
        any(type(value) is not str or TARGET_RE.fullmatch(value) is None for value in target_ids)
        or target_ids != sorted(target_ids)
        or len(target_ids) != len(set(target_ids))
    ):
        _fail("PROJECTION_CONTRACT_INVALID", "target ids")
    roles = [row.get("portfolio_role") for row in rows]
    if (
        roles.count("audited_active") != 3
        or roles.count("experimental_active") != 11
        or projection.get("audited_active_count") != 3
        or projection.get("experimental_active_count") != 11
        or any(
            row.get("strict_stage")
            != ("active" if row.get("portfolio_role") == "audited_active" else "curated")
            for row in rows
        )
        or any(
            type(row.get("hard_gates")) is not dict
            or set(row["hard_gates"]) != {
                "exact_target", "open_status", "reproducibility",
                "valuable_partial_progress", "verification_path",
            }
            for row in rows
        )
    ):
        _fail("PROJECTION_CONTRACT_INVALID", "dual portfolio semantics")
    budgets = [row.get("budget_contract") for row in rows]
    if any(type(value) is not dict for value in budgets) or any(
        value != budgets[0] for value in budgets[1:]
    ):
        _fail("RUNTIME_BUDGET_DRIFT", "target budgets differ")
    budget_contract = dict(budgets[0])
    if (
        budget_contract.get("provenance")
        != "CAMPAIGN_HOST_CONTRACT_NOT_AMF_RECEIPT"
        or budget_contract.get("limits") != FROZEN_LIMITS
        or budget_contract.get("maximum_artifact_bytes")
        != FROZEN_MAXIMUM_ARTIFACT_BYTES
        or budget_contract.get("retain_failures") is not True
        or FROZEN_PROVIDER_REQUEST_ATTEMPTS_PER_LIFE
        != (
            FROZEN_HOST_PHASE_PROMPTS_PER_LIFE
            + FROZEN_LIMITS["tool_calls"]
            + FROZEN_HOST_CONTEXT_STEERS_PER_LIFE
        )
    ):
        _fail("RUNTIME_BUDGET_DRIFT", "projection budget")
    return projection, raw, rows, budget_contract


def _validate_context(
    spec: LaunchSpec,
    *,
    manifest: Mapping[str, object],
    git_head: str,
) -> tuple[dict[str, object], dict[str, object]]:
    """Bind the tracked catalog authority and independently derived safety."""

    try:
        authority = load_context_authority(spec.campaign_root)
    except ContextAuthorityError as exc:
        raise LaunchError("CONTEXT_AUTHORITY_INVALID", str(exc)) from exc

    runtime = manifest.get("runtime")
    if type(runtime) is not dict:
        _fail("CAMPAIGN_LAUNCH_CONTRACT_INVALID", "runtime")

    # The authority chain is described as tracked treatment state, so prove
    # that each live byte sequence is present at the exact authorized commit.
    # A clean worktree alone does not expose ignored-file substitution.
    for label, path, expected_sha256 in (
        ("catalog snapshot", authority.snapshot_path, authority.snapshot_sha256),
        ("context authority", authority.authority_path, authority.authority_sha256),
        ("context safety", authority.safety_path, authority.safety_sha256),
    ):
        try:
            relative = path.relative_to(spec.campaign_root).as_posix()
        except ValueError as exc:
            raise LaunchError("CONTEXT_AUTHORITY_INVALID", label) from exc
        committed = _git(
            spec.campaign_root, "show", f"{git_head}:{relative}", binary=True,
        )
        live = _read_regular(path, label=label, maximum_bytes=65_536)
        if committed != live or _sha256(live) != expected_sha256:
            _fail("CONTEXT_AUTHORITY_NOT_COMMITTED", label)

    def selected_path(field: str, expected: Path) -> None:
        value = runtime.get(field)
        if type(value) is not str or not value:
            _fail("CONTEXT_AUTHORITY_INVALID", field)
        selected = Path(value)
        if not selected.is_absolute():
            selected = spec.campaign_root / selected
        try:
            if selected.resolve(strict=True) != expected:
                _fail("CONTEXT_AUTHORITY_INVALID", f"{field} binding")
        except OSError as exc:
            raise LaunchError("CONTEXT_AUTHORITY_INVALID", field) from exc

    selected_path("context_authority_path", authority.authority_path)
    selected_path("context_safety_manifest_path", authority.safety_path)
    if (
        spec.context_authority_path.resolve(strict=True)
        != authority.authority_path
        or spec.context_safety_path.resolve(strict=True) != authority.safety_path
        or runtime.get("required_context_authority")
        != "OPENAI_PUBLIC_MODEL_CATALOG_SNAPSHOT_GPT_5_6_SOL_2026_08_15"
        or runtime.get("context_authority_claim_scope")
        != CONTEXT_AUTHORITY_CLAIM_SCOPE
        or runtime.get("backend_capacity_canary_required")
        is not authority.route_capacity_canary_required
        or runtime.get("backend_capacity_observed_before_launch")
        is not authority.route_capacity_canary_observed
        or authority.route_acceptance_claimed is not False
        or authority.risk_disposition != "EXPLICIT_LAUNCH_CONSENT_REQUIRED"
        or authority.model_id != FROZEN_PROVIDER_PROFILE["model"]
        or authority.required_reasoning_effort
        != FROZEN_PROVIDER_PROFILE["thinking"]
        or authority.limits.context_window_tokens
        != FROZEN_LIMITS["context_tokens"]
        # Catalog identity and the operational budget are distinct: the
        # catalog input maximum stays 922k, while the per-request budget is
        # the measured operational ceiling (the hard-stop threshold).
        or authority.limits.maximum_input_tokens
        != CATALOG_MAXIMUM_INPUT_TOKENS
        or FROZEN_LIMITS["input_tokens_per_provider_request"]
        != authority.thresholds.hard_stop_tokens
        or authority.limits.maximum_output_tokens
        != FROZEN_LIMITS["output_tokens_per_provider_request"]
        or (
            authority.thresholds.checkpoint_tokens,
            authority.thresholds.finalize_tokens,
            authority.thresholds.hard_stop_tokens,
        )
        != (300_000, 330_000, 360_000)
    ):
        _fail("CONTEXT_AUTHORITY_INVALID", "authority semantics")

    def relative_binding(path: Path, sha256: str) -> dict[str, object]:
        return {
            "path": path.relative_to(spec.campaign_root).as_posix(),
            "sha256": sha256,
        }

    return (
        relative_binding(authority.authority_path, authority.authority_sha256),
        relative_binding(authority.safety_path, authority.safety_sha256),
    )


def _runtime_file_sha256(path: Path, *, owner_only: bool = False) -> str:
    """Hash one runtime file through a stable, no-follow descriptor."""

    try:
        metadata = path.lstat()
        if (
            stat.S_ISLNK(metadata.st_mode)
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or (
                owner_only
                and (
                    metadata.st_uid != os.getuid()
                    or metadata.st_mode & 0o777 != 0o600
                )
            )
        ):
            _fail("PI_RUNTIME_BINDING_INVALID", path.name)
        descriptor = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            opened = os.fstat(descriptor)
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_dev != metadata.st_dev
                or opened.st_ino != metadata.st_ino
                or opened.st_size != metadata.st_size
            ):
                _fail("PI_RUNTIME_BINDING_INVALID", path.name)
            digest = hashlib.sha256()
            while chunk := os.read(descriptor, 1_048_576):
                digest.update(chunk)
            final = os.fstat(descriptor)
            if (
                final.st_dev != opened.st_dev
                or final.st_ino != opened.st_ino
                or final.st_size != opened.st_size
                or final.st_mtime_ns != opened.st_mtime_ns
            ):
                _fail("PI_RUNTIME_BINDING_INVALID", path.name)
        finally:
            os.close(descriptor)
    except LaunchError:
        raise
    except OSError as exc:
        raise LaunchError("PI_RUNTIME_BINDING_INVALID", path.name) from exc
    return digest.hexdigest()


def _derive_pi_runtime_binding(
    spec: LaunchSpec,
    *,
    manifest: Mapping[str, object],
    pi_settings_sha256: str,
) -> dict[str, object]:
    """Bind the exact no-canary Pi runtime used by the charged treatment."""

    runtime = manifest.get("runtime")
    if type(runtime) is not dict:
        _fail("CAMPAIGN_LAUNCH_CONTRACT_INVALID", "runtime")
    try:
        node_path = Path(str(runtime["node_path"]))
        pi_entrypoint = Path(str(runtime["pi_resolved_cli_path"]))
        config_dir = Path(str(runtime["pi_config_dir"]))
        pi_root = pi_entrypoint.parent.parent.resolve(strict=True)
        if (
            not node_path.is_absolute()
            or not pi_entrypoint.is_absolute()
            or not config_dir.is_absolute()
            or config_dir != spec.credential_path.parent
            or pi_entrypoint.resolve(strict=True) != pi_root / "dist" / "cli.js"
            or pi_root.is_symlink()
            or not pi_root.is_dir()
        ):
            _fail("PI_RUNTIME_BINDING_INVALID", "paths")
        node_sha256 = _runtime_file_sha256(node_path)
        settings_sha256 = _runtime_file_sha256(
            config_dir / "settings.json", owner_only=True
        )
        models_sha256 = _runtime_file_sha256(
            config_dir / "models.json", owner_only=True
        )
        models_store_sha256 = _runtime_file_sha256(
            config_dir / "models-store.json", owner_only=True
        )
        models, _models_raw = _read_json(
            config_dir / "models.json", label="Pi models config"
        )
        if (
            models != FROZEN_MODELS_CONFIG
            or _sha256(_models_raw) != models_sha256
            or settings_sha256 != pi_settings_sha256
        ):
            _fail("PI_RUNTIME_BINDING_INVALID", "profile")
        pi_tree_sha256 = sha256_tree(pi_root)
    except LaunchError:
        raise
    except (KeyError, OSError, RuntimeError, ValueError) as exc:
        raise LaunchError("PI_RUNTIME_BINDING_INVALID") from exc

    core: dict[str, object] = {
        "schema": "PMW_PI_RUNTIME_BINDING_1",
        "node_path": str(node_path),
        "node_file_sha256": node_sha256,
        "pi_entrypoint_path": str(pi_entrypoint),
        "pi_installation_root": str(pi_root),
        "pi_installation_tree_sha256": pi_tree_sha256,
        "pi_config_dir": str(config_dir),
        "pi_settings_sha256": settings_sha256,
        "pi_models_sha256": models_sha256,
        "pi_models_store_sha256": models_store_sha256,
        "configured_context_window_tokens": FROZEN_LIMITS["context_tokens"],
        "configured_maximum_output_tokens": FROZEN_LIMITS[
            "output_tokens_per_provider_request"
        ],
        "maximum_input_gate_tokens": FROZEN_LIMITS[
            "input_tokens_per_provider_request"
        ],
        "thinking_level_mapping": FROZEN_PROVIDER_PROFILE[
            "thinking_level_mapping"
        ],
        "automatic_retry": False,
        "automatic_compaction": False,
    }
    return {
        **core,
        "identity_sha256": _sha256(
            _canonical({"domain": "PMW_PI_RUNTIME_BINDING_1", "value": core})
        ),
    }


def _validate_verifier_receipts(
    spec: LaunchSpec,
    *,
    manifest: Mapping[str, object],
    targets: tuple[dict[str, Any], ...],
) -> tuple[Mapping[str, object], ...]:
    source_pins = manifest.get("source_pins")
    if type(source_pins) is not dict or type(source_pins.get("agent_math_frontier")) is not dict:
        _fail("VERIFIER_RECEIPTS_INVALID", "source pin")
    frontier = source_pins["agent_math_frontier"]
    source_commit = frontier.get("git_commit")
    source_root = Path(str(frontier.get("path", "")))
    results: list[Mapping[str, object]] = []
    for target in targets:
        target_id = str(target["target_id"])
        path = spec.verifier_receipt_root / f"{target_id}.json"
        # These are immutable apparatus attestations committed in the clean
        # campaign tree, not mutable owner authority such as billing consent.
        # Their Git binding supplies integrity; requiring mode 0600 would make
        # an otherwise identical clean clone platform-dependent.
        receipt, raw = _read_json(path, label=f"verifier receipt:{target_id}")
        verification = target.get("verification_contract")
        evaluator = receipt.get("evaluator")
        assurance = receipt.get("portfolio_assurance")
        red_team = receipt.get("independent_red_team")
        role = target.get("portfolio_role")
        expected_top = {
            "schema", "status", "target_id", "target_card_sha256",
            "source_commit", "portfolio_assurance", "evaluator",
            "independent_red_team", "passing_candidate_claim_ceiling",
            "issued_by", "issued_at",
        }
        expected_assurance = {
            field: target.get(field)
            for field in (
                "portfolio_role", "strict_stage", "formalization_level",
                "hard_gates", "claim_scope", "verification_mode",
            )
        }
        expected_ceiling = (
            AUDITED_PASS_CEILING
            if role == "audited_active" else EXPERIMENTAL_PASS_CEILING
        )
        if (
            set(receipt) != expected_top
            or type(verification) is not dict
            or receipt.get("schema") != "PMW_FRONTIER_VERIFIER_READINESS_RECEIPT_2"
            or receipt.get("status") != "PASS"
            or receipt.get("target_id") != target_id
            or receipt.get("target_card_sha256") != target.get("target_card_sha256")
            or receipt.get("source_commit") != source_commit
            or assurance != expected_assurance
            or type(evaluator) is not dict
            or set(evaluator) != {
                "kind", "artifact_sha256", "suite_command", "smoke_contract",
                "deterministic", "assurance_scope",
            }
            or evaluator.get("kind") != "EXACT_EXECUTABLE"
            or evaluator.get("artifact_sha256")
            != verification.get("manifest_sha256")
            or evaluator.get("suite_command") != VERIFIER_APPARATUS_SUITE_LABEL
            or evaluator.get("smoke_contract") != VERIFIER_SMOKE_CONTRACT
            or evaluator.get("deterministic") is not True
            or evaluator.get("assurance_scope") != VERIFIER_APPARATUS_SCOPE
            or type(red_team) is not dict
            or set(red_team) != {
                "status", "independent_reviewer", "test_vector_sha256",
                "source_receipt_path", "source_receipt_sha256",
            }
            or receipt.get("passing_candidate_claim_ceiling") != expected_ceiling
            or type(receipt.get("issued_by")) is not str
            or re.fullmatch(
                r"campaign-host-local-preflight-v2; suite-output-sha256="
                r"[0-9a-f]{64}; smoke-output-sha256=[0-9a-f]{64}",
                str(receipt.get("issued_by")),
            ) is None
        ):
            _fail("VERIFIER_RECEIPTS_INVALID", target_id)
        if role == "experimental_active":
            if red_team != {
                "status": "NOT_PERFORMED",
                "independent_reviewer": None,
                "test_vector_sha256": None,
                "source_receipt_path": None,
                "source_receipt_sha256": None,
            }:
                _fail("VERIFIER_ASSURANCE_INFLATED", target_id)
        elif role == "audited_active":
            expected_source_path = AUDITED_RED_TEAM_RECEIPTS.get(target_id)
            if expected_source_path is None:
                _fail("VERIFIER_RECEIPTS_INVALID", f"audited identity:{target_id}")
            try:
                source_raw = _git(
                    source_root,
                    "show",
                    f"{source_commit}:{expected_source_path}",
                    binary=True,
                )
                assert type(source_raw) is bytes
                source_receipt = _strict_json_raw(
                    source_raw, label=f"source red-team receipt:{target_id}"
                )
            except (AssertionError, LaunchError):
                raise
            if (
                red_team.get("status") != "PASS"
                or type(red_team.get("independent_reviewer")) is not str
                or not red_team["independent_reviewer"]
                or SHA256_RE.fullmatch(str(red_team.get("test_vector_sha256"))) is None
                or red_team.get("source_receipt_path") != expected_source_path
                or red_team.get("source_receipt_sha256") != _sha256(source_raw)
                or source_receipt.get("schema") != "AMF_RED_TEAM_RECEIPT_1"
                or source_receipt.get("problem_id") != target_id
                or source_receipt.get("target_card_sha256")
                != target.get("target_card_sha256")
                or source_receipt.get("verifier_id")
                != verification.get("verifier_id")
                or source_receipt.get("verifier_manifest_sha256")
                != verification.get("manifest_sha256")
                or source_receipt.get("passed") is not True
                or source_receipt.get("reviewer_id")
                != red_team.get("independent_reviewer")
            ):
                _fail("VERIFIER_RECEIPTS_INVALID", f"red-team:{target_id}")
        else:
            _fail("VERIFIER_RECEIPTS_INVALID", f"unknown role:{target_id}")
        _timestamp(receipt.get("issued_at"), label=f"verifier receipt:{target_id}")
        results.append({
            "target_id": target_id,
            "target_card_sha256": target["target_card_sha256"],
            "verifier_id": verification.get("verifier_id"),
            "manifest_sha256": verification.get("manifest_sha256"),
            "portfolio_role": role,
            "claim_scope": target.get("claim_scope"),
            "independent_red_team_status": red_team.get("status"),
            "passing_candidate_claim_ceiling": expected_ceiling,
            "receipt_path": path.relative_to(spec.campaign_root).as_posix(),
            "receipt_sha256": _sha256(raw),
        })
    observed = sorted(path.name for path in spec.verifier_receipt_root.glob("*.json"))
    expected = [f"{target['target_id']}.json" for target in targets]
    if observed != expected:
        _fail("VERIFIER_RECEIPTS_INVALID", "extra or missing receipt")
    return tuple(results)


def _derive_boundary(spec: LaunchSpec) -> AuthorizationBoundary:
    manifest, manifest_raw, head, tree = _audit_campaign(spec)
    campaign_id, mode, life_ids, fixed_target_id = _validate_campaign_treatment(
        spec, manifest
    )
    projection, projection_raw, targets, budget_contract = _projection_boundary(
        spec, manifest, head
    )
    if fixed_target_id is not None and fixed_target_id not in {
        str(row["target_id"]) for row in targets
    }:
        _fail("FIXED_TARGET_NOT_ACTIVE", fixed_target_id)
    try:
        credential_metadata = spec.credential_path.lstat()
        if (
            stat.S_ISLNK(credential_metadata.st_mode)
            or not stat.S_ISREG(credential_metadata.st_mode)
            or credential_metadata.st_uid != os.getuid()
            or credential_metadata.st_nlink != 1
            or credential_metadata.st_mode & 0o777 != 0o600
        ):
            _fail("PI_CREDENTIAL_INVALID")
        credential_identity = openai_codex_credential_identity(
            spec.credential_path.parent
        )
        credential_sha256 = credential_identity.credential_file_sha256
        pi_settings_sha256 = validate_oauth_sse_profile(
            spec.credential_path.parent
        )
    except LaunchError:
        raise
    except Exception as exc:
        raise LaunchError("PI_CREDENTIAL_INVALID") from exc
    manifest_sha = _sha256(manifest_raw)
    runtime = manifest.get("runtime")
    if (
        type(runtime) is not dict
        or type(runtime.get("tls_ca_bundle_path")) is not str
        or type(runtime.get("tls_ca_bundle_sha256")) is not str
        or SHA256_RE.fullmatch(runtime["tls_ca_bundle_sha256"]) is None
    ):
        _fail("CAMPAIGN_LAUNCH_CONTRACT_INVALID", "TLS CA bundle")
    pi_runtime = _derive_pi_runtime_binding(
        spec, manifest=manifest, pi_settings_sha256=pi_settings_sha256
    )
    context_authority, context_safety = _validate_context(
        spec, manifest=manifest, git_head=head
    )
    verifier_receipts = _validate_verifier_receipts(
        spec, manifest=manifest, targets=targets
    )
    limits = budget_contract["limits"]
    assert type(limits) is dict
    budget = {
        "context_tokens_per_life": limits["context_tokens"],
        "maximum_input_tokens_per_provider_request": limits[
            "input_tokens_per_provider_request"
        ],
        "maximum_output_tokens_per_provider_request": limits[
            "output_tokens_per_provider_request"
        ],
        "maximum_host_phase_prompts_per_life": FROZEN_HOST_PHASE_PROMPTS_PER_LIFE,
        "maximum_host_phase_prompts_total": (
            len(life_ids) * FROZEN_HOST_PHASE_PROMPTS_PER_LIFE
        ),
        "maximum_host_context_steers_per_life": (
            FROZEN_HOST_CONTEXT_STEERS_PER_LIFE
        ),
        "maximum_provider_request_attempts_per_life": (
            FROZEN_PROVIDER_REQUEST_ATTEMPTS_PER_LIFE
        ),
        "maximum_provider_request_attempts_total": (
            len(life_ids) * FROZEN_PROVIDER_REQUEST_ATTEMPTS_PER_LIFE
        ),
        "maximum_provider_responses_total": (
            len(life_ids) * FROZEN_PROVIDER_REQUEST_ATTEMPTS_PER_LIFE
        ),
        "provider_request_cap_basis": (
            "HOST_PHASE_PROMPTS_PLUS_TOOL_CONTINUATIONS_PLUS_HOST_CONTEXT_STEERS"
        ),
        "provider_request_measurement_point": PROVIDER_REQUEST_MEASUREMENT_POINT,
        "provider_request_cap_enforcement": PROVIDER_REQUEST_CAP_ENFORCEMENT,
        "context_input_operational_cap": limits[
            "input_tokens_per_provider_request"
        ],
        "context_input_gate_method": CONTEXT_INPUT_GATE_METHOD,
        "context_input_gate_semantics": CONTEXT_INPUT_GATE_SEMANTICS,
        "provider_usage_measurement_authority": (
            PROVIDER_USAGE_MEASUREMENT_AUTHORITY
        ),
        "provider_usage_post_response_required": True,
        "context_authority_claim_scope": CONTEXT_AUTHORITY_CLAIM_SCOPE,
        "backend_capacity_canary_required": False,
        "backend_capacity_observed_before_launch": False,
        "route_acceptance_claimed": False,
        "catalog_limits_are_treatment_configuration": True,
        "provider_request_output_cap_enforced": False,
        "maximum_tool_calls_per_life": limits["tool_calls"],
        "maximum_verifier_calls_per_life": limits["verifier_calls"],
        "maximum_wall_ms_per_life": limits["wall_ms"],
        "maximum_artifact_bytes_per_submission": budget_contract["maximum_artifact_bytes"],
        "maximum_retained_artifact_bytes_per_life": (
            FROZEN_MAXIMUM_RETAINED_ARTIFACT_BYTES_PER_LIFE
        ),
        "artifact_retention_accounting_basis": (
            "LOGICAL_CAPTURED_PAYLOAD_BYTES_INCLUDING_DEDUPLICATES"
        ),
        "maximum_long_job_output_bytes_per_job": (
            FROZEN_MAXIMUM_LONG_JOB_OUTPUT_BYTES_PER_JOB
        ),
        "maximum_retained_long_job_output_bytes_per_life": (
            FROZEN_MAXIMUM_RETAINED_LONG_JOB_OUTPUT_BYTES_PER_LIFE
        ),
        "maximum_verifier_output_bytes_per_call": (
            FROZEN_MAXIMUM_VERIFIER_OUTPUT_BYTES_PER_CALL
        ),
        "maximum_retained_verifier_output_bytes_per_life": (
            FROZEN_MAXIMUM_RETAINED_VERIFIER_OUTPUT_BYTES_PER_LIFE
        ),
        "maximum_bash_retained_output_bytes_per_call": (
            FROZEN_MAXIMUM_BASH_RETAINED_OUTPUT_BYTES_PER_CALL
        ),
        "maximum_retained_tool_output_bytes_per_life": (
            FROZEN_MAXIMUM_RETAINED_TOOL_OUTPUT_BYTES_PER_LIFE
        ),
        "maximum_bash_tool_result_bytes": FROZEN_MAXIMUM_BASH_TOOL_RESULT_BYTES,
        "bash_projection_bytes_per_stream": (
            FROZEN_BASH_PROJECTION_BYTES_PER_STREAM
        ),
        "maximum_output_read_slice_bytes": FROZEN_MAXIMUM_OUTPUT_READ_SLICE_BYTES,
        "maximum_output_read_tool_result_bytes": (
            FROZEN_MAXIMUM_OUTPUT_READ_TOOL_RESULT_BYTES
        ),
        "tool_result_context_reserve_tokens": (
            FROZEN_TOOL_RESULT_CONTEXT_RESERVE_TOKENS
        ),
        "tool_result_hard_stop_tokens": FROZEN_TOOL_RESULT_HARD_STOP_TOKENS,
        "tool_result_projection_stage": "BEFORE_SESSION_PERSISTENCE",
        "tool_output_retention_scope": "LIFE_LOCAL_PROTECTED_WORKSPACE",
        "tool_output_capture_audit": (
            "APPEND_ONLY_HASH_CHAIN_OUTSIDE_WORKSPACE_"
            "EXACT_TERMINAL_RECONCILIATION"
        ),
        "maximum_workspace_total_bytes_per_life": (
            FROZEN_MAXIMUM_WORKSPACE_TOTAL_BYTES_PER_LIFE
        ),
        "maximum_workspace_entries_per_life": (
            FROZEN_MAXIMUM_WORKSPACE_ENTRIES_PER_LIFE
        ),
        "maximum_workspace_file_bytes": FROZEN_MAXIMUM_WORKSPACE_FILE_BYTES,
        "maximum_workspace_depth": FROZEN_MAXIMUM_WORKSPACE_DEPTH,
        "workspace_audit_interval_milliseconds": (
            FROZEN_WORKSPACE_AUDIT_INTERVAL_MILLISECONDS
        ),
        "workspace_churn_policy": (
            "NOFOLLOW_LIVE_BOUNDED_RETRY_RECORDED_CHURN_STRICT_"
            "SETTLEMENT_RESCAN"
        ),
        "runtime_cache_root_scope": (
            "LIFE_LOCAL_EXTERNAL_TO_AUDITED_WORKSPACE_AND_RUN_EVIDENCE"
        ),
        "runtime_cache_churn_policy": (
            "NOFOLLOW_FD_BOUND_BOUNDED_RETRY_CONSERVATIVE_ACCOUNTING"
        ),
        "maximum_runtime_cache_total_bytes_per_life": (
            FROZEN_MAXIMUM_RUNTIME_CACHE_TOTAL_BYTES_PER_LIFE
        ),
        "maximum_runtime_cache_entries_per_life": (
            FROZEN_MAXIMUM_RUNTIME_CACHE_ENTRIES_PER_LIFE
        ),
        "maximum_runtime_cache_file_bytes": (
            FROZEN_MAXIMUM_RUNTIME_CACHE_FILE_BYTES
        ),
        "maximum_runtime_cache_depth": FROZEN_MAXIMUM_RUNTIME_CACHE_DEPTH,
        "runtime_cache_audit_interval_milliseconds": (
            FROZEN_RUNTIME_CACHE_AUDIT_INTERVAL_MILLISECONDS
        ),
        "retry_count": 0,
        "replacement_count": 0,
        "automatic_compaction": False,
        "host_summary": False,
    }
    isolation = {
        "fresh_world": True,
        "frankl_world_imported": False,
        "predecessor_snapshot_refs": [],
        "predecessor_admission_refs": [],
        "c0_may_seed_m01": False,
        "m01_imports_c0_world": False,
        "m02_imports_c0_world": False,
        "m02_imports_m01_world": False,
        "m03_imports_c0_world": False,
        "m03_imports_m01_world": False,
        "m03_imports_m02_world": False,
        "m04_imports_c0_world": False,
        "m04_imports_m01_world": False,
        "m04_imports_m02_world": False,
        "m04_imports_m03_world": False,
    }
    source = projection["source"]
    assert type(source) is dict
    return AuthorizationBoundary(
        campaign_id=campaign_id,
        treatment=spec.treatment,
        mode=mode,
        purpose=str(TREATMENT_CONTRACTS[spec.treatment]["purpose"]),
        git_head=head,
        git_tree=tree,
        manifest_sha256=manifest_sha,
        projection_sha256=_sha256(projection_raw),
        projection_source_sha256=str(source["sha256"]),
        credential_sha256=credential_sha256,
        account_id_sha256=credential_identity.account_id_sha256,
        oauth_expires_at_milliseconds=(
            credential_identity.expires_at_milliseconds
        ),
        pi_runtime_binding=pi_runtime,
        context_authority_binding=context_authority,
        context_safety_binding=context_safety,
        verifier_receipts=verifier_receipts,
        life_ids=life_ids,
        fixed_target_id=fixed_target_id,
        budget=budget,
        isolation=isolation,
        manifest=manifest,
        projection=projection,
    )


def _consent_core(boundary: AuthorizationBoundary) -> dict[str, object]:
    return {
        "schema": CONSENT_SCHEMA,
        "campaign_id": boundary.campaign_id,
        "treatment": boundary.treatment,
        "authorization_kind": boundary.mode,
        "provider_profile": dict(FROZEN_PROVIDER_PROFILE),
        "campaign_git_head": boundary.git_head,
        "campaign_git_tree": boundary.git_tree,
        "manifest_sha256": boundary.manifest_sha256,
        "projection_sha256": boundary.projection_sha256,
        "context_safety_sha256": boundary.context_safety_binding["sha256"],
        "context_authority_sha256": boundary.context_authority_binding["sha256"],
        "pi_runtime_identity_sha256": boundary.pi_runtime_binding[
            "identity_sha256"
        ],
        "credential_file_sha256": boundary.credential_sha256,
        "account_id_sha256": boundary.account_id_sha256,
        "oauth_expires_at_milliseconds": boundary.oauth_expires_at_milliseconds,
        "life_ids": list(boundary.life_ids),
        "fixed_target_id": boundary.fixed_target_id,
        "budget": dict(boundary.budget),
    }


def consent_template(
    spec: LaunchSpec,
    *,
    acknowledges_openai_account_usage: bool = False,
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> dict[str, object]:
    """Return an exact consent template; false acknowledgement is non-authority."""

    boundary = _derive_boundary(spec)
    issued = issued_at or datetime.now(timezone.utc)
    expires = expires_at or issued + timedelta(hours=24)
    if issued.tzinfo is None or expires.tzinfo is None:
        _fail("INVALID_TIMESTAMP", "consent template")
    return {
        **_consent_core(boundary),
        "acknowledges_openai_account_usage": acknowledges_openai_account_usage,
        "acknowledges_provider_request_attempt_budget": (
            acknowledges_openai_account_usage
        ),
        "acknowledges_unverified_account_route_capacity": (
            acknowledges_openai_account_usage
        ),
        "issued_at": issued.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "expires_at": expires.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def _validate_consent(
    spec: LaunchSpec, boundary: AuthorizationBoundary
) -> tuple[dict[str, Any], bytes]:
    consent, raw = _read_owner_json(spec.billing_consent_path, label="billing consent")
    exact_fields = set(_consent_core(boundary)) | {
        "acknowledges_openai_account_usage",
        "acknowledges_provider_request_attempt_budget",
        "acknowledges_unverified_account_route_capacity",
        "issued_at",
        "expires_at",
    }
    if set(consent) != exact_fields:
        _fail("BILLING_CONSENT_INVALID", "fields")
    expected = _consent_core(boundary)
    if any(consent.get(key) != value for key, value in expected.items()):
        _fail("BILLING_CONSENT_INVALID", "boundary mismatch")
    issued = _timestamp(consent.get("issued_at"), label="billing consent issued_at")
    expires = _timestamp(consent.get("expires_at"), label="billing consent expires_at")
    now = datetime.now(timezone.utc)
    if (
        consent.get("acknowledges_openai_account_usage") is not True
        or consent.get("acknowledges_provider_request_attempt_budget") is not True
        or consent.get("acknowledges_unverified_account_route_capacity") is not True
        or issued > now
        or expires <= now
        or expires <= issued
        or expires - issued > timedelta(days=7)
    ):
        _fail("BILLING_CONSENT_INVALID", "stale or billing not acknowledged")
    return consent, raw


def _authorization_value(
    spec: LaunchSpec,
    boundary: AuthorizationBoundary,
    consent: Mapping[str, object],
    consent_raw: bytes,
) -> dict[str, object]:
    core: dict[str, object] = {
        "schema": AUTHORIZATION_SCHEMA,
        "status": "AUTHORIZED",
        "campaign_id": boundary.campaign_id,
        "treatment": boundary.treatment,
        "mode": boundary.mode,
        "purpose": boundary.purpose,
        "campaign_git_head": boundary.git_head,
        "campaign_git_tree": boundary.git_tree,
        "manifest_sha256": boundary.manifest_sha256,
        "projection_sha256": boundary.projection_sha256,
        "projection_source_sha256": boundary.projection_source_sha256,
        "pi_runtime": dict(boundary.pi_runtime_binding),
        "context_safety": dict(boundary.context_safety_binding),
        "context_authority": dict(boundary.context_authority_binding),
        "verifier_receipts": [dict(value) for value in boundary.verifier_receipts],
        "pi_credential": {
            "identity_kind": "OPENAI_CODEX_OAUTH_ACCOUNT_AND_FILE_SHA256",
            "sha256": boundary.credential_sha256,
            "account_id_sha256": boundary.account_id_sha256,
            "expires_at_milliseconds": boundary.oauth_expires_at_milliseconds,
        },
        "provider_profile": dict(FROZEN_PROVIDER_PROFILE),
        "life_ids": list(boundary.life_ids),
        "fixed_target_id": boundary.fixed_target_id,
        "budget": dict(boundary.budget),
        "isolation": dict(boundary.isolation),
        "billing_consent": {
            "path": spec.billing_consent_path.relative_to(spec.campaign_root).as_posix(),
            "sha256": _sha256(consent_raw),
        },
        "issued_at": consent["issued_at"],
        "expires_at": consent["expires_at"],
    }
    return {
        **core,
        "authorization_ref": "launch-authorization/sha256/" + _sha256(_canonical({
            "domain": AUTHORIZATION_SCHEMA,
            "value": core,
        })),
    }


def build_authorization(spec: LaunchSpec) -> dict[str, object]:
    """Derive one authorization without writing or consuming it."""

    for path, code in (
        (spec.authorization_path, "LAUNCH_AUTHORIZATION_ALREADY_EXISTS"),
        (spec.consumption_path, "AUTHORIZATION_ALREADY_CONSUMED"),
        (spec.settlement_path, "TREATMENT_ALREADY_SETTLED"),
        (spec.run_root, "TREATMENT_RUN_ROOT_ALREADY_EXISTS"),
    ):
        if path.exists() or path.is_symlink():
            _fail(code)
    boundary = _derive_boundary(spec)
    consent, consent_raw = _validate_consent(spec, boundary)
    return _authorization_value(spec, boundary, consent, consent_raw)


def write_authorization(spec: LaunchSpec) -> dict[str, object]:
    """Exclusively create the authorization receipt; never launch anything."""

    value = build_authorization(spec)
    _exclusive_json(
        spec.authorization_path,
        value,
        code="LAUNCH_AUTHORIZATION_ALREADY_EXISTS",
    )
    return value


def _inspect_authorization(
    spec: LaunchSpec,
    *,
    require_run_absent: bool,
) -> AuthorizedLaunch:
    if not spec.authorization_path.exists():
        _fail("NO_LAUNCH_AUTHORIZATION", spec.treatment)
    if spec.consumption_path.exists() or spec.consumption_path.is_symlink():
        _fail("AUTHORIZATION_ALREADY_CONSUMED", spec.treatment)
    if spec.settlement_path.exists() or spec.settlement_path.is_symlink():
        _fail("TREATMENT_ALREADY_SETTLED", spec.treatment)
    if require_run_absent and (spec.run_root.exists() or spec.run_root.is_symlink()):
        _fail("TREATMENT_RUN_ROOT_ALREADY_EXISTS", spec.treatment)
    boundary = _derive_boundary(spec)
    consent, consent_raw = _validate_consent(spec, boundary)
    expected = _authorization_value(spec, boundary, consent, consent_raw)
    authorization, raw = _read_owner_json(
        spec.authorization_path, label="launch authorization"
    )
    if authorization != expected:
        _fail("LAUNCH_AUTHORIZATION_INVALID", "content or bound state drift")
    expires = _timestamp(authorization.get("expires_at"), label="authorization expires_at")
    if expires <= datetime.now(timezone.utc):
        _fail("LAUNCH_AUTHORIZATION_EXPIRED")
    return AuthorizedLaunch(boundary, authorization, _sha256(raw))


def preflight_authorized_launch(spec: LaunchSpec) -> dict[str, object]:
    """Validate one unconsumed authority without creating state or making calls."""

    authorized = _inspect_authorization(spec, require_run_absent=True)
    boundary = authorized.boundary
    return {
        "schema": "PMW_FRONTIER_AUTHORIZED_LAUNCH_PREFLIGHT_5",
        "status": "AUTHORIZED_UNCONSUMED",
        "zero_model_calls": True,
        "zero_network_calls": True,
        "campaign_id": boundary.campaign_id,
        "treatment": boundary.treatment,
        "mode": boundary.mode,
        "campaign_git_head": boundary.git_head,
        "campaign_git_tree": boundary.git_tree,
        "authorization_sha256": authorized.authorization_sha256,
        "life_ids": list(boundary.life_ids),
        "maximum_host_phase_prompts_total": boundary.budget[
            "maximum_host_phase_prompts_total"
        ],
        "maximum_provider_request_attempts_total": boundary.budget[
            "maximum_provider_request_attempts_total"
        ],
        "provider_request_measurement_point": boundary.budget[
            "provider_request_measurement_point"
        ],
        "provider_request_cap_enforcement": boundary.budget[
            "provider_request_cap_enforcement"
        ],
        "context_input_operational_cap": boundary.budget[
            "context_input_operational_cap"
        ],
        "context_input_gate_method": boundary.budget[
            "context_input_gate_method"
        ],
        "provider_usage_measurement_authority": boundary.budget[
            "provider_usage_measurement_authority"
        ],
        "fixed_target_id": boundary.fixed_target_id,
    }


def _validate_assembly(
    spec: LaunchSpec,
    authorized: AuthorizedLaunch,
    assembly: RuntimeAssemblyLike,
) -> None:
    boundary = authorized.boundary
    try:
        campaign_pin = assembly.campaign_pin
        runtime_inputs = assembly.runtime_inputs
        runtime_model_pins = {
            pin.path.name: pin for pin in runtime_inputs.models
        }
        configs = assembly.configs
        runtime_cache_roots = getattr(assembly, "runtime_cache_roots", None)
        long_job_environments = getattr(assembly.long_jobs, "environments", None)
        long_job_cache_roots = getattr(
            assembly.long_jobs, "runtime_cache_roots", None
        )
        world = assembly.world
        phase_gate = assembly.phase_gate
        authority = assembly.authority
        phase_snapshot = phase_gate.snapshot()
        if (
            Path(assembly.run_root).resolve() != spec.run_root.resolve()
            or assembly.campaign_id != boundary.campaign_id
            or assembly.projection_sha256 != boundary.projection_sha256
            or Path(campaign_pin.root).resolve() != spec.campaign_root
            or campaign_pin.commit != boundary.git_head
            or assembly.context_authority.sha256
            != boundary.context_authority_binding["sha256"]
            or assembly.context_authority.path.resolve()
            != spec.context_authority_path.resolve()
            or assembly.context_safety_manifest.sha256
            != boundary.context_safety_binding["sha256"]
            or runtime_inputs.node.sha256
            != boundary.pi_runtime_binding["node_file_sha256"]
            or runtime_inputs.pi_installation_tree_sha256
            != boundary.pi_runtime_binding["pi_installation_tree_sha256"]
            or runtime_inputs.settings.sha256
            != boundary.pi_runtime_binding["pi_settings_sha256"]
            or set(runtime_model_pins) != {"models.json", "models-store.json"}
            or runtime_model_pins["models.json"].sha256
            != boundary.pi_runtime_binding["pi_models_sha256"]
            or runtime_model_pins["models-store.json"].sha256
            != boundary.pi_runtime_binding["pi_models_store_sha256"]
            or runtime_inputs.credential.sha256 != boundary.credential_sha256
            or set(configs) != set(boundary.life_ids)
            or not isinstance(runtime_cache_roots, Mapping)
            or set(runtime_cache_roots) != set(boundary.life_ids)
            or not isinstance(long_job_environments, Mapping)
            or set(long_job_environments) != set(boundary.life_ids)
            or not isinstance(long_job_cache_roots, Mapping)
            or set(long_job_cache_roots) != set(boundary.life_ids)
            or set(assembly.sessions) != set(boundary.life_ids)
            or tuple(world.life_ids) != boundary.life_ids
            or Path(world.root).resolve() != (spec.run_root / "world").resolve()
            or getattr(world, "phase", None) != "S0_SEALED_SELECTION"
            or getattr(world, "barrier_release_ref", object()) is not None
            or phase_snapshot
            != {life_id: "S0_ACTIVE" for life_id in boundary.life_ids}
            or assembly.live_launch_authorized is not False
            or assembly.model_calls != 0
            or assembly.network_calls != 0
            or assembly.resource_settlement is not None
            or not callable(getattr(assembly.broker, "quiesce_and_wait", None))
            or not callable(getattr(assembly.broker, "is_quiescent", None))
            or getattr(assembly.broker, "quiescence_timeout_seconds", None)
            != boundary.manifest["runtime"][
                "broker_quiescence_timeout_milliseconds"
            ] / 1_000
            or getattr(authority, "world", None) is not world
            or getattr(authority, "phase_gate", None) is not phase_gate
            or getattr(assembly.artifacts, "maximum_artifact_bytes", None)
            != boundary.budget["maximum_artifact_bytes_per_submission"]
            or getattr(
                assembly.artifacts, "maximum_retained_bytes_per_life", None
            )
            != boundary.budget["maximum_retained_artifact_bytes_per_life"]
            or getattr(
                getattr(assembly.long_jobs, "limits", None),
                "maximum_output_bytes",
                None,
            )
            != boundary.budget["maximum_long_job_output_bytes_per_job"]
            or getattr(
                getattr(assembly.long_jobs, "limits", None),
                "maximum_retained_output_bytes_per_life",
                None,
            )
            != boundary.budget[
                "maximum_retained_long_job_output_bytes_per_life"
            ]
            or getattr(assembly.verifiers, "maximum_calls_per_life", None)
            != boundary.budget["maximum_verifier_calls_per_life"]
            or getattr(assembly.long_jobs, "workspace_quota", None)
            is not assembly.workspace_quota
            or getattr(
                getattr(assembly, "workspace_quota", None), "limits", None
            ) is None
            or getattr(
                getattr(assembly.workspace_quota, "limits", None), "record", None
            ) is None
            or assembly.workspace_quota.limits.record()
            != FROZEN_WORKSPACE_LIMIT_RECORD
            or getattr(assembly.long_jobs, "runtime_cache_quota", None)
            is not getattr(assembly, "runtime_cache_quota", None)
            or not callable(
                getattr(getattr(assembly, "runtime_cache_quota", None), "limits_record", None)
            )
            or assembly.runtime_cache_quota.limits_record()
            != FROZEN_RUNTIME_CACHE_LIMIT_RECORD
        ):
            _fail("RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH")
        for life_id in boundary.life_ids:
            config = configs[life_id]
            session = assembly.sessions[life_id]
            try:
                raw_runtime_cache_root = Path(runtime_cache_roots[life_id])
                expected_runtime_cache_wave_root = spec.run_root.with_name(
                    f".{spec.run_root.name}.runtime-cache"
                )
                expected_runtime_cache_root = (
                    expected_runtime_cache_wave_root / life_id
                )
                wave_cache_metadata = expected_runtime_cache_wave_root.lstat()
                life_cache_metadata = expected_runtime_cache_root.lstat()
                selected_runtime_cache_root = raw_runtime_cache_root.resolve(
                    strict=True
                )
                selected_config_cache_root = Path(
                    getattr(config, "runtime_cache_root", "")
                ).resolve(strict=True)
                selected_workspace_root = Path(config.workspace).resolve(
                    strict=True
                )
                expected_workspace_root = (
                    spec.run_root / "workspaces" / life_id
                ).resolve(strict=True)
                selected_run_root = spec.run_root.resolve(strict=True)
                selected_pi_root = Path(config.pi_installation_root).resolve(
                    strict=True
                )
                selected_pi_entrypoint = Path(config.pi_entrypoint).resolve(
                    strict=True
                )
                selected_pi_config_dir = Path(config.pi_config_dir).resolve(
                    strict=True
                )
                expected_cache_environment = runtime_cache_environment_bindings(
                    selected_runtime_cache_root
                )
                selected_long_job_cache_root = Path(
                    long_job_cache_roots[life_id]
                ).resolve(strict=True)
            except (
                AttributeError, KeyError, OSError, RuntimeError, TypeError,
                ValueError,
            ):
                _fail("RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH", life_id)
            long_job_environment = long_job_environments.get(life_id)
            if (
                not raw_runtime_cache_root.is_absolute()
                or raw_runtime_cache_root != expected_runtime_cache_root
                or stat.S_ISLNK(wave_cache_metadata.st_mode)
                or not stat.S_ISDIR(wave_cache_metadata.st_mode)
                or stat.S_ISLNK(life_cache_metadata.st_mode)
                or not stat.S_ISDIR(life_cache_metadata.st_mode)
                or selected_workspace_root != expected_workspace_root
                or getattr(session, "config", None) is not config
                or getattr(config, "node", None) is not runtime_inputs.node
                or getattr(config, "settings", None) is not runtime_inputs.settings
                or getattr(config, "models", None) is not runtime_inputs.models
                or getattr(config, "credential", None) is not runtime_inputs.credential
                or selected_pi_root
                != Path(boundary.pi_runtime_binding[
                    "pi_installation_root"
                ]).resolve(strict=True)
                or selected_pi_entrypoint
                != Path(boundary.pi_runtime_binding[
                    "pi_entrypoint_path"
                ]).resolve(strict=True)
                or selected_pi_config_dir
                != Path(boundary.pi_runtime_binding[
                    "pi_config_dir"
                ]).resolve(strict=True)
                or config.pi_installation_tree_sha256
                != boundary.pi_runtime_binding[
                    "pi_installation_tree_sha256"
                ]
                or selected_runtime_cache_root == selected_run_root
                or selected_runtime_cache_root.is_relative_to(selected_run_root)
                or selected_run_root.is_relative_to(selected_runtime_cache_root)
                or selected_runtime_cache_root == selected_workspace_root
                or selected_runtime_cache_root.is_relative_to(selected_workspace_root)
                or selected_workspace_root.is_relative_to(selected_runtime_cache_root)
                or config.credential.sha256 != boundary.credential_sha256
                or getattr(config.credential, "path", None) != spec.credential_path
                or config.provider != FROZEN_PROVIDER_PROFILE["provider"]
                or config.model != FROZEN_PROVIDER_PROFILE["model"]
                or config.api != FROZEN_PROVIDER_PROFILE["api"]
                or config.base_url.rstrip("/") != FROZEN_PROVIDER_PROFILE["base_url"]
                or config.thinking != FROZEN_PROVIDER_PROFILE["thinking"]
                or config.context_window_tokens
                != boundary.budget["context_tokens_per_life"]
                or getattr(
                    getattr(config, "context_thresholds", None),
                    "checkpoint_tokens", None,
                ) != 300_000
                or getattr(
                    getattr(config, "context_thresholds", None),
                    "finalize_tokens", None,
                ) != 330_000
                or getattr(
                    getattr(config, "context_thresholds", None),
                    "hard_stop_tokens", None,
                ) != boundary.budget["context_input_operational_cap"]
                or config.context_authority_trusted is not True
                or config.context_authority is None
                or config.context_authority.sha256
                != boundary.context_authority_binding["sha256"]
                or config.maximum_output_tokens
                != boundary.budget["maximum_output_tokens_per_provider_request"]
                or config.host_phase_prompt_cap
                != boundary.budget["maximum_host_phase_prompts_per_life"]
                or config.host_context_steer_cap
                != boundary.budget["maximum_host_context_steers_per_life"]
                or config.provider_request_attempt_cap
                != boundary.budget["maximum_provider_request_attempts_per_life"]
                or config.tool_call_cap
                != boundary.budget["maximum_tool_calls_per_life"]
                or type(config.s0_tool_call_cap) is not int
                or config.s0_tool_call_cap != FROZEN_PHASE_TOOL_CALL_CAPS["S0"]
                or type(config.s1_tool_call_cap) is not int
                or config.s1_tool_call_cap != FROZEN_PHASE_TOOL_CALL_CAPS["S1"]
                or getattr(config, "workspace_quota", None)
                is not assembly.workspace_quota
                or getattr(config, "runtime_cache_quota", None)
                is not assembly.runtime_cache_quota
                or selected_config_cache_root != selected_runtime_cache_root
                or type(config.life_wall_timeout_seconds) not in {int, float}
                or int(round(config.life_wall_timeout_seconds * 1_000))
                != boundary.budget["maximum_wall_ms_per_life"]
                or type(config.s0_phase_timeout_seconds) not in {int, float}
                or int(round(config.s0_phase_timeout_seconds * 1_000))
                != FROZEN_PHASE_WALL_MS["S0"]
                or type(config.s1_phase_timeout_seconds) not in {int, float}
                or int(round(config.s1_phase_timeout_seconds * 1_000))
                != FROZEN_PHASE_WALL_MS["S1"]
                or tuple(pin.path.name for pin in config.extensions)
                != ("context-status.ts", "frontier-tools.ts", "lean-tools.ts")
                or not isinstance(config.environment_overlay, Mapping)
                or not isinstance(long_job_environment, Mapping)
                or selected_long_job_cache_root
                != selected_runtime_cache_root
                or any(
                    config.environment_overlay.get(key) != value
                    or long_job_environment.get(key) != value
                    for key, value in expected_cache_environment.items()
                )
                or config.environment_overlay.get("PMW_CAMPAIGN_ID")
                != boundary.campaign_id
                or config.environment_overlay.get("PMW_LIFE_ID") != life_id
                or config.environment_overlay.get("PMW_PI_AUTH_FILE_PATH")
                != str(spec.credential_path)
                or config.environment_overlay.get("PMW_PI_AUTH_FILE_SHA256")
                != boundary.credential_sha256
                or config.environment_overlay.get("PMW_CONTEXT_AUTHORITY_PATH")
                != str(spec.context_authority_path)
                or config.environment_overlay.get("PMW_CONTEXT_AUTHORITY_SHA256")
                != boundary.context_authority_binding["sha256"]
                or config.environment_overlay.get("PMW_CONTEXT_SAFETY_MANIFEST")
                != str(spec.context_safety_path)
                or config.environment_overlay.get(
                    "PMW_CONTEXT_SAFETY_MANIFEST_SHA256"
                )
                != boundary.context_safety_binding["sha256"]
                or config.environment_overlay.get(
                    "PMW_REMOTE_ACTION_DEADLINES_JSON"
                )
                != json.dumps(
                    boundary.manifest["runtime"][
                        "remote_action_deadlines_milliseconds"
                    ],
                    ensure_ascii=False,
                    allow_nan=False,
                    separators=(",", ":"),
                    sort_keys=True,
                )
                or config.environment_overlay.get(
                    "PMW_PROVIDER_TRANSPORT_AUDIT_PATH"
                )
                != str(config.provider_transport_audit_path)
                or config.environment_overlay.get(
                    "PMW_PROVIDER_REQUEST_ATTEMPT_CAP"
                )
                != str(boundary.budget["maximum_provider_request_attempts_per_life"])
                or config.environment_overlay.get("PMW_BASH_OUTPUT_CAP")
                != str(boundary.budget["maximum_bash_retained_output_bytes_per_call"])
                or config.environment_overlay.get(
                    "PMW_BASH_PROJECTION_BYTES_PER_STREAM"
                )
                != str(boundary.budget["bash_projection_bytes_per_stream"])
                or config.environment_overlay.get(
                    "PMW_MAXIMUM_RETAINED_TOOL_OUTPUT_BYTES_PER_LIFE"
                )
                != str(boundary.budget["maximum_retained_tool_output_bytes_per_life"])
                or config.environment_overlay.get(
                    "PMW_TOOL_RESULT_CONTEXT_MAXIMUM_BYTES"
                )
                != str(boundary.budget["maximum_bash_tool_result_bytes"])
                or config.environment_overlay.get(
                    "PMW_TOOL_OUTPUT_READ_MAXIMUM_BYTES"
                )
                != str(boundary.budget["maximum_output_read_slice_bytes"])
                or config.environment_overlay.get(
                    "PMW_TOOL_RESULT_CONTEXT_RESERVE_TOKENS"
                )
                != str(boundary.budget["tool_result_context_reserve_tokens"])
                or config.environment_overlay.get(
                    "PMW_TOOL_RESULT_HARD_STOP_TOKENS"
                )
                != str(boundary.budget["tool_result_hard_stop_tokens"])
                or config.environment_overlay.get(
                    "PMW_EXPECTED_PROVIDER_REASONING_EFFORT"
                )
                != FROZEN_PROVIDER_PROFILE["provider_reasoning_effort"]
                or config.environment_overlay.get("PMW_RUNTIME_CACHE_ROOT")
                != str(selected_runtime_cache_root)
                or config.environment_overlay.get("PMW_TOOL_OUTPUT_DIR")
                != str(config.workspace / ".pmw-tool-output")
                or config.environment_overlay.get("PMW_TOOL_OUTPUT_AUDIT_PATH")
                != str(
                    spec.run_root / "evidence" / life_id
                    / f"{life_id}.tool-output-capture.jsonl"
                )
                or Path(config.provider_transport_audit_path).resolve()
                != (
                    spec.run_root
                    / "evidence"
                    / life_id
                    / f"{life_id}.provider-transport.jsonl"
                ).resolve()
            ):
                _fail("RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH", life_id)
        host_records = getattr(world, "host_records", None)
        audit = getattr(world, "audit", None)
        current_snapshot_ref = getattr(world, "current_snapshot_ref", None)
        if (
            not callable(host_records)
            or not callable(audit)
            or not callable(current_snapshot_ref)
        ):
            _fail("FRESH_WORLD_RUNTIME_INVALID", "host audit unavailable")
        genesis_rows = host_records()
        audited = audit()
        current_snapshot = current_snapshot_ref()
        full_projection_targets = {
            str(row["target_id"])
            for row in boundary.projection["targets"]  # type: ignore[index]
        }
        expected_targets = (
            {str(boundary.fixed_target_id)}
            if boundary.fixed_target_id is not None
            else full_projection_targets
        )
        expected_predecessor: list[Mapping[str, object]] = []
        if spec.treatment in PREDECESSORS:
            try:
                expected_predecessor = list(
                    load_predecessor_import(
                        campaign_pin.root, spec.treatment
                    )["records"]
                )
            except PredecessorImportError as exc:
                _fail("PREDECESSOR_IMPORT_INVALID", exc.code)
        if type(genesis_rows) is not list or any(
            type(row) is not dict or type(row.get("content")) is not dict
            for row in genesis_rows
        ):
            _fail("FRESH_WORLD_RUNTIME_INVALID", "non-object genesis state")
        card_rows = [
            row
            for row in genesis_rows
            if row["content"].get("schema") == "PMW_FRONTIER_TARGET_CARD_1"
        ]
        predecessor_rows = [
            row
            for row in genesis_rows
            if row["content"].get("schema") in PREDECESSOR_SCHEMAS
        ]
        observed_targets = {
            str(row["content"].get("target_id")) for row in card_rows
        }
        if (
            tuple(assembly.eligible_target_ids) != tuple(sorted(expected_targets))
            or not expected_targets.issubset(full_projection_targets)
            or len(genesis_rows)
            != len(expected_targets) + len(expected_predecessor)
            or len(card_rows) != len(expected_targets)
            or len(predecessor_rows) != len(expected_predecessor)
            or len(card_rows) + len(predecessor_rows) != len(genesis_rows)
            or observed_targets != expected_targets
            or sorted(
                _canonical(row["content"]) for row in predecessor_rows
            )
            != sorted(
                _canonical(dict(record)) for record in expected_predecessor
            )
            or type(audited) is not dict
            or audited.get("valid") is not True
            or type(current_snapshot) is not str
            or SNAPSHOT_RE.fullmatch(current_snapshot) is None
            or audited.get("snapshot_ref") != current_snapshot
            or type(audited.get("counts")) is not dict
            or audited["counts"].get("admissions")
            != len(expected_targets) + len(expected_predecessor)
        ):
            _fail("FRESH_WORLD_RUNTIME_INVALID", "non-target genesis state")
        assembly.assert_zero_model_identity()
    except LaunchError:
        raise
    except Exception as exc:
        raise LaunchError(
            "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH", type(exc).__name__
        ) from exc


def _default_coordinator(
    spec: LaunchSpec,
    authorized: AuthorizedLaunch,
    assembly: RuntimeAssemblyLike,
) -> CoordinatorLike:
    if spec.treatment == "C0":
        fixed_target_id = authorized.boundary.fixed_target_id
        if fixed_target_id is None:
            _fail("C0_FIXED_TARGET_COORDINATOR_REQUIRED")
        return FixedTargetCoordinator(
            campaign_id=authorized.boundary.campaign_id,
            projection_sha256=authorized.boundary.projection_sha256,
            world=assembly.world,  # type: ignore[arg-type]
            phase_gate=assembly.phase_gate,  # type: ignore[arg-type]
            broker=assembly.broker,  # type: ignore[arg-type]
            sessions=assembly.sessions,  # type: ignore[arg-type]
            evidence_path=spec.run_root / "evidence" / "wave.json",
            fixed_target_id=fixed_target_id,
        )
    return TwoPhaseCoordinator(
        campaign_id=authorized.boundary.campaign_id,
        projection_sha256=authorized.boundary.projection_sha256,
        world=assembly.world,  # type: ignore[arg-type]
        phase_gate=assembly.phase_gate,  # type: ignore[arg-type]
        broker=assembly.broker,  # type: ignore[arg-type]
        sessions=assembly.sessions,  # type: ignore[arg-type]
        evidence_path=spec.run_root / "evidence" / "wave.json",
    )


def _validate_coordinator(
    spec: LaunchSpec,
    boundary: AuthorizationBoundary,
    assembly: RuntimeAssemblyLike,
    coordinator: CoordinatorLike,
) -> None:
    try:
        sessions = getattr(coordinator, "sessions", None)
        evidence_path = Path(getattr(coordinator, "evidence_path"))
        expected_evidence = spec.run_root / "evidence" / "wave.json"
        if (
            not callable(getattr(coordinator, "run", None))
            or getattr(coordinator, "campaign_id", None) != boundary.campaign_id
            or getattr(coordinator, "projection_sha256", None)
            != boundary.projection_sha256
            or getattr(coordinator, "world", None) is not assembly.world
            or getattr(coordinator, "phase_gate", None) is not assembly.phase_gate
            or getattr(coordinator, "broker", None) is not assembly.broker
            or not isinstance(sessions, Mapping)
            or set(sessions) != set(boundary.life_ids)
            or any(
                sessions[life_id] is not assembly.sessions[life_id]
                for life_id in boundary.life_ids
            )
            or evidence_path.resolve() != expected_evidence.resolve()
            or evidence_path.exists()
            or evidence_path.is_symlink()
        ):
            _fail("COORDINATOR_INVALID")
        if spec.treatment == "C0" and not (
            getattr(coordinator, "enforces_fixed_target", False) is True
            and getattr(coordinator, "fixed_target_id", None)
            == boundary.fixed_target_id
        ):
            _fail("C0_FIXED_TARGET_COORDINATOR_REQUIRED")
        if (
            spec.treatment in {"M01", "M02"}
            and getattr(coordinator, "fixed_target_id", None) is not None
        ):
            _fail("RESEARCH_COORDINATOR_NOT_NEUTRAL")
    except LaunchError:
        raise
    except BaseException as exc:
        raise LaunchError("COORDINATOR_INVALID") from exc


def _consume_authorization(
    spec: LaunchSpec, authorized: AuthorizedLaunch
) -> tuple[
    dict[str, object],
    bytes,
    ConsumedSettlementSeed,
    BaseException | None,
]:
    # Re-derive every external binding after local assembly and immediately
    # before the first process can be started.
    current = _inspect_authorization(spec, require_run_absent=False)
    if (
        current.authorization_sha256 != authorized.authorization_sha256
        or current.boundary != authorized.boundary
    ):
        _fail("LAUNCH_BOUNDARY_CHANGED_DURING_ASSEMBLY")
    consumed_at = _utc_now()
    authorization_ref = current.authorization.get("authorization_ref")
    if type(authorization_ref) is not str:
        _fail("LAUNCH_AUTHORIZATION_INVALID", "authorization_ref")
    consumption_relative_path = spec.consumption_path.relative_to(
        spec.campaign_root
    ).as_posix()
    run_relative_path = spec.run_root.relative_to(spec.campaign_root).as_posix()
    seed = ConsumedSettlementSeed(
        campaign_id=current.boundary.campaign_id,
        treatment=current.boundary.treatment,
        mode=current.boundary.mode,
        git_head=current.boundary.git_head,
        git_tree=current.boundary.git_tree,
        manifest_sha256=current.boundary.manifest_sha256,
        projection_sha256=current.boundary.projection_sha256,
        authorization_ref=authorization_ref,
        authorization_sha256=current.authorization_sha256,
        life_ids=tuple(current.boundary.life_ids),
        fixed_target_id=current.boundary.fixed_target_id,
        isolation_json=_canonical(dict(current.boundary.isolation)),
        budget_json=_canonical(dict(current.boundary.budget)),
        consumed_at=consumed_at,
        consumption_relative_path=consumption_relative_path,
        run_relative_path=run_relative_path,
    )
    value = {
        "schema": CONSUMPTION_SCHEMA,
        "status": "STARTED",
        "campaign_id": current.boundary.campaign_id,
        "treatment": current.boundary.treatment,
        "mode": current.boundary.mode,
        "campaign_git_head": current.boundary.git_head,
        "campaign_git_tree": current.boundary.git_tree,
        "authorization_ref": current.authorization["authorization_ref"],
        "authorization_sha256": current.authorization_sha256,
        "life_ids": list(current.boundary.life_ids),
        "maximum_host_phase_prompts_total": current.boundary.budget[
            "maximum_host_phase_prompts_total"
        ],
        "maximum_provider_request_attempts_total": current.boundary.budget[
            "maximum_provider_request_attempts_total"
        ],
        "provider_request_measurement_point": current.boundary.budget[
            "provider_request_measurement_point"
        ],
        "provider_request_cap_enforcement": current.boundary.budget[
            "provider_request_cap_enforcement"
        ],
        "context_input_operational_cap": current.boundary.budget[
            "context_input_operational_cap"
        ],
        "context_input_gate_method": current.boundary.budget[
            "context_input_gate_method"
        ],
        "provider_usage_measurement_authority": current.boundary.budget[
            "provider_usage_measurement_authority"
        ],
        "consumed_at": consumed_at,
    }
    try:
        raw = _exclusive_json(
            spec.consumption_path,
            value,
            code="AUTHORIZATION_ALREADY_CONSUMED",
        )
        return value, raw, seed, None
    except _ExclusivePersistenceError as exc:
        # O_EXCL succeeded, so this authority is irreversibly consumed even if
        # flush/fsync did not.  Bind the bytes that can actually be recovered
        # from the marker and enter the terminal settlement path without ever
        # starting the provider runtime.
        try:
            observed_raw = _read_regular(
                exc.path,
                label="partial launch consumption",
                maximum_bytes=1 << 20,
                allow_empty=True,
            )
        except BaseException:
            observed_raw = exc.intended_raw
        return (
            value,
            observed_raw,
            seed,
            LaunchError("AUTHORIZATION_CONSUMPTION_PERSISTENCE_FAILED"),
        )


async def _emergency_finish(
    sessions: tuple[object, ...], error: BaseException
) -> None:
    """Best-effort terminal delivery that can never escape settlement.

    The session tuple is captured before consumption.  Reading it back from a
    mutable runtime assembly after a controller failure would let corruption of
    ``assembly.sessions`` suppress the durable settlement path.
    """

    try:
        failure = {
            "code": "AUTHORIZED_LAUNCH_CONTROLLER_FAILURE",
            "detail": _safe_exception_type_name(error),
        }

        async def finish(session: object) -> None:
            try:
                if getattr(session, "_closed", False):
                    return
                method = getattr(session, "finish", None)
                if not callable(method):
                    return
                result = method(classification="RUNTIME_FAILURE", failure=failure)
                if inspect.isawaitable(result):
                    await result
            except BaseException:
                return

        await asyncio.wait_for(
            asyncio.gather(*(finish(session) for session in sessions)),
            timeout=EMERGENCY_FINISH_TIMEOUT_SECONDS,
        )
    except BaseException:
        # Settlement is the irreversible post-consumption obligation.  Even a
        # broken awaitable or event-loop edge in emergency cleanup cannot skip it.
        return


def _tree_sha256(root: Path) -> str:
    resolved = root.resolve(strict=True)
    digest = hashlib.sha256(b"PMW_FRONTIER_RUN_EVIDENCE_TREE_1\0")
    for path in sorted(resolved.rglob("*"), key=lambda item: item.relative_to(resolved).as_posix()):
        relative = path.relative_to(resolved).as_posix().encode("utf-8")
        metadata = path.lstat()
        if stat.S_ISREG(metadata.st_mode):
            kind = b"F"
            payload = _read_regular(
                path,
                label="run evidence",
                maximum_bytes=1 << 30,
                allow_empty=True,
            )
        elif stat.S_ISDIR(metadata.st_mode):
            kind = b"D"
            payload = b""
        elif stat.S_ISLNK(metadata.st_mode):
            kind = b"L"
            payload = os.readlink(path).encode("utf-8", errors="strict")
        else:
            _fail("RUN_EVIDENCE_TREE_UNSAFE", path.name)
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        digest.update(kind)
        digest.update((metadata.st_mode & 0o7777).to_bytes(4, "big"))
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)
    return digest.hexdigest()


def _oauth_usage_observation_summary(
    value: object,
) -> tuple[bool, int | None, dict[str, int]]:
    """Recompute the cap and phase summary from raw provider observations."""

    phase_counts = {"S0": 0, "S1": 0}
    if type(value) is not list:
        return False, None, phase_counts
    maximum: int | None = None
    for ordinal, row in enumerate(value, start=1):
        if type(row) is not dict or set(row) != OAUTH_PROVIDER_USAGE_OBSERVATION_FIELDS:
            return False, None, phase_counts
        numeric_fields = (
            "provider_uncached_input_tokens", "provider_cache_read_tokens",
            "provider_cache_write_tokens", "provider_input_tokens",
            "provider_output_tokens", "provider_total_tokens",
        )
        if any(type(row.get(field)) is not int or row[field] < 0 for field in numeric_fields):
            return False, None, phase_counts
        provider_input = row["provider_input_tokens"]
        provider_total = row["provider_total_tokens"]
        phase = row.get("phase")
        if (
            row.get("schema") != "PMW_PI_OAUTH_PROVIDER_USAGE_OBSERVATION_1"
            or row.get("measurement_authority")
            != PROVIDER_USAGE_MEASUREMENT_AUTHORITY
            or row.get("request_ordinal") != ordinal
            or phase not in phase_counts
            or row.get("provider") != FROZEN_PROVIDER_PROFILE["provider"]
            or row.get("api") != FROZEN_PROVIDER_PROFILE["api"]
            or row.get("model") != FROZEN_PROVIDER_PROFILE["model"]
            or row.get("stop_reason")
            not in {"stop", "length", "toolUse", "error", "aborted", "deferred"}
            or provider_input
            != row["provider_uncached_input_tokens"]
            + row["provider_cache_read_tokens"]
            + row["provider_cache_write_tokens"]
            or provider_total != provider_input + row["provider_output_tokens"]
            or provider_input >= FROZEN_LIMITS["input_tokens_per_provider_request"]
            or type(row.get("assistant_message_sha256")) is not str
            or SHA256_RE.fullmatch(row["assistant_message_sha256"]) is None
        ):
            return False, None, phase_counts
        phase_counts[phase] += 1
        maximum = provider_input if maximum is None else max(maximum, provider_input)
    return True, maximum, phase_counts


def _runtime_accounting(wave: Mapping[str, object] | None) -> dict[str, object]:
    """Aggregate generation, OAuth usage, and Pi logical lifecycles.

    The pre-HTTP transport audit counts generation attempts.  The OAuth usage
    proof is a distinct post-response observation supplied by ``openai-codex``;
    it is deliberately not described as an independent preflight count call.
    Missing per-life evidence never defaults to successful accounting.
    """

    totals = {
        "provider_request_measurement_point": PROVIDER_REQUEST_MEASUREMENT_POINT,
        "oauth_provider_usage_measurement_authority": (
            PROVIDER_USAGE_MEASUREMENT_AUTHORITY
        ),
        "host_phase_prompts": 0,
        "host_context_steers": 0,
        "provider_request_attempts": 0,
        "provider_responses": 0,
        "provider_error_responses": 0,
        "unmatched_provider_request_attempts": 0,
        "oauth_provider_usage_observations": 0,
        "maximum_provider_input_tokens": 0,
        "logical_provider_turn_starts": 0,
        "logical_assistant_responses": 0,
        "logical_assistant_error_responses": 0,
        "unmatched_logical_provider_turns": 0,
        "maximum_observed_host_phase_prompts_per_life": 0,
        "maximum_observed_host_context_steers_per_life": 0,
        "maximum_observed_provider_request_attempts_per_life": 0,
        "maximum_observed_provider_responses_per_life": 0,
        "maximum_observed_oauth_provider_usage_observations_per_life": 0,
        "maximum_observed_logical_provider_turn_starts_per_life": 0,
        "maximum_observed_logical_assistant_responses_per_life": 0,
    }
    if wave is None or type(wave.get("final_results")) is not dict:
        return {**totals, "complete": False}
    rows = wave["final_results"]
    assert type(rows) is dict
    life_ids = wave.get("life_ids")
    complete = (
        type(life_ids) is list
        and all(type(life_id) is str for life_id in life_ids)
        and len(set(life_ids)) == len(life_ids)
        and set(rows) == set(life_ids)
    )
    fields = {
        "host_phase_prompt_count": "host_phase_prompts",
        "host_context_steer_count": "host_context_steers",
        "provider_request_attempt_count": "provider_request_attempts",
        "provider_response_count": "provider_responses",
        "provider_error_response_count": "provider_error_responses",
        "unmatched_provider_request_attempt_count": (
            "unmatched_provider_request_attempts"
        ),
        "logical_provider_turn_start_count": "logical_provider_turn_starts",
        "logical_assistant_response_count": "logical_assistant_responses",
        "logical_assistant_error_response_count": (
            "logical_assistant_error_responses"
        ),
        "unmatched_logical_provider_turn_count": (
            "unmatched_logical_provider_turns"
        ),
    }
    maxima = {
        "host_phase_prompt_count": (
            "maximum_observed_host_phase_prompts_per_life"
        ),
        "host_context_steer_count": (
            "maximum_observed_host_context_steers_per_life"
        ),
        "provider_request_attempt_count": (
            "maximum_observed_provider_request_attempts_per_life"
        ),
        "provider_response_count": "maximum_observed_provider_responses_per_life",
        "logical_provider_turn_start_count": (
            "maximum_observed_logical_provider_turn_starts_per_life"
        ),
        "logical_assistant_response_count": (
            "maximum_observed_logical_assistant_responses_per_life"
        ),
    }
    for row in rows.values():
        if type(row) is not dict:
            complete = False
            continue
        if row.get("provider_request_measurement_point") != PROVIDER_REQUEST_MEASUREMENT_POINT:
            complete = False
            continue
        if row.get("provider_accounting_complete") is not True:
            complete = False
        if (
            row.get("oauth_provider_usage_measurement_authority")
            != PROVIDER_USAGE_MEASUREMENT_AUTHORITY
            or row.get("oauth_provider_usage_accounting_complete") is not True
        ):
            complete = False
        for source, target in fields.items():
            value = row.get(source)
            if type(value) is not int or value < 0:
                complete = False
                continue
            totals[target] += value
            maximum_target = maxima.get(source)
            if maximum_target is not None:
                totals[maximum_target] = max(totals[maximum_target], value)
        usage = row.get("oauth_provider_usage_accounting")
        observations = row.get("oauth_provider_usage_observations")
        if type(usage) is not dict or type(observations) is not list:
            complete = False
            continue
        usage_count = usage.get("provider_usage_observation_count")
        maximum_input = usage.get("maximum_provider_input_tokens")
        observations_valid, observed_maximum, observed_phase_counts = (
            _oauth_usage_observation_summary(observations)
        )
        if (
            usage.get("schema") != "PMW_PI_OAUTH_PROVIDER_USAGE_ACCOUNTING_1"
            or usage.get("measurement_authority")
            != PROVIDER_USAGE_MEASUREMENT_AUTHORITY
            or type(usage_count) is not int
            or usage_count < 0
            or len(observations) != usage_count
            or not observations_valid
            or maximum_input != observed_maximum
            or usage.get("latest_provider_usage")
            != (observations[-1] if observations else None)
            or usage.get("phase_provider_usage_observations")
            != observed_phase_counts
            or usage.get("complete") is not True
        ):
            complete = False
        else:
            totals["oauth_provider_usage_observations"] += usage_count
            totals[
                "maximum_observed_oauth_provider_usage_observations_per_life"
            ] = max(
                totals[
                    "maximum_observed_oauth_provider_usage_observations_per_life"
                ],
                usage_count,
            )
            if maximum_input is not None:
                totals["maximum_provider_input_tokens"] = max(
                    totals["maximum_provider_input_tokens"], maximum_input
                )
    return {**totals, "complete": complete}


def _schema_safe_runtime_accounting(
    value: Mapping[str, object],
) -> tuple[dict[str, object], bool]:
    """Project aggregate counters into the settlement schema's safe range."""

    fallback = _runtime_accounting(None)
    total_small = {
        "host_phase_prompts",
        "host_context_steers",
    }
    per_life_small = {
        "maximum_observed_host_phase_prompts_per_life",
        "maximum_observed_host_context_steers_per_life",
    }
    per_life_large = {
        "maximum_observed_provider_request_attempts_per_life",
        "maximum_observed_provider_responses_per_life",
        "maximum_observed_oauth_provider_usage_observations_per_life",
        "maximum_observed_logical_provider_turn_starts_per_life",
        "maximum_observed_logical_assistant_responses_per_life",
    }
    measurement_fields = {
        "provider_request_measurement_point": PROVIDER_REQUEST_MEASUREMENT_POINT,
        "oauth_provider_usage_measurement_authority": (
            PROVIDER_USAGE_MEASUREMENT_AUTHORITY
        ),
    }
    try:
        normalized = json.loads(_canonical(dict(value)).decode("utf-8"))
        if set(normalized) != set(fallback):
            return fallback, False
        if any(normalized.get(key) != expected for key, expected in measurement_fields.items()):
            return fallback, False
        if type(normalized.get("complete")) is not bool:
            return fallback, False
        for key, item in normalized.items():
            if key in measurement_fields or key == "complete":
                continue
            if type(item) is not int or item < 0:
                return fallback, False
            upper = (
                8
                if key in total_small
                else 2
                if key in per_life_small
                else 100_000
                if key in per_life_large
                else 400_000
            )
            if item > upper:
                return fallback, False
        return normalized, True
    except BaseException:
        return fallback, False


def _validate_clean_life_accounting(
    boundary: AuthorizationBoundary,
    row: Mapping[str, object],
    *,
    life_id: str,
) -> None:
    """Validate each successful life before totals can hide disagreement."""

    integer_fields = (
        "prompt_count",
        "host_phase_prompt_count",
        "host_context_steer_count",
        "provider_request_attempt_count",
        "provider_response_count",
        "provider_error_response_count",
        "unmatched_provider_request_attempt_count",
        "logical_provider_turn_start_count",
        "logical_assistant_response_count",
        "logical_assistant_error_response_count",
        "unmatched_logical_provider_turn_count",
    )
    if any(type(row.get(field)) is not int or row[field] < 0 for field in integer_fields):
        _fail("COORDINATOR_RECEIPT_INVALID", f"life accounting type:{life_id}")

    phase_prompts = row["host_phase_prompt_count"]
    steers = row["host_context_steer_count"]
    provider_attempts = row["provider_request_attempt_count"]
    usage_accounting = row.get("oauth_provider_usage_accounting")
    raw_usage_observations = row.get("oauth_provider_usage_observations")
    usage_observations = (
        usage_accounting.get("provider_usage_observation_count")
        if type(usage_accounting) is dict
        else None
    )
    observations_valid, observed_maximum, observed_phase_counts = (
        _oauth_usage_observation_summary(raw_usage_observations)
    )
    logical_attempts = row["logical_provider_turn_start_count"]
    if (
        row.get("provider_request_measurement_point")
        != PROVIDER_REQUEST_MEASUREMENT_POINT
        or row.get("oauth_provider_usage_measurement_authority")
        != PROVIDER_USAGE_MEASUREMENT_AUTHORITY
        or row["prompt_count"] != phase_prompts
        or phase_prompts
        != boundary.budget["maximum_host_phase_prompts_per_life"]
        or steers > boundary.budget["maximum_host_context_steers_per_life"]
        or not phase_prompts
        <= provider_attempts
        <= boundary.budget["maximum_provider_request_attempts_per_life"]
        or row["provider_response_count"] != provider_attempts
        or row["provider_error_response_count"] != 0
        or row["unmatched_provider_request_attempt_count"] != 0
        or row.get("provider_accounting_complete") is not True
        or type(usage_observations) is not int
        or usage_observations != provider_attempts
        or not observations_valid
        or type(usage_accounting) is not dict
        or usage_accounting.get("maximum_provider_input_tokens")
        != observed_maximum
        or (
            observed_maximum is not None
            and observed_maximum
            >= boundary.budget["maximum_input_tokens_per_provider_request"]
        )
        or usage_accounting.get("phase_provider_usage_observations")
        != observed_phase_counts
        or row.get("oauth_provider_usage_accounting_complete") is not True
        or type(row.get("oauth_provider_usage_observations")) is not list
        or len(row["oauth_provider_usage_observations"]) != usage_observations
        or logical_attempts != provider_attempts
        or row["logical_assistant_response_count"] != logical_attempts
        or row["logical_assistant_error_response_count"] != 0
        or row["unmatched_logical_provider_turn_count"] != 0
    ):
        _fail("COORDINATOR_RECEIPT_INVALID", f"life accounting:{life_id}")


def _failed_closed_resource_accounting(code: str) -> dict[str, object]:
    return {
        "schema": "PMW_FRONTIER_RETAINED_EVIDENCE_SETTLEMENT_3",
        "status": "FAILED_CLOSED",
        "failure_codes": [code],
        "artifact_retention": None,
        "long_job_retention": None,
        "verifier_retention": None,
        "tool_output_retention": None,
        "workspace_quota": None,
        "runtime_cache_quota": None,
    }


def _resource_accounting_record(assembly: RuntimeAssemblyLike) -> dict[str, object]:

    try:
        value = getattr(assembly, "resource_settlement", None)
        if type(value) is not dict and not isinstance(value, Mapping):
            return _failed_closed_resource_accounting("RESOURCE_SETTLEMENT_MISSING")
        normalized = json.loads(_canonical(dict(value)).decode("utf-8"))
        fields = {
            "schema",
            "status",
            "failure_codes",
            "artifact_retention",
            "long_job_retention",
            "verifier_retention",
            "tool_output_retention",
            "workspace_quota",
            "runtime_cache_quota",
        }
        failures = normalized.get("failure_codes")
        if (
            set(normalized) != fields
            or normalized.get("schema")
            != "PMW_FRONTIER_RETAINED_EVIDENCE_SETTLEMENT_3"
            or normalized.get("status") not in {"PASS", "FAILED_CLOSED"}
            or type(failures) is not list
            or len(failures) > 32
            or len(failures) != len(set(failures))
            or any(
                type(code) is not str or not 1 <= len(code) <= 240
                for code in failures
            )
            or any(
                normalized.get(field) is not None
                and type(normalized.get(field)) is not dict
                for field in (
                    "artifact_retention",
                    "long_job_retention",
                    "verifier_retention",
                    "tool_output_retention",
                    "workspace_quota",
                    "runtime_cache_quota",
                )
            )
        ):
            return _failed_closed_resource_accounting("RESOURCE_SETTLEMENT_MALFORMED")
        return normalized
    except BaseException:
        return _failed_closed_resource_accounting("RESOURCE_SETTLEMENT_MALFORMED")


def _failed_closed_coordination_accounting(
    life_ids: tuple[str, ...],
) -> dict[str, object]:
    failed_rows = {
        life_id: {
            "status": "ROUTE_PENDING",
            "orientation_snapshot_ref": None,
            "orientation_page_count": 0,
            "orientation_record_count": 0,
            "last_fully_read_snapshot_ref": None,
            "delta_poll_count": 0,
            "filtered_delta_poll_count": 0,
            "delta_read_in_progress": False,
        }
        for life_id in life_ids
    }
    return {
        "schema": "PMW_FRONTIER_COORDINATION_ACCOUNTING_1",
        "status": "FAILED_CLOSED",
        "failure_life_ids": list(life_ids),
        "read_watermark_semantics": (
            "ONLY_COMPLETED_UNFILTERED_READS_ADVANCE_NEVER_MUTATION_SNAPSHOTS"
        ),
        "life_results": failed_rows,
    }


def _coordination_accounting_record(
    authority: object,
    boundary: AuthorizationBoundary,
) -> dict[str, object]:
    """Snapshot host-owned coordination telemetry without escaping settlement.

    A missing, throwing, or non-canonical authority summary is converted into
    an explicit failed-closed record for every authorized life.  The strict
    validator below still decides whether the treatment may settle cleanly.
    """

    failed_closed = _failed_closed_coordination_accounting(boundary.life_ids)
    try:
        summary = getattr(authority, "coordination_summary", None)
        if not callable(summary):
            return failed_closed
        value = summary()
        if type(value) is not dict and not isinstance(value, Mapping):
            return failed_closed
        normalized = json.loads(_canonical(dict(value)).decode("utf-8"))
        _validate_coordination_accounting(
            boundary,
            normalized,
            require_pass=False,
        )
        return normalized
    except BaseException:
        return failed_closed


def _validate_coordination_accounting(
    boundary: AuthorizationBoundary,
    value: Mapping[str, object],
    *,
    require_pass: bool,
) -> None:
    aggregate_fields = {
        "schema",
        "status",
        "failure_life_ids",
        "read_watermark_semantics",
        "life_results",
    }
    row_fields = {
        "status",
        "orientation_snapshot_ref",
        "orientation_page_count",
        "orientation_record_count",
        "last_fully_read_snapshot_ref",
        "delta_poll_count",
        "filtered_delta_poll_count",
        "delta_read_in_progress",
    }
    expected_lives = set(boundary.life_ids)
    failures = value.get("failure_life_ids")
    rows = value.get("life_results")
    if (
        set(value) != aggregate_fields
        or value.get("schema") != "PMW_FRONTIER_COORDINATION_ACCOUNTING_1"
        or value.get("status") not in {"PASS", "FAILED_CLOSED"}
        or value.get("read_watermark_semantics")
        != "ONLY_COMPLETED_UNFILTERED_READS_ADVANCE_NEVER_MUTATION_SNAPSHOTS"
        or type(failures) is not list
        or any(type(life_id) is not str for life_id in failures)
        or len(failures) != len(set(failures))
        or failures != sorted(failures)
        or set(failures) - expected_lives
        or type(rows) is not dict
        or set(rows) != expected_lives
    ):
        _fail("COORDINATION_ACCOUNTING_FAILED", "aggregate")

    observed_failures: list[str] = []
    for life_id in boundary.life_ids:
        row = rows.get(life_id)
        if type(row) is not dict or set(row) != row_fields:
            _fail("COORDINATION_ACCOUNTING_FAILED", f"row:{life_id}")
        status = row.get("status")
        orientation_ref = row.get("orientation_snapshot_ref")
        last_read_ref = row.get("last_fully_read_snapshot_ref")
        page_count = row.get("orientation_page_count")
        record_count = row.get("orientation_record_count")
        delta_count = row.get("delta_poll_count")
        filtered_count = row.get("filtered_delta_poll_count")
        delta_in_progress = row.get("delta_read_in_progress")
        if (
            status
            not in {"ROUTE_PENDING", "ROUTE_COMMITTED", "ORIENTATION_IN_PROGRESS", "LIVE"}
            or (
                orientation_ref is not None
                and (
                    type(orientation_ref) is not str
                    or SNAPSHOT_RE.fullmatch(orientation_ref) is None
                )
            )
            or (
                last_read_ref is not None
                and (
                    type(last_read_ref) is not str
                    or SNAPSHOT_RE.fullmatch(last_read_ref) is None
                )
            )
            or any(
                type(counter) is not int or not 0 <= counter <= 100_000
                for counter in (
                    page_count,
                    record_count,
                    delta_count,
                    filtered_count,
                )
            )
            or filtered_count > delta_count
            or type(delta_in_progress) is not bool
        ):
            _fail("COORDINATION_ACCOUNTING_FAILED", f"semantics:{life_id}")
        if status in {"ROUTE_PENDING", "ROUTE_COMMITTED"} and (
            orientation_ref is not None
            or page_count != 0
            or record_count != 0
            or last_read_ref is not None
        ):
            _fail("COORDINATION_ACCOUNTING_FAILED", f"pre-orientation:{life_id}")
        if status == "ORIENTATION_IN_PROGRESS" and (
            type(orientation_ref) is not str
            or page_count < 1
            or last_read_ref is not None
        ):
            _fail("COORDINATION_ACCOUNTING_FAILED", f"orientation:{life_id}")
        if status == "LIVE" and (
            type(orientation_ref) is not str
            or page_count < 1
            or record_count < 1
            or type(last_read_ref) is not str
        ):
            _fail("COORDINATION_ACCOUNTING_FAILED", f"live:{life_id}")
        if status != "LIVE" or delta_in_progress:
            observed_failures.append(life_id)

    observed_failures.sort()
    expected_status = "PASS" if not observed_failures else "FAILED_CLOSED"
    if failures != observed_failures or value.get("status") != expected_status:
        _fail("COORDINATION_ACCOUNTING_FAILED", "aggregate/status mismatch")
    if require_pass and expected_status != "PASS":
        _fail("COORDINATION_ACCOUNTING_FAILED", "successful wave not coordinated")


def _validate_resource_accounting(
    spec: LaunchSpec,
    boundary: AuthorizationBoundary,
    value: Mapping[str, object],
) -> None:
    if (
        set(value) != {
            "schema", "status", "failure_codes", "artifact_retention",
            "long_job_retention", "verifier_retention",
            "tool_output_retention", "workspace_quota", "runtime_cache_quota",
        }
        or value.get("schema")
        != "PMW_FRONTIER_RETAINED_EVIDENCE_SETTLEMENT_3"
        or value.get("status") != "PASS"
        or value.get("failure_codes") != []
    ):
        _fail("RESOURCE_ACCOUNTING_FAILED", "aggregate")
    expected_lives = set(boundary.life_ids)

    artifact = value.get("artifact_retention")
    artifact_lives = artifact.get("life_results") if type(artifact) is dict else None
    artifact_integrity = (
        artifact.get("integrity_audit") if type(artifact) is dict else None
    )
    if (
        type(artifact) is not dict
        or set(artifact) != {
            "schema", "status", "accounting_basis",
            "maximum_artifact_bytes_per_submission",
            "maximum_retained_bytes_per_life", "integrity_audit",
            "life_results",
        }
        or artifact.get("schema") != "PMW_FRONTIER_ARTIFACT_RETENTION_SUMMARY_1"
        or artifact.get("status") != "PASS"
        or artifact.get("accounting_basis")
        != boundary.budget["artifact_retention_accounting_basis"]
        or artifact.get("maximum_artifact_bytes_per_submission")
        != boundary.budget["maximum_artifact_bytes_per_submission"]
        or artifact.get("maximum_retained_bytes_per_life")
        != boundary.budget["maximum_retained_artifact_bytes_per_life"]
        or type(artifact_lives) is not dict
        or set(artifact_lives) != expected_lives
        or type(artifact_integrity) is not dict
        or set(artifact_integrity) != {
            "schema", "status", "failure_codes", "failed_life_ids",
            "expected_receipt_count", "validated_receipt_count",
            "expected_object_count", "validated_object_count",
            "bounded_no_follow_validation",
        }
        or artifact_integrity.get("schema")
        != "PMW_FRONTIER_ARTIFACT_INTEGRITY_AUDIT_1"
        or artifact_integrity.get("status") != "PASS"
        or artifact_integrity.get("failure_codes") != []
        or artifact_integrity.get("failed_life_ids") != []
        or artifact_integrity.get("bounded_no_follow_validation") is not True
        or type(artifact_integrity.get("expected_receipt_count")) is not int
        or artifact_integrity.get("expected_receipt_count") < 0
        or artifact_integrity.get("validated_receipt_count")
        != artifact_integrity.get("expected_receipt_count")
        or type(artifact_integrity.get("expected_object_count")) is not int
        or artifact_integrity.get("expected_object_count") < 0
        or artifact_integrity.get("validated_object_count")
        != artifact_integrity.get("expected_object_count")
        or any(
            type(row) is not dict
            or set(row) != {
                "captured_payload_bytes_charged", "successful_capture_count",
                "maximum_retained_bytes", "integrity_status", "within_limit",
            }
            or type(row.get("captured_payload_bytes_charged")) is not int
            or not 0 <= row["captured_payload_bytes_charged"]
            <= boundary.budget["maximum_retained_artifact_bytes_per_life"]
            or type(row.get("successful_capture_count")) is not int
            or row.get("successful_capture_count") < 0
            or row.get("maximum_retained_bytes")
            != boundary.budget["maximum_retained_artifact_bytes_per_life"]
            or row.get("integrity_status") != "PASS"
            or row.get("within_limit") is not True
            for row in artifact_lives.values()
        )
    ):
        _fail("RESOURCE_ACCOUNTING_FAILED", "artifacts")

    jobs = value.get("long_job_retention")
    job_lives = jobs.get("life_results") if type(jobs) is dict else None
    if (
        type(jobs) is not dict
        or set(jobs) != {
            "schema", "maximum_output_bytes_per_job",
            "maximum_retained_output_bytes_per_life", "life_results",
        }
        or jobs.get("schema") != "PMW_FRONTIER_LONG_JOB_RETENTION_SUMMARY_1"
        or jobs.get("maximum_output_bytes_per_job")
        != boundary.budget["maximum_long_job_output_bytes_per_job"]
        or jobs.get("maximum_retained_output_bytes_per_life")
        != boundary.budget["maximum_retained_long_job_output_bytes_per_life"]
        or type(job_lives) is not dict
        or set(job_lives) != expected_lives
        or any(
            type(row) is not dict
            or set(row) != {
                "retained_output_bytes", "job_count",
                "maximum_retained_output_bytes", "cleanup_status",
                "cleanup_failure_job_ids", "evidence_integrity_status",
                "evidence_integrity_failure_job_ids", "within_limit",
            }
            or type(row.get("retained_output_bytes")) is not int
            or not 0 <= row["retained_output_bytes"]
            <= boundary.budget[
                "maximum_retained_long_job_output_bytes_per_life"
            ]
            or type(row.get("job_count")) is not int
            or row.get("job_count") < 0
            or row.get("maximum_retained_output_bytes")
            != boundary.budget[
                "maximum_retained_long_job_output_bytes_per_life"
            ]
            or row.get("cleanup_status") != "PASS"
            or row.get("cleanup_failure_job_ids") != []
            or row.get("evidence_integrity_status") != "PASS"
            or row.get("evidence_integrity_failure_job_ids") != []
            or row.get("within_limit") is not True
            for row in job_lives.values()
        )
    ):
        _fail("RESOURCE_ACCOUNTING_FAILED", "long jobs")

    verifier = value.get("verifier_retention")
    verifier_lives = (
        verifier.get("life_results") if type(verifier) is dict else None
    )
    if (
        type(verifier) is not dict
        or set(verifier) != {
            "schema", "maximum_calls_per_life",
            "maximum_output_bytes_per_call",
            "maximum_retained_logical_output_bytes_per_life", "life_results",
        }
        or verifier.get("schema")
        != "PMW_FRONTIER_VERIFIER_RETENTION_SUMMARY_1"
        or verifier.get("maximum_calls_per_life")
        != boundary.budget["maximum_verifier_calls_per_life"]
        or verifier.get("maximum_output_bytes_per_call")
        != boundary.budget["maximum_verifier_output_bytes_per_call"]
        or verifier.get("maximum_retained_logical_output_bytes_per_life")
        != boundary.budget["maximum_retained_verifier_output_bytes_per_life"]
        or type(verifier_lives) is not dict
        or set(verifier_lives) != expected_lives
        or any(
            type(row) is not dict
            or set(row) != {
                "verifier_call_attempts", "retained_logical_output_bytes",
                "maximum_retained_logical_output_bytes", "apparatus_status",
                "apparatus_failure_codes", "evidence_integrity_status",
                "evidence_integrity_failure_codes", "within_limit",
            }
            or type(row.get("verifier_call_attempts")) is not int
            or not 0 <= row["verifier_call_attempts"]
            <= boundary.budget["maximum_verifier_calls_per_life"]
            or type(row.get("retained_logical_output_bytes")) is not int
            or not 0 <= row["retained_logical_output_bytes"]
            <= boundary.budget[
                "maximum_retained_verifier_output_bytes_per_life"
            ]
            or row.get("maximum_retained_logical_output_bytes")
            != boundary.budget[
                "maximum_retained_verifier_output_bytes_per_life"
            ]
            or row.get("apparatus_status") != "PASS"
            or row.get("apparatus_failure_codes") != []
            or row.get("evidence_integrity_status") != "PASS"
            or row.get("evidence_integrity_failure_codes") != []
            or row.get("within_limit") is not True
            for row in verifier_lives.values()
        )
    ):
        _fail("RESOURCE_ACCOUNTING_FAILED", "verifiers")

    tool_output = value.get("tool_output_retention")
    tool_output_lives = (
        tool_output.get("life_results") if type(tool_output) is dict else None
    )
    if (
        type(tool_output) is not dict
        or set(tool_output) != {
            "schema", "status", "accounting_basis",
            "maximum_retained_output_bytes_per_life", "failed_life_ids",
            "life_results",
        }
        or tool_output.get("schema")
        != "PMW_FRONTIER_TOOL_OUTPUT_RETENTION_SUMMARY_1"
        or tool_output.get("status") != "PASS"
        or tool_output.get("accounting_basis")
        != "PHYSICAL_PROTECTED_WORKSPACE_FILE_BYTES"
        or tool_output.get("maximum_retained_output_bytes_per_life")
        != boundary.budget["maximum_retained_tool_output_bytes_per_life"]
        or tool_output.get("failed_life_ids") != []
        or type(tool_output_lives) is not dict
        or set(tool_output_lives) != expected_lives
        or any(
            type(row) is not dict
            or set(row) != {
                "status", "failure_codes", "retained_output_bytes",
                "output_file_count", "maximum_retained_output_bytes",
                "manifest_sha256", "capture_audit_present",
                "capture_receipt_count", "capture_receipt_bytes",
                "capture_audit_sha256", "capture_audit_chain_head",
                "census_matches_capture_audit", "within_limit",
            }
            or row.get("status") != "PASS"
            or row.get("failure_codes") != []
            or type(row.get("retained_output_bytes")) is not int
            or not 0 <= row["retained_output_bytes"]
            <= boundary.budget["maximum_retained_tool_output_bytes_per_life"]
            or type(row.get("output_file_count")) is not int
            or row.get("output_file_count") < 0
            or row.get("maximum_retained_output_bytes")
            != boundary.budget["maximum_retained_tool_output_bytes_per_life"]
            or type(row.get("manifest_sha256")) is not str
            or SHA256_RE.fullmatch(row["manifest_sha256"]) is None
            or row.get("capture_audit_present") is not True
            or type(row.get("capture_receipt_count")) is not int
            or row["capture_receipt_count"] < 0
            or type(row.get("capture_receipt_bytes")) is not int
            or row["capture_receipt_bytes"] < 0
            or row.get("capture_receipt_count") != row.get("output_file_count")
            or row.get("capture_receipt_bytes")
            != row.get("retained_output_bytes")
            or type(row.get("capture_audit_sha256")) is not str
            or SHA256_RE.fullmatch(row["capture_audit_sha256"]) is None
            or type(row.get("capture_audit_chain_head")) is not str
            or SHA256_RE.fullmatch(row["capture_audit_chain_head"]) is None
            or row.get("census_matches_capture_audit") is not True
            or row.get("within_limit") is not True
            for row in tool_output_lives.values()
        )
    ):
        _fail("RESOURCE_ACCOUNTING_FAILED", "tool output")

    workspace = value.get("workspace_quota")
    workspace_lives = (
        workspace.get("life_results") if type(workspace) is dict else None
    )
    if (
        type(workspace) is not dict
        or set(workspace) != {
            "schema", "settled_at", "limits", "life_results",
            "settlement_sha256",
        }
        or workspace.get("schema")
        != "PMW_FRONTIER_WORKSPACE_QUOTA_WAVE_SETTLEMENT_1"
        or workspace.get("limits") != FROZEN_WORKSPACE_LIMIT_RECORD
        or type(workspace.get("settlement_sha256")) is not str
        or SHA256_RE.fullmatch(workspace["settlement_sha256"]) is None
        or type(workspace_lives) is not dict
        or set(workspace_lives) != expected_lives
    ):
        _fail("RESOURCE_ACCOUNTING_FAILED", "workspace")
    _timestamp(workspace.get("settled_at"), label="workspace settled_at")
    assert type(workspace_lives) is dict
    for life_id, row in workspace_lives.items():
        if type(row) is not dict or set(row) != {
            "schema", "life_id", "status", "workspace_root", "limits",
            "allowed_external_symlinks", "audit_count", "audit_chain_head",
            "high_water", "first_failure", "latest_audit", "settled_at",
            "audit_chain_verification", "settlement_sha256",
        }:
            _fail("RESOURCE_ACCOUNTING_FAILED", f"workspace row:{life_id}")
        verification = row.get("audit_chain_verification")
        high_water = row.get("high_water")
        latest = row.get("latest_audit")
        allowed = row.get("allowed_external_symlinks")
        count = row.get("audit_count")
        chain_head = row.get("audit_chain_head")
        expected_root = str((spec.run_root / "workspaces" / life_id).resolve())
        if (
            row.get("schema") != "PMW_FRONTIER_WORKSPACE_QUOTA_SETTLEMENT_1"
            or row.get("life_id") != life_id
            or row.get("status") != "PASS"
            or row.get("workspace_root") != expected_root
            or row.get("limits") != FROZEN_WORKSPACE_LIMIT_RECORD
            or type(allowed) is not dict
            or any(type(key) is not str or type(target) is not str
                   for key, target in allowed.items())
            or type(count) is not int
            or count <= 0
            or type(chain_head) is not str
            or SHA256_RE.fullmatch(chain_head) is None
            or row.get("first_failure") is not None
            or type(row.get("settlement_sha256")) is not str
            or SHA256_RE.fullmatch(row["settlement_sha256"]) is None
            or type(verification) is not dict
            or set(verification) != {
                "schema", "status", "life_id", "audit_count",
                "audit_chain_head", "audit_log_sha256",
            }
            or verification.get("schema")
            != "PMW_FRONTIER_WORKSPACE_AUDIT_CHAIN_VERIFICATION_1"
            or verification.get("status") != "PASS"
            or verification.get("life_id") != life_id
            or verification.get("audit_count") != count
            or verification.get("audit_chain_head") != chain_head
            or type(verification.get("audit_log_sha256")) is not str
            or SHA256_RE.fullmatch(verification["audit_log_sha256"]) is None
            or type(high_water) is not dict
            or set(high_water) != {
                "total_bytes", "entry_count", "largest_file_bytes"
            }
            or any(type(high_water.get(key)) is not int for key in high_water)
            or not 0 <= high_water["total_bytes"]
            <= boundary.budget["maximum_workspace_total_bytes_per_life"]
            or not 0 <= high_water["entry_count"]
            <= boundary.budget["maximum_workspace_entries_per_life"]
            or not 0 <= high_water["largest_file_bytes"]
            <= boundary.budget["maximum_workspace_file_bytes"]
        ):
            _fail("RESOURCE_ACCOUNTING_FAILED", f"workspace semantics:{life_id}")
        _timestamp(row.get("settled_at"), label=f"workspace life settled_at:{life_id}")
        if type(latest) is not dict or set(latest) != {
            "schema", "life_id", "ordinal", "observed_at", "trigger",
            "status", "limits", "usage", "failure_code", "failure_detail",
            "previous_audit_sha256", "audit_sha256",
        }:
            _fail("RESOURCE_ACCOUNTING_FAILED", f"workspace latest:{life_id}")
        usage = latest.get("usage")
        previous = latest.get("previous_audit_sha256")
        if (
            latest.get("schema") != "PMW_FRONTIER_WORKSPACE_AUDIT_1"
            or latest.get("life_id") != life_id
            or latest.get("ordinal") != count
            or latest.get("status") != "PASS"
            or latest.get("limits") != FROZEN_WORKSPACE_LIMIT_RECORD
            or latest.get("failure_code") is not None
            or latest.get("failure_detail") is not None
            or latest.get("audit_sha256") != chain_head
            or (count == 1 and previous is not None)
            or (
                count > 1
                and (
                    type(previous) is not str
                    or SHA256_RE.fullmatch(previous) is None
                )
            )
            or type(usage) is not dict
            or set(usage) != {
                "total_bytes", "entry_count", "regular_file_count",
                "directory_count", "allowed_symlink_count",
                "largest_file_bytes", "largest_file_path",
                "tree_metadata_sha256",
            }
            or any(
                type(usage.get(key)) is not int or usage[key] < 0
                for key in (
                    "total_bytes", "entry_count", "regular_file_count",
                    "directory_count", "allowed_symlink_count",
                    "largest_file_bytes",
                )
            )
            or usage["total_bytes"] > high_water["total_bytes"]
            or usage["entry_count"] > high_water["entry_count"]
            or usage["largest_file_bytes"] > high_water["largest_file_bytes"]
            or usage["allowed_symlink_count"] != len(allowed)
            or type(usage.get("tree_metadata_sha256")) is not str
            or SHA256_RE.fullmatch(usage["tree_metadata_sha256"]) is None
            or (
                usage.get("largest_file_path") is not None
                and type(usage.get("largest_file_path")) is not str
            )
        ):
            _fail("RESOURCE_ACCOUNTING_FAILED", f"workspace audit:{life_id}")
        _timestamp(latest.get("observed_at"), label=f"workspace audit time:{life_id}")

    runtime_cache = value.get("runtime_cache_quota")
    cache_lives = (
        runtime_cache.get("life_results")
        if type(runtime_cache) is dict else None
    )
    if (
        type(runtime_cache) is not dict
        or set(runtime_cache) != {
            "schema", "settled_at", "limits", "life_results",
            "settlement_sha256",
        }
        or runtime_cache.get("schema")
        != "PMW_FRONTIER_RUNTIME_CACHE_QUOTA_WAVE_SETTLEMENT_1"
        or runtime_cache.get("limits") != FROZEN_RUNTIME_CACHE_LIMIT_RECORD
        or type(runtime_cache.get("settlement_sha256")) is not str
        or SHA256_RE.fullmatch(runtime_cache["settlement_sha256"]) is None
        or type(cache_lives) is not dict
        or set(cache_lives) != expected_lives
    ):
        _fail("RESOURCE_ACCOUNTING_FAILED", "runtime cache")
    _timestamp(
        runtime_cache.get("settled_at"), label="runtime cache settled_at"
    )
    assert type(cache_lives) is dict
    for life_id, row in cache_lives.items():
        if type(row) is not dict or set(row) != {
            "schema", "life_id", "status", "runtime_cache_root", "limits",
            "audit_count", "audit_chain_head", "high_water",
            "observed_churn_events", "maximum_churn_events_per_audit",
            "first_failure", "latest_audit", "settled_at",
            "audit_chain_verification", "settlement_sha256",
        }:
            _fail("RESOURCE_ACCOUNTING_FAILED", f"runtime cache row:{life_id}")
        verification = row.get("audit_chain_verification")
        high_water = row.get("high_water")
        latest = row.get("latest_audit")
        count = row.get("audit_count")
        chain_head = row.get("audit_chain_head")
        expected_root = str((
            spec.run_root.with_name(f".{spec.run_root.name}.runtime-cache")
            / life_id
        ).resolve())
        if (
            row.get("schema")
            != "PMW_FRONTIER_RUNTIME_CACHE_QUOTA_SETTLEMENT_1"
            or row.get("life_id") != life_id
            or row.get("status") != "PASS"
            or row.get("runtime_cache_root") != expected_root
            or row.get("limits") != FROZEN_RUNTIME_CACHE_LIMIT_RECORD
            or type(count) is not int
            or count <= 0
            or type(chain_head) is not str
            or SHA256_RE.fullmatch(chain_head) is None
            or row.get("first_failure") is not None
            or type(row.get("settlement_sha256")) is not str
            or SHA256_RE.fullmatch(row["settlement_sha256"]) is None
            or type(row.get("observed_churn_events")) is not int
            or row["observed_churn_events"] < 0
            or type(row.get("maximum_churn_events_per_audit")) is not int
            or row["maximum_churn_events_per_audit"] < 0
            or type(verification) is not dict
            or set(verification) != {
                "schema", "status", "life_id", "audit_count",
                "audit_chain_head", "audit_log_sha256",
            }
            or verification.get("schema")
            != "PMW_FRONTIER_RUNTIME_CACHE_AUDIT_CHAIN_VERIFICATION_1"
            or verification.get("status") != "PASS"
            or verification.get("life_id") != life_id
            or verification.get("audit_count") != count
            or verification.get("audit_chain_head") != chain_head
            or type(verification.get("audit_log_sha256")) is not str
            or SHA256_RE.fullmatch(verification["audit_log_sha256"]) is None
            or type(high_water) is not dict
            or set(high_water) != {
                "total_bytes", "entry_count", "largest_file_bytes"
            }
            or any(type(high_water.get(key)) is not int for key in high_water)
            or not 0 <= high_water["total_bytes"]
            <= boundary.budget["maximum_runtime_cache_total_bytes_per_life"]
            or not 0 <= high_water["entry_count"]
            <= boundary.budget["maximum_runtime_cache_entries_per_life"]
            or not 0 <= high_water["largest_file_bytes"]
            <= boundary.budget["maximum_runtime_cache_file_bytes"]
        ):
            _fail(
                "RESOURCE_ACCOUNTING_FAILED",
                f"runtime cache semantics:{life_id}",
            )
        _timestamp(
            row.get("settled_at"),
            label=f"runtime cache life settled_at:{life_id}",
        )
        if type(latest) is not dict or set(latest) != {
            "schema", "life_id", "ordinal", "observed_at", "trigger",
            "status", "limits", "usage", "failure_code", "failure_detail",
            "previous_audit_sha256", "audit_sha256",
        }:
            _fail("RESOURCE_ACCOUNTING_FAILED", f"runtime cache latest:{life_id}")
        usage = latest.get("usage")
        previous = latest.get("previous_audit_sha256")
        if (
            latest.get("schema") != "PMW_FRONTIER_RUNTIME_CACHE_AUDIT_1"
            or latest.get("life_id") != life_id
            or latest.get("ordinal") != count
            or latest.get("status") != "PASS"
            or latest.get("limits") != FROZEN_RUNTIME_CACHE_LIMIT_RECORD
            or latest.get("failure_code") is not None
            or latest.get("failure_detail") is not None
            or latest.get("audit_sha256") != chain_head
            or (count == 1 and previous is not None)
            or (
                count > 1
                and (
                    type(previous) is not str
                    or SHA256_RE.fullmatch(previous) is None
                )
            )
            or type(usage) is not dict
            or set(usage) != {
                "total_bytes", "entry_count", "regular_file_count",
                "directory_count", "symlink_count", "hardlink_entry_count",
                "largest_file_bytes", "largest_file_path",
                "churn_event_count", "tree_metadata_sha256",
            }
            or any(
                type(usage.get(key)) is not int or usage[key] < 0
                for key in (
                    "total_bytes", "entry_count", "regular_file_count",
                    "directory_count", "symlink_count", "hardlink_entry_count",
                    "largest_file_bytes", "churn_event_count",
                )
            )
            or usage["total_bytes"] > high_water["total_bytes"]
            or usage["entry_count"] > high_water["entry_count"]
            or usage["largest_file_bytes"] > high_water["largest_file_bytes"]
            or usage["churn_event_count"]
            > row["maximum_churn_events_per_audit"]
            or type(usage.get("tree_metadata_sha256")) is not str
            or SHA256_RE.fullmatch(usage["tree_metadata_sha256"]) is None
            or (
                usage.get("largest_file_path") is not None
                and type(usage.get("largest_file_path")) is not str
            )
        ):
            _fail("RESOURCE_ACCOUNTING_FAILED", f"runtime cache audit:{life_id}")
        _timestamp(
            latest.get("observed_at"),
            label=f"runtime cache audit time:{life_id}",
        )


def _validate_clean_life_wall_clock(
    boundary: AuthorizationBoundary,
    row: Mapping[str, object],
    *,
    life_id: str,
) -> None:
    wall = row.get("life_wall_clock")
    expected_fields = {
        "schema", "clock", "timer_start_boundary", "timer_end_boundary",
        "post_terminal_cleanup_excluded", "budget_ms", "timer_armed",
        "deadline_triggered", "trigger", "elapsed_ms", "remaining_ms",
        "within_budget", "watchdog_cleanup_failure", "phase_timings",
    }
    if type(wall) is not dict or set(wall) != expected_fields:
        _fail("COORDINATOR_RECEIPT_INVALID", f"wall receipt:{life_id}")
    budget = boundary.budget["maximum_wall_ms_per_life"]
    elapsed = wall.get("elapsed_ms")
    remaining = wall.get("remaining_ms")
    timings = wall.get("phase_timings")
    if (
        wall.get("schema") != "PMW_PI_LIFE_WALL_CLOCK_1"
        or wall.get("clock") != "MONOTONIC"
        or wall.get("timer_start_boundary")
        != "IMMEDIATELY_BEFORE_S0_PHASE_EXECUTION"
        or wall.get("timer_end_boundary")
        != "S1_PHASE_RECEIPT_OR_EARLIER_TERMINAL_FAILURE"
        or wall.get("post_terminal_cleanup_excluded") is not True
        or wall.get("budget_ms") != budget
        or wall.get("timer_armed") is not True
        or wall.get("deadline_triggered") is not False
        or wall.get("trigger") is not None
        or type(elapsed) is not int
        or not 0 <= elapsed <= budget
        or type(remaining) is not int
        or remaining != budget - elapsed
        or wall.get("within_budget") is not True
        or wall.get("watchdog_cleanup_failure") is not None
        or type(timings) is not list
        or len(timings) != 2
    ):
        _fail("COORDINATOR_RECEIPT_INVALID", f"wall semantics:{life_id}")

    prior_life_end = -1
    for phase, timing in zip(("S0", "S1"), timings, strict=True):
        timing_fields = {
            "phase", "phase_budget_ms", "life_elapsed_ms_at_start",
            "life_remaining_ms_at_start", "effective_budget_ms_at_start",
            "outcome", "elapsed_ms", "life_elapsed_ms_at_end",
            "failure_code",
        }
        if type(timing) is not dict or set(timing) != timing_fields:
            _fail("COORDINATOR_RECEIPT_INVALID", f"wall phase:{life_id}:{phase}")
        start = timing.get("life_elapsed_ms_at_start")
        end = timing.get("life_elapsed_ms_at_end")
        phase_elapsed = timing.get("elapsed_ms")
        phase_budget = FROZEN_PHASE_WALL_MS[phase]
        effective = timing.get("effective_budget_ms_at_start")
        life_remaining = timing.get("life_remaining_ms_at_start")
        if (
            timing.get("phase") != phase
            or timing.get("phase_budget_ms") != phase_budget
            or type(start) is not int
            or type(end) is not int
            or type(phase_elapsed) is not int
            or type(effective) is not int
            or type(life_remaining) is not int
            or not 0 <= start <= end <= budget
            or start < prior_life_end
            or life_remaining != max(0, budget - start)
            or abs(effective - min(phase_budget, life_remaining)) > 2
            or not 0 <= phase_elapsed <= effective + 2
            or timing.get("outcome") != "COMPLETED"
            or timing.get("failure_code") is not None
        ):
            _fail(
                "COORDINATOR_RECEIPT_INVALID",
                f"wall phase semantics:{life_id}:{phase}",
            )
        prior_life_end = end
    if prior_life_end != elapsed:
        _fail("COORDINATOR_RECEIPT_INVALID", f"wall elapsed binding:{life_id}")


def _validate_wave_receipt(
    spec: LaunchSpec,
    boundary: AuthorizationBoundary,
    runtime: RuntimeAuditHandles,
    wave: dict[str, object],
) -> dict[str, object]:
    path = spec.run_root / "evidence" / "wave.json"
    persisted, raw = _read_json(path, label="wave receipt")
    if persisted != wave:
        _fail("COORDINATOR_RECEIPT_INVALID", "returned/persisted mismatch")
    if (
        set(wave) != WAVE_RECEIPT_FIELDS
        or wave.get("schema") != "PMW_FRONTIER_TWO_PHASE_WAVE_RECEIPT_1"
        or wave.get("campaign_id") != boundary.campaign_id
        or wave.get("life_ids") != list(boundary.life_ids)
        or wave.get("persistent_session_count") != len(boundary.life_ids)
        or wave.get("retry_count") != 0
        or wave.get("replacement_count") != 0
        or wave.get("automatic_compaction") is not False
        or wave.get("host_summary") is not False
        or type(wave.get("failures")) is not dict
        or type(wave.get("final_results")) is not dict
        or set(wave["final_results"]) != set(boundary.life_ids)
        or type(wave.get("life_wall_clocks")) is not dict
        or set(wave["life_wall_clocks"]) != set(boundary.life_ids)
        or type(wave.get("profile_results")) is not dict
        or set(wave["profile_results"]) != set(boundary.life_ids)
        or type(wave.get("s0_results")) is not dict
        or set(wave["s0_results"]) not in (set(), set(boundary.life_ids))
        or type(wave.get("s1_results")) is not dict
        or set(wave["s1_results"]) not in (set(), set(boundary.life_ids))
    ):
        _fail("COORDINATOR_RECEIPT_INVALID", "wave contract")
    _timestamp(wave.get("started_at"), label="wave started_at")
    _timestamp(wave.get("ended_at"), label="wave ended_at")
    failures = wave["failures"]
    final_results = wave["final_results"]
    assert type(failures) is dict and type(final_results) is dict
    expected_lives = set(boundary.life_ids)
    if set(failures) - expected_lives or any(
        type(row) is not dict
        or set(row) != {"code", "detail"}
        or type(row.get("code")) is not str
        or re.fullmatch(r"[A-Z][A-Z0-9_]{1,127}", row["code"]) is None
        or type(row.get("detail")) is not str
        or len(row["detail"].encode("utf-8", errors="strict")) > 2_000
        for row in failures.values()
    ):
        _fail("COORDINATOR_RECEIPT_INVALID", "failure map")
    if not failures and any(
        set(wave[field]) != expected_lives
        for field in ("profile_results", "s0_results", "s1_results")
    ):
        _fail("COORDINATOR_RECEIPT_INVALID", "successful stage coverage")

    phase_final = wave.get("phase_gate_final")
    world_snapshot_ref = wave.get("world_snapshot_ref")
    world_audit = wave.get("world_audit")
    phase_snapshot = getattr(runtime.phase_gate, "snapshot", None)
    current_snapshot = getattr(runtime.world, "current_snapshot_ref", None)
    audit_world = getattr(runtime.world, "audit", None)
    if not all(callable(item) for item in (phase_snapshot, current_snapshot, audit_world)):
        _fail("COORDINATOR_RECEIPT_INVALID", "terminal audit surface")
    try:
        observed_phase = phase_snapshot()
        observed_snapshot = current_snapshot()
        observed_audit = audit_world()
    except BaseException as exc:
        raise LaunchError(
            "COORDINATOR_RECEIPT_INVALID",
            f"terminal audit failed:{_safe_exception_type_name(exc)}",
        ) from exc
    expected_phase = {
        life_id: "LIFE_FAILED" if life_id in failures else "LIFE_FINAL"
        for life_id in boundary.life_ids
    }
    if (
        type(phase_final) is not dict
        or phase_final != expected_phase
        or observed_phase != phase_final
        or type(world_snapshot_ref) is not str
        or SNAPSHOT_RE.fullmatch(world_snapshot_ref) is None
        or type(world_audit) is not dict
        or world_audit.get("valid") is not True
        or world_audit.get("snapshot_ref") != world_snapshot_ref
        or observed_snapshot != world_snapshot_ref
        or observed_audit != world_audit
    ):
        _fail("COORDINATOR_RECEIPT_INVALID", "terminal world/phase audit")

    release = wave.get("barrier_release")
    if release is None:
        if not failures:
            _fail("COORDINATOR_RECEIPT_INVALID", "missing barrier release")
    else:
        read_released = getattr(runtime.world, "read_released_ballots", None)
        if not callable(read_released):
            _fail("COORDINATOR_RECEIPT_INVALID", "barrier audit surface")
        try:
            observed_release = read_released(boundary.life_ids[0])
        except BaseException as exc:
            raise LaunchError(
                "COORDINATOR_RECEIPT_INVALID",
                f"barrier audit failed:{_safe_exception_type_name(exc)}",
            ) from exc
        ballots = release.get("ballots") if type(release) is dict else None
        if (
            type(release) is not dict
            or set(release)
            != {
                "schema",
                "barrier_release_ref",
                "ballot_set_sha256",
                "snapshot_ref",
                "ballots",
            }
            or release.get("schema") != "PMW_FRONTIER_RELEASED_BALLOT_SET_1"
            or type(release.get("barrier_release_ref")) is not str
            or ADMISSION_RE.fullmatch(release["barrier_release_ref"]) is None
            or type(release.get("ballot_set_sha256")) is not str
            or SHA256_RE.fullmatch(release["ballot_set_sha256"]) is None
            or type(release.get("snapshot_ref")) is not str
            or SNAPSHOT_RE.fullmatch(release["snapshot_ref"]) is None
            or type(ballots) is not list
            or len(ballots) != len(boundary.life_ids)
            or any(
                type(ballot) is not dict or type(ballot.get("life_id")) is not str
                for ballot in ballots
            )
            or {ballot["life_id"] for ballot in ballots} != expected_lives
            or observed_release != release
        ):
            _fail("COORDINATOR_RECEIPT_INVALID", "barrier release binding")
    for life_id in boundary.life_ids:
        row = final_results.get(life_id)
        if type(row) is not dict:
            _fail("COORDINATOR_RECEIPT_INVALID", f"final receipt:{life_id}")
        if life_id not in failures and (
            row.get("classification") != "COMPLETED_TWO_PHASE"
            or row.get("failure") is not None
            or row.get("same_session_across_phases") is not True
        ):
            _fail("COORDINATOR_RECEIPT_INVALID", f"unclean finish:{life_id}")
        if wave["life_wall_clocks"].get(life_id) != row.get("life_wall_clock"):
            _fail("COORDINATOR_RECEIPT_INVALID", f"wall mirror:{life_id}")
        if life_id not in failures:
            _validate_clean_life_accounting(boundary, row, life_id=life_id)
            _validate_clean_life_wall_clock(boundary, row, life_id=life_id)
    if spec.treatment == "C0":
        fixed = boundary.fixed_target_id
        ballots = release.get("ballots") if type(release) is dict else None
        if (
            type(ballots) is not list
            or len(ballots) != 1
            or type(ballots[0]) is not dict
            or ballots[0].get("life_id") != boundary.life_ids[0]
            or ballots[0].get("primary_target_id") != fixed
        ):
            _fail("C0_FIXED_TARGET_NOT_ENFORCED", "sealed ballot")
        host_records = getattr(runtime.world, "host_records", None)
        if not callable(host_records):
            _fail("C0_FIXED_TARGET_NOT_ENFORCED", "world audit unavailable")
        rows = host_records()
        if type(rows) is not list:
            _fail("C0_FIXED_TARGET_NOT_ENFORCED", "world audit malformed")
        route_count = 0
        final_count = 0
        for row in rows:
            content = row.get("content") if type(row) is dict else None
            if type(content) is not dict or content.get("life_id") != boundary.life_ids[0]:
                continue
            schema = content.get("schema")
            if schema == "PMW_FRONTIER_ROUTE_COMMIT_1":
                route_count += 1
                if (
                    content.get("target_id") != fixed
                    or content.get("decision") != "KEEP_PRIMARY"
                ):
                    _fail("C0_FIXED_TARGET_NOT_ENFORCED", "route")
            if (
                schema == "PMW_FRONTIER_RESEARCH_UPDATE_1"
                and content.get("update_kind") == "FINAL_HANDOFF"
            ):
                final_count += 1
                if content.get("target_id") != fixed:
                    _fail("C0_FIXED_TARGET_NOT_ENFORCED", "final handoff")
            if schema in {
                "PMW_FRONTIER_RESEARCH_UPDATE_1",
                "PMW_FRONTIER_ARTIFACT_SUBMISSION_1",
                "PMW_FRONTIER_ROUTE_COMMIT_1",
            } and content.get("target_id") not in {None, fixed}:
                _fail("C0_FIXED_TARGET_NOT_ENFORCED", "cross-target record")
        if route_count != 1 or final_count != 1:
            _fail("C0_FIXED_TARGET_NOT_ENFORCED", "missing route or final handoff")
    return {
        "path": path.relative_to(spec.campaign_root).as_posix(),
        "sha256": _sha256(raw),
    }


def _controller_failure_record(
    failure: BaseException | None,
) -> dict[str, str] | None:
    if failure is None:
        return None
    try:
        code = getattr(failure, "code", None)
    except BaseException:
        code = None
    if type(code) is not str or re.fullmatch(r"[A-Z][A-Z0-9_]{1,127}", code) is None:
        code = "HOST_RUNTIME_ERROR"
    return {"code": code, "type": _safe_exception_type_name(failure)}


def _settlement_base(
    seed: ConsumedSettlementSeed,
    *,
    consumption_raw: bytes,
    started_at: str | None,
    ended_at: str,
) -> dict[str, object]:
    """Build fields that depend only on the pre-consumption immutable seed."""

    return {
        "schema": SETTLEMENT_SCHEMA,
        "status": "SETTLED",
        "authority": "OBSERVATIONAL_RUNTIME_AND_ACCOUNTING_ONLY",
        "campaign_id": seed.campaign_id,
        "treatment": seed.treatment,
        "mode": seed.mode,
        "campaign_git_head": seed.git_head,
        "campaign_git_tree": seed.git_tree,
        "manifest_sha256": seed.manifest_sha256,
        "projection_sha256": seed.projection_sha256,
        "authorization_ref": seed.authorization_ref,
        "authorization_sha256": seed.authorization_sha256,
        "consumption": {
            "path": seed.consumption_relative_path,
            "sha256": _sha256(consumption_raw),
        },
        "life_ids": list(seed.life_ids),
        "fixed_target_id": seed.fixed_target_id,
        "isolation": seed.isolation_value(),
        "authorized_budget": seed.budget_value(),
        "retry_count": 0,
        "replacement_count": 0,
        "automatic_compaction": False,
        "host_summary": False,
        "started_at": started_at or seed.consumed_at,
        "ended_at": ended_at,
        "mathematical_claim_authority": "NONE",
    }


def _fallback_terminal_settlement(
    seed: ConsumedSettlementSeed,
    *,
    consumption_raw: bytes,
    started_at: str | None,
    failure: BaseException,
) -> dict[str, object]:
    """Schema-safe terminal record requiring no mutable runtime state."""

    return {
        **_settlement_base(
            seed,
            consumption_raw=consumption_raw,
            started_at=started_at,
            ended_at=started_at or seed.consumed_at,
        ),
        "outcome": "TERMINAL_FAILURE",
        "runtime_accounting": _runtime_accounting(None),
        "resource_accounting": _failed_closed_resource_accounting(
            "POST_CONSUMPTION_SETTLEMENT_FAILED"
        ),
        "coordination_accounting": _failed_closed_coordination_accounting(
            seed.life_ids
        ),
        "wave_receipt": None,
        "world_snapshot_ref": None,
        "wave_failures": {},
        "controller_failure": _controller_failure_record(failure),
        "run_evidence": {
            "path": seed.run_relative_path,
            "tree_sha256": None,
            "audit_failure": {
                "code": "RUN_EVIDENCE_AUDIT_FAILED",
                "type": "PostConsumptionSettlementFailure",
            },
        },
    }


def _build_consumed_settlement(
    spec: LaunchSpec,
    *,
    seed: ConsumedSettlementSeed,
    boundary: AuthorizationBoundary,
    assembly: RuntimeAssemblyLike,
    runtime: RuntimeAuditHandles,
    validated_wave: dict[str, object] | None,
    wave_binding: dict[str, object] | None,
    terminal_error: BaseException | None,
    cleanup_error: BaseException | None,
    consumption_raw: bytes,
    started_at: str | None,
) -> tuple[dict[str, object], BaseException | None, dict[str, object]]:
    """Build the normal post-consumption settlement under an outer guard."""

    resource_accounting = _resource_accounting_record(assembly)
    try:
        _validate_resource_accounting(spec, boundary, resource_accounting)
    except BaseException as exc:
        if terminal_error is None:
            terminal_error = exc

    failures_value = (
        validated_wave.get("failures") if validated_wave is not None else None
    )
    failures = failures_value if type(failures_value) is dict else {}
    wave_succeeded = validated_wave is not None and not failures

    coordination_accounting = _coordination_accounting_record(
        runtime.authority, boundary
    )
    try:
        _validate_coordination_accounting(
            boundary,
            coordination_accounting,
            require_pass=terminal_error is None and wave_succeeded,
        )
    except BaseException as exc:
        if terminal_error is None:
            terminal_error = exc

    raw_accounting = _runtime_accounting(validated_wave)
    if (
        raw_accounting["host_phase_prompts"]
        > boundary.budget["maximum_host_phase_prompts_total"]
        or raw_accounting["maximum_observed_host_phase_prompts_per_life"]
        > boundary.budget["maximum_host_phase_prompts_per_life"]
        or raw_accounting["host_context_steers"]
        > len(boundary.life_ids)
        * boundary.budget["maximum_host_context_steers_per_life"]
        or raw_accounting["maximum_observed_host_context_steers_per_life"]
        > boundary.budget["maximum_host_context_steers_per_life"]
        or raw_accounting["provider_request_attempts"]
        > boundary.budget["maximum_provider_request_attempts_total"]
        or raw_accounting["maximum_observed_provider_request_attempts_per_life"]
        > boundary.budget["maximum_provider_request_attempts_per_life"]
        or raw_accounting["provider_responses"]
        > boundary.budget["maximum_provider_responses_total"]
        or raw_accounting["maximum_observed_provider_responses_per_life"]
        > boundary.budget["maximum_provider_request_attempts_per_life"]
        or raw_accounting["oauth_provider_usage_observations"]
        > boundary.budget["maximum_provider_responses_total"]
        or raw_accounting[
            "maximum_observed_oauth_provider_usage_observations_per_life"
        ]
        > boundary.budget["maximum_provider_request_attempts_per_life"]
        or raw_accounting["logical_provider_turn_starts"]
        > boundary.budget["maximum_provider_request_attempts_total"]
        or raw_accounting[
            "maximum_observed_logical_provider_turn_starts_per_life"
        ]
        > boundary.budget["maximum_provider_request_attempts_per_life"]
    ):
        terminal_error = LaunchError("PROVIDER_REQUEST_BUDGET_EXCEEDED")
    if terminal_error is None and wave_succeeded and (
        raw_accounting["complete"] is not True
        or raw_accounting["host_phase_prompts"]
        != boundary.budget["maximum_host_phase_prompts_total"]
        or raw_accounting["provider_request_attempts"]
        < raw_accounting["host_phase_prompts"]
        or raw_accounting["provider_responses"]
        != raw_accounting["provider_request_attempts"]
        or raw_accounting["provider_error_responses"] != 0
        or raw_accounting["unmatched_provider_request_attempts"] != 0
        or raw_accounting["oauth_provider_usage_observations"]
        != raw_accounting["provider_request_attempts"]
        or raw_accounting["logical_provider_turn_starts"]
        != raw_accounting["provider_request_attempts"]
        or raw_accounting["logical_assistant_responses"]
        != raw_accounting["logical_provider_turn_starts"]
        or raw_accounting["logical_assistant_error_responses"] != 0
        or raw_accounting["unmatched_logical_provider_turns"] != 0
    ):
        terminal_error = LaunchError("PROVIDER_REQUEST_ACCOUNTING_INCOMPLETE")

    accounting, accounting_schema_safe = _schema_safe_runtime_accounting(
        raw_accounting
    )
    if not accounting_schema_safe and terminal_error is None:
        terminal_error = LaunchError("PROVIDER_REQUEST_ACCOUNTING_INVALID")

    evidence_audit_failure: LaunchError | None = None
    if validated_wave is not None and wave_binding is None:
        evidence_audit_failure = LaunchError(
            "RUN_EVIDENCE_AUDIT_FAILED", "validated wave binding missing"
        )
    run_evidence: dict[str, object] = {
        "path": seed.run_relative_path,
        "tree_sha256": None,
        "audit_failure": None,
    }
    try:
        run_evidence["tree_sha256"] = _tree_sha256(spec.run_root)
    except BaseException as exc:
        if evidence_audit_failure is None:
            evidence_audit_failure = LaunchError(
                "RUN_EVIDENCE_AUDIT_FAILED",
                f"tree:{_safe_exception_type_name(exc)}",
            )
        run_evidence["audit_failure"] = {
            "code": "RUN_EVIDENCE_AUDIT_FAILED",
            "type": _safe_exception_type_name(exc),
        }
    if evidence_audit_failure is not None:
        if run_evidence["audit_failure"] is None:
            run_evidence["audit_failure"] = {
                "code": evidence_audit_failure.code,
                "type": "LaunchError",
            }
        if terminal_error is None:
            terminal_error = evidence_audit_failure

    failure = terminal_error if terminal_error is not None else cleanup_error
    outcome = (
        "TERMINAL_FAILURE"
        if failure is not None or bool(failures)
        else "COMPLETED"
    )
    settlement = {
        **_settlement_base(
            seed,
            consumption_raw=consumption_raw,
            started_at=started_at,
            ended_at=_utc_now(),
        ),
        "outcome": outcome,
        "runtime_accounting": accounting,
        "resource_accounting": resource_accounting,
        "coordination_accounting": coordination_accounting,
        "wave_receipt": wave_binding,
        "world_snapshot_ref": (
            validated_wave.get("world_snapshot_ref")
            if validated_wave is not None
            else None
        ),
        "wave_failures": failures,
        "controller_failure": _controller_failure_record(failure),
        "run_evidence": run_evidence,
    }
    return settlement, failure, failures


async def launch_authorized_treatment(
    spec: LaunchSpec,
    *,
    runtime_factory: Callable[[], RuntimeAssemblyLike],
    coordinator_factory: (
        Callable[[LaunchSpec, AuthorizedLaunch, RuntimeAssemblyLike], CoordinatorLike]
        | None
    ) = None,
) -> dict[str, object]:
    """Run exactly one authorized treatment and seal observational settlement.

    Missing/invalid authorization returns before ``runtime_factory`` is called.
    Runtime assembly is required to be dormant and zero-model.  Authorization
    is consumed only after assembly and coordinator checks, immediately before
    ``coordinator.run`` can start a session.
    """

    # ``LaunchSpec`` is frozen only at the field-binding level; a caller or a
    # custom coordinator could still reach its ``__dict__``.  Retain a private
    # controller copy and expose a second copy to the coordinator factory so the
    # final settlement path itself cannot be redirected after consumption.
    controller_spec = _snapshot_launch_spec(spec)
    coordinator_spec = _snapshot_launch_spec(spec)
    spec = controller_spec
    inspected = _inspect_authorization(spec, require_run_absent=True)
    # Keep the controller's authoritative settlement snapshot unreachable from
    # the coordinator.  The separately detached view may be inspected by a
    # custom coordinator factory without gaining a mutable reference to the
    # post-consumption authority record.
    authorized = _snapshot_authorized_launch(inspected)
    coordinator_authorized = _snapshot_authorized_launch(inspected)
    assembly: RuntimeAssemblyLike | None = None
    runtime: RuntimeAuditHandles | None = None
    prelaunch_close: Callable[[], None] | None = None
    consumption: dict[str, object] | None = None
    consumption_raw: bytes | None = None
    settlement_seed: ConsumedSettlementSeed | None = None
    wave: dict[str, object] | None = None
    wave_binding: dict[str, object] | None = None
    wave_validated = False
    terminal_error: BaseException | None = None
    cleanup_error: BaseException | None = None
    started_at: str | None = None
    try:
        assembly = runtime_factory()
        prelaunch_close = assembly.close
        _validate_assembly(spec, authorized, assembly)
        factory = coordinator_factory or _default_coordinator
        coordinator = factory(coordinator_spec, coordinator_authorized, assembly)
        # A custom/default coordinator constructor is still pre-consumption
        # code.  Recheck that it did not advance or rewire the dormant runtime.
        _validate_assembly(spec, authorized, assembly)
        _validate_coordinator(
            spec,
            authorized.boundary,
            assembly,
            coordinator,
        )
        emergency_sessions = tuple(
            assembly.sessions[life_id] for life_id in authorized.boundary.life_ids
        )
        runtime = RuntimeAuditHandles(
            world=assembly.world,
            phase_gate=assembly.phase_gate,
            authority=assembly.authority,
            sessions=emergency_sessions,
            close=prelaunch_close,
        )
        (
            consumption,
            consumption_raw,
            settlement_seed,
            consumption_error,
        ) = _consume_authorization(spec, authorized)
        if consumption_error is not None:
            raise consumption_error
        assembly.live_launch_authorized = True
        started_at = _utc_now()
        result = await coordinator.run()
        if coordinator_authorized != authorized:
            _fail("COORDINATOR_MUTATED_AUTHORIZATION_VIEW")
        if type(result) is not dict:
            _fail("COORDINATOR_RECEIPT_INVALID")
        # The default coordinator drains before taking its snapshot.  Repeat
        # the host-owned barrier here so a custom coordinator cannot return a
        # receipt while a timed-out broker handler is still able to mutate the
        # world.  The operation is idempotent after the default path.
        await asyncio.to_thread(
            assembly.broker.quiesce_and_wait,
            tuple(authorized.boundary.life_ids),
        )
        if not assembly.broker.is_quiescent(
            tuple(authorized.boundary.life_ids)
        ):
            _fail("BROKER_QUIESCENCE_FAILED")
        wave = result
        wave_binding = _validate_wave_receipt(
            spec,
            authorized.boundary,
            runtime,
            wave,
        )
        wave = json.loads(_canonical(wave).decode("utf-8"))
        if type(wave) is not dict:
            _fail("COORDINATOR_RECEIPT_INVALID", "canonical wave")
        wave_validated = True
    except BaseException as exc:
        terminal_error = exc
        if consumption is not None:
            await _emergency_finish(
                runtime.sessions if runtime is not None else (), exc
            )
    finally:
        close_runtime = runtime.close if runtime is not None else prelaunch_close
        if close_runtime is not None:
            try:
                close_runtime()
            except BaseException as exc:
                cleanup_error = exc

    # Resource/process cleanup is allowed to add terminal evidence, but it may
    # not rewrite the already validated coordinator receipt or PMW authority.
    # Revalidate both exact bytes and live host state after close.
    if runtime is not None and wave_validated and wave is not None:
        try:
            post_close_binding = _validate_wave_receipt(
                spec,
                authorized.boundary,
                runtime,
                wave,
            )
            if post_close_binding != wave_binding:
                _fail("COORDINATOR_RECEIPT_INVALID", "post-close wave drift")
            wave_binding = post_close_binding
        except BaseException as exc:
            wave_validated = False
            wave_binding = None
            if terminal_error is None:
                terminal_error = exc

    # Before consumption, failures create no settlement and preserve the
    # authority for a corrected zero-model assembly.  After consumption every
    # terminal path must attempt an immutable settlement.
    if consumption is None or consumption_raw is None:
        if terminal_error is not None:
            if isinstance(terminal_error, LaunchError):
                raise terminal_error
            raise LaunchError("ZERO_MODEL_LAUNCH_PREPARATION_FAILED") from terminal_error
        if cleanup_error is not None:
            raise LaunchError("ZERO_MODEL_RUNTIME_CLEANUP_FAILED") from cleanup_error
        _fail("ZERO_MODEL_LAUNCH_PREPARATION_FAILED")

    assert assembly is not None
    assert runtime is not None
    assert settlement_seed is not None
    validated_wave = wave if wave_validated else None
    try:
        settlement, failure, failures = _build_consumed_settlement(
            spec,
            seed=settlement_seed,
            boundary=authorized.boundary,
            assembly=assembly,
            runtime=runtime,
            validated_wave=validated_wave,
            wave_binding=wave_binding,
            terminal_error=terminal_error,
            cleanup_error=cleanup_error,
            consumption_raw=consumption_raw,
            started_at=started_at,
        )
    except BaseException as exc:
        # From consumption onward, every in-memory apparatus failure is reduced
        # to a seed-only terminal record.  The exclusive settlement write below
        # is the sole irrecoverable persistence boundary.
        failure = (
            terminal_error
            if terminal_error is not None
            else cleanup_error
            if cleanup_error is not None
            else exc
        )
        failures = {}
        settlement = _fallback_terminal_settlement(
            settlement_seed,
            consumption_raw=consumption_raw,
            started_at=started_at,
            failure=failure,
        )
    _exclusive_json(
        spec.settlement_path,
        settlement,
        code="TREATMENT_ALREADY_SETTLED",
    )
    if failure is not None:
        if isinstance(failure, LaunchError):
            raise failure
        raise LaunchError(
            "AUTHORIZED_TREATMENT_TERMINATED",
            _safe_exception_type_name(failure),
        ) from failure
    if failures:
        raise LaunchError(
            "AUTHORIZED_TREATMENT_TERMINATED",
            "wave failures:" + ",".join(sorted(failures)),
        )
    return settlement


__all__ = [
    "AUTHORIZATION_SCHEMA",
    "AuthorizationBoundary",
    "AuthorizedLaunch",
    "CONSENT_SCHEMA",
    "CONSUMPTION_SCHEMA",
    "LaunchError",
    "LaunchSpec",
    "SETTLEMENT_SCHEMA",
    "build_authorization",
    "consent_template",
    "launch_authorized_treatment",
    "preflight_authorized_launch",
    "write_authorization",
]
