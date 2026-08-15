"""Offline authority for the frozen public GPT-5.6 Sol catalog specification.

This module validates integrity and claim scope only.  It performs no network
operation and deliberately does not turn a public catalog declaration into a
claim that the ChatGPT account-OAuth route accepts the declared capacity.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Any, Iterable


SNAPSHOT_RELATIVE_PATH = (
    "evidence/openai-model-spec/gpt-5.6-sol-2026-08-15.json"
)
AUTHORITY_RELATIVE_PATH = "policy/context-authority.json"
SAFETY_RELATIVE_PATH = "policy/context-safety.json"

SNAPSHOT_SCHEMA = "PMW_OPENAI_OFFICIAL_MODEL_SPEC_SNAPSHOT_1"
AUTHORITY_SCHEMA = "PMW_CONTEXT_AUTHORITY_1"
SAFETY_SCHEMA = "PMW_CONTEXT_SAFETY_MANIFEST_2"
CLAIM_SCOPE = (
    "PUBLIC_OPENAI_MODEL_CATALOG_DECLARATION_NOT_CHATGPT_ACCOUNT_"
    "OAUTH_ROUTE_ACCEPTANCE"
)
AUTHORITY_KIND = "OPENAI_PUBLIC_MODEL_CATALOG_SPEC"
SOURCE_URL = "https://developers.openai.com/api/docs/models/gpt-5.6-sol"
RETRIEVED_ON = "2026-08-15"
PUBLISHER = "OpenAI"
MODEL_ID = "gpt-5.6-sol"
SUPPORTED_REASONING_EFFORTS = (
    "none",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
)
REQUIRED_REASONING_EFFORT = "max"
RUNTIME_ROUTE = "CHATGPT_ACCOUNT_OAUTH_OPENAI_CODEX_RESPONSES"
RISK_DISPOSITION = "EXPLICIT_LAUNCH_CONSENT_REQUIRED"
THRESHOLD_DERIVATION = (
    "CHECKPOINT_OPERATIONAL_INPUT_MINUS_RESERVE_FINALIZE_MINUS_HALF_"
    "RESERVE_HARD_OPERATIONAL_INPUT_FROM_MEASURED_ROUTE_EVIDENCE"
)

CONTEXT_WINDOW_TOKENS = 1_050_000
MAXIMUM_INPUT_TOKENS = 922_000
MAXIMUM_OUTPUT_TOKENS = 128_000
# The catalog limits above remain catalog identity.  Dispatch safety derives
# from the measured account-OAuth route ceiling instead: the v6 canary
# accepted 345,000 input tokens and M02's last accepted request carried a
# provider-counted input of 367,188 while the following request was rejected
# as exceeding the model context window.  These are point observations, not
# a guaranteed stable backend ceiling.
V6_CANARY_ACCEPTED_INPUT_TOKENS = 345_000
M02_LAST_ACCEPTED_PROVIDER_INPUT_TOKENS = 367_188
OPERATIONAL_INPUT_TOKENS = 360_000
OPERATIONAL_STEER_RESERVE_TOKENS = 60_000
MAXIMUM_JSON_BYTES = 65_536

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ContextAuthorityError(ValueError):
    """A frozen context-authority input failed closed."""


@dataclass(frozen=True)
class ContextLimits:
    context_window_tokens: int
    maximum_input_tokens: int
    maximum_output_tokens: int


@dataclass(frozen=True)
class ContextThresholds:
    checkpoint_tokens: int
    finalize_tokens: int
    hard_stop_tokens: int


@dataclass(frozen=True)
class ValidatedContextAuthority:
    root: Path
    snapshot_path: Path
    snapshot_sha256: str
    authority_path: Path
    authority_sha256: str
    safety_path: Path
    safety_sha256: str
    model_id: str
    required_reasoning_effort: str
    claim_scope: str
    limits: ContextLimits
    thresholds: ContextThresholds
    route_capacity_canary_required: bool
    route_capacity_canary_observed: bool
    route_acceptance_claimed: bool
    risk_disposition: str


def _reject_json_number(_value: str) -> Any:
    raise ContextAuthorityError("floating-point JSON values are forbidden")


def _object_without_duplicates(
    pairs: Iterable[tuple[str, object]],
) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ContextAuthorityError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def _strict_json(raw: bytes, *, label: str) -> dict[str, object]:
    if not raw or len(raw) > MAXIMUM_JSON_BYTES:
        raise ContextAuthorityError(f"{label} size is invalid")
    try:
        text = raw.decode("utf-8", errors="strict")
        value = json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_float=_reject_json_number,
            parse_constant=_reject_json_number,
        )
    except ContextAuthorityError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ContextAuthorityError(f"{label} is not strict JSON") from exc
    if type(value) is not dict:
        raise ContextAuthorityError(f"{label} must be an object")
    return value


def _require_keys(
    value: object, expected: set[str], *, label: str
) -> dict[str, object]:
    if type(value) is not dict or set(value) != expected:
        raise ContextAuthorityError(f"{label} fields are not exact")
    return value


def _strict_relative_path(value: object, *, label: str) -> PurePosixPath:
    if (
        type(value) is not str
        or not value
        or len(value.encode("utf-8")) > 1_024
        or "\0" in value
        or "\\" in value
    ):
        raise ContextAuthorityError(f"{label} is not a safe relative path")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or value != path.as_posix()
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise ContextAuthorityError(f"{label} escapes or is non-canonical")
    return path


def _trusted_root(root: Path) -> Path:
    candidate = Path(root)
    try:
        metadata = candidate.lstat()
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise ContextAuthorityError("authority root is unavailable") from exc
    if candidate.is_symlink() or not stat.S_ISDIR(metadata.st_mode):
        raise ContextAuthorityError("authority root must be a real directory")
    return resolved


def _read_regular(
    root: Path, relative: object, *, label: str
) -> tuple[Path, bytes, str]:
    canonical = _strict_relative_path(relative, label=label)
    current = root
    for index, part in enumerate(canonical.parts):
        current = current / part
        try:
            metadata = current.lstat()
        except OSError as exc:
            raise ContextAuthorityError(f"{label} is unavailable") from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise ContextAuthorityError(f"{label} crosses a symbolic link")
        if index + 1 < len(canonical.parts):
            if not stat.S_ISDIR(metadata.st_mode):
                raise ContextAuthorityError(f"{label} parent is not a directory")
        elif not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ContextAuthorityError(f"{label} is not a single-link regular file")
    if metadata.st_size <= 0 or metadata.st_size > MAXIMUM_JSON_BYTES:
        raise ContextAuthorityError(f"{label} size is invalid")

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(current, flags)
    except OSError as exc:
        raise ContextAuthorityError(f"{label} could not be opened safely") from exc
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_dev != metadata.st_dev
            or opened.st_ino != metadata.st_ino
            or opened.st_size != metadata.st_size
        ):
            raise ContextAuthorityError(f"{label} changed while opening")
        pieces: list[bytes] = []
        remaining = MAXIMUM_JSON_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(65_536, remaining))
            if not chunk:
                break
            pieces.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(pieces)
        final = os.fstat(descriptor)
        if (
            len(raw) != metadata.st_size
            or final.st_dev != opened.st_dev
            or final.st_ino != opened.st_ino
            or final.st_size != opened.st_size
        ):
            raise ContextAuthorityError(f"{label} changed while reading")
    finally:
        os.close(descriptor)
    return current, raw, hashlib.sha256(raw).hexdigest()


def _sha256(value: object, *, label: str) -> str:
    if type(value) is not str or _SHA256_RE.fullmatch(value) is None:
        raise ContextAuthorityError(f"{label} is not a lowercase SHA-256")
    return value


def _limits(value: object, *, label: str) -> ContextLimits:
    exact = _require_keys(
        value,
        {
            "context_window_tokens",
            "maximum_input_tokens",
            "maximum_output_tokens",
        },
        label=label,
    )
    values = tuple(exact[name] for name in (
        "context_window_tokens",
        "maximum_input_tokens",
        "maximum_output_tokens",
    ))
    if any(type(item) is not int or item <= 0 for item in values):
        raise ContextAuthorityError(f"{label} values must be positive integers")
    limits = ContextLimits(*values)
    if (
        limits.context_window_tokens != CONTEXT_WINDOW_TOKENS
        or limits.maximum_input_tokens != MAXIMUM_INPUT_TOKENS
        or limits.maximum_output_tokens != MAXIMUM_OUTPUT_TOKENS
        or limits.maximum_input_tokens + limits.maximum_output_tokens
        != limits.context_window_tokens
    ):
        raise ContextAuthorityError(f"{label} disagrees with the frozen specification")
    return limits


def derive_thresholds(limits: ContextLimits) -> ContextThresholds:
    """Recompute the safety thresholds from the measured operational ceiling.

    ``limits`` carries the validated catalog identity; the thresholds bind
    the measured account-route ceiling, which must stay strictly below the
    catalog maximum input and strictly below the last observed acceptance.
    """

    if OPERATIONAL_STEER_RESERVE_TOKENS % 2 != 0:
        raise ContextAuthorityError("steer reserve must be even for threshold derivation")
    if not (
        0
        < OPERATIONAL_INPUT_TOKENS
        <= M02_LAST_ACCEPTED_PROVIDER_INPUT_TOKENS
        < limits.maximum_input_tokens
    ):
        raise ContextAuthorityError(
            "operational ceiling is not bounded by the route evidence"
        )
    thresholds = ContextThresholds(
        checkpoint_tokens=(
            OPERATIONAL_INPUT_TOKENS - OPERATIONAL_STEER_RESERVE_TOKENS
        ),
        finalize_tokens=(
            OPERATIONAL_INPUT_TOKENS - OPERATIONAL_STEER_RESERVE_TOKENS // 2
        ),
        hard_stop_tokens=OPERATIONAL_INPUT_TOKENS,
    )
    if not (
        0 < thresholds.checkpoint_tokens
        < thresholds.finalize_tokens
        < thresholds.hard_stop_tokens
    ):
        raise ContextAuthorityError("derived context thresholds are not ordered")
    return thresholds


def _validate_snapshot(value: dict[str, object]) -> tuple[ContextLimits, tuple[str, ...]]:
    exact = _require_keys(
        value,
        {
            "schema",
            "publisher",
            "source_url",
            "retrieved_on",
            "model_id",
            "limits",
            "supported_reasoning_efforts",
            "claim_scope",
        },
        label="catalog snapshot",
    )
    efforts = exact["supported_reasoning_efforts"]
    if (
        exact["schema"] != SNAPSHOT_SCHEMA
        or exact["publisher"] != PUBLISHER
        or exact["source_url"] != SOURCE_URL
        or exact["retrieved_on"] != RETRIEVED_ON
        or exact["model_id"] != MODEL_ID
        or exact["claim_scope"] != CLAIM_SCOPE
        or type(efforts) is not list
        or efforts != list(SUPPORTED_REASONING_EFFORTS)
    ):
        raise ContextAuthorityError("catalog snapshot identity or claim scope drifted")
    return _limits(exact["limits"], label="catalog snapshot limits"), tuple(efforts)


def _validate_authority(
    value: dict[str, object],
    *,
    root: Path,
) -> tuple[
    ContextLimits,
    Path,
    str,
    bool,
    bool,
    bool,
]:
    exact = _require_keys(
        value,
        {
            "schema",
            "authority_kind",
            "catalog_snapshot",
            "claim_scope",
            "model",
            "route_capacity",
        },
        label="context authority",
    )
    if (
        exact["schema"] != AUTHORITY_SCHEMA
        or exact["authority_kind"] != AUTHORITY_KIND
        or exact["claim_scope"] != CLAIM_SCOPE
    ):
        raise ContextAuthorityError("context authority identity or scope drifted")

    snapshot_binding = _require_keys(
        exact["catalog_snapshot"], {"path", "sha256"}, label="snapshot binding"
    )
    snapshot_path, snapshot_raw, snapshot_sha256 = _read_regular(
        root, snapshot_binding["path"], label="catalog snapshot path"
    )
    if (
        snapshot_binding["path"] != SNAPSHOT_RELATIVE_PATH
        or _sha256(snapshot_binding["sha256"], label="snapshot binding SHA-256")
        != snapshot_sha256
    ):
        raise ContextAuthorityError("catalog snapshot binding drifted")
    snapshot_limits, efforts = _validate_snapshot(
        _strict_json(snapshot_raw, label="catalog snapshot")
    )

    model = _require_keys(
        exact["model"],
        {
            "publisher",
            "model_id",
            "limits",
            "required_reasoning_effort",
        },
        label="authority model",
    )
    authority_limits = _limits(model["limits"], label="authority model limits")
    if (
        model["publisher"] != PUBLISHER
        or model["model_id"] != MODEL_ID
        or model["required_reasoning_effort"] != REQUIRED_REASONING_EFFORT
        or REQUIRED_REASONING_EFFORT not in efforts
        or authority_limits != snapshot_limits
    ):
        raise ContextAuthorityError("authority model disagrees with the snapshot")

    route = _require_keys(
        exact["route_capacity"],
        {
            "route",
            "capacity_canary_required",
            "capacity_canary_observed",
            "acceptance_claimed",
            "risk_disposition",
            "observed_route_evidence",
            "operational_input_ceiling_tokens",
        },
        label="route capacity",
    )
    required = route["capacity_canary_required"]
    observed = route["capacity_canary_observed"]
    acceptance = route["acceptance_claimed"]
    evidence = _require_keys(
        route["observed_route_evidence"],
        {
            "v6_canary_accepted_input_tokens",
            "m02_last_accepted_provider_input_tokens",
            "m02_next_request_rejected",
            "evidence_scope",
        },
        label="observed route evidence",
    )
    if (
        route["route"] != RUNTIME_ROUTE
        or type(required) is not bool
        or required is not False
        or type(observed) is not bool
        or observed is not False
        or type(acceptance) is not bool
        or acceptance is not False
        or route["risk_disposition"] != RISK_DISPOSITION
        or route["operational_input_ceiling_tokens"] != OPERATIONAL_INPUT_TOKENS
        or evidence["v6_canary_accepted_input_tokens"]
        != V6_CANARY_ACCEPTED_INPUT_TOKENS
        or evidence["m02_last_accepted_provider_input_tokens"]
        != M02_LAST_ACCEPTED_PROVIDER_INPUT_TOKENS
        or evidence["m02_next_request_rejected"]
        != "PROVIDER_REPORTED_INPUT_EXCEEDS_MODEL_CONTEXT_WINDOW"
        or evidence["evidence_scope"]
        != "POINT_OBSERVATIONS_NOT_A_GUARANTEED_STABLE_CEILING"
    ):
        raise ContextAuthorityError("route capacity boundary is not conservative")
    return (
        authority_limits,
        snapshot_path,
        snapshot_sha256,
        required,
        observed,
        acceptance,
    )


def _validate_safety(
    value: dict[str, object],
    *,
    root: Path,
    authority_path: Path,
    authority_sha256: str,
    limits: ContextLimits,
) -> ContextThresholds:
    exact = _require_keys(
        value,
        {"schema", "context_authority", "threshold_derivation", "thresholds"},
        label="context safety",
    )
    if (
        exact["schema"] != SAFETY_SCHEMA
        or exact["threshold_derivation"] != THRESHOLD_DERIVATION
    ):
        raise ContextAuthorityError("context safety identity drifted")
    binding = _require_keys(
        exact["context_authority"], {"path", "sha256"}, label="authority binding"
    )
    bound_path, _bound_raw, bound_sha256 = _read_regular(
        root, binding["path"], label="context authority binding path"
    )
    if (
        binding["path"] != AUTHORITY_RELATIVE_PATH
        or _sha256(binding["sha256"], label="authority binding SHA-256")
        != authority_sha256
        or bound_sha256 != authority_sha256
        or bound_path != authority_path
    ):
        raise ContextAuthorityError("context safety authority binding drifted")

    thresholds_value = _require_keys(
        exact["thresholds"],
        {"checkpoint_tokens", "finalize_tokens", "hard_stop_tokens"},
        label="context thresholds",
    )
    threshold_items = tuple(thresholds_value[name] for name in (
        "checkpoint_tokens", "finalize_tokens", "hard_stop_tokens"
    ))
    if any(type(item) is not int or item <= 0 for item in threshold_items):
        raise ContextAuthorityError("context thresholds must be positive integers")
    declared = ContextThresholds(*threshold_items)
    derived = derive_thresholds(limits)
    if declared != derived:
        raise ContextAuthorityError("context safety thresholds are not independently derived")
    return derived


def load_context_authority(root: Path) -> ValidatedContextAuthority:
    """Load the frozen authority and safety policy without network side effects."""

    trusted_root = _trusted_root(Path(root))
    authority_path, authority_raw, authority_sha256 = _read_regular(
        trusted_root, AUTHORITY_RELATIVE_PATH, label="context authority"
    )
    (
        limits,
        snapshot_path,
        snapshot_sha256,
        canary_required,
        canary_observed,
        acceptance_claimed,
    ) = _validate_authority(
        _strict_json(authority_raw, label="context authority"), root=trusted_root
    )

    safety_path, safety_raw, safety_sha256 = _read_regular(
        trusted_root, SAFETY_RELATIVE_PATH, label="context safety"
    )
    thresholds = _validate_safety(
        _strict_json(safety_raw, label="context safety"),
        root=trusted_root,
        authority_path=authority_path,
        authority_sha256=authority_sha256,
        limits=limits,
    )
    return ValidatedContextAuthority(
        root=trusted_root,
        snapshot_path=snapshot_path,
        snapshot_sha256=snapshot_sha256,
        authority_path=authority_path,
        authority_sha256=authority_sha256,
        safety_path=safety_path,
        safety_sha256=safety_sha256,
        model_id=MODEL_ID,
        required_reasoning_effort=REQUIRED_REASONING_EFFORT,
        claim_scope=CLAIM_SCOPE,
        limits=limits,
        thresholds=thresholds,
        route_capacity_canary_required=canary_required,
        route_capacity_canary_observed=canary_observed,
        route_acceptance_claimed=acceptance_claimed,
        risk_disposition=RISK_DISPOSITION,
    )


__all__ = [
    "AUTHORITY_RELATIVE_PATH",
    "AUTHORITY_SCHEMA",
    "CLAIM_SCOPE",
    "ContextAuthorityError",
    "ContextLimits",
    "ContextThresholds",
    "MODEL_ID",
    "SAFETY_RELATIVE_PATH",
    "SAFETY_SCHEMA",
    "SNAPSHOT_RELATIVE_PATH",
    "SNAPSHOT_SCHEMA",
    "SUPPORTED_REASONING_EFFORTS",
    "ValidatedContextAuthority",
    "derive_thresholds",
    "load_context_authority",
]
