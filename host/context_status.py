"""Pure host-side context classification and one-shot steering decisions.

This module has no process, network, receipt-writing, or messaging side effects.
The implemented persistent runner feeds trusted ``context_status`` observations
to ``ContextSafetyMachine.observe`` and enacts the returned decision.
"""

from __future__ import annotations

import json
import hashlib
import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Mapping


SAFETY_MANIFEST_SCHEMA = "PMW_CONTEXT_SAFETY_MANIFEST_2"
CAMPAIGN_SCHEMA = "PMW_FRONTIER_CHOICE_CAMPAIGN_5"
STATUS_SCHEMA = "PMW_CONTEXT_STATUS_2"
MAX_CONTEXT_CONFIG_BYTES = 1_048_576
OAUTH_CONTEXT_AUTHORITY = (
    "OPENAI_PUBLIC_MODEL_CATALOG_SNAPSHOT_GPT_5_6_SOL_2026_08_15"
)
OAUTH_PROVIDER = "openai-codex"
OAUTH_API = "openai-codex-responses"
OAUTH_BASE_URL = "https://chatgpt.com/backend-api"
OAUTH_MODEL = "gpt-5.6-sol"
OAUTH_CONTEXT_WINDOW_TOKENS = 1_050_000
OAUTH_MAXIMUM_INPUT_TOKENS = 360_000
OAUTH_MAXIMUM_OUTPUT_TOKENS = 128_000
OAUTH_CHECKPOINT_TOKENS = 300_000
OAUTH_FINALIZE_TOKENS = 330_000
OAUTH_HARD_STOP_TOKENS = OAUTH_MAXIMUM_INPUT_TOKENS


class ContextStatus(str, Enum):
    UNTRUSTED = "UNTRUSTED"
    NORMAL = "NORMAL"
    CHECKPOINT_NOW = "CHECKPOINT_NOW"
    FINALIZE_NOW = "FINALIZE_NOW"
    HARD_STOP = "HARD_STOP"


class HostAction(str, Enum):
    NONE = "NONE"
    STEER_CHECKPOINT = "STEER_CHECKPOINT"
    STEER_FINALIZE = "STEER_FINALIZE"
    STOP_HARD = "STOP_HARD"
    STOP_UNTRUSTED = "STOP_UNTRUSTED"


@dataclass(frozen=True)
class ContextThresholds:
    checkpoint_tokens: int
    finalize_tokens: int
    hard_stop_tokens: int

    def __post_init__(self) -> None:
        values = (
            self.checkpoint_tokens,
            self.finalize_tokens,
            self.hard_stop_tokens,
        )
        if any(type(value) is not int or value <= 0 for value in values):
            raise ValueError("context thresholds must be positive integers")
        if not self.checkpoint_tokens < self.finalize_tokens < self.hard_stop_tokens:
            raise ValueError("context thresholds must satisfy checkpoint < finalize < hard_stop")

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> "ContextThresholds":
        try:
            return cls(
                checkpoint_tokens=_strict_int(value["checkpoint_tokens"]),
                finalize_tokens=_strict_int(value["finalize_tokens"]),
                hard_stop_tokens=_strict_int(value["hard_stop_tokens"]),
            )
        except KeyError as exc:
            raise ValueError(f"missing context threshold: {exc.args[0]}") from exc

    def as_dict(self) -> dict[str, int]:
        return {
            "checkpoint_tokens": self.checkpoint_tokens,
            "finalize_tokens": self.finalize_tokens,
            "hard_stop_tokens": self.hard_stop_tokens,
        }


def pinned_oauth_thresholds() -> ContextThresholds:
    """Return the frozen soft-landing thresholds for the OAuth Codex runtime."""

    return ContextThresholds(
        OAUTH_CHECKPOINT_TOKENS,
        OAUTH_FINALIZE_TOKENS,
        OAUTH_HARD_STOP_TOKENS,
    )


@dataclass(frozen=True)
class ContextObservation:
    status: ContextStatus
    used_tokens: int | None
    context_window_tokens: int | None
    context_authority_trusted: bool
    thresholds: ContextThresholds | None

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> "ContextObservation":
        if value.get("schema") != STATUS_SCHEMA:
            raise ValueError("unsupported context status schema")
        try:
            status = ContextStatus(value["status"])
        except (KeyError, ValueError, TypeError) as exc:
            raise ValueError("invalid context status") from exc

        trusted = value.get("context_authority_trusted")
        if type(trusted) is not bool:
            raise ValueError("context_authority_trusted must be boolean")

        used = _optional_nonnegative_int(value.get("used_tokens"), "used_tokens")
        window = _optional_positive_int(
            value.get("context_window_tokens"), "context_window_tokens"
        )
        raw_thresholds = value.get("thresholds")
        if raw_thresholds is None:
            thresholds = None
        elif isinstance(raw_thresholds, Mapping):
            thresholds = ContextThresholds.from_mapping(raw_thresholds)
        else:
            raise ValueError("thresholds must be an object or null")
        return cls(status, used, window, trusted, thresholds)


@dataclass(frozen=True)
class SteerDecision:
    previous_status: ContextStatus | None
    effective_status: ContextStatus
    action: HostAction
    transitioned: bool

    @property
    def should_steer(self) -> bool:
        return self.action in {
            HostAction.STEER_CHECKPOINT,
            HostAction.STEER_FINALIZE,
        }

    @property
    def should_stop(self) -> bool:
        return self.action in {HostAction.STOP_HARD, HostAction.STOP_UNTRUSTED}


def _strict_int(value: object) -> int:
    if type(value) is not int:
        raise ValueError("expected integer")
    return value


def _optional_nonnegative_int(value: object, field: str) -> int | None:
    if value is None:
        return None
    parsed = _strict_int(value)
    if parsed < 0:
        raise ValueError(f"{field} must be non-negative")
    return parsed


def _optional_positive_int(value: object, field: str) -> int | None:
    if value is None:
        return None
    parsed = _strict_int(value)
    if parsed <= 0:
        raise ValueError(f"{field} must be positive")
    return parsed


def _read_bounded_regular(path: Path) -> bytes:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise ValueError("context safety manifest is unavailable") from exc
    if path.is_symlink() or not path.is_file():
        raise ValueError("context safety manifest must be a regular non-symlink file")
    if metadata.st_size <= 0 or metadata.st_size > MAX_CONTEXT_CONFIG_BYTES:
        raise ValueError("context safety manifest exceeds its byte contract")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValueError("context safety manifest is unreadable") from exc
    if len(raw) != metadata.st_size or len(raw) > MAX_CONTEXT_CONFIG_BYTES:
        raise ValueError("context safety manifest changed while being read")
    return raw


def load_thresholds(
    *,
    manifest_path: str | Path | None = None,
    manifest_sha256: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> ContextThresholds:
    """Load absolute thresholds from one manifest, or from a complete env set.

    If ``manifest_path`` is omitted, ``PMW_CONTEXT_SAFETY_MANIFEST`` selects a
    manifest.  With no selected manifest, all three threshold environment
    variables are required.  No numerical fallback exists.
    """

    env = os.environ if environ is None else environ
    selected = manifest_path or env.get("PMW_CONTEXT_SAFETY_MANIFEST")
    if selected is not None:
        expected_sha256 = manifest_sha256 or env.get(
            "PMW_CONTEXT_SAFETY_MANIFEST_SHA256"
        )
        if (
            expected_sha256 is None
            or len(expected_sha256) != 64
            or any(character not in "0123456789abcdef" for character in expected_sha256)
        ):
            raise ValueError("a lowercase context safety manifest SHA-256 pin is required")
        raw_bytes = _read_bounded_regular(Path(selected))
        if hashlib.sha256(raw_bytes).hexdigest() != expected_sha256:
            raise ValueError("context safety manifest SHA-256 mismatch")
        try:
            raw = json.loads(raw_bytes)
        except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
            raise ValueError("context safety manifest is not strict JSON") from exc
        if not isinstance(raw, Mapping):
            raise ValueError("context safety manifest must be an object")
        if raw.get("schema") == SAFETY_MANIFEST_SCHEMA:
            section = raw
        elif raw.get("schema") == CAMPAIGN_SCHEMA:
            runtime = raw.get("runtime")
            if not isinstance(runtime, Mapping):
                raise ValueError("campaign runtime config is missing")
            section = runtime.get("context_safety")
        else:
            raise ValueError("unsupported context safety manifest schema")
        if not isinstance(section, Mapping):
            raise ValueError("context_safety config is missing")
        thresholds = section.get("thresholds")
        if not isinstance(thresholds, Mapping):
            raise ValueError("context thresholds are missing")
        return ContextThresholds.from_mapping(thresholds)

    names = {
        "checkpoint_tokens": "PMW_CONTEXT_CHECKPOINT_TOKENS",
        "finalize_tokens": "PMW_CONTEXT_FINALIZE_TOKENS",
        "hard_stop_tokens": "PMW_CONTEXT_HARD_STOP_TOKENS",
    }
    parsed: dict[str, int] = {}
    for field, name in names.items():
        raw_value = env.get(name)
        if raw_value is None or not raw_value.isascii() or not raw_value.isdecimal():
            raise ValueError(f"{name} must be a positive decimal integer")
        parsed[field] = int(raw_value)
    return ContextThresholds.from_mapping(parsed)


def classify_context(
    *,
    used_tokens: int | None,
    context_window_tokens: int | None,
    context_authority_trusted: bool,
    thresholds: ContextThresholds,
) -> ContextStatus:
    """Classify absolute occupancy; missing trust or measurement fails closed."""

    if context_authority_trusted is not True:
        return ContextStatus.UNTRUSTED
    if used_tokens is None or context_window_tokens is None:
        return ContextStatus.UNTRUSTED
    if type(used_tokens) is not int or used_tokens < 0:
        return ContextStatus.UNTRUSTED
    if type(context_window_tokens) is not int or context_window_tokens <= 0:
        return ContextStatus.UNTRUSTED
    if thresholds.hard_stop_tokens > context_window_tokens:
        return ContextStatus.UNTRUSTED
    if used_tokens >= thresholds.hard_stop_tokens:
        return ContextStatus.HARD_STOP
    if used_tokens >= thresholds.finalize_tokens:
        return ContextStatus.FINALIZE_NOW
    if used_tokens >= thresholds.checkpoint_tokens:
        return ContextStatus.CHECKPOINT_NOW
    return ContextStatus.NORMAL


class ContextSafetyMachine:
    """Monotone, fail-closed state with one decision per upward transition."""

    _RANK = {
        ContextStatus.NORMAL: 0,
        ContextStatus.CHECKPOINT_NOW: 1,
        ContextStatus.FINALIZE_NOW: 2,
        ContextStatus.HARD_STOP: 3,
    }

    def __init__(self, thresholds: ContextThresholds):
        self.thresholds = thresholds
        self.status: ContextStatus | None = None

    def observe(self, observation: ContextObservation | Mapping[str, object]) -> SteerDecision:
        if isinstance(observation, Mapping):
            try:
                parsed = ContextObservation.from_mapping(observation)
            except ValueError:
                parsed = ContextObservation(
                    ContextStatus.UNTRUSTED, None, None, False, None
                )
        else:
            parsed = observation

        candidate = self._validated_candidate(parsed)
        previous = self.status

        if previous is ContextStatus.UNTRUSTED:
            effective = ContextStatus.UNTRUSTED
        elif previous is ContextStatus.HARD_STOP:
            effective = ContextStatus.HARD_STOP
        elif candidate is ContextStatus.UNTRUSTED:
            effective = ContextStatus.UNTRUSTED
        elif previous is None or self._RANK[candidate] > self._RANK[previous]:
            effective = candidate
        else:
            effective = previous

        transitioned = effective is not previous
        self.status = effective
        action = self._action_for_transition(effective) if transitioned else HostAction.NONE
        return SteerDecision(previous, effective, action, transitioned)

    def _validated_candidate(self, observation: ContextObservation) -> ContextStatus:
        if observation.thresholds != self.thresholds:
            return ContextStatus.UNTRUSTED
        computed = classify_context(
            used_tokens=observation.used_tokens,
            context_window_tokens=observation.context_window_tokens,
            context_authority_trusted=observation.context_authority_trusted,
            thresholds=self.thresholds,
        )
        if observation.status is not computed:
            return ContextStatus.UNTRUSTED
        return computed

    @staticmethod
    def _action_for_transition(status: ContextStatus) -> HostAction:
        return {
            ContextStatus.UNTRUSTED: HostAction.STOP_UNTRUSTED,
            ContextStatus.NORMAL: HostAction.NONE,
            ContextStatus.CHECKPOINT_NOW: HostAction.STEER_CHECKPOINT,
            ContextStatus.FINALIZE_NOW: HostAction.STEER_FINALIZE,
            ContextStatus.HARD_STOP: HostAction.STOP_HARD,
        }[status]
