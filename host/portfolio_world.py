"""Fresh, target-rooted PMW slice for the frontier-choice protocol.

This module is deliberately not a model runner.  It implements only the
host-side state machine that separates agent intent arguments from canonical
records.  Tests instantiate it exclusively under temporary directories.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import threading
from typing import Any, Mapping, Sequence


PMW_ROOT = Path(
    "/Users/ycz/Documents/persistent-mathematical-worlds-r2-c07-apparatus-fix"
)
PMW_COMMIT = "4880f184c60bd34181302c5343ec0db95f154851"
PMW_SRC = PMW_ROOT / "src"
POLICY_REF = "policy/pmw-frontier-choice/1"
SCOPE_REF = "scope/pmw-frontier-choice/public"
ROOT_REF = "root/pmw-frontier-choice/1"
WORLD_REF = "refs/pmw/frontier-choice-world"

S0 = "S0_SEALED_SELECTION"

_PREDECESSOR_SCHEMAS = frozenset({
    "PMW_FRONTIER_PREDECESSOR_RECORD_1",
    "PMW_FRONTIER_PREDECESSOR_ARTIFACT_1",
    "PMW_FRONTIER_PREDECESSOR_IMPORT_INDEX_1",
})

# The genesis surface readable during sealed selection: the frozen problem
# cards plus records inherited from earlier settled waves.  Same-wave typed
# protocol state never matches this predicate.
def _selection_visible(row: object) -> bool:
    if type(row) is not dict:
        return False
    content = row.get("content")
    if type(content) is not dict:
        return False
    schema = content.get("schema")
    return schema == "PMW_FRONTIER_TARGET_CARD_1" or (
        type(schema) is str and schema in _PREDECESSOR_SCHEMAS
    )

RELEASING = "S0_RELEASING"
S1 = "S1_LIVE_RESEARCH"
FAILED_CLOSED = "FAILED_CLOSED"

_STATE_FIELDS = {
    "schema", "campaign_id", "phase", "projection_sha256", "barrier_id",
    "life_ids", "ballots", "ballot_refs", "barrier_release_ref",
    "barrier_release_snapshot_ref", "ballot_set_sha256", "route_history",
    "current_target", "current_route",
    "target_cards", "world_snapshot_ref", "final_handoff_ref",
}
_MAX_STATE_BYTES = 1_048_576
_MAX_STATE_NODES = 16_384
_MAX_LIVES = 64
_MAX_TARGETS = 512
_MAX_WORLD_ADMISSIONS = 100_000
_REFERENCE_RE = re.compile(r"^admission/sha256/[0-9a-f]{64}$")
_LIFE_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_ARTIFACT_RE = re.compile(r"^artifact/sha256/[0-9a-f]{64}$")
_ARTIFACT_RECEIPT_RE = re.compile(
    r"^artifact-receipt/sha256/[0-9a-f]{64}$"
)
_VERIFIER_RECEIPT_RE = re.compile(
    r"^verifier-receipt/sha256/[0-9a-f]{64}$"
)
_VERIFIER_LOG_RE = re.compile(r"^verifier-log/sha256/[0-9a-f]{64}$")

_AGENT_EVIDENCE_STATUSES = {
    "CONJECTURAL",
    "ARGUED",
    "COMPUTATIONALLY_CHECKED_BY_AGENT",
    "FORMALLY_CHECKED_BY_AGENT",
}


class PortfolioWorldError(RuntimeError):
    """A fail-closed protocol rejection with a stable public code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise PortfolioWorldError("MALFORMED_ARGUMENTS") from exc


def _clone(value: object) -> Any:
    return json.loads(_canonical(value))


def _sha256(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _exact(arguments: object, expected: set[str]) -> dict[str, Any]:
    if type(arguments) is not dict or set(arguments) != expected:
        raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
    return dict(arguments)


def _bounded_text(value: object, *, maximum: int = 8_000) -> str:
    if type(value) is not str or not value or "\x00" in value:
        raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
    try:
        size = len(value.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as exc:
        raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS") from exc
    if size > maximum:
        raise PortfolioWorldError("LIMIT_EXCEEDED")
    return value


def _text_list(
    value: object, *, maximum_items: int, maximum_bytes: int
) -> list[str]:
    if type(value) is not list or len(value) > maximum_items:
        raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
    rows = [_bounded_text(item, maximum=maximum_bytes) for item in value]
    if len(rows) != len(set(rows)):
        raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
    return rows


def _duplicate_rejecting_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate JSON object key")
        value[key] = item
    return value


def _reject_json_constant(_value: str) -> object:
    raise ValueError("non-finite JSON constant")


def _validate_json_bounds(value: object) -> None:
    remaining = _MAX_STATE_NODES
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        remaining -= 1
        if remaining < 0 or depth > 32:
            raise PortfolioWorldError("STATE_LIMIT_EXCEEDED")
        if type(item) is dict:
            if len(item) > 4_096:
                raise PortfolioWorldError("STATE_LIMIT_EXCEEDED")
            for key, child in item.items():
                if type(key) is not str or len(key.encode("utf-8")) > 4_096:
                    raise PortfolioWorldError("INVALID_HOST_STATE")
                stack.append((child, depth + 1))
        elif type(item) is list:
            if len(item) > 4_096:
                raise PortfolioWorldError("STATE_LIMIT_EXCEEDED")
            stack.extend((child, depth + 1) for child in item)
        elif type(item) is str:
            if len(item.encode("utf-8")) > 65_536:
                raise PortfolioWorldError("STATE_LIMIT_EXCEEDED")
        elif item is not None and type(item) not in {bool, int, float}:
            raise PortfolioWorldError("INVALID_HOST_STATE")


def _read_sealed_json(path: Path) -> dict[str, object]:
    """Read one owner-only regular JSON file without following symlinks."""

    try:
        before = path.lstat()
    except OSError as exc:
        raise PortfolioWorldError("HOST_STATE_UNAVAILABLE") from exc
    if (
        not stat.S_ISREG(before.st_mode)
        or stat.S_ISLNK(before.st_mode)
        or before.st_uid != os.geteuid()
        or before.st_nlink != 1
        or before.st_size <= 0
        or before.st_size > _MAX_STATE_BYTES
        or before.st_mode & 0o077
    ):
        code = (
            "STATE_LIMIT_EXCEEDED"
            if before.st_size > _MAX_STATE_BYTES
            else "UNSAFE_HOST_STATE"
        )
        raise PortfolioWorldError(code)
    flags = os.O_RDONLY
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise PortfolioWorldError("UNSAFE_HOST_STATE") from exc
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
            or opened.st_size != before.st_size
        ):
            raise PortfolioWorldError("HOST_STATE_CHANGED_DURING_READ")
        chunks: list[bytes] = []
        remaining = _MAX_STATE_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        body = b"".join(chunks)
        after = os.fstat(descriptor)
        if (
            len(body) != before.st_size
            or (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            != (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        ):
            raise PortfolioWorldError("HOST_STATE_CHANGED_DURING_READ")
    finally:
        os.close(descriptor)
    try:
        value = json.loads(
            body.decode("utf-8", errors="strict"),
            object_pairs_hook=_duplicate_rejecting_object,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise PortfolioWorldError("INVALID_HOST_STATE") from exc
    if type(value) is not dict:
        raise PortfolioWorldError("INVALID_HOST_STATE")
    _validate_json_bounds(value)
    return value


def _recovery_require(condition: object) -> None:
    if not condition:
        raise PortfolioWorldError("WORLD_STATE_DRIFT")


def _is_admission_ref(value: object) -> bool:
    return type(value) is str and _REFERENCE_RE.fullmatch(value) is not None


def _parse_utc_timestamp(value: object) -> str:
    if type(value) is not str or not value.endswith("Z") or len(value) > 64:
        raise PortfolioWorldError("MALFORMED_TIMESTAMP")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise PortfolioWorldError("MALFORMED_TIMESTAMP") from exc
    if parsed.tzinfo is None:
        raise PortfolioWorldError("MALFORMED_TIMESTAMP")
    return value


def _validated_artifact_receipt(
    value: object, *, expected_life_id: str
) -> dict[str, Any]:
    expected = {
        "schema", "life_id", "source_relative_path", "submission_kind",
        "claim_kind", "statement",
        "bytes", "sha256", "artifact_ref", "capture_authority",
        "mathematical_authority", "captured_at", "receipt_ref",
    }
    if type(value) is not dict or set(value) != expected:
        raise PortfolioWorldError("MALFORMED_ARTIFACT_RECEIPT")
    receipt = dict(value)
    sha256 = receipt["sha256"]
    size = receipt["bytes"]
    try:
        _bounded_text(receipt["source_relative_path"], maximum=240)
        _bounded_text(receipt["statement"], maximum=8_000)
        _parse_utc_timestamp(receipt["captured_at"])
    except PortfolioWorldError as exc:
        raise PortfolioWorldError("MALFORMED_ARTIFACT_RECEIPT") from exc
    if (
        receipt["schema"] != "PMW_HOST_ARTIFACT_RECEIPT_2"
        or receipt["life_id"] != expected_life_id
        or receipt["submission_kind"] not in {"TARGET_CANDIDATE", "AUXILIARY"}
        or receipt["claim_kind"] not in {
            "COMPUTATION", "CERTIFICATE", "LEAN", "NATURAL_ARGUMENT",
            "DATASET", "CODE",
        }
        or type(size) is not int
        or not 1 <= size <= 1_073_741_824
        or type(sha256) is not str
        or len(sha256) != 64
        or any(item not in "0123456789abcdef" for item in sha256)
        or receipt["artifact_ref"] != f"artifact/sha256/{sha256}"
        or receipt["capture_authority"] != "HOST_NOFOLLOW_EXACT_BYTE_COPY"
        or receipt["mathematical_authority"]
        != "NONE_UNTIL_SEPARATE_VERIFICATION"
        or type(receipt["receipt_ref"]) is not str
        or _ARTIFACT_RECEIPT_RE.fullmatch(receipt["receipt_ref"]) is None
    ):
        raise PortfolioWorldError("MALFORMED_ARTIFACT_RECEIPT")
    core = {key: item for key, item in receipt.items() if key != "receipt_ref"}
    expected_receipt_ref = f"artifact-receipt/sha256/{_sha256(core)}"
    if receipt["receipt_ref"] != expected_receipt_ref:
        raise PortfolioWorldError("MALFORMED_ARTIFACT_RECEIPT")
    return _clone(receipt)


def _validated_verifier_result(
    value: object,
    *,
    expected_target_id: str,
    expected_artifact_ref: str,
    expected_verifier_id: str,
) -> dict[str, Any]:
    expected = {
        "schema", "status", "target_id", "artifact_ref", "verifier_id",
        "receipt_ref", "claim_ceiling", "feedback",
    }
    if type(value) is not dict or set(value) != expected:
        raise PortfolioWorldError("MALFORMED_VERIFIER_RESULT")
    result = dict(value)
    status = result["status"]
    verifier_id = result["verifier_id"]
    receipt_ref = result["receipt_ref"]
    try:
        _bounded_text(result["claim_ceiling"], maximum=4_000)
    except PortfolioWorldError as exc:
        raise PortfolioWorldError("MALFORMED_VERIFIER_RESULT") from exc
    if (
        result["schema"] != "PMW_TARGET_VERIFIER_RESULT_2"
        or status not in {"NOT_RUN", "PASS", "REJECTED", "ERROR"}
        or result["target_id"] != expected_target_id
        or result["artifact_ref"] != expected_artifact_ref
        or verifier_id != expected_verifier_id
        or (
            status == "NOT_RUN"
            and receipt_ref is not None
        )
        or (
            status != "NOT_RUN"
            and (
                type(receipt_ref) is not str
                or _VERIFIER_RECEIPT_RE.fullmatch(receipt_ref) is None
            )
        )
    ):
        raise PortfolioWorldError("MALFORMED_VERIFIER_RESULT")
    feedback = result["feedback"]
    feedback_fields = {
        "diagnostic_code", "process_state", "exit_code", "verifier_output",
        "stdout_log_ref", "stderr_log_ref",
    }
    if (
        type(feedback) is not dict
        or set(feedback) != feedback_fields
        or type(feedback.get("diagnostic_code")) is not str
        or re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", feedback["diagnostic_code"])
        is None
        or type(feedback.get("process_state")) is not str
        or len(feedback["process_state"]) > 64
        or (
            feedback.get("exit_code") is not None
            and type(feedback.get("exit_code")) is not int
        )
        or (
            feedback.get("verifier_output") is not None
            and type(feedback.get("verifier_output")) is not dict
        )
        or len(_canonical(feedback)) > 65_536
    ):
        raise PortfolioWorldError("MALFORMED_VERIFIER_RESULT")
    for field in ("stdout_log_ref", "stderr_log_ref"):
        log_ref = feedback[field]
        if (
            status == "NOT_RUN" and log_ref is not None
        ) or (
            status != "NOT_RUN"
            and (
                type(log_ref) is not str
                or _VERIFIER_LOG_RE.fullmatch(log_ref) is None
            )
        ):
            raise PortfolioWorldError("MALFORMED_VERIFIER_RESULT")
    verifier_output = feedback["verifier_output"]
    if status == "PASS" and not (
        feedback["diagnostic_code"] == "ACCEPTED"
        and feedback["process_state"] == "COMPLETED"
        and feedback["exit_code"] == 0
        and type(verifier_output) is dict
        and verifier_output.get("accepted") is True
    ):
        raise PortfolioWorldError("MALFORMED_VERIFIER_RESULT")
    if status == "REJECTED" and not (
        feedback["diagnostic_code"] == "CANDIDATE_REJECTED"
        and feedback["process_state"] == "COMPLETED"
        and feedback["exit_code"] == 1
        and type(verifier_output) is dict
        and verifier_output.get("accepted") is False
    ):
        raise PortfolioWorldError("MALFORMED_VERIFIER_RESULT")
    return _clone(result)


def _validate_artifact_verifier_pair(
    receipt: Mapping[str, object], result: Mapping[str, object]
) -> None:
    """Bind capture intent to verifier authority in live and recovery paths."""

    submission_kind = receipt.get("submission_kind")
    feedback = result.get("feedback")
    diagnostic = feedback.get("diagnostic_code") if type(feedback) is dict else None
    if submission_kind == "AUXILIARY":
        if not (
            result.get("status") == "NOT_RUN"
            and result.get("receipt_ref") is None
            and diagnostic == "AUXILIARY_CAPTURE_ONLY"
            and feedback.get("process_state") == "NOT_RUN"
            and feedback.get("exit_code") is None
            and feedback.get("verifier_output") is None
            and feedback.get("stdout_log_ref") is None
            and feedback.get("stderr_log_ref") is None
        ):
            raise PortfolioWorldError("ARTIFACT_VERIFICATION_KIND_MISMATCH")
    elif submission_kind == "TARGET_CANDIDATE":
        if diagnostic == "AUXILIARY_CAPTURE_ONLY":
            raise PortfolioWorldError("ARTIFACT_VERIFICATION_KIND_MISMATCH")
    else:  # The receipt validator should make this unreachable.
        raise PortfolioWorldError("ARTIFACT_VERIFICATION_KIND_MISMATCH")


def _target_verifier_id(card: Mapping[str, object]) -> str:
    contract = card.get("verification_contract")
    verifier_id = contract.get("verifier_id") if type(contract) is dict else None
    if (
        type(verifier_id) is not str
        or re.fullmatch(r"[A-Za-z0-9._:/-]{1,200}", verifier_id) is None
    ):
        raise PortfolioWorldError("MALFORMED_ELIGIBLE_TARGET_CARD")
    return verifier_id


def _target_portfolio_semantics(card: Mapping[str, object]) -> dict[str, object]:
    role = card.get("portfolio_role")
    strict_stage = card.get("strict_stage")
    hard_gates = card.get("hard_gates")
    formalization_level = card.get("formalization_level")
    claim_scope = card.get("claim_scope")
    verification_mode = card.get("verification_mode")
    if (
        role not in {"audited_active", "experimental_active"}
        or strict_stage not in {"active", "curated"}
        or (role == "audited_active") != (strict_stage == "active")
        or formalization_level not in {"proof_assistant", "executable_spec"}
        or claim_scope not in {
            "FULL_PROBLEM", "RECORD_IMPROVEMENT", "BOUNDED_COUNTEREXAMPLE",
            "FINITE_INSTANCE", "PARAMETER_RANGE", "SUBCLASS_RESULT",
            "FORMALIZATION_MILESTONE",
        }
        or type(verification_mode) is not str
        or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", verification_mode) is None
        or type(hard_gates) is not dict
        or set(hard_gates) != {
            "exact_target", "open_status", "reproducibility",
            "valuable_partial_progress", "verification_path",
        }
        or any(
            value not in {"pass", "fail", "conditional", "unknown"}
            for value in hard_gates.values()
        )
    ):
        raise PortfolioWorldError("MALFORMED_ELIGIBLE_TARGET_CARD")
    return _clone({
        "portfolio_role": role,
        "strict_stage": strict_stage,
        "hard_gates": hard_gates,
        "formalization_level": formalization_level,
        "claim_scope": claim_scope,
        "verification_mode": verification_mode,
        "machine_pass_claim": "EXACT_FROZEN_PREDICATE_ACCEPTED",
        "machine_pass_is_lean_root_closure": False,
        "machine_pass_is_strict_research_conclusion": False,
    })


def _verify_pmw_pin() -> None:
    if not PMW_ROOT.is_dir() or not PMW_SRC.is_dir():
        raise PortfolioWorldError("PMW_SOURCE_UNAVAILABLE")
    try:
        completed = subprocess.run(
            ["git", "-C", str(PMW_ROOT), "rev-parse", "HEAD"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PortfolioWorldError("PMW_SOURCE_UNAVAILABLE") from exc
    if completed.returncode != 0 or completed.stdout.decode().strip() != PMW_COMMIT:
        raise PortfolioWorldError("PMW_SOURCE_PIN_MISMATCH")
    try:
        status = subprocess.run(
            [
                "git", "-C", str(PMW_ROOT), "status", "--porcelain=v1",
                "--untracked-files=all",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PortfolioWorldError("PMW_SOURCE_UNAVAILABLE") from exc
    if status.returncode != 0:
        raise PortfolioWorldError("PMW_SOURCE_UNAVAILABLE")
    if status.stdout:
        raise PortfolioWorldError("PMW_SOURCE_DIRTY")


# Verify the source tree before executing any code imported from it.  The
# constructor repeats the check so a post-import checkout also fails closed.
_verify_pmw_pin()
if str(PMW_SRC) not in sys.path:
    sys.path.insert(0, str(PMW_SRC))

from pmw_r2.pi_agent_tools import (  # noqa: E402
    AgentToolBinding,
    PMW_PROPOSE,
    PiAgentToolDispatcher,
    new_channel_token,
    sign_tool_envelope,
)
from pmw_r2.platform_admission import (  # noqa: E402
    ADMIT,
    GET,
    LIST,
    AdmissionError,
    AdmissionPolicy,
    FixtureCapability,
    GitWorldBroker,
    audit_git_world,
    initialize_git_world,
)


def _policy() -> AdmissionPolicy:
    return AdmissionPolicy(
        policy_ref=POLICY_REF,
        maximum_content_bytes=65_536,
        maximum_page_items=64,
        maximum_query_bytes=256,
    )


def _capability(actor_id: str) -> FixtureCapability:
    return FixtureCapability(
        capability_ref=f"capability/pmw-frontier-choice/{actor_id}",
        principal_ref=f"principal/pmw-frontier-choice/{actor_id}",
        episode_ref=f"episode/pmw-frontier-choice/{actor_id}",
        scope_ref=SCOPE_REF,
        policy_ref=POLICY_REF,
        allowed_actions=frozenset({ADMIT, GET, LIST}),
    )


def _binding(actor_id: str) -> AgentToolBinding:
    cap = _capability(actor_id)
    selected_policy = _policy()
    return AgentToolBinding(
        channel_ref=f"channel/pmw-frontier-choice/{actor_id}",
        invocation_ref=f"invocation/pmw-frontier-choice/{actor_id}",
        process_ref=f"process/pmw-frontier-choice/{actor_id}",
        principal_ref=cap.principal_ref,
        episode_ref=cap.episode_ref,
        capability_ref=cap.capability_ref,
        scope_ref=cap.scope_ref,
        policy_ref=cap.policy_ref,
        policy_fingerprint=selected_policy.fingerprint,
        allowed_actions=frozenset({PMW_PROPOSE}),
        maximum_calls=2_048,
        maximum_delivery_attempts=2_048,
        maximum_content_bytes=65_536,
        maximum_parent_refs=16,
        maximum_result_bytes=262_144,
    )


class PortfolioWorld:
    """One fresh physical PMW with a host-sealed S0 and target-rooted S1."""

    def __init__(
        self,
        *,
        root: Path,
        campaign_id: str,
        projection_sha256: str,
        life_ids: Sequence[str],
        active_target_cards: Sequence[Mapping[str, object]],
        barrier_id: str = "s0-barrier/wave-1",
        predecessor_records: Sequence[Mapping[str, object]] | None = None,
    ) -> None:
        _verify_pmw_pin()
        self.root = Path(root).resolve()
        if self.root.exists():
            raise PortfolioWorldError("WORLD_ROOT_ALREADY_EXISTS")
        self.root.mkdir(parents=True, mode=0o700)
        self.world_repo = self.root / "world.git"
        self.sealed_root = self.root / "host-sealed"
        self.sealed_root.mkdir(mode=0o700)
        self.state_path = self.sealed_root / "state.json"
        self.campaign_id = _bounded_text(campaign_id, maximum=160)
        if (
            type(projection_sha256) is not str
            or len(projection_sha256) != 64
            or any(item not in "0123456789abcdef" for item in projection_sha256)
        ):
            raise PortfolioWorldError("MALFORMED_PROJECTION_HASH")
        self.projection_sha256 = projection_sha256
        self.life_ids = tuple(life_ids)
        if (
            not self.life_ids
            or len(self.life_ids) > _MAX_LIVES
            or len(self.life_ids) != len(set(self.life_ids))
            or any(
                type(item) is not str or _LIFE_RE.fullmatch(item) is None
                for item in self.life_ids
            )
        ):
            raise PortfolioWorldError("MALFORMED_LIFE_SET")
        self.barrier_id = _bounded_text(barrier_id, maximum=180)
        if re.fullmatch(
            r"s0-barrier/[A-Za-z0-9._-]{1,128}", self.barrier_id
        ) is None:
            raise PortfolioWorldError("MALFORMED_BARRIER_ID")
        if not active_target_cards:
            raise PortfolioWorldError("NO_ACTIVE_TARGETS")
        if len(active_target_cards) > _MAX_TARGETS:
            raise PortfolioWorldError("TOO_MANY_ACTIVE_TARGETS")

        self._lock = threading.RLock()
        self._call_sequence = 0
        self._phase = S0
        self._ballots: dict[str, dict[str, Any]] = {}
        self._ballot_refs: dict[str, str] = {}
        self._barrier_release_ref: str | None = None
        self._barrier_release_snapshot_ref: str | None = None
        self._ballot_set_sha256: str | None = None
        self._route_history: dict[str, list[str]] = {
            life_id: [] for life_id in self.life_ids
        }
        self._current_target: dict[str, str | None] = {}
        self._current_route: dict[str, str] = {}
        self._final_handoff_ref: dict[str, str] = {}
        self._target_by_ref: dict[str, str | None] = {}
        self._record_by_ref: dict[str, dict[str, Any]] = {}
        self._target_cards: dict[str, dict[str, Any]] = {}
        for source in active_target_cards:
            card = _clone(dict(source))
            target_id = card.get("target_id")
            card_sha256 = card.get("target_card_sha256")
            if (
                card.get("stage") != "experimental_eligible"
                or type(target_id) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9-]{0,127}", target_id) is None
                or target_id in self._target_cards
                or type(card_sha256) is not str
                or len(card_sha256) != 64
                or any(item not in "0123456789abcdef" for item in card_sha256)
                or card.get("target_card_ref")
                != f"target-card/sha256/{card_sha256}"
            ):
                raise PortfolioWorldError("MALFORMED_ELIGIBLE_TARGET_CARD")
            _target_verifier_id(card)
            _target_portfolio_semantics(card)
            self._target_cards[target_id] = card

        capabilities = (
            _capability("host"),
            *(_capability(life_id) for life_id in self.life_ids),
        )
        initialize_git_world(
            self.world_repo,
            root_ref=ROOT_REF,
            policy=_policy(),
            capabilities=capabilities,
            world_ref=WORLD_REF,
        )
        self._broker = GitWorldBroker(self.world_repo, world_ref=WORLD_REF)
        self._initialize_dispatchers()

        # The fresh world receives exactly experimental-eligible target-card
        # records plus, when the launch lineage explicitly authorizes a
        # settled predecessor, host-authored predecessor-evidence wrappers.
        # There is no campaign summary or hidden mathematical seed, and
        # wrapped predecessor records keep their original campaign and life
        # identities so they cannot masquerade as this wave's typed state.
        for target_id in sorted(self._target_cards):
            card = self._target_cards[target_id]
            record = {
                "schema": "PMW_FRONTIER_TARGET_CARD_1",
                "campaign_id": self.campaign_id,
                "projection_sha256": self.projection_sha256,
                "target_id": target_id,
                "target_card_sha256": card["target_card_sha256"],
                "card": card,
            }
            ref, _base_snapshot_ref, _snapshot_ref = self._admit(
                actor_id="host",
                record=record,
                parent_refs=[],
                target_id=target_id,
                call_kind="seed-target",
            )
            card["target_card_admission_ref"] = ref
        for row in tuple(predecessor_records or ()):
            record = _clone(dict(row))
            declared_target = record.get("predecessor_target_id")
            target_id = (
                declared_target
                if type(declared_target) is str
                and declared_target in self._target_cards
                else None
            )
            self._admit(
                actor_id="host",
                record=record,
                parent_refs=[],
                target_id=target_id,
                call_kind="seed-predecessor",
            )
        self._persist_state()

    def _initialize_dispatchers(self) -> None:
        self._dispatchers: dict[
            str, tuple[PiAgentToolDispatcher, str, AgentToolBinding]
        ] = {}
        for actor_id in ("host", *self.life_ids):
            binding = _binding(actor_id)
            token = new_channel_token()
            self._dispatchers[actor_id] = (
                PiAgentToolDispatcher(
                    world=self._broker,
                    binding=binding,
                    channel_token=token,
                ),
                token,
                binding,
            )

    @classmethod
    def open_existing(cls, *, root: Path) -> "PortfolioWorld":
        """Strictly reopen an existing slice without repairing or admitting.

        S0 and S1 resume normally only after the sealed state and every PMW
        admission agree.  RELEASING and FAILED_CLOSED reopen audit-only.  This
        method never completes a barrier or rewrites a stale host state.
        """

        _verify_pmw_pin()
        supplied = Path(root)
        if not supplied.is_absolute():
            supplied = Path.cwd() / supplied
        try:
            root_stat = supplied.lstat()
        except OSError as exc:
            raise PortfolioWorldError("WORLD_ROOT_UNAVAILABLE") from exc
        if (
            not stat.S_ISDIR(root_stat.st_mode)
            or stat.S_ISLNK(root_stat.st_mode)
            or root_stat.st_uid != os.geteuid()
            or root_stat.st_mode & 0o077
        ):
            raise PortfolioWorldError("UNSAFE_WORLD_ROOT")
        resolved = supplied.resolve(strict=True)
        world_repo = resolved / "world.git"
        sealed_root = resolved / "host-sealed"
        for path, code, owner_only in (
            (world_repo, "UNSAFE_WORLD_REPOSITORY", False),
            (sealed_root, "UNSAFE_SEALED_ROOT", True),
        ):
            try:
                metadata = path.lstat()
            except OSError as exc:
                raise PortfolioWorldError(code) from exc
            if (
                not stat.S_ISDIR(metadata.st_mode)
                or stat.S_ISLNK(metadata.st_mode)
                or metadata.st_uid != os.geteuid()
                or (owner_only and metadata.st_mode & 0o077)
            ):
                raise PortfolioWorldError(code)
        try:
            root_entries = {item.name for item in resolved.iterdir()}
            sealed_entries = {item.name for item in sealed_root.iterdir()}
        except OSError as exc:
            raise PortfolioWorldError("WORLD_ROOT_UNAVAILABLE") from exc
        if root_entries != {"world.git", "host-sealed"}:
            raise PortfolioWorldError("UNEXPECTED_WORLD_ROOT_ENTRY")
        if sealed_entries != {"state.json"}:
            raise PortfolioWorldError("INCOMPLETE_OR_UNEXPECTED_HOST_STATE")

        state_path = sealed_root / "state.json"
        state = _read_sealed_json(state_path)
        instance = cls.__new__(cls)
        instance.root = resolved
        instance.world_repo = world_repo
        instance.sealed_root = sealed_root
        instance.state_path = state_path
        instance._lock = threading.RLock()
        instance._call_sequence = 0
        instance._load_recovery_state(state)
        instance._broker = GitWorldBroker(world_repo, world_ref=WORLD_REF)
        try:
            audited = audit_git_world(world_repo, world_ref=WORLD_REF)
            snapshot_ref = audited.get("snapshot_ref")
            if type(snapshot_ref) is not str:
                raise PortfolioWorldError("WORLD_AUDIT_FAILED")
            records = instance._derived_records(snapshot_ref=snapshot_ref)
        except PortfolioWorldError:
            raise
        except Exception as exc:
            raise PortfolioWorldError("WORLD_AUDIT_FAILED") from exc
        instance._rebuild_and_validate_world(records, audited)
        # Close the read/audit race without repairing either side.
        if (
            _read_sealed_json(state_path) != state
            or instance._broker.current_snapshot_ref() != snapshot_ref
        ):
            raise PortfolioWorldError("RECOVERY_INPUT_CHANGED")
        _verify_pmw_pin()
        if instance._phase in {S0, S1}:
            instance._initialize_dispatchers()
        else:
            # A recovered release/failure state carries no mutation
            # capability, even internally; settlement remains read-only.
            instance._dispatchers = {}
        return instance

    def _load_recovery_state(self, state: Mapping[str, object]) -> None:
        _recovery_require(type(state) is dict and set(state) == _STATE_FIELDS)
        _recovery_require(
            state.get("schema") == "PMW_FRONTIER_CHOICE_HOST_SEALED_STATE_1"
        )
        campaign_id = state.get("campaign_id")
        projection = state.get("projection_sha256")
        barrier_id = state.get("barrier_id")
        lives = state.get("life_ids")
        _recovery_require(
            type(campaign_id) is str
            and 0 < len(campaign_id.encode("utf-8")) <= 160
            and "\x00" not in campaign_id
        )
        _recovery_require(
            type(projection) is str
            and len(projection) == 64
            and all(item in "0123456789abcdef" for item in projection)
        )
        _recovery_require(
            type(barrier_id) is str
            and re.fullmatch(r"s0-barrier/[A-Za-z0-9._-]{1,128}", barrier_id)
            is not None
        )
        _recovery_require(
            type(lives) is list
            and 0 < len(lives) <= _MAX_LIVES
            and len(lives) == len(set(lives))
            and all(
                type(item) is str and _LIFE_RE.fullmatch(item) is not None
                for item in lives
            )
        )
        phase = state.get("phase")
        _recovery_require(phase in {S0, RELEASING, S1, FAILED_CLOSED})
        self.campaign_id = campaign_id
        self.projection_sha256 = projection
        self.barrier_id = barrier_id
        self.life_ids = tuple(lives)
        self._phase = str(phase)

        ballots = state.get("ballots")
        ballot_refs = state.get("ballot_refs")
        route_history = state.get("route_history")
        current_target = state.get("current_target")
        current_route = state.get("current_route")
        final_handoff_ref = state.get("final_handoff_ref")
        _recovery_require(
            type(ballots) is dict
            and set(ballots) <= set(self.life_ids)
            and type(ballot_refs) is dict
            and set(ballot_refs) <= set(self.life_ids)
            and all(_is_admission_ref(item) for item in ballot_refs.values())
        )
        _recovery_require(
            type(route_history) is dict
            and set(route_history) == set(self.life_ids)
            and all(type(item) is list and len(item) <= 2_048 for item in route_history.values())
        )
        flattened_routes: list[str] = []
        for life_id in self.life_ids:
            values = route_history[life_id]
            _recovery_require(
                len(values) == len(set(values))
                and all(_is_admission_ref(item) for item in values)
            )
            flattened_routes.extend(values)
        _recovery_require(len(flattened_routes) == len(set(flattened_routes)))
        _recovery_require(
            type(current_target) is dict
            and type(current_route) is dict
            and set(current_target) == set(current_route)
            and set(current_route) <= set(self.life_ids)
            and all(_is_admission_ref(item) for item in current_route.values())
            and all(
                item is None or type(item) is str
                for item in current_target.values()
            )
            and type(final_handoff_ref) is dict
            and set(final_handoff_ref) <= set(self.life_ids)
            and all(_is_admission_ref(item) for item in final_handoff_ref.values())
        )
        barrier_ref = state.get("barrier_release_ref")
        barrier_snapshot_ref = state.get("barrier_release_snapshot_ref")
        ballot_hash = state.get("ballot_set_sha256")
        _recovery_require(barrier_ref is None or _is_admission_ref(barrier_ref))
        _recovery_require(
            barrier_snapshot_ref is None
            or (
                type(barrier_snapshot_ref) is str
                and re.fullmatch(
                    r"snapshot/sha256/[0-9a-f]{64}", barrier_snapshot_ref
                ) is not None
            )
        )
        _recovery_require(
            ballot_hash is None
            or (
                type(ballot_hash) is str
                and len(ballot_hash) == 64
                and all(item in "0123456789abcdef" for item in ballot_hash)
            )
        )
        target_bindings = state.get("target_cards")
        _recovery_require(
            type(target_bindings) is dict
            and 0 < len(target_bindings) <= _MAX_TARGETS
        )
        for target_id, binding in target_bindings.items():
            _recovery_require(
                type(target_id) is str
                and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,127}", target_id)
                is not None
                and type(binding) is dict
                and set(binding) == {
                    "target_card_ref", "target_card_sha256",
                    "target_card_admission_ref",
                }
            )
            card_sha = binding["target_card_sha256"]
            _recovery_require(
                type(card_sha) is str
                and len(card_sha) == 64
                and all(item in "0123456789abcdef" for item in card_sha)
                and binding["target_card_ref"] == f"target-card/sha256/{card_sha}"
                and _is_admission_ref(binding["target_card_admission_ref"])
            )
        world_snapshot_ref = state.get("world_snapshot_ref")
        _recovery_require(
            type(world_snapshot_ref) is str
            and re.fullmatch(r"snapshot/sha256/[0-9a-f]{64}", world_snapshot_ref)
            is not None
        )
        self._ballots = _clone(ballots)
        self._ballot_refs = _clone(ballot_refs)
        self._barrier_release_ref = barrier_ref
        self._barrier_release_snapshot_ref = barrier_snapshot_ref
        self._ballot_set_sha256 = ballot_hash
        self._route_history = _clone(route_history)
        self._current_target = _clone(current_target)
        self._current_route = _clone(current_route)
        self._final_handoff_ref = _clone(final_handoff_ref)
        self._sealed_target_bindings = _clone(target_bindings)
        self._sealed_world_snapshot_ref = world_snapshot_ref
        self._target_by_ref = {}
        self._record_by_ref = {}
        self._target_cards = {}

    def _rebuild_and_validate_world(
        self,
        records: Sequence[Mapping[str, object]],
        audited: Mapping[str, object],
    ) -> None:
        try:
            self._validate_rebuilt_world(records, audited)
        except PortfolioWorldError as exc:
            if exc.code == "WORLD_STATE_DRIFT":
                raise
            raise PortfolioWorldError("WORLD_STATE_DRIFT") from exc
        except (KeyError, TypeError, ValueError, UnicodeError) as exc:
            raise PortfolioWorldError("WORLD_STATE_DRIFT") from exc

    def _validate_rebuilt_world(
        self,
        records: Sequence[Mapping[str, object]],
        audited: Mapping[str, object],
    ) -> None:
        _recovery_require(type(audited) is dict and audited.get("valid") is True)
        _recovery_require(
            audited.get("snapshot_ref") == self._sealed_world_snapshot_ref
        )
        _recovery_require(audited.get("root") == {
            "root_ref": ROOT_REF,
            "schema": "PF4_GIT_WORLD_EVIDENCE_B0",
            "world_ref": WORLD_REF,
        })
        counts = audited.get("counts")
        _recovery_require(type(counts) is dict)
        admission_count = counts.get("admissions")
        _recovery_require(
            type(admission_count) is int
            and 0 < admission_count <= _MAX_WORLD_ADMISSIONS
            and admission_count == len(records)
            and counts.get("idempotency") == admission_count
            and counts.get("receipts") == admission_count
            and counts.get("snapshots") == admission_count + 1
            and counts.get("conflicts") == 0
            and counts.get("lineages") == 0
            and counts.get("reconciliations") == 0
            and counts.get("transitions") == 0
            and audited.get("transaction_ordinal") == admission_count
        )

        record_by_ref: dict[str, dict[str, Any]] = {}
        admission_by_ref: dict[str, dict[str, Any]] = {}
        for row in records:
            _recovery_require(type(row) is dict and set(row) == {"admission", "content"})
            admission = row["admission"]
            content = row["content"]
            _recovery_require(type(admission) is dict and type(content) is dict)
            ref = admission.get("admission_ref")
            _recovery_require(
                _is_admission_ref(ref)
                and ref not in record_by_ref
                and admission.get("action") == ADMIT
                and admission.get("visibility") == "SCOPE"
                and admission.get("scope_ref") == SCOPE_REF
                and admission.get("policy_ref") == POLICY_REF
                and admission.get("policy_fingerprint") == _policy().fingerprint
                and type(admission.get("parent_refs")) is list
                and len(admission["parent_refs"]) == len(set(admission["parent_refs"]))
                and len(admission["parent_refs"]) <= 16
            )
            record_by_ref[str(ref)] = _clone(content)
            admission_by_ref[str(ref)] = _clone(admission)
        all_refs = set(record_by_ref)
        _recovery_require(all(
            _is_admission_ref(parent)
            and parent in all_refs
            and parent != ref
            for ref, admission in admission_by_ref.items()
            for parent in admission["parent_refs"]
        ))

        ordinal_by_ref: dict[str, int] = {}
        idempotency = audited.get("idempotency")
        _recovery_require(type(idempotency) is list and len(idempotency) == len(records))
        for row in idempotency:
            _recovery_require(type(row) is dict and row.get("action") == ADMIT)
            ordinal = row.get("committed_transaction_ordinal")
            response = row.get("response")
            admission = response.get("admission") if type(response) is dict else None
            ref = admission.get("admission_ref") if type(admission) is dict else None
            _recovery_require(
                type(ordinal) is int
                and ordinal > 0
                and _is_admission_ref(ref)
                and ref in all_refs
                and ref not in ordinal_by_ref
            )
            ordinal_by_ref[str(ref)] = ordinal
        _recovery_require(set(ordinal_by_ref.values()) == set(range(1, len(records) + 1)))

        ordered_refs = sorted(all_refs, key=ordinal_by_ref.__getitem__)
        allowed_schemas = {
            "PMW_FRONTIER_TARGET_CARD_1",
            "PMW_FRONTIER_SELECTION_BALLOT_1",
            "PMW_FRONTIER_BALLOT_BARRIER_RELEASE_1",
            "PMW_FRONTIER_ROUTE_COMMIT_1",
            "PMW_FRONTIER_RESEARCH_UPDATE_1",
            "PMW_FRONTIER_RAW_RESEARCH_1",
            "PMW_FRONTIER_ARTIFACT_SUBMISSION_1",
        } | _PREDECESSOR_SCHEMAS
        _recovery_require(all(
            record_by_ref[ref].get("schema") in allowed_schemas
            for ref in ordered_refs
        ))

        target_rows = [
            ref for ref in ordered_refs
            if record_by_ref[ref]["schema"] == "PMW_FRONTIER_TARGET_CARD_1"
        ]
        _recovery_require(0 < len(target_rows) <= _MAX_TARGETS)
        _recovery_require(target_rows == ordered_refs[:len(target_rows)])
        target_ids_in_order: list[str] = []
        for ref in target_rows:
            content = record_by_ref[ref]
            admission = admission_by_ref[ref]
            _recovery_require(set(content) == {
                "schema", "campaign_id", "projection_sha256", "target_id",
                "target_card_sha256", "card",
            })
            target_id = content["target_id"]
            card = content["card"]
            card_sha = content["target_card_sha256"]
            _recovery_require(
                type(target_id) is str
                and target_id not in self._target_cards
                and type(card) is dict
                and card.get("stage") == "experimental_eligible"
                and card.get("target_id") == target_id
                and type(card_sha) is str
                and len(card_sha) == 64
                and all(item in "0123456789abcdef" for item in card_sha)
                and card.get("target_card_sha256") == card_sha
                and card.get("target_card_ref") == f"target-card/sha256/{card_sha}"
                and content["campaign_id"] == self.campaign_id
                and content["projection_sha256"] == self.projection_sha256
                and admission["parent_refs"] == []
            )
            try:
                _target_verifier_id(card)
                _target_portfolio_semantics(card)
            except PortfolioWorldError:
                _recovery_require(False)
            self._require_recovery_actor(admission, "host")
            retained_card = _clone(card)
            retained_card["target_card_admission_ref"] = ref
            self._target_cards[target_id] = retained_card
            target_ids_in_order.append(target_id)
        _recovery_require(target_ids_in_order == sorted(target_ids_in_order))
        reconstructed_bindings = {
            target_id: {
                "target_card_ref": card["target_card_ref"],
                "target_card_sha256": card["target_card_sha256"],
                "target_card_admission_ref": card["target_card_admission_ref"],
            }
            for target_id, card in sorted(self._target_cards.items())
        }
        _recovery_require(reconstructed_bindings == self._sealed_target_bindings)

        predecessor_rows = [
            ref for ref in ordered_refs
            if record_by_ref[ref]["schema"] in _PREDECESSOR_SCHEMAS
        ]
        # Imported evidence is immutable host-authored genesis material.  It
        # follows the freshly seeded cards contiguously and can never be
        # inserted among same-wave ballots, routes, or research.
        _recovery_require(
            ordered_refs[:len(target_rows) + len(predecessor_rows)]
            == [*target_rows, *predecessor_rows]
        )
        for ref in predecessor_rows:
            _recovery_require(admission_by_ref[ref]["parent_refs"] == [])
            self._require_recovery_actor(admission_by_ref[ref], "host")

        # Establish record ownership before validating route triggers and
        # cross-target relations.
        for ref in ordered_refs:
            content = record_by_ref[ref]
            schema = content["schema"]
            target_id: str | None
            if schema == "PMW_FRONTIER_TARGET_CARD_1":
                target_id = content["target_id"]
            elif schema in _PREDECESSOR_SCHEMAS:
                raw_target = content.get("predecessor_target_id")
                _recovery_require(
                    raw_target is None
                    or (
                        type(raw_target) is str
                        and raw_target in self._target_cards
                    )
                )
                target_id = raw_target
            elif schema in {
                "PMW_FRONTIER_SELECTION_BALLOT_1",
                "PMW_FRONTIER_BALLOT_BARRIER_RELEASE_1",
            }:
                target_id = None
            else:
                raw_target = content.get("target_id")
                _recovery_require(
                    raw_target is None
                    or (
                        type(raw_target) is str
                        and raw_target in self._target_cards
                    )
                )
                target_id = raw_target
            self._record_by_ref[ref] = record_by_ref[ref]
            self._target_by_ref[ref] = target_id

        self._validate_recovered_ballots(
            ordered_refs, admission_by_ref, ordinal_by_ref
        )
        barrier_ordinal = self._validate_recovered_barrier(
            ordered_refs, admission_by_ref, ordinal_by_ref
        )
        self._validate_recovered_routes_and_research(
            ordered_refs, admission_by_ref, ordinal_by_ref, barrier_ordinal
        )

    def _require_recovery_actor(
        self, admission: Mapping[str, object], actor_id: str
    ) -> None:
        _recovery_require(
            admission.get("principal_ref")
            == f"principal/pmw-frontier-choice/{actor_id}"
            and admission.get("episode_ref")
            == f"episode/pmw-frontier-choice/{actor_id}"
        )

    def _validate_recovered_ballots(
        self,
        ordered_refs: Sequence[str],
        admission_by_ref: Mapping[str, Mapping[str, object]],
        ordinal_by_ref: Mapping[str, int],
    ) -> None:
        validated_ballots: dict[str, dict[str, Any]] = {}
        for life_id, arguments in self._ballots.items():
            _recovery_require(type(arguments) is dict)
            validated_ballots[life_id] = self._validate_ballot_arguments(arguments)
        _recovery_require(validated_ballots == self._ballots)

        world_ballots: dict[str, str] = {}
        for ref in ordered_refs:
            content = self._record_by_ref[ref]
            if content["schema"] != "PMW_FRONTIER_SELECTION_BALLOT_1":
                continue
            _recovery_require(set(content) == {
                "schema", "campaign_id", "life_id", "barrier_id",
                "projection_sha256", "peer_ballot_visibility", "decision",
                "primary_target_id", "ranked_target_ids",
                "serious_alternatives", "judgment", "source_refs",
            })
            life_id = content["life_id"]
            _recovery_require(
                type(life_id) is str
                and life_id in self.life_ids
                and life_id not in world_ballots
                and life_id in self._ballots
            )
            expected = {
                "schema": "PMW_FRONTIER_SELECTION_BALLOT_1",
                "campaign_id": self.campaign_id,
                "life_id": life_id,
                "barrier_id": self.barrier_id,
                "projection_sha256": self.projection_sha256,
                "peer_ballot_visibility": "SEALED_UNAVAILABLE",
                **self._ballots[life_id],
            }
            expected_parents = [
                self._target_cards[target_id]["target_card_admission_ref"]
                for target_id in self._ballots[life_id]["ranked_target_ids"]
            ]
            _recovery_require(
                content == expected
                and admission_by_ref[ref]["parent_refs"] == expected_parents
            )
            self._require_recovery_actor(admission_by_ref[ref], life_id)
            world_ballots[life_id] = ref
        _recovery_require(world_ballots == self._ballot_refs)

        life_set = set(self.life_ids)
        if self._phase == S0:
            _recovery_require(
                set(self._ballots) < life_set
                and not self._ballot_refs
                and not world_ballots
            )
        else:
            _recovery_require(
                set(self._ballots) == life_set
                and set(self._ballot_refs) <= life_set
            )
        if world_ballots:
            last_genesis_ordinal = max(
                ordinal_by_ref[ref]
                for ref, value in self._record_by_ref.items()
                if value["schema"] == "PMW_FRONTIER_TARGET_CARD_1"
                or value["schema"] in _PREDECESSOR_SCHEMAS
            )
            _recovery_require(all(
                ordinal_by_ref[ref] > last_genesis_ordinal
                for ref in world_ballots.values()
            ))

    def _validate_recovered_barrier(
        self,
        ordered_refs: Sequence[str],
        admission_by_ref: Mapping[str, Mapping[str, object]],
        ordinal_by_ref: Mapping[str, int],
    ) -> int | None:
        releases = [
            ref for ref in ordered_refs
            if self._record_by_ref[ref]["schema"]
            == "PMW_FRONTIER_BALLOT_BARRIER_RELEASE_1"
        ]
        _recovery_require(len(releases) <= 1)
        world_ref = releases[0] if releases else None
        _recovery_require(world_ref == self._barrier_release_ref)
        if world_ref is None:
            _recovery_require(
                self._ballot_set_sha256 is None
                and self._barrier_release_snapshot_ref is None
                and self._phase in {S0, RELEASING, FAILED_CLOSED}
            )
            return None

        _recovery_require(
            type(self._barrier_release_snapshot_ref) is str
            and re.fullmatch(
                r"snapshot/sha256/[0-9a-f]{64}",
                self._barrier_release_snapshot_ref,
            ) is not None
        )

        ballot_map = {
            life_id: self._ballot_refs[life_id] for life_id in self.life_ids
        }
        _recovery_require(set(self._ballot_refs) == set(self.life_ids))
        expected_hash = _sha256(ballot_map)
        _recovery_require(self._ballot_set_sha256 == expected_hash)
        content = self._record_by_ref[world_ref]
        _recovery_require(set(content) == {
            "schema", "campaign_id", "barrier_id", "projection_sha256",
            "expected_life_ids", "ballot_refs_by_life", "ballot_set_sha256",
            "release_reason", "released_at",
        })
        released_at = content["released_at"]
        _recovery_require(type(released_at) is str and released_at.endswith("Z"))
        try:
            parsed = datetime.fromisoformat(released_at[:-1] + "+00:00")
        except ValueError as exc:
            raise PortfolioWorldError("WORLD_STATE_DRIFT") from exc
        _recovery_require(parsed.tzinfo is not None)
        expected = {
            "schema": "PMW_FRONTIER_BALLOT_BARRIER_RELEASE_1",
            "campaign_id": self.campaign_id,
            "barrier_id": self.barrier_id,
            "projection_sha256": self.projection_sha256,
            "expected_life_ids": list(self.life_ids),
            "ballot_refs_by_life": ballot_map,
            "ballot_set_sha256": expected_hash,
            "release_reason": "ALL_BALLOTS_SEALED",
            "released_at": released_at,
        }
        _recovery_require(
            content == expected
            and admission_by_ref[world_ref]["parent_refs"]
            == list(ballot_map.values())
        )
        self._require_recovery_actor(admission_by_ref[world_ref], "host")
        release_ordinal = ordinal_by_ref[world_ref]
        _recovery_require(all(
            ordinal_by_ref[ref] < release_ordinal for ref in ballot_map.values()
        ))
        if self._phase == S1:
            _recovery_require(world_ref is not None)
        else:
            _recovery_require(self._phase in {RELEASING, FAILED_CLOSED})
        release_rows = self._derived_records(
            snapshot_ref=self._barrier_release_snapshot_ref
        )
        _recovery_require(
            {str(row["admission"]["admission_ref"]) for row in release_rows}
            == set(ordered_refs[:release_ordinal])
        )
        return release_ordinal

    def _validate_recovered_routes_and_research(
        self,
        ordered_refs: Sequence[str],
        admission_by_ref: Mapping[str, Mapping[str, object]],
        ordinal_by_ref: Mapping[str, int],
        barrier_ordinal: int | None,
    ) -> None:
        route_refs = [
            ref for ref in ordered_refs
            if self._record_by_ref[ref]["schema"] == "PMW_FRONTIER_ROUTE_COMMIT_1"
        ]
        research_refs = [
            ref for ref in ordered_refs
            if self._record_by_ref[ref]["schema"] in {
                "PMW_FRONTIER_RESEARCH_UPDATE_1", "PMW_FRONTIER_RAW_RESEARCH_1",
            }
        ]
        artifact_refs = [
            ref for ref in ordered_refs
            if self._record_by_ref[ref]["schema"]
            == "PMW_FRONTIER_ARTIFACT_SUBMISSION_1"
        ]
        state_route_refs = {
            ref for values in self._route_history.values() for ref in values
        }
        _recovery_require(set(route_refs) == state_route_refs)
        if self._phase != S1:
            _recovery_require(
                not route_refs
                and not research_refs
                and not artifact_refs
                and not self._current_route
                and not self._current_target
                and not self._final_handoff_ref
                and all(not values for values in self._route_history.values())
            )
            return
        _recovery_require(barrier_ordinal is not None)

        for life_id in self.life_ids:
            history = self._route_history[life_id]
            world_history = sorted(
                [
                    ref for ref in route_refs
                    if self._record_by_ref[ref].get("life_id") == life_id
                ],
                key=ordinal_by_ref.__getitem__,
            )
            _recovery_require(history == world_history)
            if not history:
                _recovery_require(
                    life_id not in self._current_route
                    and life_id not in self._current_target
                )
                continue
            _recovery_require(
                self._current_route.get(life_id) == history[-1]
                and self._current_target.get(life_id)
                == self._record_by_ref[history[-1]].get("target_id")
            )
            for index, ref in enumerate(history):
                previous = history[index - 1] if index else None
                self._validate_recovered_route(
                    ref,
                    life_id=life_id,
                    previous_route_ref=previous,
                    admission=admission_by_ref[ref],
                    ordinal_by_ref=ordinal_by_ref,
                    barrier_ordinal=barrier_ordinal,
                )

        for ref in artifact_refs:
            self._validate_recovered_artifact_submission(
                ref,
                self._record_by_ref[ref],
                admission_by_ref[ref],
                ordinal_by_ref,
            )
        for ref in research_refs:
            content = self._record_by_ref[ref]
            if content["schema"] == "PMW_FRONTIER_RESEARCH_UPDATE_1":
                self._validate_recovered_update(
                    ref, content, admission_by_ref[ref], ordinal_by_ref
                )
            else:
                self._validate_recovered_raw(
                    ref, content, admission_by_ref[ref], ordinal_by_ref
                )
        self._validate_recovered_finality(
            ordered_refs, ordinal_by_ref
        )

    def _validate_recovered_route(
        self,
        ref: str,
        *,
        life_id: str,
        previous_route_ref: str | None,
        admission: Mapping[str, object],
        ordinal_by_ref: Mapping[str, int],
        barrier_ordinal: int,
    ) -> None:
        content = self._record_by_ref[ref]
        _recovery_require(set(content) == {
            "schema", "campaign_id", "life_id", "selection_ballot_ref",
            "barrier_release_ref", "observed_ballot_set_sha256", "decision",
            "target_id", "target_card_ref", "peer_trigger_refs", "route",
            "decisive_unknown", "stop_or_pivot_condition", "replication_intent",
        })
        target_id = content["target_id"]
        decision = content["decision"]
        _recovery_require(
            content["campaign_id"] == self.campaign_id
            and content["life_id"] == life_id
            and content["selection_ballot_ref"] == self._ballot_refs[life_id]
            and content["barrier_release_ref"] == self._barrier_release_ref
            and content["observed_ballot_set_sha256"] == self._ballot_set_sha256
            and decision in {
                "KEEP_PRIMARY", "JOIN_EXISTING", "PIVOT_TO_ALTERNATIVE", "ABSTAIN",
            }
            and (
                (decision == "ABSTAIN" and target_id is None and content["target_card_ref"] is None)
                or (
                    decision != "ABSTAIN"
                    and type(target_id) is str
                    and target_id in self._target_cards
                    and content["target_card_ref"]
                    == self._target_cards[target_id]["target_card_ref"]
                )
            )
            and content["replication_intent"] in {
                "INDEPENDENT", "COOPERATIVE", "EXPLICIT_REPLICATION", "NONE",
            }
        )
        for key in ("route", "decisive_unknown", "stop_or_pivot_condition"):
            _bounded_text(content[key], maximum=8_000)
        triggers = content["peer_trigger_refs"]
        _recovery_require(
            type(triggers) is list
            and len(triggers) <= 16
            and len(triggers) == len(set(triggers))
            and all(
                _is_admission_ref(item)
                and item in self._record_by_ref
                and ordinal_by_ref[item] < ordinal_by_ref[ref]
                for item in triggers
            )
            and ordinal_by_ref[ref] > barrier_ordinal
        )
        if previous_route_ref is None:
            _recovery_require(all(item in self._ballot_refs.values() for item in triggers))
        else:
            _recovery_require(
                decision == "PIVOT_TO_ALTERNATIVE"
                and all(self._target_by_ref[item] in {None, target_id} for item in triggers)
            )
        expected_parents: list[str] = []
        if target_id is not None:
            expected_parents.append(
                self._target_cards[target_id]["target_card_admission_ref"]
            )
        expected_parents.extend([
            self._ballot_refs[life_id], str(self._barrier_release_ref), *triggers,
        ])
        if (
            previous_route_ref is not None
            and self._target_by_ref[previous_route_ref] == target_id
        ):
            expected_parents.append(previous_route_ref)
        expected_parents = list(dict.fromkeys(expected_parents))
        _recovery_require(admission["parent_refs"] == expected_parents)
        self._require_recovery_actor(admission, life_id)

    def _current_route_at_ordinal(
        self,
        life_id: str,
        ordinal: int,
        ordinal_by_ref: Mapping[str, int],
    ) -> str | None:
        eligible = [
            ref for ref in self._route_history[life_id]
            if ordinal_by_ref[ref] < ordinal
        ]
        return eligible[-1] if eligible else None

    def _validate_recovered_update(
        self,
        ref: str,
        content: Mapping[str, object],
        admission: Mapping[str, object],
        ordinal_by_ref: Mapping[str, int],
    ) -> None:
        _recovery_require(set(content) == {
            "schema", "campaign_id", "life_id", "update_kind", "target_id",
            "target_card_ref", "route_commit_ref", "attempt_ref", "title",
            "summary", "body", "modality", "evidence_status", "claim_ceiling",
            "relations", "artifact_refs", "next_needs",
        })
        life_id = content["life_id"]
        target_id = content["target_id"]
        route_ref = content["route_commit_ref"]
        targeted_route = (
            type(target_id) is str
            and target_id in self._target_cards
            and content["target_card_ref"]
            == self._target_cards[target_id]["target_card_ref"]
            and self._target_by_ref.get(route_ref) == target_id
        )
        abstention_handoff = (
            target_id is None
            and content["target_card_ref"] is None
            and self._target_by_ref.get(route_ref) is None
            and content["update_kind"] == "FINAL_HANDOFF"
        )
        _recovery_require(
            type(life_id) is str
            and life_id in self.life_ids
            and content["campaign_id"] == self.campaign_id
            and (targeted_route or abstention_handoff)
            and route_ref in self._route_history[life_id]
            and content["attempt_ref"] == route_ref
            and route_ref
            == self._current_route_at_ordinal(
                life_id, ordinal_by_ref[ref], ordinal_by_ref
            )
            and content["update_kind"] in {
                "START_ATTEMPT", "CHECKPOINT", "PIVOT", "POST_NEED",
                "CANDIDATE_RESULT", "FINAL_HANDOFF",
            }
            and content["modality"] in {
                "NATURAL_MATHEMATICS", "LITERATURE_AUDIT", "COMPUTATION",
                "CERTIFICATE_SEARCH", "FORMALIZATION", "CRITIQUE",
                "SYNTHESIS", "MIXED",
            }
            and content["evidence_status"] in _AGENT_EVIDENCE_STATUSES
        )
        for key, maximum in (
            ("title", 200), ("summary", 4_000), ("body", 40_000),
            ("claim_ceiling", 4_000),
        ):
            _bounded_text(content[key], maximum=maximum)
        artifact_refs = content["artifact_refs"]
        needs = content["next_needs"]
        relations = content["relations"]
        _recovery_require(
            type(artifact_refs) is list
            and len(artifact_refs) <= 16
            and all(
                type(item) is str and _ARTIFACT_RE.fullmatch(item)
                for item in artifact_refs
            )
            and len(artifact_refs) == len(set(artifact_refs))
            and type(needs) is list
            and len(needs) <= 16
            and all(type(item) is str and item for item in needs)
            and type(relations) is list
            and len(relations) <= 32
        )
        same_target_parents: list[str] = []
        for relation in relations:
            _recovery_require(
                type(relation) is dict
                and set(relation) == {"ref", "kind", "note"}
            )
            related_ref = relation["ref"]
            kind = relation["kind"]
            _recovery_require(
                _is_admission_ref(related_ref)
                and related_ref in self._record_by_ref
                and ordinal_by_ref[related_ref] < ordinal_by_ref[ref]
                and kind in {
                    "USES", "EXTENDS", "CHALLENGES", "DUPLICATES",
                    "SYNTHESIZES", "BLOCKED_BY", "CONTINUES",
                }
                and type(relation["note"]) is str
                and 0 < len(relation["note"].encode("utf-8")) <= 2_000
            )
            related_target = self._target_by_ref[related_ref]
            if related_target == target_id:
                same_target_parents.append(related_ref)
            else:
                _recovery_require(
                    related_target is not None
                    and kind in {"CHALLENGES", "DUPLICATES", "SYNTHESIZES"}
                )
        required_parents = list(dict.fromkeys([
            *(
                [self._target_cards[target_id]["target_card_admission_ref"]]
                if type(target_id) is str else []
            ),
            route_ref,
            *same_target_parents,
        ]))
        parents = admission["parent_refs"]
        _recovery_require(parents[:len(required_parents)] == required_parents)
        artifact_submission_parents = parents[len(required_parents):]
        _recovery_require(
            len(artifact_submission_parents) <= 16
            and (target_id is not None or not artifact_submission_parents)
            and len(artifact_submission_parents)
            == len(set(artifact_submission_parents))
            and not set(artifact_submission_parents).intersection(required_parents)
        )
        resolved_artifact_refs: list[str] = []
        for artifact_submission_ref in artifact_submission_parents:
            artifact_submission = self._record_by_ref.get(
                artifact_submission_ref
            )
            _recovery_require(
                _is_admission_ref(artifact_submission_ref)
                and type(artifact_submission) is dict
                and artifact_submission.get("schema")
                == "PMW_FRONTIER_ARTIFACT_SUBMISSION_1"
                and artifact_submission.get("target_id") == target_id
                and ordinal_by_ref[artifact_submission_ref] < ordinal_by_ref[ref]
            )
            receipt = artifact_submission.get("artifact_receipt")
            _recovery_require(type(receipt) is dict)
            artifact_ref = receipt.get("artifact_ref")
            _recovery_require(
                type(artifact_ref) is str
                and _ARTIFACT_RE.fullmatch(artifact_ref)
            )
            if artifact_ref not in resolved_artifact_refs:
                resolved_artifact_refs.append(artifact_ref)
        _recovery_require(artifact_refs == resolved_artifact_refs)
        self._require_recovery_actor(admission, life_id)

    def _validate_recovered_raw(
        self,
        ref: str,
        content: Mapping[str, object],
        admission: Mapping[str, object],
        ordinal_by_ref: Mapping[str, int],
    ) -> None:
        _recovery_require(set(content) == {
            "schema", "campaign_id", "life_id", "target_id",
            "target_card_ref", "route_commit_ref", "content",
        })
        life_id = content["life_id"]
        target_id = content["target_id"]
        route_ref = content["route_commit_ref"]
        _recovery_require(
            type(life_id) is str
            and life_id in self.life_ids
            and type(target_id) is str
            and target_id in self._target_cards
            and content["campaign_id"] == self.campaign_id
            and content["target_card_ref"]
            == self._target_cards[target_id]["target_card_ref"]
            and route_ref in self._route_history[life_id]
            and self._target_by_ref[route_ref] == target_id
            and route_ref
            == self._current_route_at_ordinal(
                life_id, ordinal_by_ref[ref], ordinal_by_ref
            )
        )
        _bounded_text(content["content"], maximum=40_000)
        required_prefix = [
            self._target_cards[target_id]["target_card_admission_ref"],
            route_ref,
        ]
        parents = admission["parent_refs"]
        _recovery_require(
            parents[:2] == required_prefix
            and all(
                parent in self._record_by_ref
                and self._target_by_ref[parent] == target_id
                and ordinal_by_ref[parent] < ordinal_by_ref[ref]
                for parent in parents[2:]
            )
        )
        self._require_recovery_actor(admission, life_id)

    def _validate_recovered_artifact_submission(
        self,
        ref: str,
        content: Mapping[str, object],
        admission: Mapping[str, object],
        ordinal_by_ref: Mapping[str, int],
    ) -> None:
        _recovery_require(set(content) == {
            "schema", "campaign_id", "life_id", "target_id",
            "target_card_ref", "route_commit_ref", "artifact_receipt",
            "verifier_result", "verification_scope", "authority_effect",
            "portfolio_semantics",
        })
        life_id = content["life_id"]
        target_id = content["target_id"]
        route_ref = content["route_commit_ref"]
        _recovery_require(
            type(life_id) is str
            and life_id in self.life_ids
            and type(target_id) is str
            and target_id in self._target_cards
            and content["campaign_id"] == self.campaign_id
            and content["target_card_ref"]
            == self._target_cards[target_id]["target_card_ref"]
            and route_ref in self._route_history[life_id]
            and self._target_by_ref[route_ref] == target_id
            and route_ref
            == self._current_route_at_ordinal(
                life_id, ordinal_by_ref[ref], ordinal_by_ref
            )
            and content["verification_scope"]
            == "EXACT_TARGET_AND_ARTIFACT_ONLY"
            and content["authority_effect"]
            == "RECORDED_WITHOUT_MATHEMATICAL_CLOSURE_PROMOTION"
            and content["portfolio_semantics"]
            == _target_portfolio_semantics(self._target_cards[target_id])
        )
        receipt = _validated_artifact_receipt(
            content["artifact_receipt"], expected_life_id=life_id
        )
        result = _validated_verifier_result(
            content["verifier_result"],
            expected_target_id=target_id,
            expected_artifact_ref=str(receipt["artifact_ref"]),
            expected_verifier_id=_target_verifier_id(
                self._target_cards[target_id]
            ),
        )
        _validate_artifact_verifier_pair(receipt, result)
        expected_parents = [
            self._target_cards[target_id]["target_card_admission_ref"],
            route_ref,
        ]
        _recovery_require(admission["parent_refs"] == expected_parents)
        self._require_recovery_actor(admission, "host")

    def _validate_recovered_finality(
        self,
        ordered_refs: Sequence[str],
        ordinal_by_ref: Mapping[str, int],
    ) -> None:
        world_final: dict[str, str] = {}
        for ref in ordered_refs:
            content = self._record_by_ref[ref]
            if (
                content["schema"] == "PMW_FRONTIER_RESEARCH_UPDATE_1"
                and content.get("update_kind") == "FINAL_HANDOFF"
            ):
                life_id = content.get("life_id")
                _recovery_require(
                    type(life_id) is str
                    and life_id in self.life_ids
                    and life_id not in world_final
                )
                world_final[life_id] = ref
        _recovery_require(world_final == self._final_handoff_ref)
        terminal_schemas = {
            "PMW_FRONTIER_ROUTE_COMMIT_1",
            "PMW_FRONTIER_RESEARCH_UPDATE_1",
            "PMW_FRONTIER_RAW_RESEARCH_1",
            "PMW_FRONTIER_ARTIFACT_SUBMISSION_1",
        }
        for life_id, final_ref in world_final.items():
            final_ordinal = ordinal_by_ref[final_ref]
            _recovery_require(all(
                not (
                    ordinal_by_ref[ref] > final_ordinal
                    and self._record_by_ref[ref]["schema"] in terminal_schemas
                    and self._record_by_ref[ref].get("life_id") == life_id
                )
                for ref in ordered_refs
            ))

    @property
    def phase(self) -> str:
        with self._lock:
            return self._phase

    @property
    def barrier_release_ref(self) -> str | None:
        with self._lock:
            return self._barrier_release_ref

    def current_snapshot_ref(self) -> str:
        """Return the exact current logical PMW snapshot without mutation."""

        with self._lock:
            return self._broker.current_snapshot_ref()

    def current_context(self, life_id: str) -> dict[str, object]:
        """Return host-resolved session coordinates, including finality."""

        with self._lock:
            self._require_life(life_id)
            target_id = self._current_target.get(life_id)
            target_card_ref = (
                None
                if target_id is None
                else self._target_cards[target_id]["target_card_ref"]
            )
            return {
                "schema": "PMW_FRONTIER_CURRENT_CONTEXT_1",
                "life_id": life_id,
                "phase": self._phase,
                "target_id": target_id,
                "target_card_ref": target_card_ref,
                "route_commit_ref": self._current_route.get(life_id),
                "final_handoff_ref": self._final_handoff_ref.get(life_id),
                "current_snapshot_ref": self._broker.current_snapshot_ref(),
            }

    def _require_life(self, life_id: str) -> None:
        if life_id not in self.life_ids:
            raise PortfolioWorldError("UNKNOWN_LIFE")

    def _require_not_finalized(self, life_id: str) -> None:
        if life_id in self._final_handoff_ref:
            raise PortfolioWorldError("LIFE_FINALIZED")

    def _require_s0(self) -> None:
        if self._phase != S0:
            raise PortfolioWorldError("S0_CLOSED")

    def _require_s1(self) -> None:
        if self._phase != S1 or self._barrier_release_ref is None:
            raise PortfolioWorldError("BARRIER_NOT_RELEASED")

    def _next_call_id(self, actor_id: str, call_kind: str) -> str:
        self._call_sequence += 1
        # The current snapshot makes ids restart-safe without trusting a
        # possibly stale host-side counter after an abrupt process death.
        snapshot = self._broker.current_snapshot_ref().rsplit("/", 1)[-1][:16]
        return (
            f"hostwrap-{snapshot}-{self._call_sequence:08d}-"
            f"{actor_id}-{call_kind}"
        )

    def _admit(
        self,
        *,
        actor_id: str,
        record: Mapping[str, object],
        parent_refs: Sequence[str],
        target_id: str | None,
        call_kind: str,
    ) -> tuple[str, str, str]:
        if len(parent_refs) != len(set(parent_refs)) or len(parent_refs) > 16:
            raise PortfolioWorldError("MALFORMED_PARENT_REFS")
        dispatcher, token, binding = self._dispatchers[actor_id]
        response = dispatcher.dispatch(sign_tool_envelope(
            channel_token=token,
            channel_ref=binding.channel_ref,
            tool_call_id=self._next_call_id(actor_id, call_kind),
            action=PMW_PROPOSE,
            arguments={
                "content": _canonical(dict(record)).decode("utf-8"),
                "parent_refs": list(parent_refs),
            },
        ))
        result = response.get("result")
        admission = result.get("admission") if type(result) is dict else None
        base_snapshot_ref = (
            result.get("base_snapshot_ref") if type(result) is dict else None
        )
        snapshot_ref = result.get("snapshot_ref") if type(result) is dict else None
        if (
            type(result) is not dict
            or result.get("status") != "ACCEPTED"
            or type(admission) is not dict
            or type(admission.get("admission_ref")) is not str
            or type(base_snapshot_ref) is not str
            or re.fullmatch(
                r"snapshot/sha256/[0-9a-f]{64}", base_snapshot_ref
            ) is None
            or type(snapshot_ref) is not str
            or re.fullmatch(r"snapshot/sha256/[0-9a-f]{64}", snapshot_ref)
            is None
        ):
            raise PortfolioWorldError("PMW_ADMISSION_FAILED")
        ref = str(admission["admission_ref"])
        self._record_by_ref[ref] = _clone(dict(record))
        self._target_by_ref[ref] = target_id
        return ref, base_snapshot_ref, snapshot_ref

    def _persist_state(self) -> None:
        target_bindings = {
            target_id: {
                "target_card_ref": card["target_card_ref"],
                "target_card_sha256": card["target_card_sha256"],
                "target_card_admission_ref": card["target_card_admission_ref"],
            }
            for target_id, card in sorted(self._target_cards.items())
            if "target_card_admission_ref" in card
        }
        value = {
            "schema": "PMW_FRONTIER_CHOICE_HOST_SEALED_STATE_1",
            "campaign_id": self.campaign_id,
            "phase": self._phase,
            "projection_sha256": self.projection_sha256,
            "barrier_id": self.barrier_id,
            "life_ids": list(self.life_ids),
            "ballots": self._ballots,
            "ballot_refs": self._ballot_refs,
            "barrier_release_ref": self._barrier_release_ref,
            "barrier_release_snapshot_ref": self._barrier_release_snapshot_ref,
            "ballot_set_sha256": self._ballot_set_sha256,
            "route_history": self._route_history,
            "current_target": self._current_target,
            "current_route": self._current_route,
            "final_handoff_ref": self._final_handoff_ref,
            "target_cards": target_bindings,
            "world_snapshot_ref": self._broker.current_snapshot_ref(),
        }
        temporary = self.state_path.with_suffix(".tmp")
        body = _canonical(value) + b"\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(temporary, flags, 0o600)
        except OSError as exc:
            raise PortfolioWorldError("SEALED_STATE_WRITE_BLOCKED") from exc
        try:
            offset = 0
            while offset < len(body):
                written = os.write(descriptor, body[offset:])
                if written <= 0:
                    raise PortfolioWorldError("SEALED_STATE_WRITE_FAILED")
                offset += written
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.replace(temporary, self.state_path)
        directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        directory_flags |= getattr(os, "O_CLOEXEC", 0)
        directory = os.open(self.sealed_root, directory_flags)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def portfolio_list(self, life_id: str) -> dict[str, object]:
        with self._lock:
            self._require_life(life_id)
            if self._phase in {RELEASING, FAILED_CLOSED}:
                raise PortfolioWorldError("WORLD_ACCESS_BLOCKED")
            ordered_target_ids = sorted(self._target_cards)
            life_index = self.life_ids.index(life_id)
            offset = (len(ordered_target_ids) * life_index) // len(self.life_ids)
            presented_target_ids = (
                ordered_target_ids[offset:] + ordered_target_ids[:offset]
            )
            presentation_order_sha256 = _sha256({
                "domain": "PMW_FRONTIER_PRESENTATION_ORDER_1",
                "life_id": life_id,
                "projection_sha256": self.projection_sha256,
                "target_ids": presented_target_ids,
            })
            rows = [
                {
                    "target_id": target_id,
                    "target_card_ref": self._target_cards[target_id]["target_card_ref"],
                    "target_card_admission_ref": self._target_cards[target_id][
                        "target_card_admission_ref"
                    ],
                    "target_card_sha256": self._target_cards[target_id]["target_card_sha256"],
                }
                for target_id in presented_target_ids
            ]
            return {
                "schema": "PMW_FRONTIER_PORTFOLIO_PAGE_1",
                "projection_sha256": self.projection_sha256,
                "presentation_order_policy": "LIFE_SPECIFIC_DETERMINISTIC_ROTATION_NO_PRIORITY",
                "presentation_offset": offset,
                "presentation_order_sha256": presentation_order_sha256,
                "targets": _clone(rows),
            }

    def target_get(self, life_id: str, target_id: str) -> dict[str, object]:
        with self._lock:
            self._require_life(life_id)
            if self._phase in {RELEASING, FAILED_CLOSED}:
                raise PortfolioWorldError("WORLD_ACCESS_BLOCKED")
            card = self._target_cards.get(target_id)
            if card is None:
                raise PortfolioWorldError("UNKNOWN_TARGET")
            return _clone(card)

    def seal_selection(
        self, life_id: str, arguments: Mapping[str, object]
    ) -> dict[str, object]:
        with self._lock:
            self._require_life(life_id)
            self._require_s0()
            if life_id in self._ballots:
                raise PortfolioWorldError("DUPLICATE_BALLOT")
            base_snapshot_ref = self._broker.current_snapshot_ref()
            args = self._validate_ballot_arguments(arguments)
            self._ballots[life_id] = args
            if len(self._ballots) == len(self.life_ids):
                # Never persist an unrecoverable S0 state containing every
                # ballot but no way to re-trigger the final caller.
                self._phase = RELEASING
                self._persist_state()
                self._release_barrier()
            else:
                self._persist_state()
            return {
                "schema": "PMW_FRONTIER_SELECTION_SEAL_RESULT_1",
                "sealed": True,
                "released": self._phase == S1,
                "ballot_ref": self._ballot_refs.get(life_id),
                "barrier_release_ref": self._barrier_release_ref,
                "base_snapshot_ref": base_snapshot_ref,
                "snapshot_ref": self._broker.current_snapshot_ref(),
            }

    def _validate_ballot_arguments(
        self, arguments: Mapping[str, object]
    ) -> dict[str, Any]:
        args = _exact(arguments, {
            "decision", "primary_target_id", "ranked_target_ids",
            "serious_alternatives", "judgment", "source_refs",
        })
        decision = args["decision"]
        if decision not in {"ATTACK", "ABSTAIN_NEEDS_AUDIT"}:
            raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
        if decision == "ABSTAIN_NEEDS_AUDIT":
            if (
                args["primary_target_id"] is not None
                or args["ranked_target_ids"] != []
                or args["serious_alternatives"] != []
            ):
                raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
        else:
            ranked = _text_list(
                args["ranked_target_ids"], maximum_items=8, maximum_bytes=128
            )
            minimum_ranked = min(3, len(self._target_cards))
            if (
                len(ranked) < minimum_ranked
                or args["primary_target_id"] != ranked[0]
                or any(item not in self._target_cards for item in ranked)
            ):
                raise PortfolioWorldError("UNKNOWN_OR_INCOMPLETE_TARGET_SELECTION")
            alternatives = args["serious_alternatives"]
            if type(alternatives) is not list or len(alternatives) < min(2, len(ranked) - 1):
                raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
            seen: set[str] = set()
            for item in alternatives:
                row = _exact(item, {
                    "target_id", "reason_not_selected", "reversal_evidence",
                })
                target_id = row["target_id"]
                if (
                    type(target_id) is not str
                    or target_id not in ranked[1:]
                    or target_id in seen
                ):
                    raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
                seen.add(target_id)
                _bounded_text(row["reason_not_selected"], maximum=4_000)
                _bounded_text(row["reversal_evidence"], maximum=4_000)
        judgment = _exact(args["judgment"], {
            "expected_mathematical_delta", "decisive_unknown",
            "verification_path", "resource_profile", "selection_risks",
            "stop_or_pivot_condition",
        })
        for key in (
            "expected_mathematical_delta", "decisive_unknown",
            "verification_path", "resource_profile", "stop_or_pivot_condition",
        ):
            _bounded_text(judgment[key], maximum=8_000)
        risks = judgment["selection_risks"]
        if type(risks) is not list or not risks:
            raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
        for risk in risks:
            _bounded_text(risk, maximum=4_000)
        _text_list(args["source_refs"], maximum_items=32, maximum_bytes=2_000)
        return _clone(args)

    def _release_barrier(self) -> None:
        if self._phase != RELEASING or set(self._ballots) != set(self.life_ids):
            raise PortfolioWorldError("BARRIER_INCOMPLETE")
        try:
            for life_id in self.life_ids:
                args = self._ballots[life_id]
                ranked = list(args["ranked_target_ids"])
                parent_refs = [
                    str(self._target_cards[target_id]["target_card_admission_ref"])
                    for target_id in ranked
                ]
                record = {
                    "schema": "PMW_FRONTIER_SELECTION_BALLOT_1",
                    "campaign_id": self.campaign_id,
                    "life_id": life_id,
                    "barrier_id": self.barrier_id,
                    "projection_sha256": self.projection_sha256,
                    "peer_ballot_visibility": "SEALED_UNAVAILABLE",
                    **args,
                }
                ballot_ref, _base_snapshot_ref, _snapshot_ref = self._admit(
                    actor_id=life_id,
                    record=record,
                    parent_refs=parent_refs,
                    target_id=None,
                    call_kind="release-ballot",
                )
                self._ballot_refs[life_id] = ballot_ref
                self._persist_state()
            ballot_map = {
                life_id: self._ballot_refs[life_id] for life_id in self.life_ids
            }
            self._ballot_set_sha256 = _sha256(ballot_map)
            release = {
                "schema": "PMW_FRONTIER_BALLOT_BARRIER_RELEASE_1",
                "campaign_id": self.campaign_id,
                "barrier_id": self.barrier_id,
                "projection_sha256": self.projection_sha256,
                "expected_life_ids": list(self.life_ids),
                "ballot_refs_by_life": ballot_map,
                "ballot_set_sha256": self._ballot_set_sha256,
                "release_reason": "ALL_BALLOTS_SEALED",
                "released_at": datetime.now(timezone.utc).isoformat().replace(
                    "+00:00", "Z"
                ),
            }
            release_ref, _base_snapshot_ref, release_snapshot_ref = self._admit(
                actor_id="host",
                record=release,
                parent_refs=list(ballot_map.values()),
                target_id=None,
                call_kind="barrier-release",
            )
            self._barrier_release_ref = release_ref
            self._barrier_release_snapshot_ref = release_snapshot_ref
            # Persist the fully bound release while still closed.  A death
            # before the following phase transition reopens audit-only.
            self._persist_state()
            self._phase = S1
            self._persist_state()
        except Exception:
            self._phase = FAILED_CLOSED
            self._persist_state()
            raise

    def read_released_ballots(self, life_id: str) -> dict[str, object]:
        with self._lock:
            self._require_life(life_id)
            self._require_s1()
            if (
                type(self._barrier_release_snapshot_ref) is not str
                or re.fullmatch(
                    r"snapshot/sha256/[0-9a-f]{64}",
                    self._barrier_release_snapshot_ref,
                ) is None
            ):
                raise PortfolioWorldError("WORLD_STATE_DRIFT")
            return {
                "schema": "PMW_FRONTIER_RELEASED_BALLOT_SET_1",
                "barrier_release_ref": self._barrier_release_ref,
                "ballot_set_sha256": self._ballot_set_sha256,
                "snapshot_ref": self._barrier_release_snapshot_ref,
                "ballots": [
                    _clone(self._record_by_ref[self._ballot_refs[item]])
                    for item in self.life_ids
                ],
            }

    def commit_route(
        self, life_id: str, arguments: Mapping[str, object]
    ) -> dict[str, object]:
        with self._lock:
            self._require_life(life_id)
            self._require_s1()
            if life_id in self._current_route:
                raise PortfolioWorldError("DUPLICATE_ROUTE_COMMIT")
            args = self._validate_route_arguments(arguments)
            ref, base_snapshot_ref, snapshot_ref = self._admit_route(
                life_id, args, previous_route_ref=None
            )
            return {
                "route_commit_ref": ref,
                "target_id": self._current_target[life_id],
                "base_snapshot_ref": base_snapshot_ref,
                "snapshot_ref": snapshot_ref,
            }

    def _validate_route_arguments(
        self, arguments: Mapping[str, object]
    ) -> dict[str, Any]:
        args = _exact(arguments, {
            "decision", "target_id", "peer_trigger_refs", "route",
            "decisive_unknown", "stop_or_pivot_condition", "replication_intent",
        })
        if args["decision"] not in {
            "KEEP_PRIMARY", "JOIN_EXISTING", "PIVOT_TO_ALTERNATIVE", "ABSTAIN",
        }:
            raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
        target_id = args["target_id"]
        if args["decision"] == "ABSTAIN":
            if target_id is not None:
                raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
        elif target_id not in self._target_cards:
            raise PortfolioWorldError("UNKNOWN_TARGET")
        triggers = _text_list(
            args["peer_trigger_refs"], maximum_items=16, maximum_bytes=100
        )
        released_ballots = set(self._ballot_refs.values())
        if any(ref not in released_ballots for ref in triggers):
            raise PortfolioWorldError("INVALID_ROUTE_TRIGGER")
        for key in ("route", "decisive_unknown", "stop_or_pivot_condition"):
            _bounded_text(args[key], maximum=8_000)
        if args["replication_intent"] not in {
            "INDEPENDENT", "COOPERATIVE", "EXPLICIT_REPLICATION", "NONE",
        }:
            raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
        return _clone(args)

    def _admit_route(
        self,
        life_id: str,
        args: Mapping[str, object],
        *,
        previous_route_ref: str | None,
    ) -> tuple[str, str, str]:
        raw_target_id = args["target_id"]
        target_id = None if raw_target_id is None else str(raw_target_id)
        target_card_ref = (
            None
            if target_id is None
            else str(self._target_cards[target_id]["target_card_ref"])
        )
        target_root_ref = (
            None
            if target_id is None
            else str(self._target_cards[target_id]["target_card_admission_ref"])
        )
        ballot_ref = self._ballot_refs[life_id]
        record = {
            "schema": "PMW_FRONTIER_ROUTE_COMMIT_1",
            "campaign_id": self.campaign_id,
            "life_id": life_id,
            "selection_ballot_ref": ballot_ref,
            "barrier_release_ref": self._barrier_release_ref,
            "observed_ballot_set_sha256": self._ballot_set_sha256,
            "target_id": target_id,
            "target_card_ref": target_card_ref,
            **dict(args),
        }
        parent_refs = [ballot_ref, str(self._barrier_release_ref)]
        if target_root_ref is not None:
            parent_refs.insert(0, target_root_ref)
        parent_refs.extend(str(item) for item in args["peer_trigger_refs"])
        if (
            previous_route_ref is not None
            and self._target_by_ref.get(previous_route_ref) == target_id
        ):
            parent_refs.append(previous_route_ref)
        parent_refs = list(dict.fromkeys(parent_refs))
        ref, base_snapshot_ref, snapshot_ref = self._admit(
            actor_id=life_id,
            record=record,
            parent_refs=parent_refs,
            target_id=target_id,
            call_kind="route",
        )
        self._route_history[life_id].append(ref)
        self._current_target[life_id] = target_id
        self._current_route[life_id] = ref
        self._persist_state()
        return ref, base_snapshot_ref, snapshot_ref

    def pivot(
        self, life_id: str, arguments: Mapping[str, object]
    ) -> dict[str, object]:
        with self._lock:
            self._require_life(life_id)
            self._require_s1()
            self._require_not_finalized(life_id)
            prior = self._current_route.get(life_id)
            if prior is None:
                raise PortfolioWorldError("ROUTE_NOT_COMMITTED")
            args = _exact(arguments, {
                "target_id", "route", "reason", "trigger_refs",
                "stop_or_pivot_condition",
            })
            target_id = args["target_id"]
            if target_id not in self._target_cards:
                raise PortfolioWorldError("UNKNOWN_TARGET")
            trigger_refs = _text_list(
                args["trigger_refs"], maximum_items=16, maximum_bytes=100
            )
            for ref in trigger_refs:
                if ref not in self._record_by_ref:
                    raise PortfolioWorldError("UNKNOWN_PARENT_REF")
                owner = self._target_by_ref.get(ref)
                if owner not in {None, target_id}:
                    raise PortfolioWorldError("CROSS_TARGET_PARENT")
            route_args = {
                "decision": "PIVOT_TO_ALTERNATIVE",
                "target_id": target_id,
                "peer_trigger_refs": trigger_refs,
                "route": _bounded_text(args["route"], maximum=8_000),
                "decisive_unknown": _bounded_text(args["reason"], maximum=8_000),
                "stop_or_pivot_condition": _bounded_text(
                    args["stop_or_pivot_condition"], maximum=8_000
                ),
                "replication_intent": "NONE",
            }
            ref, base_snapshot_ref, snapshot_ref = self._admit_route(
                life_id, route_args, previous_route_ref=prior
            )
            return {
                "route_commit_ref": ref,
                "previous_route_ref": prior,
                "route_version": len(self._route_history[life_id]),
                "target_id": target_id,
                "base_snapshot_ref": base_snapshot_ref,
                "snapshot_ref": snapshot_ref,
            }

    def publish_update(
        self, life_id: str, arguments: Mapping[str, object]
    ) -> dict[str, object]:
        with self._lock:
            self._require_life(life_id)
            self._require_s1()
            self._require_not_finalized(life_id)
            route_ref = self._current_route.get(life_id)
            target_id = self._current_target.get(life_id)
            if route_ref is None:
                raise PortfolioWorldError("ROUTE_NOT_COMMITTED")
            args = _exact(arguments, {
                "update_kind", "title", "summary", "body", "modality",
                "evidence_status", "claim_ceiling", "relations",
                "artifact_submission_refs", "next_needs",
            })
            if args["update_kind"] not in {
                "START_ATTEMPT", "CHECKPOINT", "PIVOT", "POST_NEED",
                "CANDIDATE_RESULT", "FINAL_HANDOFF",
            }:
                raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
            if target_id is None and args["update_kind"] != "FINAL_HANDOFF":
                raise PortfolioWorldError("ABSTENTION_FINAL_HANDOFF_ONLY")
            for key, maximum in (
                ("title", 200), ("summary", 4_000), ("body", 40_000),
                ("modality", 100), ("evidence_status", 100),
                ("claim_ceiling", 4_000),
            ):
                _bounded_text(args[key], maximum=maximum)
            if args["modality"] not in {
                "NATURAL_MATHEMATICS", "LITERATURE_AUDIT", "COMPUTATION",
                "CERTIFICATE_SEARCH", "FORMALIZATION", "CRITIQUE",
                "SYNTHESIS", "MIXED",
            } or args["evidence_status"] not in _AGENT_EVIDENCE_STATUSES:
                raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
            relations = args["relations"]
            if type(relations) is not list or len(relations) > 32:
                raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
            relation_refs: list[str] = []
            for item in relations:
                row = _exact(item, {"ref", "kind", "note"})
                ref = row["ref"]
                if type(ref) is not str or ref not in self._record_by_ref:
                    raise PortfolioWorldError("UNKNOWN_PARENT_REF")
                relation_kind = row["kind"]
                if relation_kind not in {
                    "USES", "EXTENDS", "CHALLENGES", "DUPLICATES",
                    "SYNTHESIZES", "BLOCKED_BY", "CONTINUES",
                }:
                    raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
                _bounded_text(row["note"], maximum=2_000)
                related_target = self._target_by_ref.get(ref)
                if related_target == target_id:
                    relation_refs.append(ref)
                elif (
                    related_target is None
                    or relation_kind
                    not in {"CHALLENGES", "DUPLICATES", "SYNTHESIZES"}
                ):
                    raise PortfolioWorldError("CROSS_TARGET_DEPENDENCY")
            artifact_submission_refs = _text_list(
                args["artifact_submission_refs"],
                maximum_items=16,
                maximum_bytes=100,
            )
            if target_id is None and artifact_submission_refs:
                raise PortfolioWorldError("ABSTENTION_ARTIFACT_FORBIDDEN")
            artifact_refs: list[str] = []
            for artifact_submission_ref in artifact_submission_refs:
                if not _is_admission_ref(artifact_submission_ref):
                    raise PortfolioWorldError(
                        "MALFORMED_ARTIFACT_SUBMISSION_REF"
                    )
                artifact_submission = self._record_by_ref.get(
                    artifact_submission_ref
                )
                if (
                    type(artifact_submission) is not dict
                    or artifact_submission.get("schema")
                    != "PMW_FRONTIER_ARTIFACT_SUBMISSION_1"
                    or set(artifact_submission) != {
                        "schema", "campaign_id", "life_id", "target_id",
                        "target_card_ref", "route_commit_ref",
                        "artifact_receipt", "verifier_result",
                        "verification_scope", "authority_effect",
                        "portfolio_semantics",
                    }
                ):
                    raise PortfolioWorldError("NOT_ARTIFACT_SUBMISSION")
                if artifact_submission.get("target_id") != target_id:
                    raise PortfolioWorldError("CROSS_TARGET_ARTIFACT")
                if artifact_submission_ref in relation_refs:
                    raise PortfolioWorldError(
                        "DUPLICATE_RELATION_AND_ARTIFACT_SUBMISSION_REF"
                    )
                receipt = artifact_submission.get("artifact_receipt")
                artifact_ref = (
                    receipt.get("artifact_ref")
                    if type(receipt) is dict else None
                )
                if (
                    type(artifact_ref) is not str
                    or not _ARTIFACT_RE.fullmatch(artifact_ref)
                ):
                    raise PortfolioWorldError("NOT_ARTIFACT_SUBMISSION")
                if artifact_ref not in artifact_refs:
                    artifact_refs.append(artifact_ref)
            needs = args["next_needs"]
            if type(needs) is not list or len(needs) > 16:
                raise PortfolioWorldError("MALFORMED_AGENT_ARGUMENTS")
            for item in needs:
                _bounded_text(item, maximum=4_000)
            target_card_ref = (
                None
                if target_id is None
                else str(self._target_cards[target_id]["target_card_ref"])
            )
            target_root_refs = (
                []
                if target_id is None
                else [str(self._target_cards[target_id]["target_card_admission_ref"])]
            )
            record = {
                "schema": "PMW_FRONTIER_RESEARCH_UPDATE_1",
                "campaign_id": self.campaign_id,
                "life_id": life_id,
                "target_id": target_id,
                "target_card_ref": target_card_ref,
                "route_commit_ref": route_ref,
                "attempt_ref": route_ref,
                **{
                    key: value
                    for key, value in args.items()
                    if key != "artifact_submission_refs"
                },
                "artifact_refs": artifact_refs,
            }
            parents = list(dict.fromkeys([
                *target_root_refs,
                route_ref,
                *relation_refs,
                *artifact_submission_refs,
            ]))
            ref, base_snapshot_ref, snapshot_ref = self._admit(
                actor_id=life_id,
                record=record,
                parent_refs=parents,
                target_id=target_id,
                call_kind="update",
            )
            if args["update_kind"] == "FINAL_HANDOFF":
                self._final_handoff_ref[life_id] = ref
            self._persist_state()
            return {
                "admission_ref": ref,
                "target_id": target_id,
                "target_card_ref": target_card_ref,
                "route_commit_ref": route_ref,
                "base_snapshot_ref": base_snapshot_ref,
                "snapshot_ref": snapshot_ref,
            }

    def raw_propose(
        self,
        life_id: str,
        *,
        content: str,
        parent_refs: Sequence[str],
    ) -> dict[str, object]:
        with self._lock:
            self._require_life(life_id)
            self._require_s1()  # Explicitly bars raw propose throughout S0.
            self._require_not_finalized(life_id)
            route_ref = self._current_route.get(life_id)
            target_id = self._current_target.get(life_id)
            if route_ref is None or target_id is None:
                raise PortfolioWorldError("ROUTE_NOT_COMMITTED")
            _bounded_text(content, maximum=40_000)
            for ref in parent_refs:
                if ref not in self._record_by_ref:
                    raise PortfolioWorldError("UNKNOWN_PARENT_REF")
                if self._target_by_ref.get(ref) != target_id:
                    raise PortfolioWorldError("CROSS_TARGET_PARENT")
            target_card_ref = str(self._target_cards[target_id]["target_card_ref"])
            target_root_ref = str(
                self._target_cards[target_id]["target_card_admission_ref"]
            )
            record = {
                "schema": "PMW_FRONTIER_RAW_RESEARCH_1",
                "campaign_id": self.campaign_id,
                "life_id": life_id,
                "target_id": target_id,
                "target_card_ref": target_card_ref,
                "route_commit_ref": route_ref,
                "content": content,
            }
            parents = list(dict.fromkeys([
                target_root_ref, route_ref, *parent_refs,
            ]))
            ref, base_snapshot_ref, snapshot_ref = self._admit(
                actor_id=life_id,
                record=record,
                parent_refs=parents,
                target_id=target_id,
                call_kind="raw",
            )
            self._persist_state()
            return {
                "admission_ref": ref,
                "base_snapshot_ref": base_snapshot_ref,
                "snapshot_ref": snapshot_ref,
            }

    def record_artifact_submission(
        self,
        life_id: str,
        artifact_receipt: Mapping[str, object],
        verifier_result: Mapping[str, object],
    ) -> dict[str, object]:
        """Admit host-attested bytes plus a target-scoped verifier observation."""

        with self._lock:
            self._require_life(life_id)
            self._require_s1()
            self._require_not_finalized(life_id)
            route_ref = self._current_route.get(life_id)
            target_id = self._current_target.get(life_id)
            if route_ref is None or target_id is None:
                raise PortfolioWorldError("ROUTE_NOT_COMMITTED")
            receipt = _validated_artifact_receipt(
                artifact_receipt, expected_life_id=life_id
            )
            result = _validated_verifier_result(
                verifier_result,
                expected_target_id=target_id,
                expected_artifact_ref=str(receipt["artifact_ref"]),
                expected_verifier_id=_target_verifier_id(
                    self._target_cards[target_id]
                ),
            )
            _validate_artifact_verifier_pair(receipt, result)
            target_card_ref = str(self._target_cards[target_id]["target_card_ref"])
            target_root_ref = str(
                self._target_cards[target_id]["target_card_admission_ref"]
            )
            record = {
                "schema": "PMW_FRONTIER_ARTIFACT_SUBMISSION_1",
                "campaign_id": self.campaign_id,
                "life_id": life_id,
                "target_id": target_id,
                "target_card_ref": target_card_ref,
                "route_commit_ref": route_ref,
                "artifact_receipt": receipt,
                "verifier_result": result,
                "verification_scope": "EXACT_TARGET_AND_ARTIFACT_ONLY",
                "authority_effect": "RECORDED_WITHOUT_MATHEMATICAL_CLOSURE_PROMOTION",
                "portfolio_semantics": _target_portfolio_semantics(
                    self._target_cards[target_id]
                ),
            }
            artifact_submission_ref, base_snapshot_ref, snapshot_ref = self._admit(
                actor_id="host",
                record=record,
                parent_refs=[target_root_ref, route_ref],
                target_id=target_id,
                call_kind="artifact-submission",
            )
            self._persist_state()
            return {
                "artifact_submission_ref": artifact_submission_ref,
                "target_id": target_id,
                "artifact_ref": receipt["artifact_ref"],
                "verifier_status": result["status"],
                "base_snapshot_ref": base_snapshot_ref,
                "snapshot_ref": snapshot_ref,
            }

    def verifier_feedback(
        self, life_id: str, artifact_submission_ref: str
    ) -> dict[str, object]:
        """Return feedback only for an exact admitted artifact submission."""

        with self._lock:
            self._require_life(life_id)
            self._require_s1()
            if not _is_admission_ref(artifact_submission_ref):
                raise PortfolioWorldError(
                    "MALFORMED_ARTIFACT_SUBMISSION_REF"
                )
            record = self._record_by_ref.get(artifact_submission_ref)
            if (
                type(record) is not dict
                or record.get("schema") != "PMW_FRONTIER_ARTIFACT_SUBMISSION_1"
                or record.get("life_id") != life_id
                or set(record) != {
                    "schema", "campaign_id", "life_id", "target_id",
                    "target_card_ref", "route_commit_ref", "artifact_receipt",
                    "verifier_result", "verification_scope", "authority_effect",
                    "portfolio_semantics",
                }
            ):
                raise PortfolioWorldError("NOT_ARTIFACT_SUBMISSION")
            return {
                "schema": "PMW_FRONTIER_VERIFIER_FEEDBACK_1",
                "artifact_submission_ref": artifact_submission_ref,
                "target_id": record["target_id"],
                "artifact_ref": record["artifact_receipt"]["artifact_ref"],
                "verifier_result": _clone(record["verifier_result"]),
                "verification_scope": record["verification_scope"],
                "authority_effect": record["authority_effect"],
                "portfolio_semantics": _clone(record["portfolio_semantics"]),
            }

    def pmw_records(
        self, life_id: str, *, snapshot_ref: str | None = None
    ) -> list[dict[str, object]]:
        """Agent-visible exact public records at one snapshot.

        During sealed selection the problem cards and the records inherited
        from earlier settled waves are part of the mathematical situation an
        agent chooses within, so they are readable; every same-wave protocol
        record stays invisible until the reader has committed its own route.
        """

        with self._lock:
            self._require_life(life_id)
            if self._phase == S0:
                rows = self._derived_records(snapshot_ref=snapshot_ref)
                return [
                    row for row in rows if _selection_visible(row)
                ]
            # A partial barrier release or a latched world is audit-only.
            # Do not let opening the informed-selection surface weaken the
            # existing fail-closed rule for either state.
            self._require_s1()
            rows = self._derived_records(snapshot_ref=snapshot_ref)
            if life_id not in self._current_route:
                # The global barrier may release while this life is still
                # choosing its S1 route.  Keep the world-level read API on the
                # same genesis whitelist as the tool authority until this
                # reader commits; released ballots use their dedicated API.
                return [row for row in rows if _selection_visible(row)]
            return rows

    def host_records(self) -> list[dict[str, object]]:
        """Host-only audit surface used by zero-model tests and settlement."""

        with self._lock:
            return self._derived_records()

    def _derived_records(
        self, *, snapshot_ref: str | None = None
    ) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        try:
            derived_rows = self._broker.derive_view_rows(
                snapshot_ref=snapshot_ref
            )
        except AdmissionError as exc:
            code = (
                "SNAPSHOT_UNAVAILABLE"
                if exc.code == "SNAPSHOT_UNAVAILABLE"
                else "PMW_VIEW_FAILED"
            )
            raise PortfolioWorldError(code) from exc
        for row in derived_rows:
            # PF4's public derived-view row deliberately has no transaction
            # ordinal.  Its canonical ordering key is the immutable admission
            # reference (see GitWorldBroker._canonical_view_rows).  Do not
            # infer chronology from snapshot hashes or from fields outside the
            # derived-row contract.
            if type(row) is not dict or set(row) != {
                "admission", "content_b64", "lineages",
            }:
                raise PortfolioWorldError("INVALID_PMW_VIEW_ROW")
            admission = row["admission"]
            if (
                type(admission) is not dict
                or type(admission.get("admission_ref")) is not str
                or type(admission.get("parent_refs")) is not list
            ):
                raise PortfolioWorldError("INVALID_PMW_VIEW_ROW")
            encoded = row["content_b64"]
            if type(encoded) is not str:
                raise PortfolioWorldError("INVALID_PMW_VIEW_ROW")
            try:
                body = base64.b64decode(encoded, validate=True)
            except (ValueError, TypeError) as exc:
                raise PortfolioWorldError("INVALID_PMW_VIEW_ROW") from exc
            try:
                content: object = json.loads(body.decode("utf-8", errors="strict"))
            except (UnicodeError, json.JSONDecodeError):
                content = body.decode("utf-8", errors="replace")
            rows.append({"admission": admission, "content": content})
        rows.sort(key=lambda item: str(item["admission"]["admission_ref"]))
        return rows

    def graph_children(self, life_id: str, subject_ref: str) -> list[str]:
        with self._lock:
            self._require_life(life_id)
            self._require_s1()
            if subject_ref not in self._record_by_ref:
                raise PortfolioWorldError("UNKNOWN_PARENT_REF")
            children = []
            for row in self._derived_records():
                admission = row["admission"]
                if subject_ref in admission["parent_refs"]:
                    children.append(str(admission["admission_ref"]))
            return children

    def audit(self) -> dict[str, object]:
        """Host-only PF4 audit; never exposed as agent truth authority."""

        with self._lock:
            return audit_git_world(self.world_repo, world_ref=WORLD_REF)
