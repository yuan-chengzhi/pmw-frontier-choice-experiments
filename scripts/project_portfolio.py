#!/usr/bin/env python3
"""Build the agent-visible, neutral projection of an AMF active portfolio.

The active-portfolio export and its target bundles are the only discovery
roots.  Every file reached from those roots must be a regular, committed file
whose raw bytes match its content binding.  The source repository must be at
the caller-supplied clean commit.  This script never imports or executes code
from that repository.

Running without ``--write`` is a dry run and emits the deterministic result on
stdout.  ``--write`` atomically replaces the selected campaign-local output.
"""

from __future__ import annotations

import argparse
from datetime import date
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any, NoReturn
from urllib.parse import urlparse


CAMPAIGN_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE_ROOT = CAMPAIGN_ROOT.parent / "agent-math-frontier"
DEFAULT_OUTPUT = CAMPAIGN_ROOT / "portfolio" / "active-targets.json"
DEFAULT_CAMPAIGN_ID = "pmw-live-pi-frontier-choice-2026-08-14"

ACTIVE_PORTFOLIO_PATH = "data/active-portfolio.json"
ACTIVE_PORTFOLIO_SCHEMA = "AMF_ACTIVE_PORTFOLIO_1"
TARGET_BUNDLE_SCHEMA = "AMF_TARGET_BUNDLE_1"
TARGET_CARD_SCHEMA = "AMF_TARGET_CARD_1"
BASELINE_RECEIPT_SCHEMA = "AMF_BASELINE_RECEIPT_1"
REVIEW_RECEIPT_SCHEMA = "AMF_REVIEW_RECEIPT_1"
RED_TEAM_RECEIPT_SCHEMA = "AMF_RED_TEAM_RECEIPT_1"
BUDGET_RECEIPT_SCHEMA = "AMF_BUDGET_RECEIPT_2"
AGENT_BRIEF_SCHEMA = "AMF_AGENT_BASELINE_BRIEF_1"
VERIFIER_MANIFEST_SCHEMA = "AMF_VERIFIER_MANIFEST_1"

PROJECTION_SCHEMA = "PMW_NEUTRAL_ACTIVE_TARGET_PROJECTION_1"
PROJECTION_POLICY = "ACTIVE_ONLY_AGENT_NEUTRAL_V1"
EXCLUDED_FIELDS = ("fit", "recommendation", "selection_note_zh")
FORBIDDEN_FIELDS = frozenset(EXCLUDED_FIELDS)

FROZEN_LIMITS: dict[str, int] = {
    "context_tokens": 1_050_000,
    "host_context_steers": 2,
    "host_phase_prompts": 2,
    "input_tokens_per_provider_request": 922_000,
    "output_tokens_per_provider_request": 128_000,
    "provider_request_attempts": 516,
    "tool_calls": 512,
    "verifier_calls": 8,
    "wall_ms": 15_600_000,
}
FROZEN_MAXIMUM_ARTIFACT_BYTES = 67_108_864
REVIEW_ATTESTATION_SCOPE = (
    "IDENTITY_AND_PROCESS_BINDING_ONLY_NOT_MATHEMATICAL_TRUTH_OR_CRYPTOGRAPHIC_SIGNATURE"
)
CLAIM_SCOPES = frozenset({
    "FULL_PROBLEM",
    "RECORD_IMPROVEMENT",
    "BOUNDED_COUNTEREXAMPLE",
    "FINITE_INSTANCE",
    "PARAMETER_RANGE",
    "SUBCLASS_RESULT",
    "FORMALIZATION_MILESTONE",
})
FROZEN_BUDGET_STOP_CONDITIONS = (
    "Each life uses exactly one persistent Pi RPC session with at most two host-issued phase prompts: S0 then S1; these prompts are not a count of provider requests.",
    "Actual provider-request attempts include tool-result and host-steering continuations, are counted separately, and stop at 516 per life.",
    "The host may inject at most two one-shot context-safety steers per life; retry, follow-up, replacement, and compaction continuations remain disabled.",
    "S0 stops after 1,200,000 wall-clock milliseconds or 24 tool calls, whichever occurs first.",
    "S1 stops after 14,400,000 wall-clock milliseconds; the complete life stops after 15,600,000 wall-clock milliseconds or 512 cumulative tool calls, whichever occurs first.",
    "The host aborts before another provider request whenever trusted context plus a conservative pending-result bound cannot prove that input remains at most 922,000 tokens; the configured context window is 1,050,000 tokens.",
    "Each provider request may request at most 128,000 output tokens, and the complete life may invoke its target verifier at most 8 times.",
    "No automatic retry, replacement life, context compaction, or host-authored summary is permitted.",
    "A verifier timeout, resource ceiling, implementation disagreement, or other apparatus failure is inconclusive and is not mathematical rejection.",
    "No receipt or target bundle grants model-launch or provider-billing authority.",
)

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
PROBLEM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,127}$")
SEMANTIC_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
VERIFIER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,110}\.v[1-9][0-9]{0,15}$")
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_BOUND_BYTES = 1 << 30
MAX_TEXT_BYTES = 65_536


class ProjectionError(ValueError):
    """A stable fail-closed projection error."""


def _fail(label: str, detail: str) -> NoReturn:
    raise ProjectionError(f"{label}: {detail}")


def _canonical_check(value: object, label: str = "json") -> None:
    if value is None or type(value) in {bool, int}:
        if type(value) is int and not -(1 << 63) <= value < (1 << 63):
            _fail(label, "integer exceeds the signed 64-bit range")
        return
    if type(value) is str:
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ProjectionError(f"{label}: invalid UTF-8 text") from exc
        if "\x00" in value or any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            _fail(label, "NUL and surrogate code points are forbidden")
        return
    if type(value) is list:
        for index, item in enumerate(value):
            _canonical_check(item, f"{label}[{index}]")
        return
    if type(value) is dict:
        for key in sorted(value):
            if type(key) is not str:
                _fail(label, "object keys must be strings")
            _canonical_check(key, f"{label}.key")
            _canonical_check(value[key], f"{label}.{key}")
        return
    _fail(label, f"unsupported JSON value {type(value).__name__}")


def canonical_json_bytes(value: object) -> bytes:
    _canonical_check(value)
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def canonical_sha256(value: object) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def raw_sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _fail("json", f"duplicate key {key!r}")
        result[key] = value
    return result


def _reject_number(value: str) -> NoReturn:
    _fail("json", f"non-integer or non-finite number {value!r}")


def strict_json(raw: bytes, *, label: str) -> dict[str, Any]:
    if len(raw) > MAX_JSON_BYTES:
        _fail(label, f"JSON exceeds {MAX_JSON_BYTES} bytes")
    try:
        value = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_duplicate_pairs,
            parse_constant=_reject_number,
            parse_float=_reject_number,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ProjectionError(f"{label}: invalid JSON: {exc}") from exc
    if type(value) is not dict:
        _fail(label, "top-level JSON value must be an object")
    canonical_json_bytes(value)
    return value


def _exact(value: object, fields: set[str] | frozenset[str], label: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != set(fields):
        observed = sorted(value) if type(value) is dict else type(value).__name__
        _fail(label, f"expected exact fields {sorted(fields)}, got {observed}")
    return dict(value)


def _text(
    value: object,
    label: str,
    *,
    maximum: int = MAX_TEXT_BYTES,
    pattern: re.Pattern[str] | None = None,
) -> str:
    if type(value) is not str or not value:
        _fail(label, "must be non-empty text")
    try:
        size = len(value.encode("utf-8", errors="strict"))
    except UnicodeError as exc:
        raise ProjectionError(f"{label}: invalid UTF-8") from exc
    if size > maximum or "\x00" in value:
        _fail(label, f"must be NUL-free and at most {maximum} UTF-8 bytes")
    if pattern is not None and pattern.fullmatch(value) is None:
        _fail(label, "does not match the required grammar")
    return value


def _sha(value: object, label: str) -> str:
    return _text(value, label, maximum=64, pattern=SHA256_RE)


def _integer(value: object, label: str, *, minimum: int = 0, maximum: int = (1 << 63) - 1) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        _fail(label, f"must be an integer in {minimum}..{maximum}")
    return value


def _text_list(
    value: object,
    label: str,
    *,
    minimum: int,
    maximum: int,
    unique: bool = True,
) -> list[str]:
    if type(value) is not list or not minimum <= len(value) <= maximum:
        _fail(label, f"must contain {minimum}..{maximum} items")
    result = [_text(item, f"{label}[{index}]", maximum=4_000) for index, item in enumerate(value)]
    if unique and len(result) != len(set(result)):
        _fail(label, "items must be unique")
    return result


def _iso_date(value: object, label: str) -> str:
    text = _text(value, label, maximum=10)
    try:
        parsed = date.fromisoformat(text)
    except ValueError as exc:
        raise ProjectionError(f"{label}: must be an ISO date") from exc
    if parsed > date.today():
        _fail(label, "must not be in the future")
    return text


def _https(value: object, label: str) -> str:
    text = _text(value, label, maximum=2_048)
    parsed = urlparse(text)
    if parsed.scheme != "https" or not parsed.netloc:
        _fail(label, "must be an absolute HTTPS URL")
    return text


def _relative(value: object, label: str) -> str:
    text = _text(value, label, maximum=1_024)
    if "\\" in text:
        _fail(label, "must use POSIX separators")
    pure = PurePosixPath(text)
    if pure.is_absolute() or not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        _fail(label, "must be a normalized repository-relative path")
    if pure.as_posix() != text:
        _fail(label, "must be normalized")
    return text


def _git(root: Path, *arguments: str) -> bytes:
    try:
        completed = subprocess.run(
            ["/usr/bin/git", "-C", str(root), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
        )
    except OSError as exc:
        raise ProjectionError(f"source git invocation failed: {exc}") from exc
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        _fail("source git", detail or f"command exited {completed.returncode}")
    return completed.stdout


class CommittedSource:
    """A clean exact Git source whose accessed files must match HEAD blobs."""

    def __init__(self, root: Path, expected_commit: str) -> None:
        if COMMIT_RE.fullmatch(expected_commit) is None:
            _fail("source commit", "must be a full lowercase 40-hex commit")
        if not root.is_absolute():
            root = root.resolve()
        try:
            metadata = root.lstat()
            resolved = root.resolve(strict=True)
        except OSError as exc:
            raise ProjectionError(f"source root: unavailable: {exc}") from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            _fail("source root", "must be a non-symlink directory")
        top = _git(resolved, "rev-parse", "--show-toplevel").decode("utf-8", errors="strict").strip()
        if Path(top).resolve() != resolved:
            _fail("source root", "must be the Git worktree root")
        head = _git(resolved, "rev-parse", "HEAD").decode("ascii", errors="strict").strip()
        if head != expected_commit:
            _fail("source commit", f"expected {expected_commit}, observed {head}")
        dirty = _git(resolved, "status", "--porcelain=v1", "--untracked-files=all")
        if dirty:
            _fail("source worktree", "must be clean, including untracked files")
        self.root = resolved
        self.commit = expected_commit

    def read(self, relative_value: object, *, label: str, maximum: int = MAX_BOUND_BYTES) -> tuple[str, bytes]:
        relative = _relative(relative_value, label)
        path = self.root / relative
        try:
            metadata = path.lstat()
            resolved = path.resolve(strict=True)
            resolved.relative_to(self.root)
        except (OSError, RuntimeError, ValueError) as exc:
            raise ProjectionError(f"{label}: unavailable or escapes source: {exc}") from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            _fail(label, "must be a regular non-symlink file")
        if metadata.st_size > maximum:
            _fail(label, f"exceeds {maximum} bytes")
        # --error-unmatch excludes ignored/untracked files even when status is clean.
        _git(self.root, "ls-files", "--error-unmatch", "--", relative)
        committed = _git(self.root, "show", f"{self.commit}:{relative}")
        working = path.read_bytes()
        if len(working) != metadata.st_size or working != committed:
            _fail(label, "working bytes do not match the pinned commit")
        return relative, committed

    def assert_still_clean(self) -> None:
        head = _git(self.root, "rev-parse", "HEAD").decode("ascii", errors="strict").strip()
        dirty = _git(self.root, "status", "--porcelain=v1", "--untracked-files=all")
        if head != self.commit or dirty:
            _fail("source worktree", "changed while projection was being built")


def _binding(
    value: object,
    *,
    source: CommittedSource,
    label: str,
    expected_path: str | None = None,
    json_value: bool = False,
) -> tuple[dict[str, Any], bytes, dict[str, Any] | None]:
    binding = _exact(value, {"path", "bytes", "sha256"}, label)
    relative = _relative(binding["path"], f"{label}.path")
    if expected_path is not None and relative != expected_path:
        _fail(f"{label}.path", f"must be {expected_path!r}")
    expected_bytes = _integer(binding["bytes"], f"{label}.bytes", maximum=MAX_BOUND_BYTES)
    expected_sha = _sha(binding["sha256"], f"{label}.sha256")
    _relative_path, raw = source.read(relative, label=label)
    if len(raw) != expected_bytes or raw_sha256(raw) != expected_sha:
        _fail(label, "raw bytes do not match the file binding")
    parsed = strict_json(raw, label=relative) if json_value else None
    return binding, raw, parsed


def _validate_agent_brief(value: object, *, problem_id: str) -> dict[str, Any]:
    brief = _exact(value, {
        "schema", "problem_id", "as_of", "status_statement", "baseline_facts",
        "known_route_baselines", "verification_caveats", "provenance_caveats",
    }, "agent brief")
    if brief["schema"] != AGENT_BRIEF_SCHEMA or brief["problem_id"] != problem_id:
        _fail("agent brief", "schema or problem binding mismatch")
    _iso_date(brief["as_of"], "agent brief.as_of")
    _text(brief["status_statement"], "agent brief.status_statement", maximum=4_000)
    _text_list(brief["baseline_facts"], "agent brief.baseline_facts", minimum=1, maximum=16)
    routes = brief["known_route_baselines"]
    if type(routes) is not list or len(routes) > 32:
        _fail("agent brief.known_route_baselines", "must contain 0..32 routes")
    route_ids: list[str] = []
    for index, item in enumerate(routes):
        route = _exact(item, {"id", "scope", "result", "source", "research_consequence"}, f"agent brief route[{index}]")
        route_ids.append(_text(route["id"], f"agent brief route[{index}].id", maximum=128, pattern=SEMANTIC_ID_RE))
        _text(route["scope"], f"agent brief route[{index}].scope", maximum=2_000)
        _text(route["result"], f"agent brief route[{index}].result", maximum=4_000)
        _https(route["source"], f"agent brief route[{index}].source")
        _text(route["research_consequence"], f"agent brief route[{index}].research_consequence", maximum=4_000)
    if len(route_ids) != len(set(route_ids)):
        _fail("agent brief.known_route_baselines", "route ids must be unique")
    _text_list(brief["verification_caveats"], "agent brief.verification_caveats", minimum=1, maximum=16)
    _text_list(brief["provenance_caveats"], "agent brief.provenance_caveats", minimum=1, maximum=16)
    return brief


def _validate_target_card(
    value: object,
    *,
    problem_id: str,
    problem_card_sha256: str,
    verifier_id: str,
) -> dict[str, Any]:
    card = _exact(value, {
        "schema", "problem_id", "problem_card_sha256", "canonical_statement",
        "source_revision", "claim_scope", "success_criterion",
        "partial_progress_criterion", "stop_conditions", "candidate_schema",
        "verifier_id",
    }, "target card")
    if card["schema"] != TARGET_CARD_SCHEMA or card["problem_id"] != problem_id:
        _fail("target card", "schema or problem binding mismatch")
    if _sha(card["problem_card_sha256"], "target card.problem_card_sha256") != problem_card_sha256:
        _fail("target card.problem_card_sha256", "does not match active portfolio")
    if _text(card["verifier_id"], "target card.verifier_id", maximum=128, pattern=VERIFIER_ID_RE) != verifier_id:
        _fail("target card.verifier_id", "does not match active portfolio")
    _text(card["canonical_statement"], "target card.canonical_statement", maximum=20_000)
    _text(card["source_revision"], "target card.source_revision", maximum=2_000)
    claim_scope = _text(card["claim_scope"], "target card.claim_scope", maximum=64)
    if claim_scope not in CLAIM_SCOPES:
        _fail("target card.claim_scope", "unsupported claim scope")
    _text(card["success_criterion"], "target card.success_criterion", maximum=8_000)
    _text(card["partial_progress_criterion"], "target card.partial_progress_criterion", maximum=4_000)
    _text_list(card["stop_conditions"], "target card.stop_conditions", minimum=1, maximum=16)
    return card


def _validate_receipt_common(
    receipt: dict[str, Any], *, schema: str, problem_id: str, target_sha: str, label: str
) -> None:
    if receipt["schema"] != schema or receipt["problem_id"] != problem_id:
        _fail(label, "schema or problem binding mismatch")
    if _sha(receipt["target_card_sha256"], f"{label}.target_card_sha256") != target_sha:
        _fail(label, "target-card binding mismatch")


def _baseline_from_receipts(
    bindings: object,
    *,
    source: CommittedSource,
    problem_id: str,
    target_sha: str,
    source_revision: str,
) -> dict[str, Any]:
    if type(bindings) is not list or not bindings:
        _fail("baseline receipts", "must contain at least one receipt")
    briefs: list[dict[str, Any]] = []
    for index, item in enumerate(bindings):
        _bound, _raw, parsed = _binding(item, source=source, label=f"baseline receipt[{index}]", json_value=True)
        assert parsed is not None
        receipt = _exact(parsed, {
            "schema", "problem_id", "target_card_sha256", "baseline_id", "description",
            "source_revision", "checked_at", "artifacts",
        }, f"baseline receipt[{index}]")
        _validate_receipt_common(receipt, schema=BASELINE_RECEIPT_SCHEMA, problem_id=problem_id, target_sha=target_sha, label=f"baseline receipt[{index}]")
        _text(receipt["baseline_id"], f"baseline receipt[{index}].baseline_id", maximum=256)
        _text(receipt["description"], f"baseline receipt[{index}].description", maximum=8_000)
        if receipt["source_revision"] != source_revision:
            _fail(f"baseline receipt[{index}]", "source-revision mismatch")
        _iso_date(receipt["checked_at"], f"baseline receipt[{index}].checked_at")
        artifacts = receipt["artifacts"]
        if type(artifacts) is not list or not artifacts:
            _fail(f"baseline receipt[{index}].artifacts", "must be non-empty")
        for artifact_index, artifact in enumerate(artifacts):
            binding, _artifact_raw, artifact_json = _binding(
                artifact,
                source=source,
                label=f"baseline receipt[{index}].artifacts[{artifact_index}]",
                json_value=(type(artifact) is dict and artifact.get("path") == f"targets/{problem_id}/evidence/baseline/agent-brief.json"),
            )
            if binding["path"] == f"targets/{problem_id}/evidence/baseline/agent-brief.json":
                assert artifact_json is not None
                briefs.append(_validate_agent_brief(artifact_json, problem_id=problem_id))
    if len(briefs) != 1:
        _fail("baseline receipts", "must transitively bind exactly one neutral agent-brief.json")
    return briefs[0]


def _validate_reviews(
    bindings: object,
    *,
    source: CommittedSource,
    problem_id: str,
    target_sha: str,
    source_revision: str,
) -> frozenset[str]:
    if type(bindings) is not list or len(bindings) < 2:
        _fail("review receipts", "must contain at least two receipts")
    reviewers: list[str] = []
    axes: set[str] = set()
    for index, item in enumerate(bindings):
        _bound, _raw, parsed = _binding(item, source=source, label=f"review receipt[{index}]", json_value=True)
        assert parsed is not None
        receipt = _exact(parsed, {
            "schema", "problem_id", "target_card_sha256", "review_id", "reviewer_id",
            "axis", "verdict", "independent_from_solver", "source_revision", "report",
            "reviewer_authority", "review_session_evidence", "attestation_scope", "checked_at",
        }, f"review receipt[{index}]")
        _validate_receipt_common(receipt, schema=REVIEW_RECEIPT_SCHEMA, problem_id=problem_id, target_sha=target_sha, label=f"review receipt[{index}]")
        if receipt["source_revision"] != source_revision or receipt["verdict"] != "PASS" or receipt["independent_from_solver"] is not True:
            _fail(f"review receipt[{index}]", "source, verdict, or independence contract mismatch")
        reviewer = _text(receipt["reviewer_id"], f"review receipt[{index}].reviewer_id", maximum=256)
        reviewers.append(reviewer)
        axis = _text(receipt["axis"], f"review receipt[{index}].axis", maximum=64)
        if axis not in {"STATEMENT_FIDELITY", "OPEN_STATUS_AND_NOVELTY", "MATHEMATICAL_SIGNIFICANCE"}:
            _fail(f"review receipt[{index}].axis", "unsupported review axis")
        axes.add(axis)
        _text(receipt["review_id"], f"review receipt[{index}].review_id", maximum=256)
        if receipt["attestation_scope"] != REVIEW_ATTESTATION_SCOPE:
            _fail(
                f"review receipt[{index}].attestation_scope",
                "must carry the frozen process-only attestation disclaimer",
            )
        _iso_date(receipt["checked_at"], f"review receipt[{index}].checked_at")
        paths: list[str] = []
        for field in ("report", "reviewer_authority", "review_session_evidence"):
            binding, raw, _parsed = _binding(receipt[field], source=source, label=f"review receipt[{index}].{field}")
            if not raw:
                _fail(f"review receipt[{index}].{field}", "must be non-empty")
            paths.append(binding["path"])
        if len(paths) != len(set(paths)):
            _fail(f"review receipt[{index}]", "review evidence files must be distinct")
    if len(reviewers) != len(set(reviewers)):
        _fail("review receipts", "reviewers must be distinct")
    if not {"STATEMENT_FIDELITY", "OPEN_STATUS_AND_NOVELTY"} <= axes:
        _fail("review receipts", "statement and open-status axes are mandatory")
    return frozenset(reviewers)


def _validate_budget(
    binding: object,
    *,
    source: CommittedSource,
    problem_id: str,
    target_sha: str,
) -> dict[str, Any]:
    _bound, _raw, parsed = _binding(binding, source=source, label="budget receipt", json_value=True)
    assert parsed is not None
    receipt = _exact(parsed, {
        "schema", "problem_id", "target_card_sha256", "limits",
        "maximum_artifact_bytes", "retain_failures", "stop_conditions", "checked_at",
    }, "budget receipt")
    _validate_receipt_common(receipt, schema=BUDGET_RECEIPT_SCHEMA, problem_id=problem_id, target_sha=target_sha, label="budget receipt")
    if receipt["limits"] != FROZEN_LIMITS:
        _fail("budget receipt.limits", f"must equal frozen limits {FROZEN_LIMITS}")
    if receipt["maximum_artifact_bytes"] != FROZEN_MAXIMUM_ARTIFACT_BYTES:
        _fail("budget receipt.maximum_artifact_bytes", "does not equal the frozen cap")
    if receipt["retain_failures"] is not True:
        _fail("budget receipt.retain_failures", "must be true")
    if receipt["stop_conditions"] != list(FROZEN_BUDGET_STOP_CONDITIONS):
        _fail("budget receipt.stop_conditions", "does not equal the frozen ordered stop contract")
    _iso_date(receipt["checked_at"], "budget receipt.checked_at")
    return {
        "limits": dict(FROZEN_LIMITS),
        "maximum_artifact_bytes": FROZEN_MAXIMUM_ARTIFACT_BYTES,
        "retain_failures": True,
        "stop_conditions": list(FROZEN_BUDGET_STOP_CONDITIONS),
    }


def _validate_red_team(
    binding: object,
    *,
    source: CommittedSource,
    problem_id: str,
    target_sha: str,
    verifier_id: str,
) -> tuple[str, str, str]:
    _bound, _raw, parsed = _binding(binding, source=source, label="red-team receipt", json_value=True)
    assert parsed is not None
    receipt = _exact(parsed, {
        "schema", "problem_id", "target_card_sha256", "verifier_id",
        "verifier_manifest_sha256", "reviewer_id", "corpus", "report",
        "case_count", "passed", "checked_at",
    }, "red-team receipt")
    _validate_receipt_common(receipt, schema=RED_TEAM_RECEIPT_SCHEMA, problem_id=problem_id, target_sha=target_sha, label="red-team receipt")
    if receipt["verifier_id"] != verifier_id or receipt["passed"] is not True:
        _fail("red-team receipt", "verifier binding or pass status mismatch")
    manifest_sha = _sha(receipt["verifier_manifest_sha256"], "red-team receipt.verifier_manifest_sha256")
    reviewer_id = _text(receipt["reviewer_id"], "red-team receipt.reviewer_id", maximum=256)
    _integer(receipt["case_count"], "red-team receipt.case_count", minimum=1, maximum=10_000_000)
    _iso_date(receipt["checked_at"], "red-team receipt.checked_at")
    for field in ("corpus", "report"):
        _binding(receipt[field], source=source, label=f"red-team receipt.{field}")
    manifest_path = f"verifiers/{verifier_id}/manifest.json"
    _path, manifest_raw = source.read(manifest_path, label="verifier manifest")
    if raw_sha256(manifest_raw) != manifest_sha:
        _fail("verifier manifest", "does not match the red-team receipt")
    manifest = strict_json(manifest_raw, label=manifest_path)
    exact = _exact(manifest, {
        "schema", "verifier_id", "binds_verification_mode", "version", "command",
        "working_directory", "timeout_seconds", "maximum_output_bytes", "network",
        "source_artifacts",
    }, "verifier manifest")
    if exact["schema"] != VERIFIER_MANIFEST_SCHEMA or exact["verifier_id"] != verifier_id or exact["network"] is not False:
        _fail("verifier manifest", "schema, id, or offline contract mismatch")
    version = _text(exact["version"], "verifier manifest.version", maximum=17)
    if not re.fullmatch(r"v[1-9][0-9]{0,15}", version) or not verifier_id.endswith(f".{version}"):
        _fail("verifier manifest.version", "must match the verifier id suffix")
    command = exact["command"]
    if type(command) is not list or not 1 <= len(command) <= 32:
        _fail("verifier manifest.command", "must contain 1..32 arguments")
    command_values = [
        _text(item, f"verifier manifest.command[{index}]", maximum=1_024)
        for index, item in enumerate(command)
    ]
    working_directory = _text(
        exact["working_directory"], "verifier manifest.working_directory", maximum=512
    )
    if working_directory != ".":
        _relative(working_directory, "verifier manifest.working_directory")
    _integer(
        exact["timeout_seconds"],
        "verifier manifest.timeout_seconds",
        minimum=1,
        maximum=86_400,
    )
    _integer(
        exact["maximum_output_bytes"],
        "verifier manifest.maximum_output_bytes",
        minimum=1,
        maximum=MAX_BOUND_BYTES,
    )
    artifacts = exact["source_artifacts"]
    if type(artifacts) is not list or not artifacts:
        _fail("verifier manifest.source_artifacts", "must be non-empty")
    artifact_paths: list[str] = []
    for index, artifact in enumerate(artifacts):
        bound, _raw, _value = _binding(
            artifact,
            source=source,
            label=f"verifier manifest.source_artifacts[{index}]",
        )
        artifact_paths.append(bound["path"])
    if command_values[0] not in artifact_paths:
        _fail("verifier manifest.command", "entrypoint must be a bound source artifact")
    return manifest_path, manifest_sha, reviewer_id


def _contains_forbidden_key(value: object) -> bool:
    if type(value) is dict:
        return bool(FORBIDDEN_FIELDS & set(value)) or any(_contains_forbidden_key(item) for item in value.values())
    if type(value) is list:
        return any(_contains_forbidden_key(item) for item in value)
    return False


def _project_target(
    entry: dict[str, Any], *, source: CommittedSource
) -> dict[str, Any]:
    problem_id = _text(entry["problem_id"], "portfolio target.problem_id", maximum=128, pattern=PROBLEM_ID_RE)
    problem_hash = _sha(entry["problem_card_sha256"], "portfolio target.problem_card_sha256")
    target_sha = _sha(entry["target_card_sha256"], "portfolio target.target_card_sha256")
    verifier_id = _text(entry["verifier_id"], "portfolio target.verifier_id", maximum=128, pattern=VERIFIER_ID_RE)
    verification_mode = _text(entry["verification_mode"], "portfolio target.verification_mode", maximum=128, pattern=SEMANTIC_ID_RE)
    expected_bundle_path = f"targets/{problem_id}/target-bundle.json"
    _bundle_binding, _bundle_raw, bundle_value = _binding(
        entry["target_bundle"], source=source, label=f"{problem_id}: target bundle",
        expected_path=expected_bundle_path, json_value=True,
    )
    assert bundle_value is not None
    bundle = _exact(bundle_value, {
        "schema", "problem_id", "problem_card_sha256", "target_card",
        "baseline_receipts", "review_receipts", "red_team_receipt", "budget_receipt",
    }, f"{problem_id}: target bundle")
    if bundle["schema"] != TARGET_BUNDLE_SCHEMA or bundle["problem_id"] != problem_id:
        _fail(f"{problem_id}: target bundle", "schema or problem binding mismatch")
    if bundle["problem_card_sha256"] != problem_hash:
        _fail(f"{problem_id}: target bundle", "problem-card hash mismatch")
    _target_binding, _target_raw, target_value = _binding(
        bundle["target_card"], source=source, label=f"{problem_id}: target card",
        expected_path=f"targets/{problem_id}/target-card.json", json_value=True,
    )
    if _target_binding["sha256"] != target_sha:
        _fail(f"{problem_id}: target card", "active-portfolio hash mismatch")
    assert target_value is not None
    card = _validate_target_card(
        target_value,
        problem_id=problem_id,
        problem_card_sha256=problem_hash,
        verifier_id=verifier_id,
    )
    if entry["claim_scope"] != card["claim_scope"]:
        _fail(f"{problem_id}: claim_scope", "active-portfolio/target-card mismatch")
    brief = _baseline_from_receipts(
        bundle["baseline_receipts"], source=source, problem_id=problem_id,
        target_sha=target_sha, source_revision=card["source_revision"],
    )
    candidate_binding, _candidate_raw, candidate_value = _binding(
        card["candidate_schema"], source=source, label=f"{problem_id}: candidate schema", json_value=True,
    )
    assert candidate_value is not None
    if (
        candidate_value.get("$schema")
        != "https://json-schema.org/draft/2020-12/schema"
        or candidate_value.get("type") != "object"
    ):
        _fail(f"{problem_id}: candidate schema", "must be a draft-2020-12 object schema")
    reviewers = _validate_reviews(
        bundle["review_receipts"], source=source, problem_id=problem_id,
        target_sha=target_sha, source_revision=card["source_revision"],
    )
    manifest_path, manifest_sha, red_reviewer = _validate_red_team(
        bundle["red_team_receipt"], source=source, problem_id=problem_id,
        target_sha=target_sha, verifier_id=verifier_id,
    )
    if red_reviewer in reviewers:
        _fail(f"{problem_id}: red-team receipt", "red-team reviewer must be distinct")
    # The manifest must implement the mode exported by the portfolio.
    _manifest_relative, manifest_raw = source.read(manifest_path, label="verifier manifest")
    manifest = strict_json(manifest_raw, label=manifest_path)
    if manifest.get("binds_verification_mode") != verification_mode:
        _fail(f"{problem_id}: verification mode", "manifest/portfolio mismatch")
    budget = _validate_budget(
        bundle["budget_receipt"], source=source, problem_id=problem_id, target_sha=target_sha,
    )
    risks = list(brief["verification_caveats"]) + list(brief["provenance_caveats"])
    if not 1 <= len(risks) <= 16 or len(risks) != len(set(risks)):
        _fail(f"{problem_id}: risks", "combined neutral caveats must be 1..16 unique items")
    result = {
        "target_id": problem_id,
        "target_card_ref": f"target-card/sha256/{target_sha}",
        "target_card_sha256": target_sha,
        "canonical_statement": card["canonical_statement"],
        "source_revision": card["source_revision"],
        "baseline": brief,
        "success_condition": card["success_criterion"],
        "partial_success_conditions": [card["partial_progress_criterion"]],
        "verification_contract": {
            "kind": "EXACT_EXECUTABLE",
            "verifier_id": verifier_id,
            "manifest_path": manifest_path,
            "manifest_sha256": manifest_sha,
        },
        "candidate_contract": {
            "media_type": "application/schema+json",
            "source_path": candidate_binding["path"],
            "source_sha256": candidate_binding["sha256"],
            "source_bytes": candidate_binding["bytes"],
            "schema": candidate_value,
        },
        "budget_contract": budget,
        "stop_conditions": list(card["stop_conditions"]),
        "risks": risks,
    }
    if _contains_forbidden_key(result):
        _fail(problem_id, "neutral projection contains a forbidden field")
    return result


def build_projection(
    *, source_root: Path, source_commit: str, campaign_id: str = DEFAULT_CAMPAIGN_ID
) -> dict[str, Any]:
    _text(campaign_id, "campaign id", maximum=160)
    source = CommittedSource(source_root, source_commit)
    _path, portfolio_raw = source.read(ACTIVE_PORTFOLIO_PATH, label="active portfolio")
    portfolio = strict_json(portfolio_raw, label=ACTIVE_PORTFOLIO_PATH)
    exact = _exact(portfolio, {
        "schema", "source_schema_version", "problem_card_schema", "as_of",
        "problem_catalog_sha256", "verifier_registry_sha256", "targets", "portfolio_ref",
    }, "active portfolio")
    if exact["schema"] != ACTIVE_PORTFOLIO_SCHEMA or exact["source_schema_version"] != 1 or exact["problem_card_schema"] != "AMF_PROBLEM_CARD_1":
        _fail("active portfolio", "unsupported schema lineage")
    _iso_date(exact["as_of"], "active portfolio.as_of")
    _sha(exact["problem_catalog_sha256"], "active portfolio.problem_catalog_sha256")
    _sha(exact["verifier_registry_sha256"], "active portfolio.verifier_registry_sha256")
    core = {key: value for key, value in exact.items() if key != "portfolio_ref"}
    expected_ref = "active-portfolio/sha256/" + canonical_sha256({
        "domain": ACTIVE_PORTFOLIO_SCHEMA,
        "value": core,
    })
    if exact["portfolio_ref"] != expected_ref:
        _fail("active portfolio.portfolio_ref", "canonical identity mismatch")
    rows = exact["targets"]
    if type(rows) is not list or not rows:
        _fail("active portfolio.targets", "must contain at least one active target")
    entries: list[dict[str, Any]] = []
    for index, item in enumerate(rows):
        entries.append(_exact(item, {
            "problem_id", "problem_card_sha256", "target_bundle", "target_card_sha256",
            "verification_mode", "verifier_id", "claim_scope",
        }, f"active portfolio.targets[{index}]"))
    ids = [entry["problem_id"] for entry in entries]
    if ids != sorted(ids) or len(ids) != len(set(ids)):
        _fail("active portfolio.targets", "must have unique problem-id ascending order")
    targets = [_project_target(entry, source=source) for entry in entries]
    source.assert_still_clean()
    projection = {
        "schema": PROJECTION_SCHEMA,
        "campaign_id": campaign_id,
        "source": {
            "repository": "agent-math-frontier",
            "git_commit": source_commit,
            "path": ACTIVE_PORTFOLIO_PATH,
            "sha256": raw_sha256(portfolio_raw),
        },
        "selection_stage": "active",
        "projection_policy": PROJECTION_POLICY,
        "ordering": "TARGET_ID_ASCENDING",
        "excluded_fields": list(EXCLUDED_FIELDS),
        "active_target_count": len(targets),
        "targets": targets,
    }
    if _contains_forbidden_key(projection["targets"]):
        _fail("projection", "contains a forbidden agent-visible field")
    return projection


def pretty_json_bytes(value: object) -> bytes:
    _canonical_check(value)
    return (
        json.dumps(value, ensure_ascii=False, allow_nan=False, indent=2, sort_keys=True)
        + "\n"
    ).encode("utf-8")


def _atomic_write(path: Path, body: bytes) -> None:
    try:
        campaign_root = CAMPAIGN_ROOT.resolve(strict=True)
        parent = path.parent.resolve(strict=True)
        parent.relative_to(campaign_root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ProjectionError("output must be inside an existing campaign directory") from exc
    if path.exists() or path.is_symlink():
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            _fail("output", "existing output must be a regular non-symlink file")
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, default=DEFAULT_SOURCE_ROOT)
    parser.add_argument("--source-commit", required=True, help="full pinned source commit")
    parser.add_argument("--campaign-id", default=DEFAULT_CAMPAIGN_ID)
    parser.add_argument("--write", action="store_true", help="atomically write the projection")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    try:
        projection = build_projection(
            source_root=args.source_root,
            source_commit=args.source_commit,
            campaign_id=args.campaign_id,
        )
        body = pretty_json_bytes(projection)
        if args.write:
            output = args.output if args.output.is_absolute() else CAMPAIGN_ROOT / args.output
            _atomic_write(output, body)
            print(f"wrote {output} sha256={raw_sha256(body)}", file=sys.stderr)
        else:
            sys.stdout.buffer.write(body)
    except ProjectionError as exc:
        print(f"portfolio projection failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
