#!/usr/bin/env python3
"""Build the agent-visible, neutral projection of an AMF experimental portfolio.

The experimental-portfolio export is the discovery root.  It exposes fourteen
machine-addressable targets while preserving the source distinction between
three independently audited active targets and eleven experimental targets.
Every selected target card, candidate schema, verifier-registry entry,
manifest, and manifest source artifact is content-bound to a regular committed
file.  Audited targets are additionally reconstructed through the strict
active-portfolio bundles; experimental targets never acquire invented review,
red-team, baseline, or budget receipts.  This script never imports or executes
code from the source repository.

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
_CAMPAIGN_MANIFEST = json.loads((CAMPAIGN_ROOT / "campaign.json").read_bytes())
DEFAULT_SOURCE_ROOT = Path(
    _CAMPAIGN_MANIFEST["source_pins"]["agent_math_frontier"]["path"]
)
DEFAULT_OUTPUT = CAMPAIGN_ROOT / "portfolio" / "eligible-targets.json"
DEFAULT_CAMPAIGN_ID = str(_CAMPAIGN_MANIFEST["experiment_id"])
DEFAULT_SOURCE_COMMIT = "cd7ec71fd76541f3ee2a5134753aedd1b6ddbf8d"

EXPERIMENTAL_PORTFOLIO_PATH = "data/experimental-portfolio.json"
EXPERIMENTAL_PORTFOLIO_SCHEMA = "AMF_EXPERIMENTAL_PORTFOLIO_1"
ACTIVE_PORTFOLIO_PATH = "data/active-portfolio.json"
ACTIVE_PORTFOLIO_SCHEMA = "AMF_ACTIVE_PORTFOLIO_1"
PROBLEM_CATALOG_PATH = "data/problems.json"
VERIFIER_REGISTRY_PATH = "data/verifiers.json"
VERIFIER_REGISTRY_SCHEMA = "AMF_VERIFIER_REGISTRY_1"
TARGET_BUNDLE_SCHEMA = "AMF_TARGET_BUNDLE_1"
TARGET_CARD_SCHEMA = "AMF_TARGET_CARD_1"
BASELINE_RECEIPT_SCHEMA = "AMF_BASELINE_RECEIPT_1"
REVIEW_RECEIPT_SCHEMA = "AMF_REVIEW_RECEIPT_1"
RED_TEAM_RECEIPT_SCHEMA = "AMF_RED_TEAM_RECEIPT_1"
BUDGET_RECEIPT_SCHEMA = "AMF_BUDGET_RECEIPT_2"
AGENT_BRIEF_SCHEMA = "AMF_AGENT_BASELINE_BRIEF_1"
VERIFIER_MANIFEST_SCHEMA = "AMF_VERIFIER_MANIFEST_1"

PROJECTION_SCHEMA = "PMW_NEUTRAL_EXPERIMENTAL_TARGET_PROJECTION_4"
PROJECTION_POLICY = "EXPERIMENTAL_ELIGIBLE_AGENT_NEUTRAL_V4_OFFICIAL_CONTEXT"
EXCLUDED_FIELDS = ("fit", "recommendation", "selection_note_zh")
FORBIDDEN_FIELDS = frozenset(EXCLUDED_FIELDS)
PORTFOLIO_ROLES = frozenset({"audited_active", "experimental_active"})
STRICT_STAGES = frozenset({"active", "curated"})
FORMALIZATION_LEVELS = frozenset({"proof_assistant", "executable_spec"})
GATE_FIELDS = frozenset({
    "open_status", "exact_target", "verification_path",
    "valuable_partial_progress", "reproducibility",
})
GATE_VALUES = frozenset({"pass", "conditional", "fail", "unknown"})
BUDGET_PROVENANCE = "CAMPAIGN_HOST_CONTRACT_NOT_AMF_RECEIPT"

# The pinned AMF active bundles were audited against the superseded direct-API
# treatment.  Validate those source receipts exactly, but do not misrepresent
# them as approval of this stricter OAuth runtime.  The agent-visible budget
# below is always the independently versioned campaign host contract.
SOURCE_AUDITED_BUDGET_LIMITS: dict[str, int] = {
    "context_tokens": 1_050_000,
    "host_context_steers": 2,
    "host_phase_prompts": 2,
    # The pinned source receipts were issued against the catalog-era 922k
    # envelope; they are frozen historical facts.  The campaign's own
    # agent-visible contract below is the strictly smaller v8 operational
    # envelope, which supersedes for runtime enforcement only.
    "input_tokens_per_provider_request": 922_000,
    "output_tokens_per_provider_request": 128_000,
    "provider_request_attempts": 516,
    "tool_calls": 512,
    "verifier_calls": 8,
    "wall_ms": 15_600_000,
}

FROZEN_LIMITS: dict[str, int] = {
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
    "Tool results are projected or externalized before session persistence. Independently, the pre-dispatch extension permits a provider request only when its full-payload bound on the first request, or its provider-usage baseline plus monotone-suffix bound on later requests, is strictly below the 360,000-token operational gate; Pi context usage is soft-status evidence only.",
    "The 1,050,000/922,000/128,000 limits are bound to a frozen OpenAI public model-catalog snapshot and are recorded as catalog identity; the enforced 360,000-token operational input ceiling comes from measured account-route evidence, not from a pre-launch observation that the ChatGPT account route accepts the full catalog capacity.",
    "The Pi runtime catalog advertises a 128,000-token maximum output value, but the OAuth adapter does not enforce it as a provider request cap; provider-reported output is recorded after each response, and the complete life may invoke its target verifier at most 8 times.",
    "No automatic retry, replacement life, context compaction, or host-authored summary is permitted.",
    "A verifier timeout, resource ceiling, implementation disagreement, or other apparatus failure is inconclusive and is not mathematical rejection.",
    "No receipt or target bundle grants model-launch or provider-billing authority.",
)
SOURCE_AUDITED_BUDGET_STOP_CONDITIONS = (
    "Each life uses exactly one persistent Pi RPC session with at most two host-issued phase prompts: S0 then S1; these prompts are not a count of provider requests.",
    "Actual provider-request attempts include tool-result and host-steering continuations, are counted separately, and stop at 516 per life.",
    "The host may inject at most two one-shot context-safety steers per life; retry, follow-up, replacement, and compaction continuations remain disabled.",
    "S0 stops after 1,200,000 wall-clock milliseconds or 24 tool calls, whichever occurs first.",
    "S1 stops after 14,400,000 wall-clock milliseconds; the complete life stops after 15,600,000 wall-clock milliseconds or 512 cumulative tool calls, whichever occurs first.",
    # Frozen wording of the pinned source receipts (issued in the catalog
    # era); the campaign's own contract above carries the v8 gate.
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


def _validate_hard_gates(value: object, *, label: str) -> dict[str, str]:
    gates = _exact(value, GATE_FIELDS, label)
    for field in sorted(gates):
        gate = _text(gates[field], f"{label}.{field}", maximum=16)
        if gate not in GATE_VALUES:
            _fail(f"{label}.{field}", "must be pass, conditional, fail, or unknown")
    return {field: gates[field] for field in sorted(gates)}


def _load_problem_catalog(
    source: CommittedSource, *, expected_sha256: str
) -> dict[str, dict[str, Any]]:
    _path, raw = source.read(PROBLEM_CATALOG_PATH, label="problem catalog")
    catalog = strict_json(raw, label=PROBLEM_CATALOG_PATH)
    if canonical_sha256(catalog) != expected_sha256:
        _fail("problem catalog", "canonical content does not match experimental portfolio")
    exact = _exact(
        catalog,
        {"schema_version", "as_of", "scale", "formalization_levels", "problems"},
        "problem catalog",
    )
    if exact["schema_version"] != 1:
        _fail("problem catalog.schema_version", "must be 1")
    _iso_date(exact["as_of"], "problem catalog.as_of")
    rows = exact["problems"]
    if type(rows) is not list or not rows:
        _fail("problem catalog.problems", "must be non-empty")
    result: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(rows):
        if type(item) is not dict:
            _fail(f"problem catalog.problems[{index}]", "must be an object")
        problem_id = _text(
            item.get("id"),
            f"problem catalog.problems[{index}].id",
            maximum=128,
            pattern=PROBLEM_ID_RE,
        )
        if problem_id in result:
            _fail("problem catalog.problems", f"duplicate problem id {problem_id!r}")
        result[problem_id] = item
    return result


def _validate_manifest_value(
    value: object,
    *,
    source: CommittedSource,
    verifier_id: str,
    label: str,
) -> dict[str, Any]:
    manifest = _exact(value, {
        "schema", "verifier_id", "binds_verification_mode", "version", "command",
        "working_directory", "timeout_seconds", "maximum_output_bytes", "network",
        "source_artifacts",
    }, label)
    if (
        manifest["schema"] != VERIFIER_MANIFEST_SCHEMA
        or manifest["verifier_id"] != verifier_id
        or manifest["network"] is not False
    ):
        _fail(label, "schema, verifier id, or offline contract mismatch")
    version = _text(manifest["version"], f"{label}.version", maximum=17)
    if not re.fullmatch(r"v[1-9][0-9]{0,15}", version) or not verifier_id.endswith(f".{version}"):
        _fail(f"{label}.version", "must match the verifier id suffix")
    _text(
        manifest["binds_verification_mode"],
        f"{label}.binds_verification_mode",
        maximum=128,
        pattern=SEMANTIC_ID_RE,
    )
    command = manifest["command"]
    if type(command) is not list or not 1 <= len(command) <= 32:
        _fail(f"{label}.command", "must contain 1..32 arguments")
    command_values = [
        _text(item, f"{label}.command[{index}]", maximum=1_024)
        for index, item in enumerate(command)
    ]
    if sum(value.count("{candidate_path}") for value in command_values) != 1:
        _fail(f"{label}.command", "must contain exactly one candidate-path placeholder")
    working_directory = _text(
        manifest["working_directory"], f"{label}.working_directory", maximum=512
    )
    if working_directory != ".":
        _relative(working_directory, f"{label}.working_directory")
    _integer(manifest["timeout_seconds"], f"{label}.timeout_seconds", minimum=1, maximum=86_400)
    _integer(
        manifest["maximum_output_bytes"],
        f"{label}.maximum_output_bytes",
        minimum=1,
        maximum=MAX_BOUND_BYTES,
    )
    artifacts = manifest["source_artifacts"]
    if type(artifacts) is not list or not artifacts:
        _fail(f"{label}.source_artifacts", "must be non-empty")
    paths: list[str] = []
    for index, artifact in enumerate(artifacts):
        bound, _raw, _parsed = _binding(
            artifact,
            source=source,
            label=f"{label}.source_artifacts[{index}]",
        )
        paths.append(bound["path"])
    if len(paths) != len(set(paths)):
        _fail(f"{label}.source_artifacts", "paths must be unique")
    if command_values[0] not in paths:
        _fail(f"{label}.command", "entrypoint must be a bound source artifact")
    return manifest


def _load_verifier_registry(
    source: CommittedSource, *, expected_sha256: str
) -> dict[str, dict[str, Any]]:
    _path, raw = source.read(VERIFIER_REGISTRY_PATH, label="verifier registry")
    registry = strict_json(raw, label=VERIFIER_REGISTRY_PATH)
    if canonical_sha256(registry) != expected_sha256:
        _fail("verifier registry", "canonical content does not match experimental portfolio")
    exact = _exact(registry, {"schema", "verifiers"}, "verifier registry")
    if exact["schema"] != VERIFIER_REGISTRY_SCHEMA:
        _fail("verifier registry.schema", "unsupported schema")
    rows = exact["verifiers"]
    if type(rows) is not list or not rows:
        _fail("verifier registry.verifiers", "must be non-empty")
    result: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(rows):
        entry = _exact(
            item,
            {"verifier_id", "protocol", "manifest"},
            f"verifier registry.verifiers[{index}]",
        )
        verifier_id = _text(
            entry["verifier_id"],
            f"verifier registry.verifiers[{index}].verifier_id",
            maximum=128,
            pattern=VERIFIER_ID_RE,
        )
        if verifier_id in result:
            _fail("verifier registry.verifiers", f"duplicate verifier id {verifier_id!r}")
        if entry["protocol"] != "AMF_VERIFIER_PROTOCOL_1":
            _fail(f"verifier registry.verifiers[{index}].protocol", "unsupported protocol")
        expected_path = f"verifiers/{verifier_id}/manifest.json"
        binding, _manifest_raw, manifest_value = _binding(
            entry["manifest"],
            source=source,
            label=f"verifier registry.verifiers[{index}].manifest",
            expected_path=expected_path,
            json_value=True,
        )
        assert manifest_value is not None
        manifest = _validate_manifest_value(
            manifest_value,
            source=source,
            verifier_id=verifier_id,
            label=f"{verifier_id}: verifier manifest",
        )
        result[verifier_id] = {
            "manifest_binding": binding,
            "manifest": manifest,
        }
    return result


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
    if receipt["limits"] != SOURCE_AUDITED_BUDGET_LIMITS:
        _fail(
            "budget receipt.limits",
            f"must equal pinned source limits {SOURCE_AUDITED_BUDGET_LIMITS}",
        )
    if receipt["maximum_artifact_bytes"] != FROZEN_MAXIMUM_ARTIFACT_BYTES:
        _fail("budget receipt.maximum_artifact_bytes", "does not equal the frozen cap")
    if receipt["retain_failures"] is not True:
        _fail("budget receipt.retain_failures", "must be true")
    if receipt["stop_conditions"] != list(SOURCE_AUDITED_BUDGET_STOP_CONDITIONS):
        _fail(
            "budget receipt.stop_conditions",
            "does not equal the pinned source ordered stop contract",
        )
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


def _campaign_budget_contract() -> dict[str, Any]:
    return {
        "provenance": BUDGET_PROVENANCE,
        "limits": dict(FROZEN_LIMITS),
        "maximum_artifact_bytes": FROZEN_MAXIMUM_ARTIFACT_BYTES,
        "retain_failures": True,
        "stop_conditions": list(FROZEN_BUDGET_STOP_CONDITIONS),
    }


def _load_audited_active_targets(
    source: CommittedSource,
    *,
    expected_problem_catalog_sha256: str,
    expected_verifier_registry_sha256: str,
) -> tuple[dict[str, dict[str, Any]], str]:
    _path, portfolio_raw = source.read(ACTIVE_PORTFOLIO_PATH, label="strict active portfolio")
    portfolio = strict_json(portfolio_raw, label=ACTIVE_PORTFOLIO_PATH)
    exact = _exact(portfolio, {
        "schema", "source_schema_version", "problem_card_schema", "as_of",
        "problem_catalog_sha256", "verifier_registry_sha256", "targets", "portfolio_ref",
    }, "strict active portfolio")
    if (
        exact["schema"] != ACTIVE_PORTFOLIO_SCHEMA
        or exact["source_schema_version"] != 1
        or exact["problem_card_schema"] != "AMF_PROBLEM_CARD_1"
    ):
        _fail("strict active portfolio", "unsupported schema lineage")
    _iso_date(exact["as_of"], "strict active portfolio.as_of")
    if (
        _sha(
            exact["problem_catalog_sha256"],
            "strict active portfolio.problem_catalog_sha256",
        )
        != expected_problem_catalog_sha256
    ):
        _fail("strict active portfolio", "problem-catalog binding disagrees with experimental portfolio")
    if (
        _sha(
            exact["verifier_registry_sha256"],
            "strict active portfolio.verifier_registry_sha256",
        )
        != expected_verifier_registry_sha256
    ):
        _fail("strict active portfolio", "verifier-registry binding disagrees with experimental portfolio")
    core = {key: value for key, value in exact.items() if key != "portfolio_ref"}
    expected_ref = "active-portfolio/sha256/" + canonical_sha256({
        "domain": ACTIVE_PORTFOLIO_SCHEMA,
        "value": core,
    })
    if exact["portfolio_ref"] != expected_ref:
        _fail("strict active portfolio.portfolio_ref", "canonical identity mismatch")
    rows = exact["targets"]
    if type(rows) is not list:
        _fail("strict active portfolio.targets", "must be an array")
    entries: list[dict[str, Any]] = []
    for index, item in enumerate(rows):
        entries.append(_exact(item, {
            "problem_id", "problem_card_sha256", "target_bundle", "target_card_sha256",
            "verification_mode", "verifier_id", "claim_scope",
        }, f"strict active portfolio.targets[{index}]"))
    ids = [entry["problem_id"] for entry in entries]
    if ids != sorted(ids) or len(ids) != len(set(ids)):
        _fail("strict active portfolio.targets", "must have unique problem-id ascending order")
    return {
        entry["problem_id"]: _project_target(entry, source=source)
        for entry in entries
    }, raw_sha256(portfolio_raw)


def _experimental_research_context(
    *, problem_id: str, hard_gates: dict[str, str]
) -> dict[str, Any]:
    nonpass = [
        f"Source hard gate {field} is {hard_gates[field]}."
        for field in sorted(hard_gates)
        if hard_gates[field] != "pass"
    ]
    return {
        "evidence_tier": "EXPERIMENTAL_TARGET_CARD_ONLY_UNAUDITED",
        "status_statement": (
            "This target is eligible only for this experimental machine-verifiable pool. "
            "It is not strict active research status."
        ),
        "baseline_facts": [
            f"The pinned target card and exact offline verifier exist for {problem_id}.",
            "No independent statement, open-status, verifier red-team, baseline, or budget receipt is asserted by this projection.",
        ],
        "known_route_baselines": [],
        "verification_caveats": [
            "Verifier acceptance establishes only the target card's frozen machine acceptance claim.",
            "Apparatus failure or resource exhaustion is inconclusive, not mathematical rejection.",
        ],
        "provenance_caveats": [
            "Independent statement fidelity, current open status, novelty, and significance review remain required before a strict research claim.",
            *nonpass,
        ],
    }


def _audited_research_context(baseline: dict[str, Any]) -> dict[str, Any]:
    return {
        "evidence_tier": "AUDITED_ACTIVE_RECEIPTS_VALIDATED",
        "status_statement": baseline["status_statement"],
        "baseline_facts": list(baseline["baseline_facts"]),
        "known_route_baselines": list(baseline["known_route_baselines"]),
        "verification_caveats": list(baseline["verification_caveats"]),
        "provenance_caveats": list(baseline["provenance_caveats"]),
    }


def _project_experimental_target(
    entry: dict[str, Any],
    *,
    source: CommittedSource,
    problems: dict[str, dict[str, Any]],
    registry: dict[str, dict[str, Any]],
    audited: dict[str, dict[str, Any]],
    registry_sha256: str,
) -> dict[str, Any]:
    problem_id = _text(
        entry["problem_id"], "portfolio target.problem_id", maximum=128, pattern=PROBLEM_ID_RE
    )
    role = _text(entry["role"], f"{problem_id}: role", maximum=32)
    strict_stage = _text(entry["strict_stage"], f"{problem_id}: strict_stage", maximum=16)
    if role not in PORTFOLIO_ROLES or strict_stage not in STRICT_STAGES:
        _fail(problem_id, "unsupported portfolio role or strict stage")
    if (role, strict_stage) not in {
        ("audited_active", "active"),
        ("experimental_active", "curated"),
    }:
        _fail(problem_id, "portfolio role and strict stage are inconsistent")
    formalization_level = _text(
        entry["formalization_level"], f"{problem_id}: formalization_level", maximum=32
    )
    if formalization_level not in FORMALIZATION_LEVELS:
        _fail(f"{problem_id}: formalization_level", "unsupported level")
    hard_gates = _validate_hard_gates(entry["hard_gates"], label=f"{problem_id}: hard_gates")
    problem_hash = _sha(entry["problem_card_sha256"], f"{problem_id}: problem_card_sha256")
    target_binding, _target_raw, target_value = _binding(
        entry["target_card"],
        source=source,
        label=f"{problem_id}: target card",
        expected_path=f"targets/{problem_id}/target-card.json",
        json_value=True,
    )
    assert target_value is not None
    verifier_id = _text(
        entry["verifier_id"], f"{problem_id}: verifier_id", maximum=128, pattern=VERIFIER_ID_RE
    )
    verification_mode = _text(
        entry["verification_mode"],
        f"{problem_id}: verification_mode",
        maximum=128,
        pattern=SEMANTIC_ID_RE,
    )
    card = _validate_target_card(
        target_value,
        problem_id=problem_id,
        problem_card_sha256=problem_hash,
        verifier_id=verifier_id,
    )
    claim_scope = _text(entry["claim_scope"], f"{problem_id}: claim_scope", maximum=64)
    if claim_scope != card["claim_scope"]:
        _fail(f"{problem_id}: claim_scope", "portfolio/target-card mismatch")

    problem = problems.get(problem_id)
    if problem is None or canonical_sha256(problem) != problem_hash:
        _fail(problem_id, "problem-card content is absent or hash-mismatched")
    try:
        problem_level = problem["formalization"]["level"]
        problem_revision = problem["formalization"]["revision"]
        problem_mode = problem["verification"]["mode"]
        problem_gates = problem["hard_gates"]
        problem_stage = problem["stage"]
    except (KeyError, TypeError) as exc:
        raise ProjectionError(f"{problem_id}: malformed problem-card fields") from exc
    if (
        problem_level != formalization_level
        or problem_revision != card["source_revision"]
        or problem_mode != verification_mode
        or problem_gates != hard_gates
        or problem_stage != strict_stage
    ):
        _fail(problem_id, "problem-card/portfolio/target-card semantic mismatch")

    candidate_binding, _candidate_raw, candidate_value = _binding(
        card["candidate_schema"],
        source=source,
        label=f"{problem_id}: candidate schema",
        json_value=True,
    )
    expected_candidate = re.fullmatch(
        rf"targets/{re.escape(problem_id)}/candidate(?:\.v[1-9][0-9]{{0,15}})?\.schema\.json",
        candidate_binding["path"],
    )
    if expected_candidate is None:
        _fail(f"{problem_id}: candidate schema", "path is outside the target's frozen candidate-schema profile")
    assert candidate_value is not None
    if (
        candidate_value.get("$schema") != "https://json-schema.org/draft/2020-12/schema"
        or candidate_value.get("type") != "object"
    ):
        _fail(f"{problem_id}: candidate schema", "must be a draft-2020-12 object schema")

    verifier = registry.get(verifier_id)
    if verifier is None:
        _fail(problem_id, f"unregistered verifier {verifier_id!r}")
    manifest = verifier["manifest"]
    manifest_binding = verifier["manifest_binding"]
    if manifest["binds_verification_mode"] != verification_mode:
        _fail(f"{problem_id}: verification_mode", "registry manifest/portfolio mismatch")

    audited_projection = audited.get(problem_id)
    if role == "audited_active":
        if audited_projection is None:
            _fail(problem_id, "audited_active target is absent from strict active portfolio")
        comparisons = {
            "target_card_sha256": target_binding["sha256"],
            "canonical_statement": card["canonical_statement"],
            "source_revision": card["source_revision"],
        }
        for field, expected in comparisons.items():
            if audited_projection[field] != expected:
                _fail(problem_id, f"strict active projection mismatch for {field}")
        if audited_projection["verification_contract"]["manifest_sha256"] != manifest_binding["sha256"]:
            _fail(problem_id, "strict active red-team manifest/registry mismatch")
        research_context = _audited_research_context(audited_projection["baseline"])
        risks = list(audited_projection["risks"])
    else:
        if audited_projection is not None:
            _fail(problem_id, "experimental_active target unexpectedly appears in strict active portfolio")
        research_context = _experimental_research_context(
            problem_id=problem_id,
            hard_gates=hard_gates,
        )
        risks = list(research_context["verification_caveats"]) + list(
            research_context["provenance_caveats"]
        )
        if formalization_level == "proof_assistant":
            risks.append(
                "Exact candidate-verifier acceptance is not the separate no-sorry Lean closure stage."
            )
    if not 1 <= len(risks) <= 16 or len(risks) != len(set(risks)):
        _fail(f"{problem_id}: risks", "must contain 1..16 unique items")

    result = {
        "target_id": problem_id,
        "portfolio_role": role,
        "strict_stage": strict_stage,
        "hard_gates": hard_gates,
        "formalization_level": formalization_level,
        "claim_scope": claim_scope,
        "verification_mode": verification_mode,
        "problem_card_sha256": problem_hash,
        "target_card_ref": f"target-card/sha256/{target_binding['sha256']}",
        "target_card_sha256": target_binding["sha256"],
        "canonical_statement": card["canonical_statement"],
        "source_revision": card["source_revision"],
        "research_context": research_context,
        "success_condition": card["success_criterion"],
        "partial_success_conditions": [card["partial_progress_criterion"]],
        "verification_contract": {
            "kind": "EXACT_EXECUTABLE",
            "verifier_id": verifier_id,
            "manifest_path": manifest_binding["path"],
            "manifest_sha256": manifest_binding["sha256"],
            "registry_path": VERIFIER_REGISTRY_PATH,
            "registry_sha256": registry_sha256,
            "source_artifacts": list(manifest["source_artifacts"]),
        },
        "candidate_contract": {
            "media_type": "application/schema+json",
            "source_path": candidate_binding["path"],
            "source_sha256": candidate_binding["sha256"],
            "source_bytes": candidate_binding["bytes"],
            "schema": candidate_value,
        },
        "budget_contract": _campaign_budget_contract(),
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
    _path, portfolio_raw = source.read(
        EXPERIMENTAL_PORTFOLIO_PATH, label="experimental portfolio"
    )
    portfolio = strict_json(portfolio_raw, label=EXPERIMENTAL_PORTFOLIO_PATH)
    exact = _exact(portfolio, {
        "schema", "source_schema_version", "problem_card_schema", "as_of",
        "problem_catalog_sha256", "verifier_registry_sha256", "summary", "targets",
        "portfolio_ref",
    }, "experimental portfolio")
    if (
        exact["schema"] != EXPERIMENTAL_PORTFOLIO_SCHEMA
        or exact["source_schema_version"] != 1
        or exact["problem_card_schema"] != "AMF_PROBLEM_CARD_1"
    ):
        _fail("experimental portfolio", "unsupported schema lineage")
    _iso_date(exact["as_of"], "experimental portfolio.as_of")
    problem_catalog_sha = _sha(
        exact["problem_catalog_sha256"], "experimental portfolio.problem_catalog_sha256"
    )
    registry_sha = _sha(
        exact["verifier_registry_sha256"], "experimental portfolio.verifier_registry_sha256"
    )
    core = {key: value for key, value in exact.items() if key != "portfolio_ref"}
    expected_ref = "experimental-portfolio/sha256/" + canonical_sha256({
        "domain": EXPERIMENTAL_PORTFOLIO_SCHEMA,
        "value": core,
    })
    if exact["portfolio_ref"] != expected_ref:
        _fail("experimental portfolio.portfolio_ref", "canonical identity mismatch")
    summary = _exact(
        exact["summary"],
        {"audited_active", "experimental_active", "verifier_regression_only", "total"},
        "experimental portfolio.summary",
    )
    for field in summary:
        _integer(summary[field], f"experimental portfolio.summary.{field}", maximum=512)
    if summary["verifier_regression_only"] != 0:
        _fail("experimental portfolio.summary", "regression-only targets are not experiment-eligible")
    rows = exact["targets"]
    if type(rows) is not list or not rows:
        _fail("experimental portfolio.targets", "must contain at least one target")
    entries: list[dict[str, Any]] = []
    for index, item in enumerate(rows):
        entries.append(_exact(item, {
            "problem_id", "problem_card_sha256", "formalization_level", "strict_stage",
            "role", "hard_gates", "claim_scope", "verification_mode", "verifier_id",
            "target_card",
        }, f"experimental portfolio.targets[{index}]"))
    ids = [entry["problem_id"] for entry in entries]
    if ids != sorted(ids) or len(ids) != len(set(ids)):
        _fail("experimental portfolio.targets", "must have unique problem-id ascending order")
    observed_roles = {
        "audited_active": sum(entry["role"] == "audited_active" for entry in entries),
        "experimental_active": sum(entry["role"] == "experimental_active" for entry in entries),
    }
    if (
        summary["total"] != len(entries)
        or summary["audited_active"] != observed_roles["audited_active"]
        or summary["experimental_active"] != observed_roles["experimental_active"]
    ):
        _fail("experimental portfolio.summary", "role counts do not match target rows")

    problems = _load_problem_catalog(source, expected_sha256=problem_catalog_sha)
    registry = _load_verifier_registry(source, expected_sha256=registry_sha)
    audited, active_portfolio_sha = _load_audited_active_targets(
        source,
        expected_problem_catalog_sha256=problem_catalog_sha,
        expected_verifier_registry_sha256=registry_sha,
    )
    targets = [
        _project_experimental_target(
            entry,
            source=source,
            problems=problems,
            registry=registry,
            audited=audited,
            registry_sha256=registry_sha,
        )
        for entry in entries
    ]
    if set(audited) != {
        target["target_id"] for target in targets if target["portfolio_role"] == "audited_active"
    }:
        _fail("strict active portfolio", "must equal the experimental portfolio's audited-active subset")
    source.assert_still_clean()
    projection = {
        "schema": PROJECTION_SCHEMA,
        "campaign_id": campaign_id,
        "source": {
            "repository": "agent-math-frontier",
            "git_commit": source_commit,
            "path": EXPERIMENTAL_PORTFOLIO_PATH,
            "sha256": raw_sha256(portfolio_raw),
            "problem_catalog_path": PROBLEM_CATALOG_PATH,
            "problem_catalog_sha256": problem_catalog_sha,
            "verifier_registry_path": VERIFIER_REGISTRY_PATH,
            "verifier_registry_sha256": registry_sha,
            "audited_active_portfolio_path": ACTIVE_PORTFOLIO_PATH,
            "audited_active_portfolio_sha256": active_portfolio_sha,
        },
        "selection_stage": "experimental_eligible",
        "projection_policy": PROJECTION_POLICY,
        "ordering": "TARGET_ID_ASCENDING",
        "excluded_fields": list(EXCLUDED_FIELDS),
        "eligible_target_count": len(targets),
        "audited_active_count": observed_roles["audited_active"],
        "experimental_active_count": observed_roles["experimental_active"],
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
    parser.add_argument(
        "--source-commit",
        default=DEFAULT_SOURCE_COMMIT,
        help="full pinned source commit (defaults to the frozen fourteen-target source)",
    )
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
