#!/usr/bin/env python3
"""Zero-network, zero-model readiness audit for the frontier-choice pilot."""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Iterable


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from host.compute_kit import ComputeKitError, load_compute_kit
from host.context_canary import (
    APPARATUS_PATHS as CONTEXT_APPARATUS_RELATIVE_PATHS,
    ATTEMPT_SCHEMA as CONTEXT_ATTEMPT_SCHEMA,
    PASS_ATTEMPT_FIELDS,
    PASS_REPORT_FIELDS,
    REPORT_SCHEMA as CONTEXT_REPORT_SCHEMA,
)
from host.context_probe import (
    CANARY_CAPABILITY,
    CANARY_MAXIMUM_PROXY_CONNECT_REQUESTS,
    CANARY_PROBE_THINKING_LEVEL,
    CANARY_PROVIDER_APPLICATION_METHOD,
    CANARY_PROVIDER_APPLICATION_ORIGIN,
    CANARY_PROVIDER_APPLICATION_PATH,
    CANARY_PROVIDER_REASONING_EFFORT,
    CANARY_PROXY_CONNECT_METHOD,
    CANARY_PROXY_CONNECT_ORIGIN,
    CANARY_PROXY_CONNECT_PATH,
    CANARY_TRANSPORT_AUDIT_SCHEMA,
    CANARY_THINKING_LEVEL_MAPPING,
    OAUTH_MINIMUM_VALIDITY_SECONDS,
    canary_runtime_pins,
    openai_codex_credential_identity,
    validate_persisted_transport_audit,
    validate_oauth_sse_profile,
)

MANIFEST_PATH = ROOT / "campaign.json"
EXPECTED_PROJECTION_PATH = "portfolio/eligible-targets.json"

EXPECTED_SOURCE_PINS = {
    "agent_math_frontier": "cd7ec71fd76541f3ee2a5134753aedd1b6ddbf8d",
    "pmw": "4880f184c60bd34181302c5343ec0db95f154851",
    "world_kernel": "c1ae08aa8f4bf4e2cdcbedd8e968d5c677ee82fe",
    "frankl_runtime_reference": "d3cbba06533afa82e2a3f394bdc5baf8cdbb2d3d",
    "pi_lean_tools": "1136b26f2c71cdf59664c7646013d8f492f81b43",
}
EXPECTED_ROLE_COUNTS = {"audited_active": 3, "experimental_active": 11}
EXPECTED_AUDITED_TARGET_IDS = frozenset({
    "degree-diameter-3-9-record",
    "erdos-64",
    "frontier-stretched-lr",
})
EXPECTED_RED_TEAM_RECEIPT_PATHS = {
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
APPARATUS_ASSURANCE_SCOPE = "MANIFEST_INTEGRITY_AND_OFFLINE_EXECUTION"
AUDITED_PASS_CEILING = (
    "EXACT_FROZEN_PREDICATE_ACCEPTANCE_ELIGIBLE_FOR_STRICT_RESEARCH_REVIEW_"
    "NOT_AUTOMATIC_NOVELTY"
)
EXPERIMENTAL_PASS_CEILING = (
    "EXACT_FROZEN_PREDICATE_ACCEPTED_NOT_STRICT_RESEARCH_CONCLUSION"
)
APPARATUS_TEST_MODULES = (
    "tests.test_aim60_red_team",
    "tests.test_aim60_verifier",
    "tests.test_contracts",
    "tests.test_dd39_red_team",
    "tests.test_dd39_verifier",
    "tests.test_erdos64_red_team",
    "tests.test_erdos64_verifier",
    "tests.test_experimental_portfolio",
    "tests.test_experimental_verifiers",
    "tests.test_prepare_activation",
    "tests.test_stretched_lr_red_team",
    "tests.test_stretched_lr_verifier",
)
APPARATUS_SUITE_LABEL = "python -m unittest " + " ".join(APPARATUS_TEST_MODULES)
EXPECTED_CURRENT_BLOCKERS = (
    "NO_OAUTH_CONTEXT_CAPABILITY_RECEIPT",
    "NO_CONTEXT_SAFETY_MANIFEST",
    "NO_LAUNCH_AUTHORIZATION",
)
FORBIDDEN_AGENT_FIELDS = frozenset({"recommendation", "selection_note_zh", "fit"})
EXPECTED_REMOTE_ACTIONS = frozenset({
    "commit_route", "long_job_cancel", "long_job_start", "long_job_status",
    "pivot", "pmw_get", "pmw_graph_ancestors", "pmw_graph_children",
    "pmw_graph_descendants", "pmw_list", "pmw_propose",
    "pmw_query_relations", "pmw_search", "pmw_updates_since",
    "portfolio_list", "publish_update", "read_released_ballots",
    "seal_selection", "submit_artifact", "target_get", "verifier_feedback",
    "web_download", "web_fetch", "web_search",
})
EXPECTED_REMOTE_ACTION_DEADLINES_MS = {
    action: (
        540_000 if action == "submit_artifact"
        else 195_000 if action in {"web_fetch", "web_download"}
        else 75_000 if action == "long_job_status"
        else 45_000 if action == "web_search"
        else 30_000
    )
    for action in sorted(EXPECTED_REMOTE_ACTIONS)
}
# Historical single-world/single-authorization spellings must never be
# inherited into this fresh multi-target campaign.  Treatment-scoped launch
# state under ``.launch/{authorizations,consumptions,settlements}`` is valid and
# is audited by host.launch instead.
FORBIDDEN_RUNTIME_PATHS = (
    ROOT / "evidence",
    ROOT / "authorization",
    ROOT / "authorization.json",
    ROOT / ".launch" / "authorization.json",
    ROOT / ".launch" / "continuation-authorization.json",
    ROOT / ".launch" / "world.git",
)
MAX_CONTROL_JSON_BYTES = 1_048_576
CONTEXT_APPARATUS_PATHS = tuple(
    ROOT / relative for relative in CONTEXT_APPARATUS_RELATIVE_PATHS
)


class ReadinessError(RuntimeError):
    """A deterministic local contract violation."""


def _reject_duplicate_keys(pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ReadinessError("duplicate JSON key")
        result[key] = value
    return result


def _read_control_bytes(path: Path) -> bytes:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise ReadinessError("control JSON is unavailable") from exc
    if path.is_symlink() or not path.is_file():
        raise ReadinessError("control JSON must be a regular non-symlink file")
    if metadata.st_size <= 0 or metadata.st_size > MAX_CONTROL_JSON_BYTES:
        raise ReadinessError("control JSON exceeds its byte contract")
    try:
        raw = path.read_bytes()
        if len(raw) != metadata.st_size or len(raw) > MAX_CONTROL_JSON_BYTES:
            raise ReadinessError("control JSON changed while being read")
        return raw
    except ReadinessError:
        raise
    except OSError as exc:
        raise ReadinessError("control JSON is unreadable") from exc


def load_json_with_bytes(path: Path) -> tuple[dict[str, Any], bytes]:
    raw = _read_control_bytes(path)
    try:
        value = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except ReadinessError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ReadinessError("control JSON is not strict JSON") from exc
    if type(value) is not dict:
        raise ReadinessError("control JSON must contain an object")
    return value, raw


def load_json(path: Path) -> dict[str, Any]:
    value, _raw = load_json_with_bytes(path)
    return value


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def canonical_sha256(value: object) -> str:
    return sha256_bytes(json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8"))


def _is_sha256(value: object) -> bool:
    return (
        type(value) is str
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _is_exact_int(value: object, expected: int) -> bool:
    return type(value) is int and value == expected


def context_apparatus_sha256() -> str:
    digest = hashlib.sha256()
    for path in CONTEXT_APPARATUS_PATHS:
        relative = path.relative_to(ROOT).as_posix().encode("utf-8")
        content = path.read_bytes()
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return digest.hexdigest()


def git(repo: Path, *arguments: str, text: bool = True) -> str | bytes:
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo), *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise ReadinessError(f"cannot execute local Git for {repo}: {exc}") from exc
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace")[:1000]
        raise ReadinessError(f"local Git check failed for {repo}: {detail}")
    if text:
        return completed.stdout.decode("utf-8", errors="strict").strip()
    return completed.stdout


def _append(blockers: list[dict[str, str]], code: str, detail: str) -> None:
    if not any(item["code"] == code for item in blockers):
        blockers.append({"code": code, "detail": detail})


def _compute_kit_audit(
    blockers: list[dict[str, str]],
) -> tuple[bool, dict[str, object] | None]:
    try:
        kit = load_compute_kit(ROOT, run_smoke=True)
    except (ComputeKitError, OSError, ValueError) as exc:
        _append(blockers, "COMPUTE_KIT_INVALID", str(exc))
        return False, None
    return True, kit.identity


def _contains_forbidden_field(value: Any) -> bool:
    if type(value) is dict:
        if FORBIDDEN_AGENT_FIELDS & set(value):
            return True
        return any(_contains_forbidden_field(item) for item in value.values())
    if type(value) is list:
        return any(_contains_forbidden_field(item) for item in value)
    return False


def _source_audit(
    manifest: dict[str, Any], blockers: list[dict[str, str]]
) -> tuple[dict[str, Any] | None, bool]:
    source_pins = manifest.get("source_pins")
    if type(source_pins) is not dict or set(source_pins) != set(EXPECTED_SOURCE_PINS):
        _append(blockers, "SOURCE_PIN_CONTRACT_INVALID", "source pin set differs from v2")
        return None, False

    verified = True
    for name, expected_commit in EXPECTED_SOURCE_PINS.items():
        item = source_pins.get(name)
        if type(item) is not dict or item.get("git_commit") != expected_commit:
            _append(blockers, "SOURCE_PIN_CONTRACT_INVALID", f"{name} commit pin differs")
            verified = False
            continue
        repo = Path(str(item.get("path", "")))
        if not repo.is_absolute() or not (repo / ".git").exists():
            _append(blockers, "SOURCE_REPOSITORY_UNAVAILABLE", f"{name} repository unavailable")
            verified = False
            continue
        try:
            observed_head = git(repo, "rev-parse", "HEAD")
            observed_commit = git(repo, "rev-parse", f"{expected_commit}^{{commit}}")
            worktree_status = git(
                repo, "status", "--porcelain=v1", "--untracked-files=all"
            )
        except ReadinessError as exc:
            _append(blockers, "SOURCE_REPOSITORY_UNAVAILABLE", str(exc))
            verified = False
            continue
        if observed_head != expected_commit or observed_commit != expected_commit:
            _append(blockers, "SOURCE_PIN_NOT_CHECKED_OUT", f"{name} HEAD differs from pin")
            verified = False
        if worktree_status:
            _append(
                blockers,
                "SOURCE_WORKTREE_DIRTY",
                f"{name} has tracked or untracked changes",
            )
            verified = False

    frontier = source_pins.get("agent_math_frontier")
    if type(frontier) is not dict:
        return None, False
    frontier_repo = Path(str(frontier["path"]))
    frontier_commit = str(frontier["git_commit"])
    try:
        experimental_raw = git(
            frontier_repo,
            "show",
            f"{frontier_commit}:{frontier['experimental_portfolio_path']}",
            text=False,
        )
        problems_raw = git(
            frontier_repo,
            "show",
            f"{frontier_commit}:{frontier['problems_path']}",
            text=False,
        )
        methodology_raw = git(
            frontier_repo,
            "show",
            f"{frontier_commit}:{frontier['methodology_path']}",
            text=False,
        )
        verifiers_raw = git(
            frontier_repo,
            "show",
            f"{frontier_commit}:{frontier['verifiers_path']}",
            text=False,
        )
        assert type(experimental_raw) is bytes
        assert type(problems_raw) is bytes
        assert type(methodology_raw) is bytes
        assert type(verifiers_raw) is bytes
        if sha256_bytes(experimental_raw) != frontier.get("experimental_portfolio_sha256"):
            raise ReadinessError("pinned experimental-portfolio.json digest mismatch")
        if sha256_bytes(problems_raw) != frontier.get("problems_sha256"):
            raise ReadinessError("pinned problems.json digest mismatch")
        if sha256_bytes(verifiers_raw) != frontier.get("verifiers_sha256"):
            raise ReadinessError("pinned verifiers.json digest mismatch")
        if sha256_bytes(methodology_raw) != frontier.get("methodology_sha256"):
            raise ReadinessError("pinned methodology digest mismatch")
        experimental_value = json.loads(
            experimental_raw, object_pairs_hook=_reject_duplicate_keys
        )
    except (ReadinessError, UnicodeError, json.JSONDecodeError) as exc:
        _append(blockers, "FRONTIER_SOURCE_INVALID", str(exc))
        return None, False
    if (
        type(experimental_value) is not dict
        or experimental_value.get("schema") != "AMF_EXPERIMENTAL_PORTFOLIO_1"
        or type(experimental_value.get("targets")) is not list
        or len(experimental_value["targets"]) != 14
        or experimental_value.get("summary") != {
            "audited_active": 3,
            "experimental_active": 11,
            "total": 14,
            "verifier_regression_only": 0,
        }
    ):
        _append(
            blockers,
            "FRONTIER_SOURCE_INVALID",
            "pinned experimental portfolio is malformed or not 3+11=14",
        )
        return None, False
    core = {
        key: value for key, value in experimental_value.items()
        if key != "portfolio_ref"
    }
    expected_ref = "experimental-portfolio/sha256/" + canonical_sha256({
        "domain": "AMF_EXPERIMENTAL_PORTFOLIO_1",
        "value": core,
    })
    if (
        experimental_value.get("portfolio_ref") != expected_ref
        or frontier.get("experimental_portfolio_ref") != expected_ref
    ):
        _append(
            blockers,
            "FRONTIER_SOURCE_INVALID",
            "experimental portfolio canonical identity mismatch",
        )
        return None, False
    return experimental_value, verified


def _projector_module():
    path = ROOT / "scripts" / "project_portfolio.py"
    spec = importlib.util.spec_from_file_location("frontier_choice_projector_for_readiness", path)
    if spec is None or spec.loader is None:
        raise ReadinessError("portfolio projector is unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _projection_audit(
    manifest: dict[str, Any],
    experimental_value: dict[str, Any] | None,
    blockers: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], bool]:
    configured_path = manifest.get("portfolio", {}).get("projection_path")
    if configured_path != EXPECTED_PROJECTION_PATH:
        _append(blockers, "PORTFOLIO_PROJECTION_INVALID", "projection path is not frozen")
        return [], False
    projection_path = ROOT / EXPECTED_PROJECTION_PATH
    try:
        projection = load_json(projection_path)
    except ReadinessError as exc:
        _append(blockers, "PORTFOLIO_PROJECTION_INVALID", str(exc))
        return [], False
    frontier = manifest.get("source_pins", {}).get("agent_math_frontier", {})
    try:
        projector = _projector_module()
        expected = projector.build_projection(
            source_root=Path(str(frontier["path"])),
            source_commit=str(frontier["git_commit"]),
            campaign_id=str(manifest["experiment_id"]),
        )
        expected_raw = projector.pretty_json_bytes(expected)
        actual_raw = _read_control_bytes(projection_path)
        if projection != expected or actual_raw != expected_raw:
            raise ReadinessError("projection bytes differ from a fresh pinned rebuild")
    except (KeyError, OSError, ReadinessError, RuntimeError, ValueError) as exc:
        _append(blockers, "PORTFOLIO_PROJECTION_INVALID", str(exc))

    targets = projection.get("targets")
    if (
        projection.get("schema") != "PMW_NEUTRAL_EXPERIMENTAL_TARGET_PROJECTION_3"
        or projection.get("selection_stage") != "experimental_eligible"
        or projection.get("projection_policy")
        != "EXPERIMENTAL_ELIGIBLE_AGENT_NEUTRAL_V3_OAUTH"
        or type(targets) is not list
        or any(type(item) is not dict for item in targets)
    ):
        _append(blockers, "PORTFOLIO_PROJECTION_INVALID", "targets must be JSON objects")
        return [], False
    if (
        projection.get("eligible_target_count") != len(targets)
        or len(targets) != 14
        or projection.get("audited_active_count") != 3
        or projection.get("experimental_active_count") != 11
    ):
        _append(blockers, "PORTFOLIO_PROJECTION_INVALID", "eligible target count is not 14")
    if _contains_forbidden_field(targets):
        _append(blockers, "PORTFOLIO_NOT_NEUTRAL", "projection exposes curator preference fields")

    expected_ids: list[str] = []
    source_by_id: dict[str, dict[str, Any]] = {}
    if experimental_value is not None:
        source_by_id = {
            str(item["problem_id"]): item
            for item in experimental_value["targets"]
            if type(item) is dict and type(item.get("problem_id")) is str
        }
        expected_ids = sorted(
            str(item["problem_id"])
            for item in experimental_value["targets"]
            if type(item) is dict and type(item.get("problem_id")) is str
        )
    actual_ids = [str(item.get("target_id")) for item in targets]
    if actual_ids != sorted(actual_ids) or actual_ids != expected_ids:
        _append(
            blockers,
            "PORTFOLIO_PROJECTION_DRIFT",
            "projection must exactly equal the pinned experimental set in target-id order",
        )
    for target in targets:
        source = source_by_id.get(str(target.get("target_id")))
        expected_assurance = (
            {
                "portfolio_role": source.get("role"),
                "strict_stage": source.get("strict_stage"),
                "formalization_level": source.get("formalization_level"),
                "hard_gates": source.get("hard_gates"),
                "claim_scope": source.get("claim_scope"),
                "verification_mode": source.get("verification_mode"),
            }
            if source is not None else None
        )
        if expected_assurance is None or any(
            target.get(field) != expected
            for field, expected in expected_assurance.items()
        ):
            _append(
                blockers,
                "PORTFOLIO_ASSURANCE_DRIFT",
                "projection role, gates, formalization or claim scope differs from source",
            )
            break
    observed_roles = {
        role: sum(target.get("portfolio_role") == role for target in targets)
        for role in EXPECTED_ROLE_COUNTS
    }
    audited_ids = {
        str(target.get("target_id"))
        for target in targets
        if target.get("portfolio_role") == "audited_active"
    }
    if (
        observed_roles != EXPECTED_ROLE_COUNTS
        or audited_ids != EXPECTED_AUDITED_TARGET_IDS
        or any(
            target.get("portfolio_role") not in EXPECTED_ROLE_COUNTS
            for target in targets
        )
    ):
        _append(
            blockers,
            "PORTFOLIO_ASSURANCE_DRIFT",
            "portfolio must retain exactly 3 audited and 11 experimental targets",
        )
    projection_ok = not any(
        item["code"].startswith("PORTFOLIO_") for item in blockers
    )
    return targets, projection_ok


def _verifier_receipts(
    manifest: dict[str, Any],
    targets: list[dict[str, Any]],
    blockers: list[dict[str, str]],
) -> tuple[int, int]:
    receipt_dir = ROOT / str(manifest["authority"]["verifier_receipt_directory"])
    paths = sorted(receipt_dir.glob("*.json")) if receipt_dir.is_dir() else []
    if not paths:
        _append(
            blockers,
            "NO_VERIFIER_RECEIPTS",
            "no target-verifier apparatus readiness receipt is present",
        )
        return 0, 0

    target_by_id = {str(item["target_id"]): item for item in targets}
    valid: dict[str, dict[str, Any]] = {}
    red_team_passes: set[str] = set()
    frontier = manifest["source_pins"]["agent_math_frontier"]
    frontier_repo = Path(str(frontier["path"]))
    source_commit = str(frontier["git_commit"])
    for path in paths:
        try:
            receipt = load_json(path)
        except ReadinessError as exc:
            _append(blockers, "VERIFIER_RECEIPT_INVALID", str(exc))
            continue
        target_id = receipt.get("target_id")
        target = target_by_id.get(str(target_id))
        evaluator = receipt.get("evaluator")
        assurance = receipt.get("portfolio_assurance")
        red_team = receipt.get("independent_red_team")
        try:
            issued_at = datetime.fromisoformat(
                str(receipt.get("issued_at", "")).replace("Z", "+00:00")
            )
            timestamp_valid = issued_at.tzinfo is not None
        except ValueError:
            timestamp_valid = False
        verification = target.get("verification_contract", {}) if target else {}
        exact_top = {
            "schema", "status", "target_id", "target_card_sha256",
            "source_commit", "portfolio_assurance", "evaluator",
            "independent_red_team", "passing_candidate_claim_ceiling",
            "issued_by", "issued_at",
        }
        role = target.get("portfolio_role") if target else None
        expected_assurance = (
            {
                field: target[field]
                for field in (
                    "portfolio_role", "strict_stage", "formalization_level",
                    "hard_gates", "claim_scope", "verification_mode",
                )
            }
            if target else None
        )
        expected_ceiling = (
            AUDITED_PASS_CEILING
            if role == "audited_active"
            else EXPERIMENTAL_PASS_CEILING
        )
        if (
            set(receipt) != exact_top
            or receipt.get("schema") != "PMW_FRONTIER_VERIFIER_READINESS_RECEIPT_2"
            or receipt.get("status") != "PASS"
            or target is None
            or path.name != f"{target_id}.json"
            or receipt.get("target_card_sha256") != target.get("target_card_sha256")
            or receipt.get("source_commit") != source_commit
            or assurance != expected_assurance
            or type(evaluator) is not dict
            or set(evaluator) != {
                "kind", "artifact_sha256", "suite_command", "smoke_contract",
                "deterministic", "assurance_scope",
            }
            or evaluator.get("kind") != "EXACT_EXECUTABLE"
            or evaluator.get("artifact_sha256") != verification.get("manifest_sha256")
            or evaluator.get("suite_command") != APPARATUS_SUITE_LABEL
            or evaluator.get("smoke_contract")
            != "CANONICAL_EMPTY_OBJECT_MUST_RETURN_AUTHORITATIVE_REJECTION"
            or evaluator.get("deterministic") is not True
            or evaluator.get("assurance_scope") != APPARATUS_ASSURANCE_SCOPE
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
            or not timestamp_valid
            or str(target_id) in valid
        ):
            _append(blockers, "VERIFIER_RECEIPT_INVALID", f"invalid receipt: {path.name}")
            continue
        if role == "experimental_active":
            if red_team != {
                "status": "NOT_PERFORMED",
                "independent_reviewer": None,
                "test_vector_sha256": None,
                "source_receipt_path": None,
                "source_receipt_sha256": None,
            }:
                _append(
                    blockers,
                    "VERIFIER_ASSURANCE_INFLATED",
                    f"experimental target claims red-team assurance: {target_id}",
                )
                continue
        elif role == "audited_active":
            source_path = EXPECTED_RED_TEAM_RECEIPT_PATHS.get(str(target_id))
            try:
                source_raw = git(
                    frontier_repo,
                    "show",
                    f"{source_commit}:{source_path}",
                    text=False,
                )
                assert type(source_raw) is bytes
                source_value = json.loads(
                    source_raw, object_pairs_hook=_reject_duplicate_keys
                )
                if type(source_value) is not dict:
                    source_value = {}
            except (AssertionError, ReadinessError, UnicodeError, json.JSONDecodeError):
                source_raw = b""
                source_value = {}
            corpus = source_value.get("corpus") if type(source_value) is dict else None
            if (
                red_team.get("status") != "PASS"
                or type(red_team.get("independent_reviewer")) is not str
                or not red_team["independent_reviewer"]
                or not _is_sha256(red_team.get("test_vector_sha256"))
                or red_team.get("source_receipt_path") != source_path
                or red_team.get("source_receipt_sha256") != sha256_bytes(source_raw)
                or source_value.get("schema") != "AMF_RED_TEAM_RECEIPT_1"
                or source_value.get("problem_id") != target_id
                or source_value.get("target_card_sha256")
                != target.get("target_card_sha256")
                or source_value.get("verifier_id") != verification.get("verifier_id")
                or source_value.get("verifier_manifest_sha256")
                != verification.get("manifest_sha256")
                or source_value.get("passed") is not True
                or source_value.get("reviewer_id")
                != red_team.get("independent_reviewer")
                or type(corpus) is not dict
                or corpus.get("sha256") != red_team.get("test_vector_sha256")
            ):
                _append(
                    blockers,
                    "VERIFIER_RECEIPT_INVALID",
                    f"invalid audited red-team binding: {target_id}",
                )
                continue
            red_team_passes.add(str(target_id))
        else:
            _append(
                blockers,
                "VERIFIER_RECEIPT_INVALID",
                f"unknown assurance role: {target_id}",
            )
            continue
        valid[str(target_id)] = receipt
    missing = sorted(set(target_by_id) - set(valid))
    if missing:
        _append(
            blockers,
            "VERIFIER_RECEIPTS_INCOMPLETE",
            "missing valid receipts for: " + ", ".join(missing),
        )
    if red_team_passes != EXPECTED_AUDITED_TARGET_IDS:
        _append(
            blockers,
            "INDEPENDENT_RED_TEAM_RECEIPTS_INCOMPLETE",
            "independent red-team PASS must belong to exactly the frozen three audited targets",
        )
    return len(valid), len(red_team_passes)


def _context_receipt(
    manifest: dict[str, Any], blockers: list[dict[str, str]]
) -> bool:
    runtime = manifest["runtime"]
    path = Path(str(runtime["context_capability_receipt_path"]))
    if not path.is_absolute():
        path = ROOT / path
    if not path.is_file():
        _append(
            blockers,
            "NO_OAUTH_CONTEXT_CAPABILITY_RECEIPT",
            "no server-observed openai-codex OAuth 345k lower-bound receipt is present",
        )
        return False
    attempt_value = runtime.get("context_capability_attempt_path")
    if type(attempt_value) is not str or not attempt_value:
        _append(
            blockers,
            "CONTEXT_CAPABILITY_RECEIPT_INVALID",
            "the campaign attempt path is absent",
        )
        return False
    attempt_path = Path(attempt_value)
    if not attempt_path.is_absolute():
        attempt_path = ROOT / attempt_path
    if not attempt_path.is_file():
        _append(
            blockers,
            "CONTEXT_CAPABILITY_RECEIPT_INVALID",
            "the separately written provider-attempt marker is absent",
        )
        return False
    try:
        receipt, receipt_bytes = load_json_with_bytes(path)
        attempt = load_json(attempt_path)
    except ReadinessError as exc:
        _append(blockers, "CONTEXT_CAPABILITY_RECEIPT_INVALID", str(exc))
        return False

    try:
        current_head = str(git(ROOT, "rev-parse", "HEAD"))
        current_tree = str(git(ROOT, "rev-parse", "HEAD^{tree}"))
        committed_manifest = git(ROOT, "show", f"{current_head}:campaign.json", text=False)
        tracked_status = str(git(ROOT, "status", "--porcelain", "--untracked-files=no"))
    except ReadinessError:
        current_head = current_tree = ""
        committed_manifest = b""
        tracked_status = "UNAVAILABLE"

    sentinel_rows = receipt.get("sentinels")
    sentinel_positions = ("TEN_PERCENT", "MIDDLE", "NINETY_PERCENT")
    valid_sentinels = (
        type(sentinel_rows) is list
        and len(sentinel_rows) == 3
        and all(type(row) is dict for row in sentinel_rows)
        and all(
            set(row) == {"position", "expected_sha256", "observed_sha256", "exact"}
            and row["position"] == position
            and _is_sha256(row["expected_sha256"])
            and row["observed_sha256"] == row["expected_sha256"]
            and row["exact"] is True
            for row, position in zip(sentinel_rows, sentinel_positions, strict=True)
        )
        and len({row["expected_sha256"] for row in sentinel_rows}) == 3
    )
    try:
        generated_at = datetime.fromisoformat(
            str(receipt.get("generated_at", "")).replace("Z", "+00:00")
        )
        timestamp_valid = generated_at.tzinfo is not None
    except ValueError:
        timestamp_valid = False

    receipt_sha256 = sha256_bytes(receipt_bytes)
    try:
        profile_dir = Path(str(manifest["runtime"]["pi_config_dir"]))
        oauth_identity = openai_codex_credential_identity(
            profile_dir,
            minimum_validity_seconds=OAUTH_MINIMUM_VALIDITY_SECONDS,
        )
        pi_settings_sha256 = validate_oauth_sse_profile(profile_dir)
        runtime_pins = canary_runtime_pins(
            Path(str(manifest["runtime"]["node_path"])),
            Path(str(manifest["runtime"]["pi_resolved_cli_path"])),
            profile_dir,
            ROOT / "extension" / "context-canary-audit.ts",
        )
    except Exception:
        oauth_identity = None
        pi_settings_sha256 = ""
        runtime_pins = None
    valid_attempt = (
        set(attempt) == PASS_ATTEMPT_FIELDS
        and attempt.get("schema") == CONTEXT_ATTEMPT_SCHEMA
        and attempt.get("status") == "PASS"
        and attempt.get("capability") == CANARY_CAPABILITY
        and attempt.get("probe_thinking_level") == CANARY_PROBE_THINKING_LEVEL
        and attempt.get("provider_reasoning_effort")
        == CANARY_PROVIDER_REASONING_EFFORT
        and attempt.get("thinking_level_mapping")
        == CANARY_THINKING_LEVEL_MAPPING
        and attempt.get("report_sha256") == receipt_sha256
        and attempt.get("account_id_sha256") == receipt.get("account_id_sha256")
        and attempt.get("pi_settings_sha256") == receipt.get("pi_settings_sha256")
        and attempt.get("node_file_sha256") == receipt.get("node_file_sha256")
        and attempt.get("pi_installation_tree_sha256")
        == receipt.get("pi_installation_tree_sha256")
        and attempt.get("pi_models_sha256") == receipt.get("pi_models_sha256")
        and attempt.get("pi_models_store_sha256")
        == receipt.get("pi_models_store_sha256")
        and attempt.get("transport_audit_extension_sha256")
        == receipt.get("transport_audit_extension_sha256")
        and attempt.get("transport_audit_sha256")
        == receipt.get("transport_audit_sha256")
        and attempt.get("canary_consent_sha256")
        == receipt.get("canary_consent_sha256")
        and attempt.get("apparatus_sha256") == receipt.get("apparatus_sha256")
        and attempt.get("campaign_git_head") == receipt.get("campaign_git_head")
        and attempt.get("campaign_git_tree") == receipt.get("campaign_git_tree")
        and attempt.get("prompt_or_sentinel_material_persisted") is False
    )
    try:
        audit_value = manifest["runtime"]["context_canary_transport_audit_path"]
        audit_path = Path(str(audit_value))
        if not audit_path.is_absolute():
            audit_path = ROOT / audit_path
        audit_facts = validate_persisted_transport_audit(
            audit_path.resolve(strict=True),
            expected_sha256=str(receipt.get("transport_audit_sha256", "")),
        )
        transport_audit_valid = all(
            type(receipt.get(name)) is type(value)
            and receipt.get(name) == value
            for name, value in audit_facts.items()
        )
    except Exception:
        transport_audit_valid = False

    valid = (
        set(receipt) == PASS_REPORT_FIELDS
        and receipt.get("schema") == CONTEXT_REPORT_SCHEMA
        and receipt.get("status") == "PASS"
        and timestamp_valid
        and receipt.get("provider") == "openai-codex"
        and receipt.get("model") == "gpt-5.6-sol"
        and receipt.get("api") == "openai-codex-responses"
        and receipt.get("base_url") == "https://chatgpt.com/backend-api"
        and receipt.get("auth_type") == "oauth"
        and receipt.get("generation_transport") == "PI_RPC_OPENAI_CODEX_OAUTH_SSE"
        and receipt.get("measurement_authority")
        == "OPENAI_CODEX_PROVIDER_REPORTED_USAGE"
        and receipt.get("capability") == CANARY_CAPABILITY
        and receipt.get("claim_scope")
        == "OBSERVED_ACCEPTED_INPUT_LOWER_BOUND_ONLY"
        and receipt.get("one_million_context_claimed") is False
        and all(_is_sha256(receipt.get(field)) for field in (
            "provider_evidence_sha256", "account_id_sha256",
            "pi_settings_sha256", "canary_consent_sha256",
            "apparatus_sha256", "manifest_sha256", "node_file_sha256",
            "pi_installation_tree_sha256", "pi_models_sha256",
            "pi_models_store_sha256", "transport_audit_extension_sha256",
            "transport_audit_sha256",
        ))
        and oauth_identity is not None
        and runtime_pins is not None
        and receipt.get("account_id_sha256") == oauth_identity.account_id_sha256
        and receipt.get("pi_settings_sha256") == pi_settings_sha256
        and receipt.get("node_file_sha256") == runtime_pins.node_file_sha256
        and receipt.get("pi_installation_tree_sha256")
        == runtime_pins.pi_installation_tree_sha256
        and receipt.get("pi_models_sha256") == runtime_pins.pi_models_sha256
        and receipt.get("pi_models_store_sha256")
        == runtime_pins.pi_models_store_sha256
        and receipt.get("transport_audit_extension_sha256")
        == runtime_pins.transport_audit_extension_sha256
        and receipt.get("apparatus_sha256") == context_apparatus_sha256()
        and receipt.get("configured_context_window_tokens") == 372_000
        and receipt.get("operational_input_cap_tokens") == 325_000
        and receipt.get("runtime_maximum_output_tokens") == 128_000
        and receipt.get("probe_thinking_level") == CANARY_PROBE_THINKING_LEVEL
        and receipt.get("thinking_level_mapping")
        == CANARY_THINKING_LEVEL_MAPPING
        and receipt.get("oauth_minimum_validity_seconds_at_preflight")
        == OAUTH_MINIMUM_VALIDITY_SECONDS
        and receipt.get("oauth_refresh_during_canary") is False
        and type(receipt.get("observed_input_tokens")) is int
        and 345_000 <= receipt["observed_input_tokens"] <= 355_000
        and type(receipt.get("provider_reported_output_tokens")) is int
        and 0 < receipt["provider_reported_output_tokens"] <= 512
        and receipt.get("provider_reported_total_tokens")
        == receipt["observed_input_tokens"]
        + receipt["provider_reported_output_tokens"]
        and receipt.get("posthoc_output_token_limit") == 512
        and receipt.get("posthoc_output_token_limit_passed") is True
        and _is_exact_int(receipt.get("sentinel_count"), 3)
        and receipt.get("all_sentinels_exact") is True
        and valid_sentinels
        and _is_exact_int(receipt.get("input_token_count_request_count"), 0)
        and _is_exact_int(receipt.get("model_call_count"), 1)
        and _is_exact_int(receipt.get("provider_response_count"), 1)
        and _is_exact_int(receipt.get("retry_count"), 0)
        and _is_exact_int(receipt.get("tool_call_count"), 0)
        and type(receipt.get("cache_read_tokens")) is int
        and receipt["cache_read_tokens"] >= 0
        and type(receipt.get("cache_write_tokens")) is int
        and receipt["cache_write_tokens"] >= 0
        and receipt.get("automatic_compaction") is False
        and receipt.get("session_reuse") is False
        and receipt.get("isolated_owner_only_cwd") is True
        and receipt.get("campaign_project_pi_absent") is True
        and receipt.get("transport_audit_schema")
        == CANARY_TRANSPORT_AUDIT_SCHEMA
        and _is_exact_int(receipt.get("before_provider_request_count"), 1)
        and receipt.get("provider_reasoning_effort")
        == CANARY_PROVIDER_REASONING_EFFORT
        and receipt.get("provider_reasoning_effort_validated") is True
        and _is_exact_int(receipt.get("after_provider_response_count"), 1)
        and type(receipt.get("raw_http_event_count")) is int
        and receipt["raw_http_event_count"] >= 5
        and type(receipt.get("proxy_connect_request_count")) is int
        and 1 <= receipt["proxy_connect_request_count"]
        <= CANARY_MAXIMUM_PROXY_CONNECT_REQUESTS
        and receipt.get("raw_http_request_count")
        == 1 + receipt["proxy_connect_request_count"]
        and _is_exact_int(receipt.get("provider_application_request_count"), 1)
        and _is_exact_int(
            receipt.get("provider_application_send_headers_count"), 1
        )
        and _is_exact_int(
            receipt.get("provider_application_response_headers_count"), 1
        )
        and type(receipt.get("provider_application_response_status")) is int
        and 200 <= receipt["provider_application_response_status"] < 300
        and type(receipt.get("provider_application_post_response_error_count"))
        is int
        and receipt["provider_application_post_response_error_count"] in {0, 1}
        and receipt.get("provider_application_method")
        == CANARY_PROVIDER_APPLICATION_METHOD
        and receipt.get("provider_application_origin")
        == CANARY_PROVIDER_APPLICATION_ORIGIN
        and receipt.get("provider_application_path")
        == CANARY_PROVIDER_APPLICATION_PATH
        and receipt.get("proxy_connect_send_headers_count")
        == receipt["proxy_connect_request_count"]
        and _is_exact_int(receipt.get("proxy_connect_response_headers_count"), 0)
        and type(receipt.get("proxy_connect_request_error_count")) is int
        and 0 <= receipt["proxy_connect_request_error_count"]
        <= receipt["proxy_connect_request_count"]
        and _is_exact_int(
            receipt.get("proxy_connect_request_maximum"),
            CANARY_MAXIMUM_PROXY_CONNECT_REQUESTS,
        )
        and receipt.get("proxy_connect_method") == CANARY_PROXY_CONNECT_METHOD
        and receipt.get("proxy_connect_origin") == CANARY_PROXY_CONNECT_ORIGIN
        and receipt.get("proxy_connect_path") == CANARY_PROXY_CONNECT_PATH
        and _is_exact_int(receipt.get("disallowed_raw_http_request_count"), 0)
        and receipt.get("campaign_state_unchanged") is True
        and receipt.get("campaign_git_head") == current_head
        and receipt.get("campaign_git_tree") == current_tree
        and receipt.get("manifest_sha256") == sha256_bytes(committed_manifest)
        and tracked_status == ""
        and not (ROOT / ".pi").exists()
        and not (ROOT / ".pi").is_symlink()
        and manifest["runtime"].get("required_context_capability")
        == CANARY_CAPABILITY
        and valid_attempt
        and transport_audit_valid
    )
    if not valid:
        _append(
            blockers,
            "CONTEXT_CAPABILITY_RECEIPT_INVALID",
            "context receipt does not satisfy the frozen account-OAuth lower-bound contract",
        )
    return valid


def _context_safety_manifest(
    manifest: dict[str, Any],
    *,
    context_receipt_valid: bool,
    blockers: list[dict[str, str]],
) -> bool:
    runtime = manifest.get("runtime", {})
    configured = runtime.get("context_safety_manifest_path")
    if type(configured) is not str or not configured:
        _append(blockers, "CONTEXT_SAFETY_MANIFEST_INVALID", "safety path is not configured")
        return False
    path = ROOT / configured
    if not path.is_file():
        _append(
            blockers,
            "NO_CONTEXT_SAFETY_MANIFEST",
            "the capability-bound checkpoint/finalize/hard-stop manifest is absent",
        )
        return False
    try:
        value, raw = load_json_with_bytes(path)
        if set(value) != {"schema", "thresholds", "capability_receipt"}:
            raise ReadinessError("context safety fields differ from v1")
        thresholds = value.get("thresholds")
        receipt_binding = value.get("capability_receipt")
        if (
            value.get("schema") != "PMW_CONTEXT_SAFETY_MANIFEST_1"
            or thresholds != {
                "checkpoint_tokens": 280_000,
                "finalize_tokens": 300_000,
                "hard_stop_tokens": 325_000,
            }
            or type(receipt_binding) is not dict
            or set(receipt_binding) != {"path", "sha256", "expected_capability"}
            or receipt_binding.get("expected_capability") != CANARY_CAPABILITY
            or not _is_sha256(receipt_binding.get("sha256"))
        ):
            raise ReadinessError("context safety contract mismatch")
        bound_path = (path.parent / str(receipt_binding["path"])).resolve(strict=True)
        expected_receipt = (ROOT / str(runtime["context_capability_receipt_path"])).resolve(
            strict=True
        )
        bound_path.relative_to(ROOT.resolve(strict=True))
        if (
            bound_path != expected_receipt
            or sha256_bytes(bound_path.read_bytes()) != receipt_binding["sha256"]
            or not context_receipt_valid
        ):
            raise ReadinessError("context safety capability binding mismatch")
        from host.context_status import ContextThresholds, load_thresholds

        loaded = load_thresholds(
            manifest_path=path,
            manifest_sha256=sha256_bytes(raw),
            environ={},
        )
        if loaded != ContextThresholds(280_000, 300_000, 325_000):
            raise ReadinessError("runtime context thresholds differ from readiness")
    except (KeyError, OSError, RuntimeError, TypeError, ValueError) as exc:
        _append(blockers, "CONTEXT_SAFETY_MANIFEST_INVALID", str(exc))
        return False
    return True


def _launch_authorization(
    manifest: dict[str, Any], treatment: str | None, blockers: list[dict[str, str]]
) -> bool:
    if treatment is None:
        return False
    treatments = manifest.get("treatments")
    if type(treatments) is not dict or treatment not in treatments:
        _append(blockers, "TREATMENT_INVALID", "unknown treatment")
        return False
    authorization_value = treatments[treatment].get("authorization_path")
    if type(authorization_value) is not str:
        _append(blockers, "LAUNCH_AUTHORIZATION_INVALID", "authorization path is malformed")
        return False
    authorization_path = ROOT / authorization_value
    if not authorization_path.is_file():
        _append(
            blockers,
            "NO_LAUNCH_AUTHORIZATION",
            f"no unconsumed owner authorization exists for {treatment}",
        )
        return False
    try:
        from host.launch import LaunchError, LaunchSpec, preflight_authorized_launch

        result = preflight_authorized_launch(LaunchSpec.from_manifest(ROOT, treatment))
        if (
            type(result) is not dict
            or result.get("status") != "AUTHORIZED_UNCONSUMED"
            or result.get("treatment") != treatment
        ):
            raise ReadinessError("launch preflight returned an invalid authorization state")
    except ImportError as exc:
        _append(blockers, "LAUNCH_RUNNER_UNAVAILABLE", str(exc))
        return False
    except Exception as exc:
        # LaunchError intentionally carries stable ``code``/``detail`` fields;
        # avoid importing it in the except clause so a partially installed
        # launcher still fails closed.
        code = getattr(exc, "code", "LAUNCH_AUTHORIZATION_INVALID")
        detail = getattr(exc, "detail", str(exc)) or "authorization validation failed"
        allowed = {
            "NO_LAUNCH_AUTHORIZATION",
            "LAUNCH_AUTHORIZATION_INVALID",
            "LAUNCH_AUTHORIZATION_CONSUMED",
            "LAUNCH_STATE_INVALID",
        }
        _append(blockers, code if code in allowed else "LAUNCH_AUTHORIZATION_INVALID", detail)
        return False
    return True


def audit(treatment: str | None = "M02") -> dict[str, Any]:
    blockers: list[dict[str, str]] = []
    manifest = load_json(MANIFEST_PATH)
    if manifest.get("schema") != "PMW_FRONTIER_CHOICE_CAMPAIGN_4":
        _append(blockers, "CAMPAIGN_MANIFEST_INVALID", "campaign schema mismatch")
    if manifest.get("status") != "APPARATUS_PREPARATION_NO_RESEARCH_MODEL_CALLS":
        _append(blockers, "CAMPAIGN_MANIFEST_INVALID", "unexpected campaign declaration")
    if manifest.get("runtime", {}).get("preparation_model_calls") != 0:
        _append(blockers, "MODEL_CALL_ACCOUNTING_INVALID", "preparation model calls are nonzero")
    runtime = manifest.get("runtime")
    if (
        type(runtime) is not dict
        or runtime.get("web_action_total_timeout_milliseconds") != 180_000
        or runtime.get("submit_artifact_host_timeout_milliseconds") != 510_000
        or runtime.get("broker_quiescence_timeout_milliseconds") != 555_000
        or runtime.get("remote_action_deadlines_milliseconds")
        != EXPECTED_REMOTE_ACTION_DEADLINES_MS
    ):
        _append(
            blockers,
            "REMOTE_ACTION_DEADLINE_CONTRACT_INVALID",
            "host totals, per-action bridge deadlines, and terminal quiescence must match",
        )
    if (
        type(runtime) is not dict
        or runtime.get("maximum_bash_retained_output_bytes_per_call") != 1_048_576
        or runtime.get("maximum_retained_tool_output_bytes_per_life") != 67_108_864
        or runtime.get("maximum_bash_tool_result_bytes") != 32_768
        or runtime.get("bash_projection_bytes_per_stream") != 4_096
        or runtime.get("maximum_output_read_slice_bytes") != 16_384
        or runtime.get("maximum_output_read_tool_result_bytes") != 32_768
        or runtime.get("tool_result_context_reserve_tokens") != 8_192
        or runtime.get("tool_result_hard_stop_tokens") != 325_000
        or runtime.get("tool_result_projection_stage")
        != "BEFORE_SESSION_PERSISTENCE"
        or runtime.get("tool_output_retention_scope")
        != "LIFE_LOCAL_PROTECTED_WORKSPACE"
        or runtime.get("tool_output_capture_audit")
        != "APPEND_ONLY_HASH_CHAIN_OUTSIDE_WORKSPACE_EXACT_TERMINAL_RECONCILIATION"
        or runtime.get("runtime_cache_root_scope")
        != "LIFE_LOCAL_EXTERNAL_TO_AUDITED_WORKSPACE_AND_RUN_EVIDENCE"
        or runtime.get("runtime_cache_churn_policy")
        != "NOFOLLOW_FD_BOUND_BOUNDED_RETRY_CONSERVATIVE_ACCOUNTING"
        or runtime.get("maximum_runtime_cache_total_bytes_per_life")
        != 1_073_741_824
        or runtime.get("maximum_runtime_cache_entries_per_life") != 100_000
        or runtime.get("maximum_runtime_cache_file_bytes") != 67_108_864
        or runtime.get("maximum_runtime_cache_depth") != 256
        or runtime.get("runtime_cache_audit_interval_milliseconds") != 500
        or runtime.get("thinking") != "max"
        or runtime.get("provider_reasoning_effort") != "max"
        or runtime.get("thinking_level_mapping") != "PI_MAX_TO_PROVIDER_MAX_IDENTITY"
        or runtime.get("provider_effort_capability")
        != "FRESH_PAYLOAD_BOUND_OAUTH_CANARY_REQUIRED"
        or runtime.get("remote_tool_count") != 24
        or runtime.get("lean_tool_count") != 7
        or runtime.get("total_tool_count") != 34
    ):
        _append(
            blockers,
            "TOOL_OUTPUT_PROJECTION_CONTRACT_INVALID",
            "large tool results must be retained life-locally and projected before session persistence",
        )
    try:
        config_root = Path(str(runtime["pi_config_dir"])).resolve(strict=True)
        model_config = load_json(config_root / "models.json")
        providers = model_config.get("providers")
        provider = providers.get("openai-codex") if type(providers) is dict else None
        overrides = provider.get("modelOverrides") if type(provider) is dict else None
        expected_overrides = {
            "gpt-5.6-luna": {"contextWindow": 372_000},
            "gpt-5.6-sol": {
                "contextWindow": 372_000,
                "thinkingLevelMap": {"max": "max"},
            },
            "gpt-5.6-terra": {"contextWindow": 372_000},
        }
        if (
            set(model_config) != {"providers"}
            or type(providers) is not dict
            or set(providers) != {"openai-codex"}
            or type(provider) is not dict
            or set(provider) != {"modelOverrides"}
            or overrides != expected_overrides
        ):
            raise ReadinessError("Pi max-identity model mapping is not exact")
    except (KeyError, OSError, RuntimeError, ValueError) as exc:
        _append(blockers, "PROVIDER_PROFILE_INVALID", str(exc))
    authority = manifest.get("authority")
    if (
        type(authority) is not dict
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
        _append(
            blockers,
            "CAMPAIGN_AUTHORITY_INVALID",
            "all 14 current closure paths must remain exact-executable; proof-assistant metadata is not Lean-root admission",
        )

    experimental_value, pins_verified = _source_audit(manifest, blockers)
    targets, _projection_ok = _projection_audit(
        manifest, experimental_value, blockers
    )
    compute_kit_ready, compute_kit_identity = _compute_kit_audit(blockers)
    required_target_count = manifest.get("portfolio", {}).get("required_target_count")
    if type(required_target_count) is not int or required_target_count != 14:
        _append(
            blockers,
            "CAMPAIGN_MANIFEST_INVALID",
            "campaign must require exactly fourteen eligible targets",
        )
    if len(targets) != 14:
        _append(
            blockers,
            "ELIGIBLE_TARGET_SET_INCOMPLETE",
            f"pinned source exposes {len(targets)} eligible targets; exactly 14 are required",
        )

    valid_receipts, red_team_pass_count = _verifier_receipts(
        manifest, targets, blockers
    )
    context_present = _context_receipt(manifest, blockers)
    context_safety_present = _context_safety_manifest(
        manifest,
        context_receipt_valid=context_present,
        blockers=blockers,
    )
    authorization_ready = _launch_authorization(manifest, treatment, blockers)

    lineage = manifest.get("lineage", {})
    fresh_world = (
        lineage.get("new_campaign") is True
        and lineage.get("frankl_campaign_continuation") is False
        and lineage.get("frankl_world_inherited") is False
        and lineage.get("predecessor_snapshot_ref") is None
        and lineage.get("predecessor_admission_refs") == []
        and lineage.get("world_status") == "NOT_INITIALIZED"
    )
    if not fresh_world:
        _append(blockers, "FRESH_WORLD_BOUNDARY_INVALID", "Frankl/world lineage is not empty")

    forbidden_absent = not any(path.exists() for path in FORBIDDEN_RUNTIME_PATHS)
    if not forbidden_absent:
        _append(blockers, "FORBIDDEN_RUNTIME_STATE_PRESENT", "old or unauthorized runtime state exists")

    return {
        "schema": "PMW_FRONTIER_CHOICE_READINESS_4",
        "experiment_id": manifest["experiment_id"],
        "treatment": treatment,
        "status": "READY" if not blockers else "BLOCKED",
        # These two fields describe this audit invocation, which is deliberately
        # local-only.  They are not a claim that dependency preparation had no
        # earlier network activity.
        "zero_model_calls": True,
        "zero_network_calls": True,
        "eligible_target_count": len(targets),
        "portfolio_role_counts": {
            role: sum(target.get("portfolio_role") == role for target in targets)
            for role in EXPECTED_ROLE_COUNTS
        },
        "manifest_integrity_and_offline_execution_receipt_count": valid_receipts,
        "independent_red_team_pass_count": red_team_pass_count,
        "experimental_passing_candidate_claim_ceiling": EXPERIMENTAL_PASS_CEILING,
        "context_capability_receipt_present": context_present,
        "context_safety_manifest_present": context_safety_present,
        "launch_authorization_ready": authorization_ready,
        "source_pins_verified": pins_verified,
        "compute_kit_ready": compute_kit_ready,
        "compute_kit_identity": compute_kit_identity,
        "fresh_world_boundary_verified": fresh_world,
        "forbidden_runtime_state_absent": forbidden_absent,
        "blockers": blockers,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--treatment", choices=("C0", "M01", "M02"), default="M02"
    )
    parser.add_argument(
        "--apparatus-only",
        action="store_true",
        help="audit apparatus without requiring a treatment launch authorization",
    )
    parser.add_argument(
        "--expect-blocked",
        action="store_true",
        help="return success only when the frozen three-blocker design state is observed",
    )
    args = parser.parse_args()
    try:
        report = audit(None if args.apparatus_only else args.treatment)
    except ReadinessError as exc:
        print(json.dumps({
            "schema": "PMW_FRONTIER_CHOICE_READINESS_4",
            "status": "BLOCKED",
            "zero_model_calls": True,
            "zero_network_calls": True,
            "fatal_error": str(exc),
        }, ensure_ascii=False, sort_keys=True))
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    codes = tuple(item["code"] for item in report["blockers"])
    if args.expect_blocked:
        return 0 if report["status"] == "BLOCKED" and codes == EXPECTED_CURRENT_BLOCKERS else 1
    return 0 if report["status"] == "READY" else 2


if __name__ == "__main__":
    sys.exit(main())
