#!/usr/bin/env python3
"""Zero-network, zero-model readiness audit for the frontier-choice pilot."""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Iterable


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from host.compute_kit import ComputeKitError, load_compute_kit
from host.context_canary import PASS_ATTEMPT_FIELDS

MANIFEST_PATH = ROOT / "campaign.json"
PROJECTION_PATH = ROOT / "portfolio" / "active-targets.json"

EXPECTED_SOURCE_PINS = {
    "agent_math_frontier": "f0bb28e5f1e2176fd9a42c356834eed1db9ccd0a",
    "pmw": "4880f184c60bd34181302c5343ec0db95f154851",
    "world_kernel": "c1ae08aa8f4bf4e2cdcbedd8e968d5c677ee82fe",
    "frankl_runtime_reference": "d3cbba06533afa82e2a3f394bdc5baf8cdbb2d3d",
    "pi_lean_tools": "1136b26f2c71cdf59664c7646013d8f492f81b43",
}
EXPECTED_CURRENT_BLOCKERS = (
    "NO_1M_CONTEXT_CAPABILITY_RECEIPT",
    "NO_CONTEXT_SAFETY_MANIFEST",
    "NO_LAUNCH_AUTHORIZATION",
)
FORBIDDEN_AGENT_FIELDS = frozenset({"recommendation", "selection_note_zh", "fit"})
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
CONTEXT_APPARATUS_PATHS = (
    ROOT / "extension" / "context-status.ts",
    ROOT / "host" / "context_canary.py",
    ROOT / "host" / "context_probe.py",
    ROOT / "host" / "context_status.py",
    ROOT / "schemas" / "context-canary-consent.schema.json",
    ROOT / "scripts" / "build_context_safety.py",
    ROOT / "scripts" / "context_canary.py",
    ROOT / "scripts" / "readiness.py",
)
CONTEXT_RECEIPT_KEYS = {
    "schema", "status", "generated_at", "provider", "model", "api",
    "base_url", "generation_transport", "measurement_authority",
    "provider_evidence_sha256", "credential_file_sha256",
    "billing_consent_sha256", "apparatus_sha256", "tls_ca_bundle_path",
    "tls_ca_bundle_sha256", "context_window_tokens",
    "runtime_maximum_output_tokens", "probe_maximum_output_tokens",
    "probe_reasoning_effort", "observed_input_tokens",
    "generation_reported_input_tokens", "generation_input_sha256",
    "input_token_count_matches_generation", "sentinel_count",
    "all_sentinels_exact", "sentinels", "input_token_count_request_count",
    "model_call_count", "retry_count", "tool_call_count",
    "cache_read_tokens", "cache_write_measurement", "automatic_compaction",
    "session_reuse", "campaign_state_unchanged", "campaign_git_head",
    "campaign_git_tree", "manifest_sha256",
}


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
        _append(blockers, "SOURCE_PIN_CONTRACT_INVALID", "source pin set differs from v1")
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
            tracked_status = git(repo, "status", "--porcelain=v1", "--untracked-files=no")
        except ReadinessError as exc:
            _append(blockers, "SOURCE_REPOSITORY_UNAVAILABLE", str(exc))
            verified = False
            continue
        if observed_head != expected_commit or observed_commit != expected_commit:
            _append(blockers, "SOURCE_PIN_NOT_CHECKED_OUT", f"{name} HEAD differs from pin")
            verified = False
        if tracked_status:
            _append(blockers, "SOURCE_TRACKED_STATE_DIRTY", f"{name} has tracked changes")
            verified = False

    frontier = source_pins.get("agent_math_frontier")
    if type(frontier) is not dict:
        return None, False
    frontier_repo = Path(str(frontier["path"]))
    frontier_commit = str(frontier["git_commit"])
    try:
        active_raw = git(
            frontier_repo,
            "show",
            f"{frontier_commit}:{frontier['active_portfolio_path']}",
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
        assert type(active_raw) is bytes
        assert type(problems_raw) is bytes
        assert type(methodology_raw) is bytes
        if sha256_bytes(active_raw) != frontier.get("active_portfolio_sha256"):
            raise ReadinessError("pinned active-portfolio.json digest mismatch")
        if sha256_bytes(problems_raw) != frontier.get("problems_sha256"):
            raise ReadinessError("pinned problems.json digest mismatch")
        if sha256_bytes(methodology_raw) != frontier.get("methodology_sha256"):
            raise ReadinessError("pinned methodology digest mismatch")
        active_value = json.loads(active_raw, object_pairs_hook=_reject_duplicate_keys)
    except (ReadinessError, UnicodeError, json.JSONDecodeError) as exc:
        _append(blockers, "FRONTIER_SOURCE_INVALID", str(exc))
        return None, False
    if (
        type(active_value) is not dict
        or active_value.get("schema") != "AMF_ACTIVE_PORTFOLIO_1"
        or type(active_value.get("targets")) is not list
    ):
        _append(blockers, "FRONTIER_SOURCE_INVALID", "pinned active portfolio is malformed")
        return None, False
    return active_value, verified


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
    active_value: dict[str, Any] | None,
    blockers: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], bool]:
    configured_path = manifest.get("portfolio", {}).get("projection_path")
    if configured_path != "portfolio/active-targets.json":
        _append(blockers, "PORTFOLIO_PROJECTION_INVALID", "projection path is not frozen")
        return [], False
    try:
        projection = load_json(PROJECTION_PATH)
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
        actual_raw = _read_control_bytes(PROJECTION_PATH)
        if projection != expected or actual_raw != expected_raw:
            raise ReadinessError("projection bytes differ from a fresh pinned rebuild")
    except (KeyError, OSError, ReadinessError, RuntimeError, ValueError) as exc:
        _append(blockers, "PORTFOLIO_PROJECTION_INVALID", str(exc))

    targets = projection.get("targets")
    if type(targets) is not list or any(type(item) is not dict for item in targets):
        _append(blockers, "PORTFOLIO_PROJECTION_INVALID", "targets must be JSON objects")
        return [], False
    if projection.get("active_target_count") != len(targets):
        _append(blockers, "PORTFOLIO_PROJECTION_INVALID", "active target count mismatch")
    if _contains_forbidden_field(targets):
        _append(blockers, "PORTFOLIO_NOT_NEUTRAL", "projection exposes curator preference fields")

    expected_ids: list[str] = []
    if active_value is not None:
        expected_ids = sorted(
            str(item["problem_id"])
            for item in active_value["targets"]
            if type(item) is dict and type(item.get("problem_id")) is str
        )
    actual_ids = [str(item.get("target_id")) for item in targets]
    if actual_ids != sorted(actual_ids) or actual_ids != expected_ids:
        _append(
            blockers,
            "PORTFOLIO_PROJECTION_DRIFT",
            "projection must exactly equal the pinned active set in target-id order",
        )
    projection_ok = not any(
        item["code"].startswith("PORTFOLIO_") for item in blockers
    )
    return targets, projection_ok


def _verifier_receipts(
    manifest: dict[str, Any],
    targets: list[dict[str, Any]],
    blockers: list[dict[str, str]],
) -> int:
    receipt_dir = ROOT / str(manifest["authority"]["verifier_receipt_directory"])
    paths = sorted(receipt_dir.glob("*.json")) if receipt_dir.is_dir() else []
    if not paths:
        _append(
            blockers,
            "NO_VERIFIER_RECEIPTS",
            "no independently issued target-verifier readiness receipt is present",
        )
        return 0

    target_by_id = {str(item["target_id"]): item for item in targets}
    valid: dict[str, dict[str, Any]] = {}
    for path in paths:
        try:
            receipt = load_json(path)
        except ReadinessError as exc:
            _append(blockers, "VERIFIER_RECEIPT_INVALID", str(exc))
            continue
        target_id = receipt.get("target_id")
        target = target_by_id.get(str(target_id))
        evaluator = receipt.get("evaluator")
        red_team = receipt.get("red_team")
        try:
            issued_at = datetime.fromisoformat(
                str(receipt.get("issued_at", "")).replace("Z", "+00:00")
            )
            timestamp_valid = issued_at.tzinfo is not None
        except ValueError:
            timestamp_valid = False
        verification = target.get("verification_contract", {}) if target else {}
        caveats = target.get("baseline", {}).get("verification_caveats") if target else None
        exact_top = {
            "schema", "status", "target_id", "target_card_sha256",
            "source_commit", "evaluator", "red_team", "issued_by", "issued_at",
        }
        if (
            set(receipt) != exact_top
            or receipt.get("schema") != "PMW_FRONTIER_VERIFIER_READINESS_RECEIPT_1"
            or receipt.get("status") != "PASS"
            or target is None
            or path.name != f"{target_id}.json"
            or receipt.get("target_card_sha256") != target.get("target_card_sha256")
            or receipt.get("source_commit")
            != manifest["source_pins"]["agent_math_frontier"]["git_commit"]
            or type(evaluator) is not dict
            or set(evaluator) != {"kind", "artifact_sha256", "command", "deterministic"}
            or evaluator.get("kind") != verification.get("kind")
            or evaluator.get("artifact_sha256") != verification.get("manifest_sha256")
            or type(evaluator.get("command")) is not str
            or not evaluator.get("command")
            or evaluator.get("deterministic") is not True
            or type(red_team) is not dict
            or set(red_team) != {
                "status", "independent_reviewer", "test_vector_sha256", "known_limitations"
            }
            or red_team.get("status") != "PASS"
            or type(red_team.get("independent_reviewer")) is not str
            or not red_team.get("independent_reviewer")
            or not _is_sha256(red_team.get("test_vector_sha256"))
            or red_team.get("known_limitations") != caveats
            or type(receipt.get("issued_by")) is not str
            or not str(receipt.get("issued_by")).startswith(
                "campaign-host-local-preflight-v1; output-sha256="
            )
            or not _is_sha256(str(receipt.get("issued_by")).rsplit("=", 1)[-1])
            or not timestamp_valid
            or str(target_id) in valid
        ):
            _append(blockers, "VERIFIER_RECEIPT_INVALID", f"invalid receipt: {path.name}")
            continue
        valid[str(target_id)] = receipt
    missing = sorted(set(target_by_id) - set(valid))
    if missing:
        _append(
            blockers,
            "VERIFIER_RECEIPTS_INCOMPLETE",
            "missing valid receipts for: " + ", ".join(missing),
        )
    return len(valid)


def _context_receipt(
    manifest: dict[str, Any], blockers: list[dict[str, str]]
) -> bool:
    path = ROOT / str(manifest["runtime"]["context_capability_receipt_path"])
    if not path.is_file():
        _append(
            blockers,
            "NO_1M_CONTEXT_CAPABILITY_RECEIPT",
            "no server-attested direct-OpenAI 1M context capability receipt is present",
        )
        return False
    attempt_path = path.with_name(f"{path.stem}-attempt{path.suffix}")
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
    valid_attempt = (
        set(attempt) == PASS_ATTEMPT_FIELDS
        and attempt.get("schema") == "PMW_PI_CONTEXT_CAPABILITY_PROBE_ATTEMPT_1"
        and attempt.get("status") == "PASS"
        and attempt.get("report_sha256") == receipt_sha256
        and attempt.get("credential_file_sha256") == receipt.get("credential_file_sha256")
        and attempt.get("billing_consent_sha256") == receipt.get("billing_consent_sha256")
        and attempt.get("apparatus_sha256") == receipt.get("apparatus_sha256")
        and attempt.get("tls_ca_bundle_path") == receipt.get("tls_ca_bundle_path")
        and attempt.get("tls_ca_bundle_sha256")
        == receipt.get("tls_ca_bundle_sha256")
        and attempt.get("campaign_git_head") == receipt.get("campaign_git_head")
        and attempt.get("campaign_git_tree") == receipt.get("campaign_git_tree")
        and attempt.get("prompt_or_sentinel_material_persisted") is False
    )

    valid = (
        set(receipt) == CONTEXT_RECEIPT_KEYS
        and receipt.get("schema") == "PMW_PI_CONTEXT_CAPABILITY_PROBE_1"
        and receipt.get("status") == "PASS"
        and timestamp_valid
        and receipt.get("provider") == "openai"
        and receipt.get("model") == "gpt-5.6-sol"
        and receipt.get("api") == "openai-responses"
        and receipt.get("base_url") == "https://api.openai.com/v1"
        and receipt.get("generation_transport") == "DIRECT_OPENAI_RESPONSES_HOST_V1"
        and receipt.get("measurement_authority") == "OPENAI_RESPONSES_PROVIDER_REPORTED_USAGE"
        and all(_is_sha256(receipt.get(field)) for field in (
            "provider_evidence_sha256", "credential_file_sha256",
            "billing_consent_sha256", "apparatus_sha256",
            "generation_input_sha256", "manifest_sha256",
        ))
        and receipt.get("apparatus_sha256") == context_apparatus_sha256()
        and receipt.get("tls_ca_bundle_path")
        == manifest["runtime"].get("tls_ca_bundle_path")
        and receipt.get("tls_ca_bundle_sha256")
        == manifest["runtime"].get("tls_ca_bundle_sha256")
        and receipt.get("context_window_tokens") == 1_050_000
        and receipt.get("runtime_maximum_output_tokens") == 128_000
        and receipt.get("probe_maximum_output_tokens") == 256
        and receipt.get("probe_reasoning_effort") == "none"
        and type(receipt.get("observed_input_tokens")) is int
        and 895_000 <= receipt["observed_input_tokens"] <= 905_000
        and receipt.get("generation_reported_input_tokens") == receipt.get("observed_input_tokens")
        and receipt.get("input_token_count_matches_generation") is True
        and _is_exact_int(receipt.get("sentinel_count"), 3)
        and receipt.get("all_sentinels_exact") is True
        and valid_sentinels
        and _is_exact_int(receipt.get("input_token_count_request_count"), 1)
        and _is_exact_int(receipt.get("model_call_count"), 1)
        and _is_exact_int(receipt.get("retry_count"), 0)
        and _is_exact_int(receipt.get("tool_call_count"), 0)
        and _is_exact_int(receipt.get("cache_read_tokens"), 0)
        and receipt.get("cache_write_measurement") == "NOT_REPORTED_BY_OPENAI_RESPONSES_USAGE"
        and receipt.get("automatic_compaction") is False
        and receipt.get("session_reuse") is False
        and receipt.get("campaign_state_unchanged") is True
        and receipt.get("campaign_git_head") == current_head
        and receipt.get("campaign_git_tree") == current_tree
        and receipt.get("manifest_sha256") == sha256_bytes(committed_manifest)
        and tracked_status == ""
        and manifest["runtime"].get("required_context_capability")
        == "DIRECT_OPENAI_1M_SERVER_ATTESTED"
        and valid_attempt
    )
    if not valid:
        _append(
            blockers,
            "CONTEXT_CAPABILITY_RECEIPT_INVALID",
            "context receipt does not satisfy the frozen direct-OpenAI 1M contract",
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
                "checkpoint_tokens": 800_000,
                "finalize_tokens": 880_000,
                "hard_stop_tokens": 922_000,
            }
            or type(receipt_binding) is not dict
            or set(receipt_binding) != {"path", "sha256", "expected_capability"}
            or receipt_binding.get("expected_capability")
            != "DIRECT_OPENAI_1M_SERVER_ATTESTED"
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
        if loaded != ContextThresholds(800_000, 880_000, 922_000):
            raise ReadinessError("runtime context thresholds differ from readiness")
    except (KeyError, OSError, RuntimeError, ValueError) as exc:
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


def audit(treatment: str | None = "C0") -> dict[str, Any]:
    blockers: list[dict[str, str]] = []
    manifest = load_json(MANIFEST_PATH)
    if manifest.get("schema") != "PMW_FRONTIER_CHOICE_CAMPAIGN_1":
        _append(blockers, "CAMPAIGN_MANIFEST_INVALID", "campaign schema mismatch")
    if manifest.get("status") != "APPARATUS_PREPARATION_NO_RESEARCH_MODEL_CALLS":
        _append(blockers, "CAMPAIGN_MANIFEST_INVALID", "unexpected campaign declaration")
    if manifest.get("runtime", {}).get("preparation_model_calls") != 0:
        _append(blockers, "MODEL_CALL_ACCOUNTING_INVALID", "preparation model calls are nonzero")

    active_value, pins_verified = _source_audit(manifest, blockers)
    targets, _projection_ok = _projection_audit(manifest, active_value, blockers)
    compute_kit_ready, compute_kit_identity = _compute_kit_audit(blockers)
    if len(targets) < int(manifest["portfolio"]["minimum_active_targets"]):
        _append(
            blockers,
            "NO_ACTIVE_TARGETS",
            f"pinned source exposes {len(targets)} active targets; at least "
            f"{manifest['portfolio']['minimum_active_targets']} are required",
        )

    valid_receipts = _verifier_receipts(manifest, targets, blockers)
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
        "schema": "PMW_FRONTIER_CHOICE_READINESS_1",
        "experiment_id": manifest["experiment_id"],
        "treatment": treatment,
        "status": "READY" if not blockers else "BLOCKED",
        # These two fields describe this audit invocation, which is deliberately
        # local-only.  They are not a claim that dependency preparation had no
        # earlier network activity.
        "zero_model_calls": True,
        "zero_network_calls": True,
        "active_target_count": len(targets),
        "valid_verifier_receipt_count": valid_receipts,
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
    parser.add_argument("--treatment", choices=("C0", "M01"), default="C0")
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
            "schema": "PMW_FRONTIER_CHOICE_READINESS_1",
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
