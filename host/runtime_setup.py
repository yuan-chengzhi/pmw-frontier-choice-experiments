"""Fail-closed, zero-model assembly of the frontier-choice runtime.

This module prepares host authorities and constructs dormant Pi sessions.  It
does not authorize a campaign, start a Pi process, submit a prompt, or perform
network I/O.  A caller that later charges a model is a separate, reviewed
treatment boundary and must recheck the returned assembly first.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import threading
from types import MappingProxyType
from typing import Callable, Mapping, Sequence

from host.artifacts import ArtifactStore
from host.compute_kit import ComputeKit, ComputeKitError, load_compute_kit
from host.context_canary import (
    APPARATUS_PATHS,
    ATTEMPT_SCHEMA as CONTEXT_ATTEMPT_SCHEMA,
    PASS_ATTEMPT_FIELDS,
    PASS_REPORT_FIELDS,
    REPORT_SCHEMA as CONTEXT_REPORT_SCHEMA,
)
from host.context_status import ContextThresholds, load_thresholds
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
    openai_codex_credential_identity,
    validate_persisted_transport_audit,
)
from host.long_jobs import LongJobLimits, LongJobManager
from host.pi_session import (
    EXPECTED_RUNTIME_POLICY_SETTINGS,
    FilePin,
    PersistentPiSession,
    PiSessionConfig,
    sha256_file,
    sha256_tree,
    tool_allowlist_sha256,
)
from host.portfolio_world import (
    PMW_COMMIT as IMPLEMENTATION_PMW_COMMIT,
    PMW_ROOT as IMPLEMENTATION_PMW_ROOT,
    PortfolioWorld,
)
from host.safe_web import SafeWeb
from host.sandboxing import research_environment, write_profile
from host.search_provider import PinnedSearchProvider
from host.tool_authority import (
    REMOTE_ACTIONS,
    FrontierToolAuthority,
    LifeToolGate,
)
from host.tool_broker import FrontierToolBroker, ToolEndpoint
from host.verifier_runner import (
    HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES,
    TargetVerifierBinding,
    VerifierRunner,
)
from host.workspaces import prepare_workspaces
from host.workspace_quota import WorkspaceQuotaLimits, WorkspaceQuotaManager
from host.runtime_cache_quota import RuntimeCacheQuotaManager


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
LIFE_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
TARGET_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,127}$")
SEMANTIC_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
VERIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,110}\.v[1-9][0-9]{0,15}$")
CHANNEL_RE = re.compile(r"^channel/pmw-frontier/[A-Za-z0-9._-]{1,128}$")
TOOL_OUTPUT_FILE_RE = re.compile(
    r"^(?:bash-[0-9a-f]{32}\.(?:stdout|stderr)|result-[0-9a-f]{32}\.bin)$"
)
TOOL_OUTPUT_REF_RE = re.compile(
    r"^tool-output/([0-9a-f]{32})/(stdout|stderr|result)/sha256/([0-9a-f]{64})$"
)
TOOL_OUTPUT_AUDIT_FIELDS = frozenset({
    "bytes", "campaign_id", "event", "kind", "life_id", "output_ref",
    "path", "previous_record_sha256", "record_sha256",
    "recorded_at_unix_ms", "schema", "sequence", "sha256",
})
TOOL_OUTPUT_AUDIT_DOMAIN = b"PMW_FRONTIER_TOOL_OUTPUT_CAPTURE_AUDIT_1\0"

REQUIRED_SOURCE_NAMES = (
    "agent_math_frontier",
    "frankl_runtime_reference",
    "pi_lean_tools",
    "pmw",
    "world_kernel",
)

EXPECTED_REMOTE_ACTIONS = frozenset({
    "commit_route",
    "long_job_cancel",
    "long_job_start",
    "long_job_status",
    "pivot",
    "pmw_get",
    "pmw_graph_ancestors",
    "pmw_graph_children",
    "pmw_graph_descendants",
    "pmw_list",
    "pmw_propose",
    "pmw_query_relations",
    "pmw_search",
    "pmw_updates_since",
    "portfolio_list",
    "publish_update",
    "read_released_ballots",
    "seal_selection",
    "submit_artifact",
    "target_get",
    "verifier_feedback",
    "web_download",
    "web_fetch",
    "web_search",
})
LEAN_TOOL_NAMES = frozenset({
    "lean_scout_check_names",
    "lean_scout_check_snippet",
    "lean_scout_decl_search",
    "lean_scout_error_explain",
    "lean_scout_loogle",
    "lean_scout_premise_search",
    "lean_scout_try_tactics",
})
EXPECTED_TOOL_NAMES = tuple(sorted(
    EXPECTED_REMOTE_ACTIONS
    | LEAN_TOOL_NAMES
    | {"bash", "context_status", "output_read"}
))
EXPECTED_EXTENSION_COMMANDS = tuple(sorted({
    "context-status-probe",
    "frontier-extension-probe",
    "lean-tools-probe",
}))

OAUTH_CONTEXT_CAPABILITY = CANARY_CAPABILITY
OAUTH_PROVIDER = "openai-codex"
OAUTH_API = "openai-codex-responses"
OAUTH_BASE_URL = "https://chatgpt.com/backend-api"
OAUTH_MODEL = "gpt-5.6-sol"
OAUTH_THINKING = "max"
OAUTH_CONTEXT_WINDOW_TOKENS = 372_000
OAUTH_MAXIMUM_OUTPUT_TOKENS = 128_000
REQUIRED_SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")

# M02 deliberately keeps Pi's public thinking-level enum at ``max`` while an
# isolated, pinned OAuth profile maps only gpt-5.6-sol's ``max`` level to the
# provider payload value ``ultra``.  This exact shape prevents a shared-profile
# drift, a silent mapping on the comparison models, or credential material from
# entering models.json.
EXPECTED_M02_MODELS_CONFIG = {
    "providers": {
        "openai-codex": {
            "modelOverrides": {
                "gpt-5.6-luna": {"contextWindow": 372_000},
                "gpt-5.6-sol": {
                    "contextWindow": 372_000,
                    "thinkingLevelMap": {"max": "ultra"},
                },
                "gpt-5.6-terra": {"contextWindow": 372_000},
            }
        }
    }
}

PROJECTION_FIELDS = {
    "schema",
    "campaign_id",
    "source",
    "selection_stage",
    "projection_policy",
    "ordering",
    "excluded_fields",
    "eligible_target_count",
    "audited_active_count",
    "experimental_active_count",
    "targets",
}
TARGET_FIELDS = {
    "target_id",
    "portfolio_role",
    "strict_stage",
    "hard_gates",
    "formalization_level",
    "claim_scope",
    "verification_mode",
    "problem_card_sha256",
    "target_card_ref",
    "target_card_sha256",
    "canonical_statement",
    "source_revision",
    "research_context",
    "success_condition",
    "partial_success_conditions",
    "verification_contract",
    "candidate_contract",
    "budget_contract",
    "stop_conditions",
    "risks",
}
VERIFICATION_CONTRACT_FIELDS = {
    "kind", "verifier_id", "manifest_path", "manifest_sha256",
    "registry_path", "registry_sha256", "source_artifacts",
}
CANDIDATE_CONTRACT_FIELDS = {
    "media_type", "source_path", "source_sha256", "source_bytes", "schema",
}
SOURCE_TARGET_CARD_FIELDS = {
    "schema", "problem_id", "problem_card_sha256", "canonical_statement",
    "source_revision", "claim_scope", "success_criterion",
    "partial_progress_criterion", "stop_conditions", "candidate_schema",
    "verifier_id",
}
RESEARCH_CONTEXT_FIELDS = {
    "evidence_tier", "status_statement", "baseline_facts",
    "known_route_baselines", "verification_caveats", "provenance_caveats",
}
BASELINE_ROUTE_FIELDS = {
    "id", "scope", "result", "source", "research_consequence",
}
BUDGET_FIELDS = {
    "provenance", "limits", "maximum_artifact_bytes", "retain_failures",
    "stop_conditions",
}
FROZEN_BUDGET_LIMITS = {
    "context_tokens": 372_000,
    "host_context_steers": 2,
    "host_phase_prompts": 2,
    "input_tokens_per_provider_request": 325_000,
    "output_tokens_per_provider_request": 128_000,
    "provider_request_attempts": 516,
    "tool_calls": 512,
    "verifier_calls": 8,
    "wall_ms": 15_600_000,
}
FROZEN_WEB_ACTION_TOTAL_TIMEOUT_MS = 180_000
FROZEN_REMOTE_ACTION_DEADLINE_MARGIN_MS = 15_000
FROZEN_LONG_JOB_STATUS_HOST_TIMEOUT_MS = 60_000
FROZEN_SUBMIT_ARTIFACT_HOST_TIMEOUT_MARGIN_MS = 90_000
FROZEN_SUBMIT_ARTIFACT_HOST_TIMEOUT_MS = 510_000
FROZEN_SUBMIT_ARTIFACT_DEADLINE_MARGIN_MS = 30_000
FROZEN_BROKER_QUIESCENCE_TIMEOUT_MS = 555_000
FROZEN_REMOTE_ACTION_DEADLINES_MS = MappingProxyType({
    action: (
        540_000 if action == "submit_artifact"
        else 195_000 if action in {"web_fetch", "web_download"}
        else 75_000 if action == "long_job_status"
        else 45_000 if action == "web_search"
        else 30_000
    )
    for action in sorted(EXPECTED_REMOTE_ACTIONS)
})
FROZEN_BUDGET_STOP_CONDITIONS = (
    "Each life uses exactly one persistent Pi RPC session with at most two host-issued phase prompts: S0 then S1; these prompts are not a count of provider requests.",
    "Actual provider-request attempts include tool-result and host-steering continuations, are counted separately, and stop at 516 per life.",
    "The host may inject at most two one-shot context-safety steers per life; retry, follow-up, replacement, and compaction continuations remain disabled.",
    "S0 stops after 1,200,000 wall-clock milliseconds or 24 tool calls, whichever occurs first.",
    "S1 stops after 14,400,000 wall-clock milliseconds; the complete life stops after 15,600,000 wall-clock milliseconds or 512 cumulative tool calls, whichever occurs first.",
    "The host aborts before another provider request when trusted Pi context usage reaches the 325,000-token operational gate; the configured 372,000-token catalog value is not claimed as a backend hard limit.",
    "The Pi runtime catalog advertises a 128,000-token maximum output value, but the OAuth adapter does not enforce it as a provider request cap; provider-reported output is recorded after each response, and the complete life may invoke its target verifier at most 8 times.",
    "No automatic retry, replacement life, context compaction, or host-authored summary is permitted.",
    "A verifier timeout, resource ceiling, implementation disagreement, or other apparatus failure is inconclusive and is not mathematical rejection.",
    "No receipt or target bundle grants model-launch or provider-billing authority.",
)
FORBIDDEN_PROJECTION_FIELDS = frozenset({
    "fit", "recommendation", "selection_note_zh",
})
if (
    len(EXPECTED_REMOTE_ACTIONS) != 24
    or len(LEAN_TOOL_NAMES) != 7
    or len(EXPECTED_TOOL_NAMES) != 34
    or len(EXPECTED_EXTENSION_COMMANDS) != 3
):
    raise RuntimeError("frozen frontier tool surface is internally inconsistent")


class RuntimeSetupError(RuntimeError):
    """A stable fail-closed assembly error."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


@dataclass(frozen=True)
class GitSourcePin:
    root: Path
    commit: str

    def __post_init__(self) -> None:
        if not self.root.is_absolute() or COMMIT_RE.fullmatch(self.commit) is None:
            raise ValueError("Git source pin is malformed")


@dataclass(frozen=True)
class PiRuntimeInputs:
    node: FilePin
    pi_installation_root: Path
    pi_installation_tree_sha256: str
    settings: FilePin
    models: tuple[FilePin, ...]
    credential: FilePin
    pi_config_dir: Path
    sandbox_exec: FilePin
    loogle_bin: FilePin
    lean_package_source: Path
    mathlib_commit: str
    provider: str = OAUTH_PROVIDER
    api: str = OAUTH_API
    base_url: str = OAUTH_BASE_URL
    model: str = OAUTH_MODEL
    thinking: str = OAUTH_THINKING
    context_window_tokens: int = OAUTH_CONTEXT_WINDOW_TOKENS
    maximum_output_tokens: int = OAUTH_MAXIMUM_OUTPUT_TOKENS


@dataclass(frozen=True)
class RuntimeLimits:
    maximum_artifact_bytes: int = 67_108_864
    maximum_retained_artifact_bytes_per_life: int = 67_108_864
    maximum_verifier_calls_per_life: int = 8
    maximum_verifier_output_bytes_per_call: int = (
        HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES
    )
    maximum_broker_calls_per_life: int = 512
    long_jobs: LongJobLimits = field(default_factory=LongJobLimits)
    workspace_quota: WorkspaceQuotaLimits = field(
        default_factory=WorkspaceQuotaLimits
    )
    runtime_cache_quota: WorkspaceQuotaLimits = field(
        default_factory=lambda: WorkspaceQuotaLimits(
            maximum_total_bytes=1_073_741_824,
            maximum_entries=100_000,
            maximum_file_bytes=67_108_864,
            maximum_depth=256,
            audit_interval_seconds=0.5,
        )
    )
    web_fetch_maximum_bytes: int = 4_194_304
    web_download_maximum_bytes: int = 67_108_864
    web_text_maximum_bytes: int = 120_000
    web_timeout_seconds: int = 30
    web_maximum_redirects: int = 5
    web_total_timeout_seconds: int = 180
    search_timeout_seconds: int = 30
    bash_timeout_default_ms: int = 120_000
    bash_timeout_max_ms: int = 900_000
    bash_output_cap: int = 1_048_576
    maximum_retained_tool_output_bytes_per_life: int = 67_108_864
    bash_projection_bytes_per_stream: int = 4_096
    tool_output_read_maximum_bytes: int = 16_384
    tool_result_context_maximum_bytes: int = 32_768
    tool_result_context_reserve_tokens: int = 8_192
    s0_phase_timeout_seconds: float = 1_200
    s1_phase_timeout_seconds: float = 14_400
    life_wall_timeout_seconds: float = 15_600
    response_timeout_seconds: float = 30
    shutdown_grace_seconds: float = 10
    tool_call_cap: int = 512
    s0_tool_call_cap: int = 24
    s1_tool_call_cap: int = 512


@dataclass(frozen=True)
class RuntimeSetupSpec:
    campaign: GitSourcePin
    run_root: Path
    life_ids: tuple[str, ...]
    runtime: PiRuntimeInputs
    context_safety_manifest: FilePin
    eligible_target_ids: tuple[str, ...] | None = None
    search_provider: str = "auto"
    barrier_id: str = "s0-barrier/wave-1"
    limits: RuntimeLimits = field(default_factory=RuntimeLimits)
    fatal_sink: Callable[[dict[str, object]], None] | None = field(
        default=None, repr=False, compare=False
    )


@dataclass
class RuntimeAssembly:
    """Lifecycle owner for an assembled but unstarted zero-model runtime."""

    run_root: Path
    campaign_id: str
    projection_sha256: str
    eligible_target_ids: tuple[str, ...]
    campaign_pin: GitSourcePin
    context_safety_manifest: FilePin
    runtime_inputs: PiRuntimeInputs
    source_pins: Mapping[str, GitSourcePin]
    compute_kit: ComputeKit
    world: PortfolioWorld
    workspaces: Mapping[str, Path]
    workspace_receipt: Mapping[str, object]
    workspace_quota: WorkspaceQuotaManager
    workspace_quota_initial_audits: Mapping[str, Mapping[str, object]]
    runtime_cache_roots: Mapping[str, Path]
    runtime_cache_quota: RuntimeCacheQuotaManager
    runtime_cache_quota_initial_audits: Mapping[str, Mapping[str, object]]
    maximum_bash_retained_output_bytes_per_call: int
    maximum_retained_tool_output_bytes_per_life: int
    sandbox_profiles: Mapping[str, Path]
    artifacts: ArtifactStore
    search: PinnedSearchProvider
    safe_web: SafeWeb
    long_jobs: LongJobManager
    verifiers: VerifierRunner
    phase_gate: LifeToolGate
    authority: FrontierToolAuthority
    broker: FrontierToolBroker
    configs: Mapping[str, PiSessionConfig]
    sessions: Mapping[str, PersistentPiSession]
    live_launch_authorized: bool = field(default=False, init=False)
    model_calls: int = field(default=0, init=False)
    network_calls: int = field(default=0, init=False)
    _fd_cleanups: tuple[Callable[[], None], ...] = field(
        default=(), repr=False
    )
    _closed: bool = field(default=False, init=False, repr=False)
    resource_settlement: Mapping[str, object] | None = field(
        default=None, init=False
    )

    def assert_zero_model_identity(self) -> None:
        """Recheck source and Pi pins without authorizing or starting a life."""

        _audit_git_pin(self.campaign_pin, label="campaign")
        for name, pin in self.source_pins.items():
            _audit_git_pin(pin, label=name)
        _verify_file_pin(
            self.context_safety_manifest, label="context safety manifest"
        )
        try:
            self.compute_kit.assert_identity(run_smoke=False)
        except ComputeKitError as exc:
            raise RuntimeSetupError("COMPUTE_KIT_IDENTITY_DRIFT", str(exc)) from exc
        for label, pin in (
            ("node", self.runtime_inputs.node),
            ("sandbox-exec", self.runtime_inputs.sandbox_exec),
            ("loogle", self.runtime_inputs.loogle_bin),
        ):
            _verify_file_pin(pin, label=label)
        _audit_git_pin(
            GitSourcePin(
                self.runtime_inputs.lean_package_source / "mathlib",
                self.runtime_inputs.mathlib_commit,
            ),
            label="workspace mathlib",
        )
        for config in self.configs.values():
            config.assert_runtime_identity()
            config.assert_launch_inputs()
        try:
            self.workspace_quota.audit_all(trigger="RUNTIME_IDENTITY_RECHECK")
        except Exception as exc:
            raise RuntimeSetupError("WORKSPACE_QUOTA_FAILED", str(exc)) from exc
        try:
            self.runtime_cache_quota.audit_all(
                trigger="RUNTIME_CACHE_IDENTITY_RECHECK"
            )
        except Exception as exc:
            raise RuntimeSetupError(
                "RUNTIME_CACHE_QUOTA_FAILED", str(exc)
            ) from exc

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        failures: list[str] = []
        for cleanup in self._fd_cleanups:
            try:
                cleanup()
            except BaseException as exc:  # best-effort release of all authorities
                failures.append(f"token-fd:{type(exc).__name__}")
        try:
            self.broker.stop()
        except BaseException as exc:
            failures.append(f"broker:{type(exc).__name__}")
        summaries: dict[str, object] = {}
        try:
            summaries["long_job_retention"] = self.long_jobs.shutdown()
        except BaseException as exc:
            failures.append(f"long-jobs:{type(exc).__name__}")
            try:
                summaries["long_job_retention"] = self.long_jobs.summary()
            except BaseException:
                pass
        try:
            summaries["artifact_retention"] = self.artifacts.summary()
        except BaseException as exc:
            failures.append(f"artifacts:{type(exc).__name__}")
        try:
            summaries["verifier_retention"] = self.verifiers.summary(
                life_ids=tuple(sorted(self.sessions))
            )
        except BaseException as exc:
            failures.append(f"verifiers:{type(exc).__name__}")
        try:
            summaries["tool_output_retention"] = _tool_output_retention_summary(
                workspaces=self.workspaces,
                audit_paths={
                    life_id: self.run_root / "evidence" / life_id
                    / f"{life_id}.tool-output-capture.jsonl"
                    for life_id in self.workspaces
                },
                campaign_id=self.campaign_id,
                maximum_bash_retained_bytes_per_call=(
                    self.maximum_bash_retained_output_bytes_per_call
                ),
                maximum_retained_bytes_per_life=(
                    self.maximum_retained_tool_output_bytes_per_life
                ),
            )
        except BaseException as exc:
            failures.append(f"tool-output:{type(exc).__name__}")
        try:
            summaries["workspace_quota"] = self.workspace_quota.close()
        except BaseException as exc:
            failures.append(f"workspace-quota:{type(exc).__name__}")
        try:
            summaries["runtime_cache_quota"] = self.runtime_cache_quota.close()
        except BaseException as exc:
            failures.append(f"runtime-cache-quota:{type(exc).__name__}")

        expected_lives = set(self.sessions)
        for label in (
            "long_job_retention",
            "artifact_retention",
            "verifier_retention",
            "tool_output_retention",
        ):
            row = summaries.get(label)
            life_results = row.get("life_results") if type(row) is dict else None
            if (
                type(life_results) is not dict
                or set(life_results) != expected_lives
                or any(
                    type(result) is not dict or result.get("within_limit") is not True
                    for result in life_results.values()
                )
            ):
                failures.append(f"{label}:FAILED_CLOSED")
        tool_output = summaries.get("tool_output_retention")
        tool_output_lives = (
            tool_output.get("life_results") if type(tool_output) is dict else None
        )
        if (
            type(tool_output) is not dict
            or tool_output.get("status") != "PASS"
            or tool_output.get("accounting_basis")
            != "PHYSICAL_PROTECTED_WORKSPACE_FILE_BYTES"
            or tool_output.get("maximum_retained_output_bytes_per_life")
            != self.maximum_retained_tool_output_bytes_per_life
            or tool_output.get("failed_life_ids") != []
            or type(tool_output_lives) is not dict
            or set(tool_output_lives) != expected_lives
            or any(
                type(result) is not dict
                or result.get("status") != "PASS"
                or result.get("failure_codes") != []
                or result.get("within_limit") is not True
                or type(result.get("manifest_sha256")) is not str
                or result.get("census_matches_capture_audit") is not True
                or result.get("capture_receipt_count")
                != result.get("output_file_count")
                or result.get("capture_receipt_bytes")
                != result.get("retained_output_bytes")
                for result in tool_output_lives.values()
            )
        ):
            failures.append("tool_output_retention:INTEGRITY_FAILED_CLOSED")
        artifact = summaries.get("artifact_retention")
        artifact_integrity = (
            artifact.get("integrity_audit") if type(artifact) is dict else None
        )
        if (
            type(artifact) is not dict
            or artifact.get("status") != "PASS"
            or type(artifact_integrity) is not dict
            or artifact_integrity.get("status") != "PASS"
            or artifact_integrity.get("failure_codes") != []
            or artifact_integrity.get("failed_life_ids") != []
        ):
            failures.append("artifact_retention:INTEGRITY_FAILED_CLOSED")
        jobs = summaries.get("long_job_retention")
        job_lives = jobs.get("life_results") if type(jobs) is dict else None
        if type(job_lives) is not dict or any(
            type(result) is not dict
            or result.get("cleanup_status") != "PASS"
            or result.get("cleanup_failure_job_ids") != []
            or result.get("evidence_integrity_status") != "PASS"
            or result.get("evidence_integrity_failure_job_ids") != []
            for result in job_lives.values()
        ):
            failures.append("long_job_retention:INTEGRITY_FAILED_CLOSED")
        verifiers = summaries.get("verifier_retention")
        verifier_lives = (
            verifiers.get("life_results") if type(verifiers) is dict else None
        )
        if type(verifier_lives) is not dict or any(
            type(result) is not dict
            or result.get("apparatus_status") != "PASS"
            or result.get("apparatus_failure_codes") != []
            or result.get("evidence_integrity_status") != "PASS"
            or result.get("evidence_integrity_failure_codes") != []
            for result in verifier_lives.values()
        ):
            failures.append("verifier_retention:INTEGRITY_FAILED_CLOSED")
        workspace = summaries.get("workspace_quota")
        workspace_lives = (
            workspace.get("life_results") if type(workspace) is dict else None
        )
        if (
            type(workspace) is not dict
            or workspace.get("limits") != self.workspace_quota.limits.record()
            or type(workspace.get("settlement_sha256")) is not str
            or type(workspace_lives) is not dict
            or set(workspace_lives) != expected_lives
            or any(
                type(result) is not dict
                or result.get("status") != "PASS"
                or result.get("first_failure") is not None
                or type(result.get("audit_chain_verification")) is not dict
                or result["audit_chain_verification"].get("status") != "PASS"
                or type(result.get("settlement_sha256")) is not str
                for result in workspace_lives.values()
            )
        ):
            failures.append("workspace-quota:FAILED_CLOSED")
        runtime_cache = summaries.get("runtime_cache_quota")
        runtime_cache_lives = (
            runtime_cache.get("life_results")
            if type(runtime_cache) is dict else None
        )
        if (
            type(runtime_cache) is not dict
            or runtime_cache.get("limits")
            != self.runtime_cache_quota.limits_record()
            or type(runtime_cache.get("settlement_sha256")) is not str
            or type(runtime_cache_lives) is not dict
            or set(runtime_cache_lives) != expected_lives
            or any(
                type(result) is not dict
                or result.get("status") != "PASS"
                or result.get("first_failure") is not None
                or type(result.get("audit_chain_verification")) is not dict
                or result["audit_chain_verification"].get("status") != "PASS"
                or type(result.get("settlement_sha256")) is not str
                for result in runtime_cache_lives.values()
            )
        ):
            failures.append("runtime-cache-quota:FAILED_CLOSED")
        self.resource_settlement = MappingProxyType({
            "schema": "PMW_FRONTIER_RETAINED_EVIDENCE_SETTLEMENT_3",
            "status": "FAILED_CLOSED" if failures else "PASS",
            "failure_codes": sorted(set(failures)),
            **summaries,
        })
        if failures:
            raise RuntimeSetupError("RUNTIME_CLEANUP_FAILED", ",".join(failures))

    def __enter__(self) -> "RuntimeAssembly":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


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
        raise RuntimeSetupError("INVALID_CONTROL_DATA") from exc


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _tool_output_capture_audit(
    *,
    path: Path,
    campaign_id: str,
    life_id: str,
    maximum_file_bytes: int,
    maximum_bash_retained_bytes_per_call: int,
) -> dict[str, object]:
    """Validate the extension's append-only finalized-capture receipt chain."""

    if not path.exists() and not path.is_symlink():
        return {
            "present": False,
            "manifest_rows": [],
            "receipt_count": 0,
            "receipt_bytes": 0,
            "audit_sha256": None,
            "chain_head": None,
        }
    descriptor: int | None = None
    try:
        before = path.lstat()
        if (
            stat.S_ISLNK(before.st_mode)
            or not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_uid != os.getuid()
            or stat.S_IMODE(before.st_mode) != 0o600
            or not 1 <= before.st_size <= 8_388_608
        ):
            raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_UNSAFE", life_id)
        descriptor = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0),
        )
        opened = os.fstat(descriptor)
        if (
            opened.st_dev != before.st_dev
            or opened.st_ino != before.st_ino
            or opened.st_size != before.st_size
        ):
            raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_CHANGED", life_id)
        chunks: list[bytes] = []
        observed = 0
        while True:
            chunk = os.read(descriptor, 65_536)
            if not chunk:
                break
            chunks.append(chunk)
            observed += len(chunk)
        after = os.fstat(descriptor)
        if (
            observed != before.st_size
            or after.st_dev != before.st_dev
            or after.st_ino != before.st_ino
            or after.st_size != before.st_size
            or after.st_mtime_ns != before.st_mtime_ns
            or after.st_ctime_ns != before.st_ctime_ns
        ):
            raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_CHANGED", life_id)
        raw = b"".join(chunks)
    except OSError as exc:
        raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_UNAVAILABLE", life_id) from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)

    if not raw.endswith(b"\n") or b"\r" in raw:
        raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_MALFORMED", life_id)
    lines = raw[:-1].split(b"\n")
    if not 1 <= len(lines) <= 4_097 or any(not line for line in lines):
        raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_MALFORMED", life_id)

    previous = "0" * 64
    manifest_rows: list[dict[str, object]] = []
    seen_paths: set[str] = set()
    seen_refs: set[str] = set()
    capture_events: list[tuple[str, str, int]] = []
    receipt_bytes = 0
    for sequence, line in enumerate(lines):
        row = _strict_json(line, label=f"tool output audit:{life_id}")
        if _canonical(row) != line or set(row) != TOOL_OUTPUT_AUDIT_FIELDS:
            raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_MALFORMED", life_id)
        record_sha256 = row.get("record_sha256")
        core = {key: value for key, value in row.items() if key != "record_sha256"}
        expected_hash = hashlib.sha256(
            TOOL_OUTPUT_AUDIT_DOMAIN + _canonical(core)
        ).hexdigest()
        if (
            row.get("schema") != "PMW_FRONTIER_TOOL_OUTPUT_CAPTURE_AUDIT_1"
            or row.get("campaign_id") != campaign_id
            or row.get("life_id") != life_id
            or row.get("sequence") != sequence
            or row.get("previous_record_sha256") != previous
            or type(record_sha256) is not str
            or record_sha256 != expected_hash
            or type(row.get("recorded_at_unix_ms")) is not int
            or row["recorded_at_unix_ms"] < 0
        ):
            raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_CHAIN_INVALID", life_id)
        previous = record_sha256

        if sequence == 0:
            if (
                row.get("event") != "AUDIT_OPEN"
                or any(
                    row.get(field) is not None
                    for field in ("bytes", "kind", "output_ref", "path", "sha256")
                )
            ):
                raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_OPEN_INVALID", life_id)
            continue
        if row.get("event") != "CAPTURE_COMMITTED":
            raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_EVENT_INVALID", life_id)
        kind = row.get("kind")
        output_ref = row.get("output_ref")
        relative_path = row.get("path")
        sha256 = row.get("sha256")
        byte_count = row.get("bytes")
        if (
            kind not in {"stdout", "stderr", "result"}
            or type(output_ref) is not str
            or type(relative_path) is not str
            or type(sha256) is not str
            or SHA256_RE.fullmatch(sha256) is None
            or type(byte_count) is not int
            or not 0 <= byte_count <= maximum_file_bytes
        ):
            raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_RECEIPT_INVALID", life_id)
        matched = TOOL_OUTPUT_REF_RE.fullmatch(output_ref)
        if matched is None or matched.group(2) != kind or matched.group(3) != sha256:
            raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_RECEIPT_INVALID", life_id)
        output_id = matched.group(1)
        expected_name = (
            f"result-{output_id}.bin"
            if kind == "result"
            else f"bash-{output_id}.{kind}"
        )
        expected_path = f".pmw-tool-output/{expected_name}"
        if (
            relative_path != expected_path
            or relative_path in seen_paths
            or output_ref in seen_refs
        ):
            raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_RECEIPT_INVALID", life_id)
        seen_paths.add(relative_path)
        seen_refs.add(output_ref)
        receipt_bytes += byte_count
        capture_events.append((kind, output_id, byte_count))
        manifest_rows.append({
            "bytes": byte_count,
            "path": relative_path,
            "sha256": sha256,
        })

    index = 0
    seen_output_ids: set[str] = set()
    while index < len(capture_events):
        kind, output_id, byte_count = capture_events[index]
        if output_id in seen_output_ids:
            raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_BATCH_INVALID", life_id)
        seen_output_ids.add(output_id)
        if kind == "result":
            index += 1
            continue
        if kind != "stdout" or index + 1 >= len(capture_events):
            raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_BATCH_INVALID", life_id)
        next_kind, next_output_id, next_bytes = capture_events[index + 1]
        if (
            next_kind != "stderr"
            or next_output_id != output_id
            or byte_count + next_bytes > maximum_bash_retained_bytes_per_call
        ):
            raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_BATCH_INVALID", life_id)
        index += 2

    manifest_rows.sort(key=lambda row: str(row["path"]))
    return {
        "present": True,
        "manifest_rows": manifest_rows,
        "receipt_count": len(manifest_rows),
        "receipt_bytes": receipt_bytes,
        "audit_sha256": _sha256(raw),
        "chain_head": previous,
    }


def _tool_output_retention_summary(
    *,
    workspaces: Mapping[str, Path],
    audit_paths: Mapping[str, Path],
    campaign_id: str,
    maximum_bash_retained_bytes_per_call: int = 1_048_576,
    maximum_retained_bytes_per_life: int,
) -> dict[str, object]:
    """Audit protected life-local tool-output files after every Pi process stops."""

    life_results: dict[str, object] = {}
    aggregate_failures: list[str] = []
    if set(audit_paths) != set(workspaces):
        raise RuntimeSetupError("TOOL_OUTPUT_AUDIT_LIFE_SET_MISMATCH")
    for life_id, workspace in sorted(workspaces.items()):
        output_root = workspace / ".pmw-tool-output"
        failures: list[str] = []
        manifest_rows: list[dict[str, object]] = []
        retained_bytes = 0
        output_census_complete = True
        try:
            root_metadata = output_root.lstat()
            if (
                stat.S_ISLNK(root_metadata.st_mode)
                or not stat.S_ISDIR(root_metadata.st_mode)
                or root_metadata.st_uid != os.getuid()
                or stat.S_IMODE(root_metadata.st_mode) != 0o700
            ):
                failures.append("OUTPUT_ROOT_UNSAFE")
                output_census_complete = False
                entries: list[Path] = []
            else:
                entries = sorted(output_root.iterdir(), key=lambda item: item.name)
        except OSError:
            failures.append("OUTPUT_ROOT_UNAVAILABLE")
            output_census_complete = False
            entries = []

        for path in entries:
            if TOOL_OUTPUT_FILE_RE.fullmatch(path.name) is None:
                failures.append("OUTPUT_FILENAME_INVALID")
                output_census_complete = False
                continue
            descriptor: int | None = None
            try:
                before = path.lstat()
                if (
                    stat.S_ISLNK(before.st_mode)
                    or not stat.S_ISREG(before.st_mode)
                    or before.st_nlink != 1
                    or before.st_uid != os.getuid()
                    or stat.S_IMODE(before.st_mode) != 0o600
                    or before.st_size < 0
                    or before.st_size > 67_108_864
                ):
                    raise RuntimeSetupError("TOOL_OUTPUT_FILE_UNSAFE", path.name)
                descriptor = os.open(
                    path,
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_CLOEXEC", 0),
                )
                opened = os.fstat(descriptor)
                if (
                    opened.st_dev != before.st_dev
                    or opened.st_ino != before.st_ino
                    or opened.st_size != before.st_size
                ):
                    raise RuntimeSetupError("TOOL_OUTPUT_CHANGED", path.name)
                digest = hashlib.sha256()
                observed = 0
                while True:
                    chunk = os.read(descriptor, 65_536)
                    if not chunk:
                        break
                    observed += len(chunk)
                    digest.update(chunk)
                after = os.fstat(descriptor)
                if (
                    observed != before.st_size
                    or after.st_dev != before.st_dev
                    or after.st_ino != before.st_ino
                    or after.st_size != before.st_size
                    or after.st_mtime_ns != before.st_mtime_ns
                    or after.st_ctime_ns != before.st_ctime_ns
                ):
                    raise RuntimeSetupError("TOOL_OUTPUT_CHANGED", path.name)
                retained_bytes += observed
                manifest_rows.append({
                    "bytes": observed,
                    "path": f".pmw-tool-output/{path.name}",
                    "sha256": digest.hexdigest(),
                })
            except (OSError, RuntimeSetupError):
                failures.append("OUTPUT_FILE_INTEGRITY_FAILED")
                output_census_complete = False
            finally:
                if descriptor is not None:
                    try:
                        os.close(descriptor)
                    except OSError:
                        failures.append("OUTPUT_FILE_CLOSE_FAILED")
                        output_census_complete = False

        capture_audit: dict[str, object]
        try:
            capture_audit = _tool_output_capture_audit(
                path=audit_paths[life_id],
                campaign_id=campaign_id,
                life_id=life_id,
                maximum_file_bytes=maximum_retained_bytes_per_life,
                maximum_bash_retained_bytes_per_call=(
                    maximum_bash_retained_bytes_per_call
                ),
            )
        except RuntimeSetupError as exc:
            failures.append(exc.code)
            capture_audit = {
                "present": audit_paths[life_id].exists(),
                "manifest_rows": [],
                "receipt_count": 0,
                "receipt_bytes": 0,
                "audit_sha256": None,
                "chain_head": None,
            }
        observed_manifest = sorted(
            manifest_rows, key=lambda row: str(row["path"])
        )
        census_matches = (
            output_census_complete
            and capture_audit["manifest_rows"] == observed_manifest
        )
        if capture_audit["present"] is False and observed_manifest:
            failures.append("TOOL_OUTPUT_AUDIT_MISSING")
        if not census_matches:
            failures.append("TOOL_OUTPUT_CAPTURE_CENSUS_MISMATCH")
        if retained_bytes > maximum_retained_bytes_per_life:
            failures.append("OUTPUT_RETENTION_LIMIT_EXCEEDED")
        failures = sorted(set(failures))
        status = "PASS" if not failures else "FAILED_CLOSED"
        if failures:
            aggregate_failures.append(life_id)
        life_results[life_id] = {
            "status": status,
            "failure_codes": failures,
            "retained_output_bytes": retained_bytes,
            "output_file_count": len(manifest_rows),
            "maximum_retained_output_bytes": maximum_retained_bytes_per_life,
            "manifest_sha256": _sha256(_canonical(observed_manifest)),
            "capture_audit_present": capture_audit["present"],
            "capture_receipt_count": capture_audit["receipt_count"],
            "capture_receipt_bytes": capture_audit["receipt_bytes"],
            "capture_audit_sha256": capture_audit["audit_sha256"],
            "capture_audit_chain_head": capture_audit["chain_head"],
            "census_matches_capture_audit": census_matches,
            "within_limit": retained_bytes <= maximum_retained_bytes_per_life,
        }
    return {
        "schema": "PMW_FRONTIER_TOOL_OUTPUT_RETENTION_SUMMARY_1",
        "status": "PASS" if not aggregate_failures else "FAILED_CLOSED",
        "accounting_basis": "PHYSICAL_PROTECTED_WORKSPACE_FILE_BYTES",
        "maximum_retained_output_bytes_per_life": (
            maximum_retained_bytes_per_life
        ),
        "failed_life_ids": aggregate_failures,
        "life_results": life_results,
    }


def _strict_json(raw: bytes, *, label: str) -> dict[str, object]:
    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        value = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_float=lambda _value: (_ for _ in ()).throw(ValueError("float")),
            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("constant")),
        )
    except (UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise RuntimeSetupError("INVALID_CONTROL_JSON", label) from exc
    if type(value) is not dict:
        raise RuntimeSetupError("INVALID_CONTROL_JSON", label)
    _canonical(value)
    return value


def _read_regular(path: Path, *, label: str, maximum: int = 16_777_216) -> bytes:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise RuntimeSetupError("CONTROL_FILE_UNAVAILABLE", label) from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise RuntimeSetupError("CONTROL_FILE_UNSAFE", label)
    if metadata.st_size <= 0 or metadata.st_size > maximum:
        raise RuntimeSetupError("CONTROL_FILE_SIZE_INVALID", label)
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
        )
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            raw = stream.read(maximum + 1)
    except OSError as exc:
        raise RuntimeSetupError("CONTROL_FILE_UNAVAILABLE", label) from exc
    if len(raw) != metadata.st_size or len(raw) > maximum:
        raise RuntimeSetupError("CONTROL_FILE_CHANGED", label)
    return raw


def _safe_relative(value: object, *, label: str) -> str:
    if type(value) is not str or not value or "\x00" in value or "\\" in value:
        raise RuntimeSetupError("INVALID_RELATIVE_PATH", label)
    selected = PurePosixPath(value)
    if selected.is_absolute() or any(part in {"", ".", ".."} for part in selected.parts):
        raise RuntimeSetupError("INVALID_RELATIVE_PATH", label)
    return selected.as_posix()


def _git(
    root: Path, *arguments: str, binary: bool = False, label: str = "source"
) -> str | bytes:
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
        raise RuntimeSetupError("SOURCE_PIN_UNAVAILABLE", label) from exc
    if completed.returncode != 0:
        raise RuntimeSetupError("SOURCE_PIN_UNAVAILABLE", label)
    if binary:
        return completed.stdout
    try:
        return completed.stdout.decode("utf-8", errors="strict").strip()
    except UnicodeError as exc:
        raise RuntimeSetupError("SOURCE_PIN_UNAVAILABLE", label) from exc


def _audit_git_pin(pin: GitSourcePin, *, label: str = "source") -> str:
    root = pin.root
    try:
        metadata = root.lstat()
    except OSError as exc:
        raise RuntimeSetupError("SOURCE_PIN_UNAVAILABLE", label) from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise RuntimeSetupError("SOURCE_PIN_UNSAFE", label)
    top_level = _git(root, "rev-parse", "--show-toplevel", label=label)
    assert type(top_level) is str
    try:
        observed_top_level = Path(top_level).resolve(strict=True)
        expected_top_level = root.resolve(strict=True)
    except OSError as exc:
        raise RuntimeSetupError("SOURCE_PIN_UNAVAILABLE", label) from exc
    if observed_top_level != expected_top_level:
        raise RuntimeSetupError("SOURCE_PIN_ROOT_MISMATCH", label)
    if _git(root, "rev-parse", "HEAD", label=label) != pin.commit:
        raise RuntimeSetupError("SOURCE_PIN_NOT_CHECKED_OUT", label)
    if _git(root, "rev-parse", f"{pin.commit}^{{commit}}", label=label) != pin.commit:
        raise RuntimeSetupError("SOURCE_PIN_NOT_CHECKED_OUT", label)
    status = _git(
        root,
        "status",
        "--porcelain=v1",
        "--untracked-files=all",
        "--ignore-submodules=none",
        label=label,
    )
    if status:
        raise RuntimeSetupError("SOURCE_PIN_DIRTY", label)
    tree = _git(root, "rev-parse", f"{pin.commit}^{{tree}}", label=label)
    assert type(tree) is str
    if COMMIT_RE.fullmatch(tree) is None:
        raise RuntimeSetupError("SOURCE_PIN_UNAVAILABLE", label)
    return tree


def _committed_file(pin: GitSourcePin, relative: str, *, label: str) -> bytes:
    relative = _safe_relative(relative, label=label)
    committed = _git(
        pin.root,
        "show",
        f"{pin.commit}:{relative}",
        binary=True,
        label=label,
    )
    assert type(committed) is bytes
    local = _read_regular(pin.root.joinpath(*PurePosixPath(relative).parts), label=label)
    if local != committed:
        raise RuntimeSetupError("SOURCE_FILE_DRIFT", label)
    return committed


def _contains_forbidden_projection_field(value: object) -> bool:
    if type(value) is dict:
        if FORBIDDEN_PROJECTION_FIELDS & set(value):
            return True
        return any(_contains_forbidden_projection_field(item) for item in value.values())
    if type(value) is list:
        return any(_contains_forbidden_projection_field(item) for item in value)
    return False


def _text(value: object, *, label: str, maximum: int) -> str:
    if type(value) is not str or not value or "\x00" in value:
        raise RuntimeSetupError("PROJECTION_INVALID", label)
    try:
        size = len(value.encode("utf-8", errors="strict"))
    except UnicodeError as exc:
        raise RuntimeSetupError("PROJECTION_INVALID", label) from exc
    if size > maximum:
        raise RuntimeSetupError("PROJECTION_INVALID", label)
    return value


def _text_list(
    value: object, *, label: str, maximum_items: int, maximum_bytes: int
) -> list[str]:
    if type(value) is not list or not 1 <= len(value) <= maximum_items:
        raise RuntimeSetupError("PROJECTION_INVALID", label)
    rows = [_text(item, label=label, maximum=maximum_bytes) for item in value]
    if len(rows) != len(set(rows)):
        raise RuntimeSetupError("PROJECTION_INVALID", label)
    return rows


def _validate_research_context(
    value: object, *, target_id: str, portfolio_role: str
) -> None:
    if type(value) is not dict or set(value) != RESEARCH_CONTEXT_FIELDS:
        raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: research context")
    expected_tier = (
        "AUDITED_ACTIVE_RECEIPTS_VALIDATED"
        if portfolio_role == "audited_active"
        else "EXPERIMENTAL_TARGET_CARD_ONLY_UNAUDITED"
    )
    if value.get("evidence_tier") != expected_tier:
        raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: evidence tier")
    _text(value.get("status_statement"), label=target_id, maximum=4_000)
    _text_list(value.get("baseline_facts"), label=target_id, maximum_items=16, maximum_bytes=4_000)
    _text_list(value.get("verification_caveats"), label=target_id, maximum_items=16, maximum_bytes=4_000)
    _text_list(value.get("provenance_caveats"), label=target_id, maximum_items=16, maximum_bytes=4_000)
    routes = value.get("known_route_baselines")
    if type(routes) is not list or len(routes) > 32:
        raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: research context routes")
    route_ids: list[str] = []
    for route in routes:
        if type(route) is not dict or set(route) != BASELINE_ROUTE_FIELDS:
            raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: research context route")
        route_id = _text(route.get("id"), label=target_id, maximum=128)
        if SEMANTIC_ID_RE.fullmatch(route_id) is None:
            raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: research context route id")
        route_ids.append(route_id)
        for field, maximum in (
            ("scope", 2_000), ("result", 4_000),
            ("research_consequence", 4_000),
        ):
            _text(route.get(field), label=target_id, maximum=maximum)
        source = _text(route.get("source"), label=target_id, maximum=2_048)
        if not source.startswith("https://"):
            raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: research context source")
    if len(route_ids) != len(set(route_ids)):
        raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: duplicate research context route")


def _validate_budget(value: object, *, target_id: str) -> None:
    if type(value) is not dict or set(value) != BUDGET_FIELDS:
        raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: budget")
    if (
        value.get("provenance") != "CAMPAIGN_HOST_CONTRACT_NOT_AMF_RECEIPT"
        or value.get("limits") != FROZEN_BUDGET_LIMITS
        or value.get("maximum_artifact_bytes") != 67_108_864
        or value.get("retain_failures") is not True
        or value.get("stop_conditions") != list(FROZEN_BUDGET_STOP_CONDITIONS)
    ):
        raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: budget drift")


def _validate_candidate_contract(
    value: object, *, target_id: str, frontier: GitSourcePin
) -> None:
    if type(value) is not dict or set(value) != CANDIDATE_CONTRACT_FIELDS:
        raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: candidate contract")
    source_path = _safe_relative(
        value.get("source_path"), label=f"{target_id}: candidate schema"
    )
    if re.fullmatch(
        rf"targets/{re.escape(target_id)}/candidate(?:\.v[1-9][0-9]*)?\.schema\.json",
        source_path,
    ) is None:
        raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: candidate schema path")
    source_sha = value.get("source_sha256")
    source_bytes = value.get("source_bytes")
    if (
        value.get("media_type") != "application/schema+json"
        or type(source_sha) is not str
        or SHA256_RE.fullmatch(source_sha) is None
        or type(source_bytes) is not int
        or not 1 <= source_bytes <= 16_777_216
    ):
        raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: candidate binding")
    raw = _committed_file(frontier, source_path, label=f"{target_id}: candidate schema")
    if len(raw) != source_bytes or _sha256(raw) != source_sha:
        raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: candidate schema hash")
    schema = _strict_json(raw, label=f"{target_id}: candidate schema")
    if (
        schema != value.get("schema")
        or schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema"
        or schema.get("type") != "object"
    ):
        raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: candidate schema content")


@dataclass(frozen=True)
class _CampaignInputs:
    manifest: Mapping[str, object]
    manifest_raw: bytes
    campaign_tree: str
    source_pins: Mapping[str, GitSourcePin]
    source_records: Mapping[str, Mapping[str, object]]


@dataclass(frozen=True)
class _ProjectionInputs:
    sha256: str
    cards: tuple[Mapping[str, object], ...]
    bindings: tuple[TargetVerifierBinding, ...]


def _load_campaign(spec: RuntimeSetupSpec) -> _CampaignInputs:
    campaign_tree = _audit_git_pin(spec.campaign, label="campaign")
    manifest_raw = _committed_file(
        spec.campaign, "campaign.json", label="campaign.json"
    )
    manifest = _strict_json(manifest_raw, label="campaign.json")
    if manifest.get("schema") != "PMW_FRONTIER_CHOICE_CAMPAIGN_4":
        raise RuntimeSetupError("CAMPAIGN_CONTRACT_INVALID", "schema")
    campaign_id = manifest.get("experiment_id")
    if (
        type(campaign_id) is not str
        or not campaign_id
        or len(campaign_id.encode("utf-8", errors="strict")) > 160
        or any(character in campaign_id for character in "/\\\x00")
    ):
        raise RuntimeSetupError("CAMPAIGN_CONTRACT_INVALID", "experiment_id")

    runtime = manifest.get("runtime")
    readiness = manifest.get("readiness")
    lineage = manifest.get("lineage")
    portfolio = manifest.get("portfolio")
    authority = manifest.get("authority")
    if not all(
        type(item) is dict
        for item in (runtime, readiness, lineage, portfolio, authority)
    ):
        raise RuntimeSetupError("CAMPAIGN_CONTRACT_INVALID", "sections")
    assert type(runtime) is dict
    assert type(readiness) is dict
    assert type(lineage) is dict
    assert type(portfolio) is dict
    assert type(authority) is dict
    network_activity = runtime.get("preparation_network_activity")
    if (
        runtime.get("preparation_model_calls") != 0
        or type(network_activity) is not dict
        or set(network_activity) != {
            "occurred", "model_provider_calls", "request_count", "accounting",
            "categories",
        }
        or network_activity.get("occurred") is not True
        or network_activity.get("model_provider_calls") != 0
        or network_activity.get("request_count") is not None
        or network_activity.get("accounting")
        != "CATEGORY_ONLY_NOT_EXACT_REQUEST_COUNT"
        or network_activity.get("categories") != [
            "PINNED_PYPI_WHEEL_FETCH",
            "NO_MODEL_SAFE_WEB_TRANSPORT_SMOKE",
            "ACCIDENTAL_NPX_VERSION_PROBE_POSSIBLE_NPM_REGISTRY_NO_INSTALL",
        ]
        or runtime.get("required_context_capability") != OAUTH_CONTEXT_CAPABILITY
        or runtime.get("automatic_compaction") is not False
        or runtime.get("automatic_retry") is not False
        or runtime.get("pre_generation_context_gate_method")
        != (
            "TRUSTED_PI_ESTIMATE_PLUS_INITIAL_PROVIDER_STATIC_UTF8_UPPER_BOUND"
        )
        or runtime.get("provider_usage_post_response_required") is not True
        or runtime.get("capability_lower_bound_only") is not True
        or runtime.get("provider_request_output_cap_enforced") is not False
        or runtime.get("context_window_semantics")
        != "PI_CONFIGURED_CATALOG_VALUE_NOT_A_BACKEND_HARD_LIMIT"
        or runtime.get("auth_type") != "oauth"
        or runtime.get("transport") != "sse"
        or runtime.get("maximum_artifact_bytes_per_submission") != 67_108_864
        or runtime.get("maximum_retained_artifact_bytes_per_life") != 67_108_864
        or runtime.get("maximum_long_job_output_bytes_per_job") != 67_108_864
        or runtime.get("maximum_retained_long_job_output_bytes_per_life")
        != 67_108_864
        or runtime.get("maximum_verifier_output_bytes_per_call")
        != HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES
        or runtime.get("maximum_retained_verifier_output_bytes_per_life")
        != 8 * HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES
        or runtime.get("maximum_bash_retained_output_bytes_per_call")
        != 1_048_576
        or runtime.get("maximum_retained_tool_output_bytes_per_life")
        != 67_108_864
        or runtime.get("maximum_bash_tool_result_bytes") != 32_768
        or runtime.get("maximum_output_read_slice_bytes") != 16_384
        or runtime.get("maximum_output_read_tool_result_bytes") != 32_768
        or runtime.get("tool_result_projection_stage")
        != "BEFORE_SESSION_PERSISTENCE"
        or runtime.get("tool_output_retention_scope")
        != "LIFE_LOCAL_PROTECTED_WORKSPACE"
        or runtime.get("tool_output_capture_audit")
        != "APPEND_ONLY_HASH_CHAIN_OUTSIDE_WORKSPACE_EXACT_TERMINAL_RECONCILIATION"
        or runtime.get("maximum_workspace_total_bytes_per_life")
        != 4_294_967_296
        or runtime.get("maximum_workspace_entries_per_life") != 100_000
        or runtime.get("maximum_workspace_file_bytes") != 67_108_864
        or runtime.get("maximum_workspace_depth") != 256
        or runtime.get("workspace_audit_interval_milliseconds") != 500
        or runtime.get("web_action_total_timeout_milliseconds")
        != FROZEN_WEB_ACTION_TOTAL_TIMEOUT_MS
        or runtime.get("submit_artifact_host_timeout_milliseconds")
        != FROZEN_SUBMIT_ARTIFACT_HOST_TIMEOUT_MS
        or runtime.get("remote_action_deadlines_milliseconds")
        != dict(FROZEN_REMOTE_ACTION_DEADLINES_MS)
        or runtime.get("broker_quiescence_timeout_milliseconds")
        != FROZEN_BROKER_QUIESCENCE_TIMEOUT_MS
    ):
        raise RuntimeSetupError("CAMPAIGN_CONTRACT_INVALID", "runtime")
    if (
        runtime.get("http_proxy") != "http://127.0.0.1:7890"
        or runtime.get("https_proxy") != "http://127.0.0.1:7890"
        or runtime.get("no_proxy") != "127.0.0.1,localhost"
        or runtime.get("tls_ca_bundle_path") != "/etc/ssl/cert.pem"
        or runtime.get("tls_ca_bundle_sha256")
        != "9dae8d76e55cb08991f2b672d58999ea15560d910759c16b544f843bdffbb994"
        or runtime.get("compute_kit_manifest_path") != "compute-kit/manifest.json"
        or runtime.get("compute_kit_manifest_sha256")
        != "91f7b4db50cfc13fd030f7049789070b5d11d8b8cd9c3c89d1ec2ba6bd3aa535"
        or runtime.get("compute_kit_runtime_tree_sha256")
        != "af195fc42b0221a3ab8ff9d86592801b37cd605573356a7562ba12a6504da873"
    ):
        raise RuntimeSetupError("CAMPAIGN_CONTRACT_INVALID", "network/compute pins")
    ca_path = Path(str(runtime["tls_ca_bundle_path"]))
    try:
        ca_raw = _read_regular(ca_path, label="TLS CA bundle", maximum=4_194_304)
    except RuntimeSetupError:
        raise
    if _sha256(ca_raw) != runtime["tls_ca_bundle_sha256"]:
        raise RuntimeSetupError("TLS_CA_BUNDLE_DRIFT")
    if (
        readiness.get("authorization_created") is not False
        or readiness.get("launch_permitted") is not False
    ):
        raise RuntimeSetupError("AUTHORIZATION_PRESENT", "zero-model assembly only")
    if not (
        lineage.get("new_campaign") is True
        and lineage.get("frankl_campaign_continuation") is False
        and lineage.get("frankl_world_inherited") is False
        and lineage.get("predecessor_snapshot_ref") is None
        and lineage.get("predecessor_admission_refs") == []
        and lineage.get("world_status") == "NOT_INITIALIZED"
    ):
        raise RuntimeSetupError("FRESH_WORLD_BOUNDARY_INVALID")
    if (
        portfolio.get("selection_source_stage") != "experimental_eligible"
        or portfolio.get("required_target_count") != 14
        or portfolio.get("role_counts")
        != {"audited_active": 3, "experimental_active": 11}
        or portfolio.get("required_agent_visible_fields")
        != [
            "portfolio_role", "strict_stage", "hard_gates",
            "formalization_level", "claim_scope", "verification_mode",
        ]
        or type(portfolio.get("agent_visible_excluded_fields")) is not list
    ):
        raise RuntimeSetupError("CAMPAIGN_CONTRACT_INVALID", "portfolio")
    if (
        authority.get("all_target_candidate_paths_are_exact_executable") is not True
        or authority.get("lean_root_admission_implemented") is not False
        or authority.get("proof_assistant_level_semantics")
        != "PINNED_UPSTREAM_STATEMENT_METADATA_NOT_A_CURRENT_CLOSURE_PATH"
        or authority.get("machine_pass_claim")
        != "EXACT_FROZEN_PREDICATE_ACCEPTED"
        or authority.get("machine_pass_is_lean_root_closure") is not False
        or authority.get("machine_pass_is_strict_research_conclusion") is not False
        or authority.get("result_aggregation_policy") != "NO_UNTYPED_SOLVE_COUNT"
    ):
        raise RuntimeSetupError("CAMPAIGN_CONTRACT_INVALID", "authority")
    _safe_relative(portfolio.get("projection_path"), label="projection_path")

    raw_sources = manifest.get("source_pins")
    if type(raw_sources) is not dict or tuple(sorted(raw_sources)) != REQUIRED_SOURCE_NAMES:
        raise RuntimeSetupError("SOURCE_PIN_CONTRACT_INVALID", "source set")
    source_pins: dict[str, GitSourcePin] = {}
    source_records: dict[str, Mapping[str, object]] = {}
    for name in REQUIRED_SOURCE_NAMES:
        row = raw_sources.get(name)
        if type(row) is not dict:
            raise RuntimeSetupError("SOURCE_PIN_CONTRACT_INVALID", name)
        root_value = row.get("path")
        commit_value = row.get("git_commit")
        if type(root_value) is not str or type(commit_value) is not str:
            raise RuntimeSetupError("SOURCE_PIN_CONTRACT_INVALID", name)
        pin = GitSourcePin(Path(root_value), commit_value)
        _audit_git_pin(pin, label=name)
        source_pins[name] = pin
        source_records[name] = MappingProxyType(dict(row))

    pmw = source_pins["pmw"]
    if pmw.root != IMPLEMENTATION_PMW_ROOT or pmw.commit != IMPLEMENTATION_PMW_COMMIT:
        raise RuntimeSetupError("PMW_IMPLEMENTATION_PIN_MISMATCH")
    frankl = source_records["frankl_runtime_reference"]
    if frankl.get("allowed_use") != "RUNTIME_DESIGN_REFERENCE_ONLY":
        raise RuntimeSetupError("FRANKL_BOUNDARY_INVALID")

    return _CampaignInputs(
        manifest=MappingProxyType(manifest),
        manifest_raw=manifest_raw,
        campaign_tree=campaign_tree,
        source_pins=MappingProxyType(source_pins),
        source_records=MappingProxyType(source_records),
    )


def _validate_projection_target(
    value: object,
    *,
    frontier: GitSourcePin,
) -> tuple[dict[str, object], TargetVerifierBinding]:
    if type(value) is not dict or set(value) != TARGET_FIELDS:
        raise RuntimeSetupError("PROJECTION_INVALID", "target fields")
    target = dict(value)
    target_id = target.get("target_id")
    card_sha = target.get("target_card_sha256")
    portfolio_role = target.get("portfolio_role")
    strict_stage = target.get("strict_stage")
    hard_gates = target.get("hard_gates")
    formalization_level = target.get("formalization_level")
    claim_scope = target.get("claim_scope")
    verification_mode = target.get("verification_mode")
    problem_card_sha = target.get("problem_card_sha256")
    if (
        type(target_id) is not str
        or TARGET_RE.fullmatch(target_id) is None
        or type(card_sha) is not str
        or SHA256_RE.fullmatch(card_sha) is None
        or type(problem_card_sha) is not str
        or SHA256_RE.fullmatch(problem_card_sha) is None
        or target.get("target_card_ref") != f"target-card/sha256/{card_sha}"
    ):
        raise RuntimeSetupError("PROJECTION_INVALID", "target identity")
    if (
        portfolio_role not in {"audited_active", "experimental_active"}
        or strict_stage not in {"active", "curated"}
        or (portfolio_role == "audited_active") != (strict_stage == "active")
        or formalization_level not in {"proof_assistant", "executable_spec"}
        or claim_scope not in {
            "FULL_PROBLEM", "RECORD_IMPROVEMENT", "BOUNDED_COUNTEREXAMPLE",
            "FINITE_INSTANCE", "PARAMETER_RANGE", "SUBCLASS_RESULT",
            "FORMALIZATION_MILESTONE",
        }
        or type(verification_mode) is not str
        or SEMANTIC_ID_RE.fullmatch(verification_mode) is None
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
        raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: portfolio semantics")
    _text(target.get("canonical_statement"), label=target_id, maximum=20_000)
    _text(target.get("source_revision"), label=target_id, maximum=2_000)
    _text(target.get("success_condition"), label=target_id, maximum=8_000)
    _text_list(
        target.get("partial_success_conditions"),
        label=target_id,
        maximum_items=16,
        maximum_bytes=4_000,
    )
    _text_list(
        target.get("stop_conditions"),
        label=target_id,
        maximum_items=16,
        maximum_bytes=4_000,
    )
    _text_list(
        target.get("risks"),
        label=target_id,
        maximum_items=16,
        maximum_bytes=4_000,
    )
    _validate_research_context(
        target.get("research_context"),
        target_id=target_id,
        portfolio_role=str(portfolio_role),
    )
    _validate_budget(target.get("budget_contract"), target_id=target_id)
    _validate_candidate_contract(
        target.get("candidate_contract"), target_id=target_id, frontier=frontier
    )
    source_card_path = f"targets/{target_id}/target-card.json"
    source_card_raw = _committed_file(
        frontier, source_card_path, label=f"{target_id}: target card"
    )
    source_card = _strict_json(
        source_card_raw, label=f"{target_id}: target card"
    )
    candidate_contract = target["candidate_contract"]
    if (
        _sha256(source_card_raw) != card_sha
        or set(source_card) != SOURCE_TARGET_CARD_FIELDS
        or source_card.get("schema") != "AMF_TARGET_CARD_1"
        or source_card.get("problem_id") != target_id
        or source_card.get("problem_card_sha256") != problem_card_sha
        or source_card.get("claim_scope") != claim_scope
        or source_card.get("canonical_statement") != target["canonical_statement"]
        or source_card.get("source_revision") != target["source_revision"]
        or source_card.get("success_criterion") != target["success_condition"]
        or [source_card.get("partial_progress_criterion")]
        != target["partial_success_conditions"]
        or source_card.get("stop_conditions") != target["stop_conditions"]
        or source_card.get("candidate_schema") != {
            "path": candidate_contract["source_path"],
            "bytes": candidate_contract["source_bytes"],
            "sha256": candidate_contract["source_sha256"],
        }
    ):
        raise RuntimeSetupError("PROJECTION_INVALID", f"{target_id}: target card closure")
    contract = target.get("verification_contract")
    if type(contract) is not dict or set(contract) != VERIFICATION_CONTRACT_FIELDS:
        raise RuntimeSetupError("VERIFICATION_CONTRACT_INVALID", target_id)
    verifier_id = contract.get("verifier_id")
    manifest_sha = contract.get("manifest_sha256")
    if (
        contract.get("kind") != "EXACT_EXECUTABLE"
        or type(verifier_id) is not str
        or VERIFIER_RE.fullmatch(verifier_id) is None
        or type(manifest_sha) is not str
        or SHA256_RE.fullmatch(manifest_sha) is None
        or source_card.get("verifier_id") != verifier_id
        or verification_mode is None
    ):
        raise RuntimeSetupError("VERIFICATION_CONTRACT_INVALID", target_id)
    manifest_path = _safe_relative(
        contract.get("manifest_path"), label=f"{target_id}: verifier manifest"
    )
    manifest_raw = _committed_file(
        frontier, manifest_path, label=f"{target_id}: verifier manifest"
    )
    if _sha256(manifest_raw) != manifest_sha:
        raise RuntimeSetupError("VERIFIER_MANIFEST_HASH_MISMATCH", target_id)
    manifest = _strict_json(manifest_raw, label=f"{target_id}: verifier manifest")
    verifier_timeout_seconds = manifest.get("timeout_seconds")
    source_artifacts = contract.get("source_artifacts")
    if (
        contract.get("registry_path") != "data/verifiers.json"
        or type(contract.get("registry_sha256")) is not str
        or SHA256_RE.fullmatch(str(contract["registry_sha256"])) is None
        or type(source_artifacts) is not list
        or not source_artifacts
        or source_artifacts != manifest.get("source_artifacts")
        or manifest.get("binds_verification_mode") != verification_mode
        or type(verifier_timeout_seconds) is not int
        or not 1 <= verifier_timeout_seconds <= 86_400
    ):
        raise RuntimeSetupError("VERIFICATION_CONTRACT_INVALID", f"{target_id}: mode")
    seen_artifacts: set[str] = set()
    for index, artifact in enumerate(source_artifacts):
        if type(artifact) is not dict or set(artifact) != {"path", "bytes", "sha256"}:
            raise RuntimeSetupError(
                "VERIFICATION_CONTRACT_INVALID", f"{target_id}: artifact {index}"
            )
        artifact_path = _safe_relative(
            artifact.get("path"), label=f"{target_id}: verifier artifact"
        )
        if artifact_path in seen_artifacts:
            raise RuntimeSetupError(
                "VERIFICATION_CONTRACT_INVALID", f"{target_id}: duplicate artifact"
            )
        seen_artifacts.add(artifact_path)
        artifact_raw = _committed_file(
            frontier, artifact_path, label=f"{target_id}: verifier artifact"
        )
        if (
            type(artifact.get("bytes")) is not int
            or artifact["bytes"] != len(artifact_raw)
            or artifact.get("sha256") != _sha256(artifact_raw)
        ):
            raise RuntimeSetupError(
                "VERIFICATION_CONTRACT_INVALID", f"{target_id}: artifact binding"
            )
    binding = TargetVerifierBinding(
        target_id=target_id,
        target_card_sha256=card_sha,
        verifier_id=verifier_id,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        timeout_seconds=verifier_timeout_seconds,
        portfolio_role=str(portfolio_role),
        strict_stage=str(strict_stage),
        claim_scope=str(claim_scope),
        formalization_level=str(formalization_level),
        verification_mode=str(verification_mode),
        hard_gates_sha256=_sha256(_canonical(hard_gates)),
    )
    # This is campaign eligibility, not the upstream strict research stage.
    # The latter remains separately visible as ``strict_stage``.
    target["stage"] = "experimental_eligible"
    return target, binding


def _load_projection(campaign: _CampaignInputs, spec: RuntimeSetupSpec) -> _ProjectionInputs:
    manifest = campaign.manifest
    portfolio = manifest["portfolio"]
    assert type(portfolio) is dict
    relative = _safe_relative(portfolio["projection_path"], label="projection_path")
    raw = _committed_file(spec.campaign, relative, label="active projection")
    projection = _strict_json(raw, label="active projection")
    if set(projection) != PROJECTION_FIELDS:
        raise RuntimeSetupError("PROJECTION_INVALID", "top-level fields")
    if (
        projection.get("schema") != "PMW_NEUTRAL_EXPERIMENTAL_TARGET_PROJECTION_3"
        or projection.get("campaign_id") != manifest["experiment_id"]
        or projection.get("selection_stage") != "experimental_eligible"
        or projection.get("projection_policy")
        != "EXPERIMENTAL_ELIGIBLE_AGENT_NEUTRAL_V3_OAUTH"
        or projection.get("ordering") != "TARGET_ID_ASCENDING"
        or projection.get("excluded_fields")
        != portfolio["agent_visible_excluded_fields"]
    ):
        raise RuntimeSetupError("PROJECTION_INVALID", "header")
    source = projection.get("source")
    frontier_record = campaign.source_records["agent_math_frontier"]
    if (
        type(source) is not dict
        or set(source) != {
            "repository", "git_commit", "path", "sha256",
            "problem_catalog_path", "problem_catalog_sha256",
            "verifier_registry_path", "verifier_registry_sha256",
            "audited_active_portfolio_path",
            "audited_active_portfolio_sha256",
        }
        or source.get("repository") != "agent-math-frontier"
        or source.get("git_commit") != frontier_record.get("git_commit")
        or source.get("path") != frontier_record.get("experimental_portfolio_path")
        or source.get("sha256") != frontier_record.get("experimental_portfolio_sha256")
        or source.get("problem_catalog_path") != frontier_record.get("problems_path")
        or source.get("problem_catalog_sha256")
        != frontier_record.get("problem_catalog_canonical_sha256")
        or source.get("verifier_registry_path") != frontier_record.get("verifiers_path")
        or source.get("verifier_registry_sha256")
        != frontier_record.get("verifier_registry_canonical_sha256")
        or source.get("audited_active_portfolio_path")
        != frontier_record.get("audited_active_portfolio_path")
        or source.get("audited_active_portfolio_sha256")
        != frontier_record.get("audited_active_portfolio_sha256")
    ):
        raise RuntimeSetupError("PROJECTION_SOURCE_MISMATCH")
    if type(source.get("path")) is not str or type(source.get("sha256")) is not str:
        raise RuntimeSetupError("PROJECTION_SOURCE_MISMATCH")
    active_portfolio_path = _safe_relative(
        source["path"], label="experimental_portfolio_path"
    )
    frontier = campaign.source_pins["agent_math_frontier"]
    active_raw = _committed_file(
        frontier, active_portfolio_path, label="experimental portfolio source"
    )
    if _sha256(active_raw) != source["sha256"]:
        raise RuntimeSetupError("PROJECTION_SOURCE_MISMATCH", "experimental portfolio hash")
    active = _strict_json(active_raw, label="experimental portfolio source")
    active_fields = {
        "schema", "source_schema_version", "problem_card_schema", "as_of",
        "problem_catalog_sha256", "verifier_registry_sha256", "targets",
        "portfolio_ref", "summary",
    }
    if (
        set(active) != active_fields
        or active.get("schema") != "AMF_EXPERIMENTAL_PORTFOLIO_1"
        or active.get("source_schema_version") != 1
        or active.get("problem_card_schema") != "AMF_PROBLEM_CARD_1"
        or active.get("summary") != {
            "audited_active": portfolio["role_counts"]["audited_active"],
            "experimental_active": portfolio["role_counts"]["experimental_active"],
            "total": portfolio["required_target_count"],
            "verifier_regression_only": 0,
        }
    ):
        raise RuntimeSetupError("PROJECTION_SOURCE_INVALID")
    portfolio_core = {key: value for key, value in active.items() if key != "portfolio_ref"}
    expected_portfolio_ref = "experimental-portfolio/sha256/" + _sha256(_canonical({
        "domain": "AMF_EXPERIMENTAL_PORTFOLIO_1", "value": portfolio_core,
    }))
    if (
        active.get("portfolio_ref") != expected_portfolio_ref
        or active.get("portfolio_ref") != frontier_record.get("experimental_portfolio_ref")
    ):
        raise RuntimeSetupError("PROJECTION_SOURCE_INVALID", "portfolio identity")
    rows = active.get("targets")
    active_entry_fields = {
        "problem_id", "problem_card_sha256", "target_card",
        "verification_mode", "verifier_id", "claim_scope", "role",
        "strict_stage", "hard_gates", "formalization_level",
    }
    if (
        type(rows) is not list
        or not rows
        or any(type(item) is not dict or set(item) != active_entry_fields for item in rows)
    ):
        raise RuntimeSetupError("PROJECTION_SOURCE_INVALID", "target rows")
    active_ids = [row.get("problem_id") for row in rows]
    if (
        any(type(item) is not str or TARGET_RE.fullmatch(item) is None for item in active_ids)
        or active_ids != sorted(active_ids)
        or len(active_ids) != len(set(active_ids))
    ):
        raise RuntimeSetupError("PROJECTION_SOURCE_INVALID", "active ids")
    active_by_id = {str(row["problem_id"]): row for row in rows}

    targets = projection.get("targets")
    if type(targets) is not list or any(type(item) is not dict for item in targets):
        raise RuntimeSetupError("PROJECTION_INVALID", "targets")
    if (
        type(projection.get("eligible_target_count")) is not int
        or projection["eligible_target_count"] != len(targets)
        or len(targets) != portfolio["required_target_count"]
        or projection.get("audited_active_count")
        != portfolio["role_counts"]["audited_active"]
        or projection.get("experimental_active_count")
        != portfolio["role_counts"]["experimental_active"]
    ):
        raise RuntimeSetupError("NO_ACTIVE_TARGETS")
    if _contains_forbidden_projection_field(targets):
        raise RuntimeSetupError("PORTFOLIO_NOT_NEUTRAL")

    cards: list[Mapping[str, object]] = []
    bindings: list[TargetVerifierBinding] = []
    for target in targets:
        card, binding = _validate_projection_target(target, frontier=frontier)
        source_entry = active_by_id.get(str(card["target_id"]))
        if (
            source_entry is None
            or type(source_entry.get("target_card")) is not dict
            or source_entry["target_card"].get("sha256") != card["target_card_sha256"]
            or source_entry.get("verifier_id") != binding.verifier_id
            or source_entry.get("role") != card["portfolio_role"]
            or source_entry.get("strict_stage") != card["strict_stage"]
            or source_entry.get("hard_gates") != card["hard_gates"]
            or source_entry.get("formalization_level") != card["formalization_level"]
            or source_entry.get("claim_scope") != card["claim_scope"]
            or source_entry.get("verification_mode") != card["verification_mode"]
            or source_entry.get("problem_card_sha256")
            != card["problem_card_sha256"]
            or card["verification_contract"].get("registry_path")
            != source["verifier_registry_path"]
            or card["verification_contract"].get("registry_sha256")
            != source["verifier_registry_sha256"]
        ):
            raise RuntimeSetupError("PROJECTION_ELIGIBLE_SET_DRIFT")
        cards.append(MappingProxyType(card))
        bindings.append(binding)
    observed_ids = [str(card["target_id"]) for card in cards]
    if observed_ids != sorted(observed_ids) or observed_ids != active_ids:
        raise RuntimeSetupError("PROJECTION_ELIGIBLE_SET_DRIFT")
    if len(observed_ids) != len(set(observed_ids)):
        raise RuntimeSetupError("PROJECTION_ELIGIBLE_SET_DRIFT")
    return _ProjectionInputs(
        sha256=_sha256(raw),
        cards=tuple(cards),
        bindings=tuple(bindings),
    )


def _verify_file_pin(pin: FilePin, *, label: str) -> None:
    try:
        pin.verify()
    except (OSError, ValueError) as exc:
        raise RuntimeSetupError("RUNTIME_FILE_PIN_INVALID", label) from exc


def _require_executable(pin: FilePin, *, label: str) -> None:
    _verify_file_pin(pin, label=label)
    if not os.access(pin.path, os.X_OK):
        raise RuntimeSetupError("RUNTIME_EXECUTABLE_INVALID", label)


def _validate_m02_models_config(pin: FilePin) -> None:
    value = _strict_json(
        _read_regular(pin.path, label="models.json"),
        label="models.json",
    )
    if value != EXPECTED_M02_MODELS_CONFIG:
        raise RuntimeSetupError("PI_RUNTIME_MODELS_POLICY_MISMATCH")


def _validate_runtime_inputs(
    runtime: PiRuntimeInputs, campaign: _CampaignInputs
) -> None:
    expected_profile = (
        OAUTH_PROVIDER,
        OAUTH_API,
        OAUTH_BASE_URL,
        OAUTH_MODEL,
        OAUTH_THINKING,
        OAUTH_CONTEXT_WINDOW_TOKENS,
        OAUTH_MAXIMUM_OUTPUT_TOKENS,
    )
    observed_profile = (
        runtime.provider,
        runtime.api,
        runtime.base_url,
        runtime.model,
        runtime.thinking,
        runtime.context_window_tokens,
        runtime.maximum_output_tokens,
    )
    if observed_profile != expected_profile:
        raise RuntimeSetupError("OAUTH_PROVIDER_PROFILE_MISMATCH")
    if (
        not runtime.pi_installation_root.is_absolute()
        or not runtime.pi_installation_root.is_dir()
        or runtime.pi_installation_root.is_symlink()
        or not runtime.pi_config_dir.is_absolute()
        or not runtime.pi_config_dir.is_dir()
        or runtime.pi_config_dir.is_symlink()
        or runtime.pi_config_dir != runtime.settings.path.parent
        or runtime.settings.path != runtime.pi_config_dir / "settings.json"
        or runtime.credential.path != runtime.pi_config_dir / "auth.json"
        or {pin.path.name for pin in runtime.models}
        != {"models.json", "models-store.json"}
        or any(pin.path.parent != runtime.pi_config_dir for pin in runtime.models)
        or SHA256_RE.fullmatch(runtime.pi_installation_tree_sha256) is None
        or COMMIT_RE.fullmatch(runtime.mathlib_commit) is None
    ):
        raise RuntimeSetupError("PI_RUNTIME_INPUT_INVALID")
    _require_executable(runtime.node, label="node")
    _require_executable(runtime.sandbox_exec, label="sandbox-exec")
    _require_executable(runtime.loogle_bin, label="loogle")
    if runtime.sandbox_exec.path != REQUIRED_SANDBOX_EXEC:
        raise RuntimeSetupError("SANDBOX_EXECUTABLE_MISMATCH")
    for label, pin in (
        ("settings", runtime.settings),
        ("credential", runtime.credential),
        *((f"model:{pin.path.name}", pin) for pin in runtime.models),
    ):
        _verify_file_pin(pin, label=label)
    if (
        not runtime.settings.owner_only
        or not runtime.credential.owner_only
        or any(not pin.owner_only for pin in runtime.models)
    ):
        raise RuntimeSetupError("PI_RUNTIME_OWNER_BOUNDARY_INVALID")
    settings = _strict_json(
        _read_regular(runtime.settings.path, label="settings"), label="settings"
    )
    if settings != EXPECTED_RUNTIME_POLICY_SETTINGS:
        raise RuntimeSetupError("PI_RUNTIME_POLICY_MISMATCH")
    model_pins = {pin.path.name: pin for pin in runtime.models}
    _validate_m02_models_config(model_pins["models.json"])
    try:
        observed_tree = sha256_tree(runtime.pi_installation_root)
    except (OSError, ValueError) as exc:
        raise RuntimeSetupError("PI_RUNTIME_TREE_INVALID") from exc
    if observed_tree != runtime.pi_installation_tree_sha256:
        raise RuntimeSetupError("PI_RUNTIME_TREE_INVALID")
    entrypoint = runtime.pi_installation_root / "dist" / "cli.js"
    if entrypoint.is_symlink() or not entrypoint.is_file():
        raise RuntimeSetupError("PI_RUNTIME_ENTRYPOINT_INVALID")
    if (
        not runtime.lean_package_source.is_absolute()
        or not runtime.lean_package_source.is_dir()
        or runtime.lean_package_source.is_symlink()
    ):
        raise RuntimeSetupError("LEAN_PACKAGE_SOURCE_INVALID")
    mathlib = runtime.lean_package_source / "mathlib"
    _audit_git_pin(
        GitSourcePin(mathlib, runtime.mathlib_commit), label="workspace mathlib"
    )
    expected_packages = {
        "Cli", "LeanSearchClient", "Qq", "aesop", "batteries",
        "importGraph", "mathlib", "plausible", "proofwidgets",
    }
    observed_packages = {
        path.name
        for path in runtime.lean_package_source.iterdir()
        if path.is_dir() and not path.is_symlink()
    }
    if observed_packages != expected_packages:
        raise RuntimeSetupError("LEAN_PACKAGE_SET_DRIFT")
    lean_source = campaign.source_pins["pi_lean_tools"].root / "src"
    if not lean_source.is_dir() or lean_source.is_symlink():
        raise RuntimeSetupError("LEAN_TOOL_SOURCE_INVALID")


def _validate_workspace_template(campaign_root: Path) -> None:
    template = campaign_root / "workspace-template"
    if not template.is_dir() or template.is_symlink():
        raise RuntimeSetupError("WORKSPACE_TEMPLATE_INVALID")
    regular_count = 0
    for path in template.rglob("*"):
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise RuntimeSetupError("WORKSPACE_TEMPLATE_INVALID") from exc
        if stat.S_ISLNK(metadata.st_mode) or not (
            stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode)
        ):
            raise RuntimeSetupError("WORKSPACE_TEMPLATE_INVALID")
        regular_count += int(stat.S_ISREG(metadata.st_mode))
    if regular_count == 0:
        raise RuntimeSetupError("WORKSPACE_TEMPLATE_INVALID", "empty template")


def _context_apparatus_sha256(campaign_root: Path) -> str:
    digest = hashlib.sha256()
    for relative in APPARATUS_PATHS:
        path = campaign_root.joinpath(*PurePosixPath(relative).parts)
        raw = _read_regular(path, label=f"context apparatus:{relative}")
        encoded = relative.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
        digest.update(len(raw).to_bytes(8, "big"))
        digest.update(raw)
    return digest.hexdigest()


def _owner_json(path: Path, *, label: str) -> tuple[dict[str, object], bytes]:
    raw = _read_regular(path, label=label, maximum=1_048_576)
    metadata = path.lstat()
    if (
        metadata.st_uid != os.getuid()
        or metadata.st_nlink != 1
        or metadata.st_mode & 0o777 != 0o600
    ):
        raise RuntimeSetupError("OWNER_CONTROL_FILE_INVALID", label)
    return _strict_json(raw, label=label), raw


def _validate_timestamp(value: object) -> bool:
    if type(value) is not str or not value.endswith("Z"):
        return False
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _validate_context_safety(
    spec: RuntimeSetupSpec,
    campaign: _CampaignInputs,
) -> tuple[ContextThresholds, FilePin]:
    safety_pin = spec.context_safety_manifest
    if not safety_pin.owner_only:
        raise RuntimeSetupError("CONTEXT_SAFETY_PIN_INVALID", "manifest ownership")
    _verify_file_pin(safety_pin, label="context safety manifest")
    safety, _safety_raw = _owner_json(
        safety_pin.path, label="context safety manifest"
    )
    if (
        set(safety) != {"schema", "thresholds", "capability_receipt"}
        or safety.get("schema") != "PMW_CONTEXT_SAFETY_MANIFEST_1"
        or type(safety.get("thresholds")) is not dict
        or type(safety.get("capability_receipt")) is not dict
    ):
        raise RuntimeSetupError("CONTEXT_SAFETY_PIN_INVALID", "manifest shape")
    try:
        thresholds = load_thresholds(
            manifest_path=safety_pin.path,
            manifest_sha256=safety_pin.sha256,
            environ={},
        )
    except ValueError as exc:
        raise RuntimeSetupError("CONTEXT_THRESHOLDS_UNTRUSTED") from exc
    if thresholds != ContextThresholds(280_000, 300_000, 325_000):
        raise RuntimeSetupError("CONTEXT_THRESHOLDS_UNTRUSTED", "frozen thresholds drift")

    receipt_binding = safety["capability_receipt"]
    assert type(receipt_binding) is dict
    if set(receipt_binding) != {"path", "sha256", "expected_capability"}:
        raise RuntimeSetupError("CONTEXT_CAPABILITY_UNTRUSTED", "receipt binding")
    receipt_value = receipt_binding.get("path")
    receipt_sha = receipt_binding.get("sha256")
    if (
        type(receipt_value) is not str
        or not receipt_value
        or type(receipt_sha) is not str
        or SHA256_RE.fullmatch(receipt_sha) is None
        or receipt_binding.get("expected_capability") != OAUTH_CONTEXT_CAPABILITY
    ):
        raise RuntimeSetupError("CONTEXT_CAPABILITY_UNTRUSTED", "receipt binding")
    receipt_path = Path(receipt_value)
    if not receipt_path.is_absolute():
        receipt_path = safety_pin.path.parent / receipt_path
    try:
        receipt_path = receipt_path.resolve(strict=True)
    except OSError as exc:
        raise RuntimeSetupError("CONTEXT_CAPABILITY_UNTRUSTED", "receipt path") from exc
    receipt_pin = FilePin(receipt_path, receipt_sha, owner_only=True)
    _verify_file_pin(receipt_pin, label="context capability receipt")
    receipt, receipt_raw = _owner_json(
        receipt_path, label="context capability receipt"
    )

    runtime_section = campaign.manifest["runtime"]
    assert type(runtime_section) is dict
    configured_path = runtime_section.get("context_capability_receipt_path")
    if type(configured_path) is not str or not configured_path:
        raise RuntimeSetupError("CONTEXT_CAPABILITY_UNTRUSTED", "campaign binding")
    selected = Path(configured_path)
    if not selected.is_absolute():
        selected = spec.campaign.root / selected
    if selected.resolve(strict=False) != receipt_path:
        raise RuntimeSetupError("CONTEXT_CAPABILITY_UNTRUSTED", "campaign path")

    apparatus_sha = _context_apparatus_sha256(spec.campaign.root)
    manifest_sha = _sha256(campaign.manifest_raw)
    runtime = spec.runtime
    digest_fields = (
        "provider_evidence_sha256",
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
        "manifest_sha256",
    )
    sentinel_rows = receipt.get("sentinels")
    sentinel_positions = ("TEN_PERCENT", "MIDDLE", "NINETY_PERCENT")
    valid_sentinels = (
        type(sentinel_rows) is list
        and len(sentinel_rows) == 3
        and all(type(row) is dict for row in sentinel_rows)
        and all(
            set(row) == {"position", "expected_sha256", "observed_sha256", "exact"}
            and row.get("position") == position
            and type(row.get("expected_sha256")) is str
            and SHA256_RE.fullmatch(row["expected_sha256"]) is not None
            and row.get("observed_sha256") == row.get("expected_sha256")
            and row.get("exact") is True
            for row, position in zip(sentinel_rows, sentinel_positions, strict=True)
        )
        and len({row["expected_sha256"] for row in sentinel_rows}) == 3
    )
    try:
        oauth_identity = openai_codex_credential_identity(
            runtime.pi_config_dir,
            minimum_validity_seconds=OAUTH_MINIMUM_VALIDITY_SECONDS,
        )
    except Exception as exc:
        raise RuntimeSetupError(
            "CONTEXT_CAPABILITY_UNTRUSTED", "OAuth identity"
        ) from exc
    observed_input = receipt.get("observed_input_tokens")
    observed_output = receipt.get("provider_reported_output_tokens")
    model_pins = {pin.path.name: pin.sha256 for pin in runtime.models}
    try:
        transport_audit_extension_sha256 = sha256_file(
            spec.campaign.root / "extension" / "context-canary-audit.ts"
        )
    except OSError as exc:
        raise RuntimeSetupError(
            "CONTEXT_CAPABILITY_UNTRUSTED", "transport audit extension"
        ) from exc
    valid_receipt = (
        set(receipt) == PASS_REPORT_FIELDS
        and receipt.get("schema") == CONTEXT_REPORT_SCHEMA
        and receipt.get("status") == "PASS"
        and _validate_timestamp(receipt.get("generated_at"))
        and receipt.get("provider") == runtime.provider
        and receipt.get("model") == runtime.model
        and receipt.get("api") == runtime.api
        and receipt.get("base_url") == runtime.base_url
        and receipt.get("auth_type") == "oauth"
        and receipt.get("account_id_sha256") == oauth_identity.account_id_sha256
        and receipt.get("pi_settings_sha256") == runtime.settings.sha256
        and receipt.get("node_file_sha256") == runtime.node.sha256
        and receipt.get("pi_installation_tree_sha256")
        == runtime.pi_installation_tree_sha256
        and receipt.get("pi_models_sha256") == model_pins.get("models.json")
        and receipt.get("pi_models_store_sha256")
        == model_pins.get("models-store.json")
        and receipt.get("transport_audit_extension_sha256")
        == transport_audit_extension_sha256
        and receipt.get("generation_transport")
        == "PI_RPC_OPENAI_CODEX_OAUTH_SSE"
        and receipt.get("measurement_authority")
        == "OPENAI_CODEX_PROVIDER_REPORTED_USAGE"
        and receipt.get("capability") == OAUTH_CONTEXT_CAPABILITY
        and receipt.get("claim_scope")
        == "OBSERVED_ACCEPTED_INPUT_LOWER_BOUND_ONLY"
        and receipt.get("one_million_context_claimed") is False
        and all(
            type(receipt.get(name)) is str
            and SHA256_RE.fullmatch(receipt[name]) is not None
            for name in digest_fields
        )
        and receipt.get("apparatus_sha256") == apparatus_sha
        and receipt.get("manifest_sha256") == manifest_sha
        and receipt.get("configured_context_window_tokens")
        == runtime.context_window_tokens
        and receipt.get("operational_input_cap_tokens") == 325_000
        and receipt.get("runtime_maximum_output_tokens") == runtime.maximum_output_tokens
        and receipt.get("probe_thinking_level") == CANARY_PROBE_THINKING_LEVEL
        and receipt.get("thinking_level_mapping")
        == CANARY_THINKING_LEVEL_MAPPING
        and receipt.get("oauth_minimum_validity_seconds_at_preflight")
        == OAUTH_MINIMUM_VALIDITY_SECONDS
        and receipt.get("oauth_refresh_during_canary") is False
        and type(observed_input) is int
        and 345_000 <= observed_input <= 355_000
        and type(observed_output) is int
        and 0 < observed_output <= 512
        and receipt.get("provider_reported_total_tokens")
        == observed_input + observed_output
        and receipt.get("posthoc_output_token_limit") == 512
        and receipt.get("posthoc_output_token_limit_passed") is True
        and receipt.get("sentinel_count") == 3
        and receipt.get("all_sentinels_exact") is True
        and valid_sentinels
        and receipt.get("input_token_count_request_count") == 0
        and receipt.get("model_call_count") == 1
        and receipt.get("provider_response_count") == 1
        and receipt.get("retry_count") == 0
        and receipt.get("tool_call_count") == 0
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
        and receipt.get("before_provider_request_count") == 1
        and receipt.get("provider_reasoning_effort")
        == CANARY_PROVIDER_REASONING_EFFORT
        and receipt.get("provider_reasoning_effort_validated") is True
        and receipt.get("after_provider_response_count") == 1
        and type(receipt.get("raw_http_event_count")) is int
        and receipt["raw_http_event_count"] >= 5
        and type(receipt.get("proxy_connect_request_count")) is int
        and 1 <= receipt["proxy_connect_request_count"]
        <= CANARY_MAXIMUM_PROXY_CONNECT_REQUESTS
        and receipt.get("raw_http_request_count")
        == 1 + receipt["proxy_connect_request_count"]
        and receipt.get("provider_application_request_count") == 1
        and receipt.get("provider_application_send_headers_count") == 1
        and receipt.get("provider_application_response_headers_count") == 1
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
        and receipt.get("proxy_connect_response_headers_count") == 0
        and type(receipt.get("proxy_connect_request_error_count")) is int
        and 0 <= receipt["proxy_connect_request_error_count"]
        <= receipt["proxy_connect_request_count"]
        and receipt.get("proxy_connect_request_maximum")
        == CANARY_MAXIMUM_PROXY_CONNECT_REQUESTS
        and receipt.get("proxy_connect_method") == CANARY_PROXY_CONNECT_METHOD
        and receipt.get("proxy_connect_origin") == CANARY_PROXY_CONNECT_ORIGIN
        and receipt.get("proxy_connect_path") == CANARY_PROXY_CONNECT_PATH
        and receipt.get("disallowed_raw_http_request_count") == 0
        and receipt.get("campaign_state_unchanged") is True
        and receipt.get("campaign_git_head") == spec.campaign.commit
        and receipt.get("campaign_git_tree") == campaign.campaign_tree
    )
    if not valid_receipt:
        raise RuntimeSetupError("CONTEXT_CAPABILITY_UNTRUSTED", "receipt semantics")

    audit_value = runtime_section.get("context_canary_transport_audit_path")
    if type(audit_value) is not str or not audit_value:
        raise RuntimeSetupError(
            "CONTEXT_CAPABILITY_UNTRUSTED", "transport audit campaign binding"
        )
    audit_path = Path(audit_value)
    if not audit_path.is_absolute():
        audit_path = spec.campaign.root / audit_path
    try:
        audit_facts = validate_persisted_transport_audit(
            audit_path.resolve(strict=True),
            expected_sha256=str(receipt["transport_audit_sha256"]),
        )
    except Exception as exc:
        raise RuntimeSetupError(
            "CONTEXT_CAPABILITY_UNTRUSTED", "transport audit semantics"
        ) from exc
    if any(
        type(receipt.get(name)) is not type(value)
        or receipt.get(name) != value
        for name, value in audit_facts.items()
    ):
        raise RuntimeSetupError(
            "CONTEXT_CAPABILITY_UNTRUSTED", "transport audit receipt binding"
        )

    attempt_value = runtime_section.get("context_capability_attempt_path")
    if type(attempt_value) is not str or not attempt_value:
        raise RuntimeSetupError(
            "CONTEXT_CAPABILITY_UNTRUSTED", "attempt campaign binding"
        )
    attempt_path = Path(attempt_value)
    if not attempt_path.is_absolute():
        attempt_path = spec.campaign.root / attempt_path
    try:
        attempt_path = attempt_path.resolve(strict=True)
    except OSError as exc:
        raise RuntimeSetupError(
            "CONTEXT_CAPABILITY_UNTRUSTED", "attempt path"
        ) from exc
    attempt, _attempt_raw = _owner_json(
        attempt_path, label="context capability attempt"
    )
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
        and attempt.get("report_sha256") == _sha256(receipt_raw)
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
    if not valid_attempt:
        raise RuntimeSetupError("CONTEXT_CAPABILITY_UNTRUSTED", "attempt binding")
    return thresholds, receipt_pin


def _validate_surface() -> None:
    if REMOTE_ACTIONS != EXPECTED_REMOTE_ACTIONS:
        raise RuntimeSetupError("REMOTE_TOOL_SURFACE_DRIFT")
    if (
        len(EXPECTED_TOOL_NAMES) != 34
        or tuple(sorted(set(EXPECTED_TOOL_NAMES))) != EXPECTED_TOOL_NAMES
        or len(EXPECTED_EXTENSION_COMMANDS) != 3
        or tuple(sorted(set(EXPECTED_EXTENSION_COMMANDS)))
        != EXPECTED_EXTENSION_COMMANDS
    ):
        raise RuntimeSetupError("PI_EXTENSION_SURFACE_DRIFT")


def _extension_pins(
    spec: RuntimeSetupSpec, campaign: _CampaignInputs
) -> tuple[FilePin, ...]:
    rows = (
        (spec.campaign, "extension/context-status.ts", "context extension"),
        (spec.campaign, "extension/frontier-tools.ts", "frontier extension"),
        (
            campaign.source_pins["pi_lean_tools"],
            "extensions/lean-tools.ts",
            "Lean extension",
        ),
    )
    pins: list[FilePin] = []
    for source, relative, label in rows:
        raw = _committed_file(source, relative, label=label)
        path = source.root.joinpath(*PurePosixPath(relative).parts)
        pins.append(FilePin(path, _sha256(raw)))
    result = tuple(pins)
    if len(result) != 3 or len({pin.path for pin in result}) != 3:
        raise RuntimeSetupError("PI_EXTENSION_SURFACE_DRIFT")
    return result


def _validate_limits(limits: RuntimeLimits) -> None:
    positive_integers = (
        limits.maximum_artifact_bytes,
        limits.maximum_retained_artifact_bytes_per_life,
        limits.maximum_verifier_calls_per_life,
        limits.maximum_verifier_output_bytes_per_call,
        limits.maximum_broker_calls_per_life,
        limits.web_fetch_maximum_bytes,
        limits.web_download_maximum_bytes,
        limits.web_text_maximum_bytes,
        limits.web_timeout_seconds,
        limits.web_total_timeout_seconds,
        limits.bash_timeout_default_ms,
        limits.bash_timeout_max_ms,
        limits.bash_output_cap,
        limits.maximum_retained_tool_output_bytes_per_life,
        limits.bash_projection_bytes_per_stream,
        limits.tool_output_read_maximum_bytes,
        limits.tool_result_context_maximum_bytes,
        limits.tool_result_context_reserve_tokens,
        limits.tool_call_cap,
        limits.s0_tool_call_cap,
        limits.s1_tool_call_cap,
    )
    if any(type(value) is not int or value <= 0 for value in positive_integers):
        raise RuntimeSetupError("RUNTIME_LIMIT_INVALID")
    if (
        not isinstance(limits.workspace_quota, WorkspaceQuotaLimits)
        or not isinstance(limits.runtime_cache_quota, WorkspaceQuotaLimits)
        or not isinstance(limits.long_jobs, LongJobLimits)
        or limits.maximum_artifact_bytes
        > limits.maximum_retained_artifact_bytes_per_life
        or limits.maximum_verifier_output_bytes_per_call
        != HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES
        or
        type(limits.web_maximum_redirects) is not int
        or not 0 <= limits.web_maximum_redirects <= 10
        or limits.web_total_timeout_seconds
        != limits.web_timeout_seconds * (limits.web_maximum_redirects + 1)
        or type(limits.search_timeout_seconds) is not int
        or not 1 <= limits.search_timeout_seconds <= 120
        or limits.bash_timeout_default_ms > limits.bash_timeout_max_ms
        or limits.bash_projection_bytes_per_stream > limits.bash_output_cap
        or limits.bash_output_cap
        > limits.maximum_retained_tool_output_bytes_per_life
        or limits.tool_output_read_maximum_bytes
        > limits.tool_result_context_maximum_bytes
        or limits.tool_result_context_reserve_tokens
        >= FROZEN_BUDGET_LIMITS["input_tokens_per_provider_request"]
        or limits.s0_tool_call_cap > limits.tool_call_cap
        or limits.s1_tool_call_cap > limits.tool_call_cap
        or limits.maximum_broker_calls_per_life != limits.tool_call_cap
        or any(
            type(value) not in {int, float} or value <= 0
            for value in (
                limits.s0_phase_timeout_seconds,
                limits.s1_phase_timeout_seconds,
                limits.life_wall_timeout_seconds,
                limits.response_timeout_seconds,
                limits.shutdown_grace_seconds,
            )
        )
        or limits.life_wall_timeout_seconds > (
            limits.s0_phase_timeout_seconds + limits.s1_phase_timeout_seconds
        )
    ):
        raise RuntimeSetupError("RUNTIME_LIMIT_INVALID")


def _validate_spec(spec: RuntimeSetupSpec) -> None:
    runtime_cache_wave_root = spec.run_root.with_name(
        f".{spec.run_root.name}.runtime-cache"
    )
    if (
        not spec.run_root.is_absolute()
        or spec.run_root.exists()
        or not spec.run_root.parent.is_dir()
        or spec.run_root.parent.is_symlink()
        or runtime_cache_wave_root.exists()
        or runtime_cache_wave_root.is_symlink()
        or type(spec.life_ids) is not tuple
        or not spec.life_ids
        or len(spec.life_ids) != len(set(spec.life_ids))
        or tuple(sorted(spec.life_ids)) != spec.life_ids
        or any(LIFE_RE.fullmatch(life_id) is None for life_id in spec.life_ids)
        or (
            spec.eligible_target_ids is not None
            and (
                type(spec.eligible_target_ids) is not tuple
                or not spec.eligible_target_ids
                or tuple(sorted(spec.eligible_target_ids)) != spec.eligible_target_ids
                or len(spec.eligible_target_ids) != len(set(spec.eligible_target_ids))
                or any(TARGET_RE.fullmatch(value) is None for value in spec.eligible_target_ids)
            )
        )
        or type(spec.search_provider) is not str
        or type(spec.barrier_id) is not str
        or not spec.barrier_id
        or (spec.fatal_sink is not None and not callable(spec.fatal_sink))
    ):
        raise RuntimeSetupError("RUNTIME_SPEC_INVALID")
    _validate_limits(spec.limits)


def _mkdir(path: Path) -> Path:
    path.mkdir(mode=0o700)
    os.chmod(path, 0o700)
    return path


def _deduplicated_existing(paths: Sequence[Path]) -> tuple[Path, ...]:
    result: list[Path] = []
    for path in paths:
        try:
            selected = path.resolve(strict=True)
        except OSError as exc:
            raise RuntimeSetupError("READ_ISOLATION_ROOT_UNAVAILABLE", str(path)) from exc
        if selected not in result:
            result.append(selected)
    return tuple(result)


def _token_pipe(endpoint: ToolEndpoint) -> tuple[int, Callable[[], None]]:
    token = endpoint.channel_token
    try:
        raw_token = base64.urlsafe_b64decode(token + "=")
    except (ValueError, UnicodeError) as exc:
        raise RuntimeSetupError("BROKER_ENDPOINT_INVALID", endpoint.life_id) from exc
    if (
        endpoint.life_id == ""
        or LIFE_RE.fullmatch(endpoint.life_id) is None
        or not endpoint.socket_path.is_absolute()
        or CHANNEL_RE.fullmatch(endpoint.channel_ref) is None
        or len(raw_token) != 32
        or base64.urlsafe_b64encode(raw_token).rstrip(b"=").decode("ascii") != token
        or endpoint.allowed_actions != tuple(sorted(EXPECTED_REMOTE_ACTIONS))
    ):
        raise RuntimeSetupError("BROKER_ENDPOINT_INVALID", endpoint.life_id)
    read_fd, write_fd = os.pipe()
    os.set_inheritable(read_fd, False)
    os.set_inheritable(write_fd, False)
    try:
        encoded = token.encode("ascii", errors="strict")
        view = memoryview(encoded)
        while view:
            written = os.write(write_fd, view)
            if written <= 0:
                raise OSError("short token write")
            view = view[written:]
    except BaseException:
        os.close(read_fd)
        raise
    finally:
        os.close(write_fd)
    state: dict[str, int | None] = {"fd": read_fd}
    lock = threading.Lock()

    def close_once() -> None:
        with lock:
            selected = state["fd"]
            state["fd"] = None
        if selected is not None:
            try:
                os.close(selected)
            except OSError as exc:
                if exc.errno != 9:  # EBADF is idempotent external cleanup.
                    raise

    return read_fd, close_once


def _session_environment(
    *,
    life_id: str,
    workspace: Path,
    runtime_cache: Path,
    evidence_dir: Path,
    profile: Path,
    endpoint: ToolEndpoint,
    token_fd: int,
    spec: RuntimeSetupSpec,
    campaign_id: str,
    projection_sha256: str,
    compute_kit: ComputeKit,
    runtime_manifest: Mapping[str, object],
) -> tuple[str, dict[str, str]]:
    environment = research_environment(
        workspace=workspace,
        runtime_cache=runtime_cache,
        compute_kit_root=compute_kit.root,
        compute_kit_site_packages=compute_kit.site_packages,
    )
    path_value = environment.pop("PATH")
    environment.pop("LANG")
    environment.pop("LC_ALL")
    environment.update({
        "PMW_TOOL_TOKEN_FD": str(token_fd),
        "PMW_TOOL_SOCKET": str(endpoint.socket_path),
        "PMW_TOOL_CHANNEL_REF": endpoint.channel_ref,
        "PMW_TOOL_ALLOWLIST": ",".join(EXPECTED_TOOL_NAMES),
        "PMW_REMOTE_ACTION_DEADLINES_JSON": json.dumps(
            runtime_manifest["remote_action_deadlines_milliseconds"],
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ),
        "PMW_WORKSPACE_ROOT": str(workspace),
        "PMW_SANDBOX_PROFILE": str(profile),
        "PMW_BASH_HOME": str(runtime_cache / "home"),
        "PMW_BASH_TMPDIR": str(runtime_cache / "tmp"),
        "PMW_LEAN_PROJECT": str(workspace),
        "PMW_COMPUTE_KIT_BIN": str(compute_kit.bin_path),
        "PMW_COMPUTE_KIT_SITE_PACKAGES": str(compute_kit.site_packages),
        "PMW_COMPUTE_KIT_MANIFEST_SHA256": compute_kit.manifest.sha256,
        "PMW_COMPUTE_KIT_TREE_SHA256": compute_kit.tree_sha256,
        "HTTP_PROXY": "http://127.0.0.1:7890",
        "HTTPS_PROXY": "http://127.0.0.1:7890",
        "NO_PROXY": "127.0.0.1,localhost",
        "PMW_BASH_TIMEOUT_DEFAULT_MS": str(
            spec.limits.bash_timeout_default_ms
        ),
        "PMW_BASH_TIMEOUT_MAX_MS": str(spec.limits.bash_timeout_max_ms),
        "PMW_BASH_OUTPUT_CAP": str(spec.limits.bash_output_cap),
        "PMW_MAXIMUM_RETAINED_TOOL_OUTPUT_BYTES_PER_LIFE": str(
            spec.limits.maximum_retained_tool_output_bytes_per_life
        ),
        "PMW_BASH_PROJECTION_BYTES_PER_STREAM": str(
            spec.limits.bash_projection_bytes_per_stream
        ),
        "PMW_TOOL_OUTPUT_READ_MAXIMUM_BYTES": str(
            spec.limits.tool_output_read_maximum_bytes
        ),
        "PMW_TOOL_RESULT_CONTEXT_MAXIMUM_BYTES": str(
            spec.limits.tool_result_context_maximum_bytes
        ),
        "PMW_TOOL_RESULT_CONTEXT_RESERVE_TOKENS": str(
            spec.limits.tool_result_context_reserve_tokens
        ),
        "PMW_TOOL_RESULT_HARD_STOP_TOKENS": str(
            FROZEN_BUDGET_LIMITS["input_tokens_per_provider_request"]
        ),
        "PMW_TOOL_OUTPUT_DIR": str(workspace / ".pmw-tool-output"),
        "PMW_TOOL_OUTPUT_AUDIT_PATH": str(
            evidence_dir / f"{life_id}.tool-output-capture.jsonl"
        ),
        "PMW_WORKSPACE_MAXIMUM_TOTAL_BYTES": str(
            spec.limits.workspace_quota.maximum_total_bytes
        ),
        "PMW_WORKSPACE_MAXIMUM_ENTRIES": str(
            spec.limits.workspace_quota.maximum_entries
        ),
        "PMW_WORKSPACE_MAXIMUM_FILE_BYTES": str(
            spec.limits.workspace_quota.maximum_file_bytes
        ),
        "PMW_CONTEXT_SAFETY_MANIFEST": str(spec.context_safety_manifest.path),
        "PMW_CONTEXT_SAFETY_MANIFEST_SHA256": spec.context_safety_manifest.sha256,
        "PMW_PI_AUTH_FILE_PATH": str(spec.runtime.credential.path),
        "PMW_PI_AUTH_FILE_SHA256": spec.runtime.credential.sha256,
        "PMW_LIFE_ID": life_id,
        "PMW_CAMPAIGN_ID": campaign_id,
        "PMW_PROJECTION_SHA256": projection_sha256,
        "PMW_PROVIDER_TRANSPORT_AUDIT_PATH": str(
            evidence_dir / f"{life_id}.provider-transport.jsonl"
        ),
        "PMW_PROVIDER_REQUEST_ATTEMPT_CAP": str(
            FROZEN_BUDGET_LIMITS["provider_request_attempts"]
        ),
        "PMW_EXPECTED_PROVIDER_REASONING_EFFORT": "ultra",
        "PMW_PI_INSTALLATION_ROOT": str(spec.runtime.pi_installation_root),
        "PI_LEAN_TOOLS_PROJECT_ROOT": str(workspace),
        "PI_LEAN_TOOLS_ALLOWED_PROJECT_ROOT": str(workspace),
        "PI_LEAN_TOOLS_CACHE_DIR": str(runtime_cache / "pi-lean-tools"),
        "PI_LEAN_TOOLS_LOOGLE_BIN": str(spec.runtime.loogle_bin.path),
        "PI_LEAN_TOOLS_LOOGLE_REMOTE": "off",
        "PI_LEAN_TOOLS_REPL": "off",
        "PI_LEAN_TOOLS_SANDBOX_PROFILE": str(profile),
        "PI_LEAN_TOOLS_SANDBOX_EXEC": str(spec.runtime.sandbox_exec.path),
        "PI_LEAN_TOOLS_ROUTE_NEUTRAL": "1",
        "PI_LEAN_TOOLS_STRIP_HOST_CONTROL_ENV": "1",
    })
    return path_value, environment


def assemble_zero_model_runtime(spec: RuntimeSetupSpec) -> RuntimeAssembly:
    """Assemble all runtime objects while leaving every Pi session dormant.

    Validation, including clean Git pins and trusted context inputs, completes
    before ``run_root`` is created.  The only server started here is the local
    authenticated Unix-domain tool broker, because its endpoints are required
    to provision one-shot token descriptors for the dormant sessions.
    """

    _validate_surface()
    _validate_spec(spec)
    campaign = _load_campaign(spec)
    projection = _load_projection(campaign, spec)
    runtime_manifest = campaign.manifest["runtime"]
    assert type(runtime_manifest) is dict
    action_deadlines = runtime_manifest["remote_action_deadlines_milliseconds"]
    assert type(action_deadlines) is dict
    maximum_verifier_timeout_ms = max(
        binding.timeout_seconds for binding in projection.bindings
    ) * 1_000
    if (
        action_deadlines["submit_artifact"]
        != runtime_manifest["submit_artifact_host_timeout_milliseconds"]
        + FROZEN_SUBMIT_ARTIFACT_DEADLINE_MARGIN_MS
        or runtime_manifest["submit_artifact_host_timeout_milliseconds"]
        != maximum_verifier_timeout_ms
        + FROZEN_SUBMIT_ARTIFACT_HOST_TIMEOUT_MARGIN_MS
        or action_deadlines["web_fetch"]
        != runtime_manifest["web_action_total_timeout_milliseconds"]
        + FROZEN_REMOTE_ACTION_DEADLINE_MARGIN_MS
        or action_deadlines["web_download"] != action_deadlines["web_fetch"]
        or action_deadlines["web_search"]
        != spec.limits.search_timeout_seconds * 1_000
        + FROZEN_REMOTE_ACTION_DEADLINE_MARGIN_MS
        or action_deadlines["long_job_status"]
        != FROZEN_LONG_JOB_STATUS_HOST_TIMEOUT_MS
        + FROZEN_REMOTE_ACTION_DEADLINE_MARGIN_MS
        or runtime_manifest["broker_quiescence_timeout_milliseconds"]
        != max(action_deadlines.values())
        + FROZEN_REMOTE_ACTION_DEADLINE_MARGIN_MS
    ):
        raise RuntimeSetupError(
            "REMOTE_ACTION_DEADLINE_INVALID",
            "action deadlines must dominate their frozen host bounds by the frozen margin",
        )
    all_cards = {str(card["target_id"]): card for card in projection.cards}
    eligible_target_ids = (
        tuple(sorted(all_cards))
        if spec.eligible_target_ids is None
        else spec.eligible_target_ids
    )
    if any(target_id not in all_cards for target_id in eligible_target_ids):
        raise RuntimeSetupError("ELIGIBLE_TARGET_SET_INVALID")
    binding_by_target = {binding.target_id: binding for binding in projection.bindings}
    projection = _ProjectionInputs(
        sha256=projection.sha256,
        cards=tuple(all_cards[target_id] for target_id in eligible_target_ids),
        bindings=tuple(binding_by_target[target_id] for target_id in eligible_target_ids),
    )
    _validate_runtime_inputs(spec.runtime, campaign)
    _validate_workspace_template(spec.campaign.root)
    try:
        compute_kit = load_compute_kit(spec.campaign.root, run_smoke=True)
    except ComputeKitError as exc:
        raise RuntimeSetupError("COMPUTE_KIT_INVALID", str(exc)) from exc
    thresholds, context_receipt = _validate_context_safety(spec, campaign)
    extensions = _extension_pins(spec, campaign)
    for pin in extensions:
        _verify_file_pin(pin, label=f"extension:{pin.path.name}")

    campaign_id = str(campaign.manifest["experiment_id"])
    broker: FrontierToolBroker | None = None
    broker_started = False
    long_jobs: LongJobManager | None = None
    workspace_quota: WorkspaceQuotaManager | None = None
    runtime_cache_quota: RuntimeCacheQuotaManager | None = None
    fd_cleanups: list[Callable[[], None]] = []
    try:
        _mkdir(spec.run_root)
        runtime_cache_wave_root = _mkdir(spec.run_root.with_name(
            f".{spec.run_root.name}.runtime-cache"
        ))
        world = PortfolioWorld(
            root=spec.run_root / "world",
            campaign_id=campaign_id,
            projection_sha256=projection.sha256,
            life_ids=spec.life_ids,
            active_target_cards=projection.cards,
            barrier_id=spec.barrier_id,
        )
        workspaces, workspace_receipt = prepare_workspaces(
            root=spec.run_root / "workspaces",
            life_ids=spec.life_ids,
            template=spec.campaign.root / "workspace-template",
            package_source=spec.runtime.lean_package_source,
            mathlib_commit=spec.runtime.mathlib_commit,
            compute_kit_identity=compute_kit.identity,
        )
        if set(workspaces) != set(spec.life_ids):
            raise RuntimeSetupError("WORKSPACE_LIFE_SET_MISMATCH")

        sessions_root = _mkdir(spec.run_root / "sessions")
        evidence_root = _mkdir(spec.run_root / "evidence")
        control_root = _mkdir(spec.run_root / "control")
        profiles_root = _mkdir(control_root / "profiles")
        verifier_runtime = _mkdir(spec.run_root / "verifier-runtime")
        _mkdir(verifier_runtime / "home")
        _mkdir(verifier_runtime / "tmp")
        for life_id in spec.life_ids:
            _mkdir(sessions_root / life_id)
            _mkdir(evidence_root / life_id)
            _mkdir(workspaces[life_id] / ".pmw-tool-output")
        runtime_cache_roots = {
            life_id: _mkdir(runtime_cache_wave_root / life_id)
            for life_id in spec.life_ids
        }
        for life_id in spec.life_ids:
            research_environment(
                workspace=workspaces[life_id],
                runtime_cache=runtime_cache_roots[life_id],
                compute_kit_root=compute_kit.root,
                compute_kit_site_packages=compute_kit.site_packages,
            )

        allowed_package_links = {
            life_id: {
                f".lake/packages/{package_name}": str(
                    (
                        spec.runtime.lean_package_source / package_name
                    ).resolve(strict=True)
                )
                for package_name in workspace_receipt["package_names"]
            }
            for life_id in spec.life_ids
        }
        workspace_quota = WorkspaceQuotaManager(
            audit_root=evidence_root / "workspace-quota",
            workspaces=workspaces,
            allowed_symlinks=allowed_package_links,
            limits=spec.limits.workspace_quota,
        )
        workspace_quota_initial_audits = workspace_quota.audit_all(
            trigger="RUNTIME_ASSEMBLY_INITIAL"
        )
        runtime_cache_quota = RuntimeCacheQuotaManager(
            audit_root=evidence_root / "runtime-cache-quota",
            cache_roots=runtime_cache_roots,
            limits=spec.limits.runtime_cache_quota,
        )
        runtime_cache_quota_initial_audits = runtime_cache_quota.audit_all(
            trigger="RUNTIME_CACHE_ASSEMBLY_INITIAL"
        )

        artifacts = ArtifactStore(
            root=spec.run_root / "artifacts",
            workspaces=workspaces,
            maximum_artifact_bytes=spec.limits.maximum_artifact_bytes,
            maximum_retained_bytes_per_life=(
                spec.limits.maximum_retained_artifact_bytes_per_life
            ),
        )

        user_root = Path.home().resolve(strict=True)
        elan_root = (user_root / ".elan").resolve(strict=True)
        protected_roots = _deduplicated_existing((
            user_root,
            spec.run_root,
            spec.campaign.root,
            *tuple(pin.root for pin in campaign.source_pins.values()),
            spec.runtime.pi_installation_root,
            spec.runtime.pi_config_dir,
        ))
        lean_source = campaign.source_pins["pi_lean_tools"].root / "src"
        sandbox_profiles: dict[str, Path] = {}
        for life_id in spec.life_ids:
            workspace = workspaces[life_id]
            sandbox_profiles[life_id] = write_profile(
                profiles_root / f"{life_id}.sb",
                write_roots=(workspace, runtime_cache_roots[life_id]),
                denied_write_roots=(workspace / ".pmw-tool-output",),
                denied_read_roots=(),
                protected_read_roots=protected_roots,
                allowed_read_roots=(
                    workspace,
                    runtime_cache_roots[life_id],
                    lean_source,
                    spec.runtime.lean_package_source,
                    spec.runtime.loogle_bin.path.parent,
                    elan_root,
                    compute_kit.root,
                ),
                network=False,
            )
        verifier_profile = write_profile(
            profiles_root / "verifier.sb",
            write_roots=(verifier_runtime,),
            denied_read_roots=(),
            protected_read_roots=protected_roots,
            allowed_read_roots=(
                verifier_runtime,
                artifacts.root,
                campaign.source_pins["agent_math_frontier"].root,
            ),
            network=False,
        )

        search_pin = campaign.source_pins["world_kernel"]
        runtime_manifest = campaign.manifest["runtime"]
        assert type(runtime_manifest) is dict
        search = PinnedSearchProvider(
            source_root=search_pin.root,
            source_commit=search_pin.commit,
            provider=spec.search_provider,
            timeout_seconds=spec.limits.search_timeout_seconds,
            total_timeout_seconds=spec.limits.search_timeout_seconds,
            http_proxy=str(runtime_manifest["http_proxy"]),
            https_proxy=str(runtime_manifest["https_proxy"]),
            no_proxy=str(runtime_manifest["no_proxy"]),
            tls_ca_bundle=Path(str(runtime_manifest["tls_ca_bundle_path"])),
            tls_ca_bundle_sha256=str(runtime_manifest["tls_ca_bundle_sha256"]),
        )
        safe_web = SafeWeb(
            search_impl=search.web_search,
            workspaces=workspaces,
            fetch_maximum_bytes=spec.limits.web_fetch_maximum_bytes,
            download_maximum_bytes=spec.limits.web_download_maximum_bytes,
            text_maximum_bytes=spec.limits.web_text_maximum_bytes,
            timeout_seconds=spec.limits.web_timeout_seconds,
            maximum_redirects=spec.limits.web_maximum_redirects,
            total_timeout_seconds=spec.limits.web_total_timeout_seconds,
            https_proxy=str(runtime_manifest["https_proxy"]),
            tls_ca_bundle=Path(str(runtime_manifest["tls_ca_bundle_path"])),
            tls_ca_bundle_sha256=str(runtime_manifest["tls_ca_bundle_sha256"]),
        )
        long_jobs = LongJobManager(
            jobs_root=spec.run_root / "long-jobs",
            workspaces=workspaces,
            sandbox_exec=spec.runtime.sandbox_exec.path,
            sandbox_profiles=sandbox_profiles,
            environments={
                life_id: research_environment(
                    workspace=workspaces[life_id],
                    runtime_cache=runtime_cache_roots[life_id],
                    compute_kit_root=compute_kit.root,
                    compute_kit_site_packages=compute_kit.site_packages,
                )
                for life_id in spec.life_ids
            },
            workspace_quota=workspace_quota,
            runtime_cache_roots=runtime_cache_roots,
            runtime_cache_quota=runtime_cache_quota,
            limits=spec.limits.long_jobs,
        )
        verifier_environment = {
            "HOME": str(verifier_runtime / "home"),
            "TMPDIR": str(verifier_runtime / "tmp"),
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        frontier_pin = campaign.source_pins["agent_math_frontier"]
        verifiers = VerifierRunner(
            receipt_root=verifier_runtime / "receipts",
            source_root=frontier_pin.root,
            source_commit=frontier_pin.commit,
            bindings=projection.bindings,
            sandbox_exec=spec.runtime.sandbox_exec.path,
            sandbox_profile=verifier_profile,
            environment=verifier_environment,
            maximum_calls_per_life=spec.limits.maximum_verifier_calls_per_life,
        )
        phase_gate = LifeToolGate(spec.life_ids)
        authority = FrontierToolAuthority(
            world=world,
            artifacts=artifacts,
            verifiers=verifiers,
            safe_web=safe_web,
            long_jobs=long_jobs,
            phase_gate=phase_gate,
            fixed_target_id=(
                eligible_target_ids[0]
                if spec.eligible_target_ids is not None
                and len(eligible_target_ids) == 1
                else None
            ),
            fatal_sink=spec.fatal_sink,
        )
        life_handlers = {
            life_id: authority.handlers_for(life_id) for life_id in spec.life_ids
        }
        if any(
            set(handlers) != EXPECTED_REMOTE_ACTIONS
            or any(not callable(handler) for handler in handlers.values())
            for handlers in life_handlers.values()
        ):
            raise RuntimeSetupError("REMOTE_TOOL_SURFACE_DRIFT")
        broker = FrontierToolBroker(
            socket_root=spec.run_root / "tool-sockets",
            observation_log=spec.run_root / "tool-observations.jsonl",
            life_handlers=life_handlers,
            maximum_calls_per_life=spec.limits.maximum_broker_calls_per_life,
            quiescence_timeout_seconds=(
                int(runtime_manifest["broker_quiescence_timeout_milliseconds"])
                / 1_000
            ),
        )
        endpoints = broker.start()
        broker_started = True
        if set(endpoints) != set(spec.life_ids):
            raise RuntimeSetupError("BROKER_LIFE_SET_MISMATCH")

        configs: dict[str, PiSessionConfig] = {}
        sessions: dict[str, PersistentPiSession] = {}
        for life_id in spec.life_ids:
            endpoint = endpoints[life_id]
            token_fd, cleanup = _token_pipe(endpoint)
            fd_cleanups.append(cleanup)
            path_value, overlay = _session_environment(
                life_id=life_id,
                workspace=workspaces[life_id],
                runtime_cache=runtime_cache_roots[life_id],
                evidence_dir=evidence_root / life_id,
                profile=sandbox_profiles[life_id],
                endpoint=endpoint,
                token_fd=token_fd,
                spec=spec,
                campaign_id=campaign_id,
                projection_sha256=projection.sha256,
                compute_kit=compute_kit,
                runtime_manifest=campaign.manifest["runtime"],
            )
            config = PiSessionConfig(
                run_id=life_id,
                node=spec.runtime.node,
                pi_installation_root=spec.runtime.pi_installation_root,
                pi_installation_tree_sha256=spec.runtime.pi_installation_tree_sha256,
                pi_entrypoint=spec.runtime.pi_installation_root / "dist" / "cli.js",
                settings=spec.runtime.settings,
                models=spec.runtime.models,
                credential=spec.runtime.credential,
                extensions=extensions,
                compute_kit_root=compute_kit.root,
                compute_kit_tree_sha256=compute_kit.tree_sha256,
                compute_kit_manifest=compute_kit.manifest,
                compute_kit_python=compute_kit.python,
                expected_tool_names=EXPECTED_TOOL_NAMES,
                expected_tool_allowlist_sha256=tool_allowlist_sha256(
                    EXPECTED_TOOL_NAMES
                ),
                required_extension_commands=EXPECTED_EXTENSION_COMMANDS,
                provider=spec.runtime.provider,
                api=spec.runtime.api,
                base_url=spec.runtime.base_url,
                model=spec.runtime.model,
                thinking=spec.runtime.thinking,
                context_window_tokens=spec.runtime.context_window_tokens,
                maximum_output_tokens=spec.runtime.maximum_output_tokens,
                context_thresholds=thresholds,
                context_capability_trusted=True,
                context_capability_receipt=context_receipt,
                pi_config_dir=spec.runtime.pi_config_dir,
                workspace=workspaces[life_id],
                session_dir=sessions_root / life_id,
                evidence_dir=evidence_root / life_id,
                path_value=path_value,
                environment_overlay=overlay,
                pass_fds=(token_fd,),
                post_spawn_cleanup=cleanup,
                workspace_quota=workspace_quota,
                runtime_cache_root=runtime_cache_roots[life_id],
                runtime_cache_quota=runtime_cache_quota,
                s0_phase_timeout_seconds=spec.limits.s0_phase_timeout_seconds,
                s1_phase_timeout_seconds=spec.limits.s1_phase_timeout_seconds,
                life_wall_timeout_seconds=spec.limits.life_wall_timeout_seconds,
                response_timeout_seconds=spec.limits.response_timeout_seconds,
                shutdown_grace_seconds=spec.limits.shutdown_grace_seconds,
                tool_call_cap=spec.limits.tool_call_cap,
                s0_tool_call_cap=spec.limits.s0_tool_call_cap,
                s1_tool_call_cap=spec.limits.s1_tool_call_cap,
                host_phase_prompt_cap=FROZEN_BUDGET_LIMITS[
                    "host_phase_prompts"
                ],
                host_context_steer_cap=FROZEN_BUDGET_LIMITS[
                    "host_context_steers"
                ],
                provider_request_attempt_cap=FROZEN_BUDGET_LIMITS[
                    "provider_request_attempts"
                ],
            )
            configs[life_id] = config
            sessions[life_id] = PersistentPiSession(config)

        return RuntimeAssembly(
            run_root=spec.run_root,
            campaign_id=campaign_id,
            projection_sha256=projection.sha256,
            eligible_target_ids=eligible_target_ids,
            campaign_pin=spec.campaign,
            context_safety_manifest=spec.context_safety_manifest,
            runtime_inputs=spec.runtime,
            source_pins=campaign.source_pins,
            compute_kit=compute_kit,
            world=world,
            workspaces=MappingProxyType(dict(workspaces)),
            workspace_receipt=MappingProxyType(dict(workspace_receipt)),
            workspace_quota=workspace_quota,
            workspace_quota_initial_audits=MappingProxyType({
                life_id: MappingProxyType(dict(row))
                for life_id, row in workspace_quota_initial_audits.items()
            }),
            runtime_cache_roots=MappingProxyType(dict(runtime_cache_roots)),
            runtime_cache_quota=runtime_cache_quota,
            runtime_cache_quota_initial_audits=MappingProxyType({
                life_id: MappingProxyType(dict(row))
                for life_id, row in runtime_cache_quota_initial_audits.items()
            }),
            maximum_bash_retained_output_bytes_per_call=(
                spec.limits.bash_output_cap
            ),
            maximum_retained_tool_output_bytes_per_life=(
                spec.limits.maximum_retained_tool_output_bytes_per_life
            ),
            sandbox_profiles=MappingProxyType(sandbox_profiles),
            artifacts=artifacts,
            search=search,
            safe_web=safe_web,
            long_jobs=long_jobs,
            verifiers=verifiers,
            phase_gate=phase_gate,
            authority=authority,
            broker=broker,
            configs=MappingProxyType(configs),
            sessions=MappingProxyType(sessions),
            _fd_cleanups=tuple(fd_cleanups),
        )
    except BaseException:
        for cleanup in fd_cleanups:
            try:
                cleanup()
            except BaseException:
                pass
        if broker is not None and broker_started:
            try:
                broker.stop()
            except BaseException:
                pass
        if long_jobs is not None:
            try:
                long_jobs.shutdown()
            except BaseException:
                pass
        if runtime_cache_quota is not None:
            try:
                runtime_cache_quota.close()
            except BaseException:
                pass
        if workspace_quota is not None:
            try:
                workspace_quota.close()
            except BaseException:
                pass
        raise
