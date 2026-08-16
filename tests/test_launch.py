from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from host.launch import (
    EMERGENCY_FINISH_TIMEOUT_SECONDS,
    FROZEN_MODELS_CONFIG,
    FROZEN_WORKSPACE_LIMIT_RECORD,
    LaunchError,
    LaunchSpec,
    build_authorization,
    consent_template,
    launch_authorized_treatment,
    preflight_authorized_launch,
    write_authorization,
    _default_coordinator,
    _validate_campaign_treatment,
    _inspect_authorization,
    _runtime_accounting,
    _strict_json_raw,
    _tree_sha256,
)
from host.coordinator import FixedTargetCoordinator
from host.context_authority import (
    AUTHORITY_RELATIVE_PATH as CONTEXT_AUTHORITY_RELATIVE_PATH,
    SAFETY_RELATIVE_PATH as CONTEXT_SAFETY_RELATIVE_PATH,
    SNAPSHOT_RELATIVE_PATH as CONTEXT_SNAPSHOT_RELATIVE_PATH,
    load_context_authority,
)
from host.context_probe import (
    OAUTH_MINIMUM_VALIDITY_SECONDS,
    openai_codex_credential_identity,
    validate_oauth_sse_profile,
)
from host.runtime_setup import FROZEN_REMOTE_ACTION_DEADLINES_MS
from host.sandboxing import runtime_cache_environment_bindings
from host.workspace_quota import WorkspaceQuotaLimits
from scripts.experiment import _confirmation


def git(root: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["/usr/bin/git", "-C", str(root), *arguments],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        env={
            "PATH": "/usr/bin:/bin",
            "LANG": "C",
            "LC_ALL": "C",
            "GIT_AUTHOR_NAME": "launch fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "launch fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        },
    )
    return completed.stdout.decode("utf-8", errors="strict").strip()


def raw_json(value: object) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


def write_json(path: Path, value: object, *, owner: bool = False) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = raw_json(value)
    path.write_bytes(raw)
    if owner:
        os.chmod(path, 0o600)
    return raw


def canonical(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def encoded_json(value: object) -> str:
    return base64.urlsafe_b64encode(canonical(value)).decode().rstrip("=")


def oauth_access_token(account_id: str) -> str:
    return ".".join((
        encoded_json({"alg": "none"}),
        encoded_json({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": account_id,
            }
        }),
        "fixture-signature",
    ))


def assert_json_schema_instance(
    test: unittest.TestCase,
    instance: object,
    schema: dict[str, object],
    *,
    root_schema: dict[str, object] | None = None,
    path: str = "$",
) -> None:
    """Validate the Draft 2020-12 subset used by launch authorization.

    The campaign intentionally has no runtime JSON-Schema dependency.  This
    test-only validator covers every keyword in launch-authorization.schema.json
    so the value returned by ``build_authorization`` is checked against the
    authoritative artifact contract, not a duplicate hand-written field list.
    """

    root = schema if root_schema is None else root_schema
    reference = schema.get("$ref")
    if reference is not None:
        test.assertIs(type(reference), str, path)
        test.assertTrue(reference.startswith("#/"), path)
        resolved: object = root
        for component in reference[2:].split("/"):
            component = component.replace("~1", "/").replace("~0", "~")
            test.assertIs(type(resolved), dict, path)
            test.assertIn(component, resolved, path)
            resolved = resolved[component]
        test.assertIs(type(resolved), dict, path)
        assert_json_schema_instance(
            test,
            instance,
            resolved,
            root_schema=root,
            path=path,
        )
        return

    if "const" in schema:
        test.assertEqual(instance, schema["const"], path)
    if "enum" in schema:
        test.assertIn(instance, schema["enum"], path)

    expected_types = schema.get("type")
    if expected_types is not None:
        if type(expected_types) is str:
            expected_types = [expected_types]
        test.assertIs(type(expected_types), list, path)
        predicates = {
            "array": lambda value: type(value) is list,
            "boolean": lambda value: type(value) is bool,
            "integer": lambda value: type(value) is int,
            "null": lambda value: value is None,
            "object": lambda value: type(value) is dict,
            "string": lambda value: type(value) is str,
        }
        test.assertTrue(
            any(predicates[str(kind)](instance) for kind in expected_types),
            f"{path}: expected {expected_types}, observed {type(instance).__name__}",
        )

    if type(instance) is dict:
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        test.assertIs(type(properties), dict, path)
        test.assertIs(type(required), list, path)
        for field in required:
            test.assertIn(field, instance, f"{path}.{field}")
        if schema.get("additionalProperties") is False:
            test.assertEqual(set(instance) - set(properties), set(), path)
        for field, value in instance.items():
            child_schema = properties.get(field)
            if child_schema is not None:
                test.assertIs(type(child_schema), dict, f"{path}.{field}")
                assert_json_schema_instance(
                    test,
                    value,
                    child_schema,
                    root_schema=root,
                    path=f"{path}.{field}",
                )

    if type(instance) is list:
        if "minItems" in schema:
            test.assertGreaterEqual(len(instance), int(schema["minItems"]), path)
        if "maxItems" in schema:
            test.assertLessEqual(len(instance), int(schema["maxItems"]), path)
        if schema.get("uniqueItems") is True:
            encoded = [canonical(value) for value in instance]
            test.assertEqual(len(encoded), len(set(encoded)), path)
        item_schema = schema.get("items")
        if item_schema is not None:
            test.assertIs(type(item_schema), dict, path)
            for index, value in enumerate(instance):
                assert_json_schema_instance(
                    test,
                    value,
                    item_schema,
                    root_schema=root,
                    path=f"{path}[{index}]",
                )

    if type(instance) is str:
        if "minLength" in schema:
            test.assertGreaterEqual(len(instance), int(schema["minLength"]), path)
        if "maxLength" in schema:
            test.assertLessEqual(len(instance), int(schema["maxLength"]), path)
        if "pattern" in schema:
            test.assertIsNotNone(re.search(str(schema["pattern"]), instance), path)
        if schema.get("format") == "date-time":
            parsed = datetime.fromisoformat(instance.replace("Z", "+00:00"))
            test.assertIsNotNone(parsed.tzinfo, path)

    if type(instance) is int:
        if "minimum" in schema:
            test.assertGreaterEqual(instance, int(schema["minimum"]), path)
        if "maximum" in schema:
            test.assertLessEqual(instance, int(schema["maximum"]), path)


class LaunchFixture:
    target_ids = (
        "degree-diameter-3-9-record",
        "erdos-64",
        "frontier-stretched-lr",
        "target-04", "target-05", "target-06", "target-07",
        "target-08", "target-09", "target-10", "target-11",
        "target-12", "target-13", "target-14",
    )

    def __init__(self, root: Path) -> None:
        self.root = root / "campaign"
        self.source = root / "frontier"
        self.config = root / "pi-config"
        self.root.mkdir()
        self.source.mkdir()
        self.config.mkdir(mode=0o700)
        credential = self.config / "auth.json"
        self.account_id = "acct-launch-fixture"
        self.oauth_expires_at_milliseconds = (
            int(time.time() * 1_000)
            + (OAUTH_MINIMUM_VALIDITY_SECONDS + 86_400) * 1_000
        )
        write_json(
            credential,
            {
                "openai-codex": {
                    "type": "oauth",
                    "access": oauth_access_token(self.account_id),
                    "refresh": "fixture-refresh-secret",
                    "expires": self.oauth_expires_at_milliseconds,
                    "accountId": self.account_id,
                }
            },
            owner=True,
        )
        write_json(
            self.config / "settings.json",
            {
                "transport": "sse",
                "retry": {
                    "enabled": False,
                    "maxRetries": 0,
                    "provider": {"maxRetries": 0},
                },
                "compaction": {"enabled": False},
            },
            owner=True,
        )
        write_json(self.config / "models.json", FROZEN_MODELS_CONFIG, owner=True)
        write_json(
            self.config / "models-store.json", {"providers": {}}, owner=True
        )
        self.node = root / "fixture-node"
        self.node.write_bytes(b"fixture node\n")
        os.chmod(self.node, 0o755)
        self.pi_root = root / "fixture-pi"
        (self.pi_root / "dist").mkdir(parents=True)
        self.pi_cli = self.pi_root / "dist" / "cli.js"
        self.pi_cli.write_bytes(b"fixture pi cli\n")
        self.credential_sha = hashlib.sha256(credential.read_bytes()).hexdigest()
        identity = openai_codex_credential_identity(self.config)
        self.account_id_sha = identity.account_id_sha256
        self.pi_settings_sha = validate_oauth_sse_profile(self.config)
        git(self.source, "init", "-q")
        for index, target_id in enumerate(self.target_ids[:3]):
            target_sha = f"{index + 1:064x}"
            verifier_id = f"amf.fixture{index}.exact.v1"
            receipt_path = {
                "degree-diameter-3-9-record": "targets/degree-diameter-3-9-record/evidence/receipts/red-team-pmw-frontier-choice-2026-08-14.json",
                "erdos-64": "targets/erdos-64/evidence/receipts/red-team-pmw-frontier-choice-2026-08-14.json",
                "frontier-stretched-lr": "targets/frontier-stretched-lr/evidence/receipts/red-team-pmw-frontier-choice-2026-08-14.json",
            }[target_id]
            write_json(self.source / receipt_path, {
                "schema": "AMF_RED_TEAM_RECEIPT_1",
                "problem_id": target_id,
                "target_card_sha256": target_sha,
                "verifier_id": verifier_id,
                "verifier_manifest_sha256": f"{index + 4:064x}",
                "passed": True,
                "reviewer_id": f"fixture-reviewer-{index}",
            })
        git(self.source, "add", ".")
        git(self.source, "commit", "-q", "-m", "frontier fixture")
        self.source_commit = git(self.source, "rev-parse", "HEAD")
        git(self.root, "init", "-q")
        (self.root / ".gitignore").write_text(".launch/\nruns/\n", encoding="utf-8")
        source_root = Path(__file__).resolve().parents[1]
        for relative in (
            CONTEXT_SNAPSHOT_RELATIVE_PATH,
            CONTEXT_AUTHORITY_RELATIVE_PATH,
            CONTEXT_SAFETY_RELATIVE_PATH,
        ):
            source_path = source_root / relative
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(source_path.read_bytes())
        budget = {
            "provenance": "CAMPAIGN_HOST_CONTRACT_NOT_AMF_RECEIPT",
            "limits": {
                "context_tokens": 1_050_000,
                "host_context_steers": 2,
                "host_phase_prompts": 2,
                "input_tokens_per_provider_request": 360_000,
                "output_tokens_per_provider_request": 128_000,
                "provider_request_attempts": 516,
                "tool_calls": 512,
                "verifier_calls": 8,
                "wall_ms": 15_600_000,
            },
            "maximum_artifact_bytes": 67_108_864,
            "retain_failures": True,
            "stop_conditions": ["fixture frozen stop contract"],
        }
        targets = []
        for index, target_id in enumerate(self.target_ids):
            target_sha = f"{index + 1:064x}"
            manifest_sha = f"{index + 4:064x}"
            audited = index < 3
            targets.append({
                "target_id": target_id,
                "portfolio_role": (
                    "audited_active" if audited else "experimental_active"
                ),
                "strict_stage": "active" if audited else "curated",
                "hard_gates": {
                    "exact_target": "pass",
                    "open_status": "pass",
                    "reproducibility": "pass",
                    "valuable_partial_progress": "pass",
                    "verification_path": "pass",
                },
                "formalization_level": "executable_spec",
                "claim_scope": "FINITE_INSTANCE",
                "verification_mode": "fixture_exact",
                "problem_card_sha256": f"{index + 30:064x}",
                "target_card_ref": f"target-card/sha256/{target_sha}",
                "target_card_sha256": target_sha,
                "canonical_statement": f"Exact fixture statement {index}.",
                "source_revision": "fixture-v1",
                "research_context": {
                    "evidence_tier": (
                        "AUDITED_ACTIVE_RECEIPTS_VALIDATED"
                        if audited else "EXPERIMENTAL_TARGET_CARD_ONLY_UNAUDITED"
                    ),
                    "status_statement": "Fixture status.",
                    "baseline_facts": ["Fixture fact."],
                    "known_route_baselines": [],
                    "verification_caveats": ["Fixture caveat."],
                    "provenance_caveats": ["Fixture provenance caveat."],
                },
                "success_condition": "Exact verifier acceptance.",
                "partial_success_conditions": ["A reproducible strict improvement."],
                "candidate_contract": {
                    "schema_path": f"targets/{target_id}/candidate.schema.json",
                    "schema_sha256": "e" * 64,
                    "schema": {"type": "object"},
                },
                "verification_contract": {
                    "kind": "EXACT_EXECUTABLE",
                    "verifier_id": f"amf.fixture{index}.exact.v1",
                    "manifest_path": f"verifiers/fixture{index}/manifest.json",
                    "manifest_sha256": manifest_sha,
                    "registry_path": "data/verifiers.json",
                    "registry_sha256": "e" * 64,
                    "source_artifacts": [{
                        "path": f"verifiers/fixture{index}/check.py",
                        "bytes": 1,
                        "sha256": "d" * 64,
                    }],
                },
                "budget_contract": budget,
                "stop_conditions": ["Stop on statement drift."],
                "risks": ["Apparatus failure is inconclusive."],
            })
        self.projection = {
            "schema": "PMW_NEUTRAL_EXPERIMENTAL_TARGET_PROJECTION_4",
            "campaign_id": "fixture-frontier-campaign",
            "source": {
                "repository": "agent-math-frontier",
                "git_commit": self.source_commit,
                "path": "data/experimental-portfolio.json",
                "sha256": "f" * 64,
                "problem_catalog_path": "data/problems.json",
                "problem_catalog_sha256": "c" * 64,
                "verifier_registry_path": "data/verifiers.json",
                "verifier_registry_sha256": "e" * 64,
                "audited_active_portfolio_path": "data/active-portfolio.json",
                "audited_active_portfolio_sha256": "b" * 64,
            },
            "selection_stage": "experimental_eligible",
            "projection_policy": (
                "EXPERIMENTAL_ELIGIBLE_AGENT_NEUTRAL_V4_OFFICIAL_CONTEXT"
            ),
            "ordering": "TARGET_ID_ASCENDING",
            "excluded_fields": ["fit", "recommendation", "selection_note_zh"],
            "eligible_target_count": 14,
            "audited_active_count": 3,
            "experimental_active_count": 11,
            "targets": targets,
        }
        write_json(self.root / "portfolio" / "eligible-targets.json", self.projection)
        self.manifest = {
            "schema": "PMW_FRONTIER_CHOICE_CAMPAIGN_5",
            "experiment_id": "fixture-frontier-campaign",
            "source_pins": {
                "agent_math_frontier": {
                    "path": str(self.source),
                    "git_commit": self.source_commit,
                    "experimental_portfolio_path": "data/experimental-portfolio.json",
                    "experimental_portfolio_sha256": "f" * 64,
                    "problems_path": "data/problems.json",
                    "problem_catalog_canonical_sha256": "c" * 64,
                    "verifiers_path": "data/verifiers.json",
                    "verifier_registry_canonical_sha256": "e" * 64,
                    "audited_active_portfolio_path": "data/active-portfolio.json",
                    "audited_active_portfolio_sha256": "b" * 64,
                }
            },
            "lineage": {
                "new_campaign": True,
                "frankl_campaign_continuation": False,
                "frankl_world_inherited": False,
                "predecessor_snapshot_ref": None,
                "predecessor_admission_refs": [],
            },
            "portfolio": {
                "projection_path": "portfolio/eligible-targets.json",
                "required_target_count": 14,
                "role_counts": {
                    "audited_active": 3,
                    "experimental_active": 11,
                },
                "agent_visible_excluded_fields": list(self.projection["excluded_fields"]),
            },
            "authority": {
                "verifier_receipt_directory": ".launch/verifier-receipts",
                "all_target_candidate_paths_are_exact_executable": True,
                "lean_root_admission_implemented": False,
                "proof_assistant_level_semantics": (
                    "PINNED_UPSTREAM_STATEMENT_METADATA_NOT_A_CURRENT_CLOSURE_PATH"
                ),
                "machine_pass_claim": "EXACT_FROZEN_PREDICATE_ACCEPTED",
                "machine_pass_is_lean_root_closure": False,
                "machine_pass_is_strict_research_conclusion": False,
                "result_aggregation_policy": "NO_UNTYPED_SOLVE_COUNT",
            },
            "runtime": {
                "runner_implemented": True,
                "node_path": str(self.node),
                "pi_resolved_cli_path": str(self.pi_cli),
                "pi_config_dir": str(self.config),
                "provider": "openai-codex",
                "model": "gpt-5.6-sol",
                "api": "openai-codex-responses",
                "base_url": "https://chatgpt.com/backend-api",
                "auth_type": "oauth",
                "transport": "sse",
                "thinking": "max",
                "provider_reasoning_effort": "max",
                "thinking_level_mapping": "PI_MAX_TO_PROVIDER_MAX_IDENTITY",
                "provider_effort_authority": (
                    "PRE_HTTP_PAYLOAD_VALIDATION_AND_PINNED_MAX_IDENTITY_PROFILE"
                ),
                "context_window_tokens": 1_050_000,
                "maximum_input_tokens": 360_000,
                "pre_generation_context_gate_method": (
                    "FULL_PAYLOAD_THEN_PROVIDER_BASELINE_PLUS_MONOTONE_SUFFIX_BOUND"
                ),
                "provider_usage_post_response_required": True,
                "backend_capacity_canary_required": False,
                "backend_capacity_observed_before_launch": False,
                "context_authority_claim_scope": (
                    "PUBLIC_OPENAI_MODEL_CATALOG_DECLARATION_NOT_CHATGPT_ACCOUNT_"
                    "OAUTH_ROUTE_ACCEPTANCE"
                ),
                "provider_request_output_cap_enforced": False,
                "context_window_semantics": (
                    "OPENAI_PUBLIC_MODEL_CATALOG_DECLARATION_RECORDED_AS_IDENTITY_"
                    "OPERATIONAL_INPUT_CEILING_FROM_MEASURED_ACCOUNT_ROUTE_EVIDENCE"
                ),
                "maximum_output_tokens": 128_000,
                "maximum_artifact_bytes_per_submission": 67_108_864,
                "maximum_retained_artifact_bytes_per_life": 67_108_864,
                "maximum_long_job_output_bytes_per_job": 67_108_864,
                "maximum_retained_long_job_output_bytes_per_life": 67_108_864,
                "maximum_verifier_output_bytes_per_call": 4_194_304,
                "maximum_retained_verifier_output_bytes_per_life": 33_554_432,
                "maximum_bash_retained_output_bytes_per_call": 1_048_576,
                "maximum_retained_tool_output_bytes_per_life": 67_108_864,
                "maximum_bash_tool_result_bytes": 32_768,
                "bash_projection_bytes_per_stream": 4_096,
                "maximum_output_read_slice_bytes": 16_384,
                "maximum_output_read_tool_result_bytes": 32_768,
                "tool_result_context_reserve_tokens": 8_192,
                "tool_result_hard_stop_tokens": 360_000,
                "tool_result_projection_stage": "BEFORE_SESSION_PERSISTENCE",
                "tool_output_retention_scope": "LIFE_LOCAL_PROTECTED_WORKSPACE",
                "tool_output_capture_audit": "APPEND_ONLY_HASH_CHAIN_OUTSIDE_WORKSPACE_EXACT_TERMINAL_RECONCILIATION",
                "maximum_workspace_total_bytes_per_life": 4_294_967_296,
                "maximum_workspace_entries_per_life": 100_000,
                "maximum_workspace_file_bytes": 67_108_864,
                "maximum_workspace_depth": 256,
                "workspace_audit_interval_milliseconds": 500,
                "workspace_churn_policy": "NOFOLLOW_LIVE_BOUNDED_RETRY_RECORDED_CHURN_STRICT_SETTLEMENT_RESCAN",
                "runtime_cache_root_scope": "LIFE_LOCAL_EXTERNAL_TO_AUDITED_WORKSPACE_AND_RUN_EVIDENCE",
                "runtime_cache_churn_policy": "NOFOLLOW_FD_BOUND_BOUNDED_RETRY_CONSERVATIVE_ACCOUNTING",
                "maximum_runtime_cache_total_bytes_per_life": 1_073_741_824,
                "maximum_runtime_cache_entries_per_life": 100_000,
                "maximum_runtime_cache_file_bytes": 67_108_864,
                "maximum_runtime_cache_depth": 256,
                "runtime_cache_audit_interval_milliseconds": 500,
                "web_action_total_timeout_milliseconds": 180_000,
                "submit_artifact_host_timeout_milliseconds": 510_000,
                "broker_quiescence_timeout_milliseconds": 555_000,
                "remote_action_deadlines_milliseconds": dict(
                    FROZEN_REMOTE_ACTION_DEADLINES_MS
                ),
                "tls_ca_bundle_path": "/fixture/ca.pem",
                "tls_ca_bundle_sha256": "6" * 64,
                "context_authority_path": CONTEXT_AUTHORITY_RELATIVE_PATH,
                "context_safety_manifest_path": CONTEXT_SAFETY_RELATIVE_PATH,
                "required_context_authority": (
                    "OPENAI_PUBLIC_MODEL_CATALOG_SNAPSHOT_GPT_5_6_SOL_2026_08_15"
                ),
                "automatic_compaction": False,
                "automatic_retry": False,
                "automatic_replacement": False,
                "host_summary": False,
                "persistent_session_turns": 2,
            },
            "treatments": {
                "C0": {
                    "purpose": "ONE_LIFE_FIXED_TARGET_END_TO_END_APPARATUS_CANARY_EXCLUDED_FROM_SELECTION_ANALYSIS",
                    "life_ids": ["c0-a"],
                    "fixed_target_id": "degree-diameter-3-9-record",
                    "fresh_world": True,
                    "may_seed_m01": False,
                    "authorization_path": ".launch/authorizations/C0.json",
                    "run_root": "runs/C0",
                },
                "M01": {
                    "purpose": "FOUR_LIFE_SEALED_CHOICE_ACROSS_FOURTEEN_EXPERIMENTAL_ELIGIBLE_TARGETS_AND_LIVE_RESEARCH",
                    "life_ids": ["m01-a", "m01-b", "m01-c", "m01-d"],
                    "fixed_target_id": None,
                    "fresh_world": True,
                    "imports_c0_world": False,
                    "authorization_path": ".launch/authorizations/M01.json",
                    "run_root": "runs/M01",
                },
                "M02": {
                    "purpose": "FOUR_LIFE_SEALED_CHOICE_ACROSS_FOURTEEN_EXPERIMENTAL_ELIGIBLE_TARGETS_WITH_BOUNDED_TOOL_CONTEXT_AND_EXTERNAL_RUNTIME_CACHES",
                    "life_ids": ["m02-a", "m02-b", "m02-c", "m02-d"],
                    "fixed_target_id": None,
                    "fresh_world": True,
                    "imports_c0_world": False,
                    "imports_m01_world": False,
                    "authorization_path": ".launch/authorizations/M02.json",
                    "run_root": "runs/M02",
                },
            },
        }
        self.manifest_raw = write_json(self.root / "campaign.json", self.manifest)
        git(self.root, "add", ".")
        git(self.root, "commit", "-q", "-m", "launch fixture")
        self.head = git(self.root, "rev-parse", "HEAD")
        self.tree = git(self.root, "rev-parse", "HEAD^{tree}")
        self.projection_sha = hashlib.sha256(
            (self.root / "portfolio" / "eligible-targets.json").read_bytes()
        ).hexdigest()
        self._write_controls()

    def _write_controls(self) -> None:
        launch = self.root / ".launch"
        authority = load_context_authority(self.root)
        self.context_authority_sha = authority.authority_sha256
        self.context_safety_sha = authority.safety_sha256
        for target in self.projection["targets"]:
            verification = target["verification_contract"]
            audited = target["portfolio_role"] == "audited_active"
            source_receipt_path = None
            source_receipt_sha = None
            reviewer = None
            test_vector_sha = None
            if audited:
                source_receipt_path = {
                    "degree-diameter-3-9-record": "targets/degree-diameter-3-9-record/evidence/receipts/red-team-pmw-frontier-choice-2026-08-14.json",
                    "erdos-64": "targets/erdos-64/evidence/receipts/red-team-pmw-frontier-choice-2026-08-14.json",
                    "frontier-stretched-lr": "targets/frontier-stretched-lr/evidence/receipts/red-team-pmw-frontier-choice-2026-08-14.json",
                }[target["target_id"]]
                # The helper strips stdout's final newline. Source receipts are
                # canonical JSON files committed with exactly one final newline.
                source_receipt_raw = (
                    git(
                        self.source,
                        "show",
                        f"{self.source_commit}:{source_receipt_path}",
                    ).encode("utf-8")
                    + b"\n"
                )
                source_receipt_sha = hashlib.sha256(source_receipt_raw).hexdigest()
                reviewer = (
                    "fixture-reviewer-"
                    + str(self.target_ids.index(target["target_id"]))
                )
                test_vector_sha = "7" * 64
            verifier_receipt = {
                "schema": "PMW_FRONTIER_VERIFIER_READINESS_RECEIPT_2",
                "status": "PASS",
                "target_id": target["target_id"],
                "target_card_sha256": target["target_card_sha256"],
                "source_commit": self.source_commit,
                "portfolio_assurance": {
                    field: target[field]
                    for field in (
                        "portfolio_role",
                        "strict_stage",
                        "formalization_level",
                        "hard_gates",
                        "claim_scope",
                        "verification_mode",
                    )
                },
                "evaluator": {
                    "kind": "EXACT_EXECUTABLE",
                    "artifact_sha256": verification["manifest_sha256"],
                    "suite_command": (
                        "python -m unittest tests.test_aim60_red_team "
                        "tests.test_aim60_verifier tests.test_contracts "
                        "tests.test_dd39_red_team tests.test_dd39_verifier "
                        "tests.test_erdos64_red_team tests.test_erdos64_verifier "
                        "tests.test_experimental_portfolio "
                        "tests.test_experimental_verifiers "
                        "tests.test_prepare_activation "
                        "tests.test_stretched_lr_red_team "
                        "tests.test_stretched_lr_verifier"
                    ),
                    "smoke_contract": (
                        "CANONICAL_EMPTY_OBJECT_MUST_RETURN_AUTHORITATIVE_REJECTION"
                    ),
                    "deterministic": True,
                    "assurance_scope": "MANIFEST_INTEGRITY_AND_OFFLINE_EXECUTION",
                },
                "independent_red_team": {
                    "status": "PASS" if audited else "NOT_PERFORMED",
                    "independent_reviewer": reviewer,
                    "test_vector_sha256": test_vector_sha,
                    "source_receipt_path": source_receipt_path,
                    "source_receipt_sha256": source_receipt_sha,
                },
                "passing_candidate_claim_ceiling": (
                    "EXACT_FROZEN_PREDICATE_ACCEPTANCE_ELIGIBLE_FOR_STRICT_"
                    "RESEARCH_REVIEW_NOT_AUTOMATIC_NOVELTY"
                    if audited
                    else "EXACT_FROZEN_PREDICATE_ACCEPTED_NOT_STRICT_RESEARCH_CONCLUSION"
                ),
                "issued_by": (
                    "campaign-host-local-preflight-v2; suite-output-sha256="
                    + "6" * 64
                    + "; smoke-output-sha256="
                    + "5" * 64
                ),
                "issued_at": "2026-08-14T00:00:00Z",
            }
            write_json(
                launch / "verifier-receipts" / f"{target['target_id']}.json",
                verifier_receipt,
                owner=False,
            )

    def authorize(self, treatment: str, *, acknowledgement: bool = True) -> LaunchSpec:
        spec = LaunchSpec.from_manifest(self.root, treatment)
        now = datetime.now(timezone.utc) - timedelta(seconds=1)
        consent = consent_template(
            spec,
            acknowledges_openai_account_usage=acknowledgement,
            issued_at=now,
            expires_at=now + timedelta(hours=4),
        )
        write_json(spec.billing_consent_path, consent, owner=True)
        if acknowledgement:
            write_authorization(spec)
        return spec


class FakeConfig:
    def __init__(
        self,
        credential_sha: str,
        credential_path: Path,
        *,
        campaign_id: str,
        life_id: str,
        evidence_dir: Path,
        context_authority_path: Path,
        context_authority_sha: str,
        context_safety_path: Path,
        context_safety_sha: str,
    ) -> None:
        self.credential = SimpleNamespace(
            path=credential_path,
            sha256=credential_sha,
        )
        self.provider = "openai-codex"
        self.model = "gpt-5.6-sol"
        self.api = "openai-codex-responses"
        self.base_url = "https://chatgpt.com/backend-api"
        self.thinking = "max"
        self.context_window_tokens = 1_050_000
        self.context_thresholds = SimpleNamespace(
            checkpoint_tokens=300_000,
            finalize_tokens=330_000,
            hard_stop_tokens=360_000,
        )
        self.context_authority_trusted = True
        self.context_authority = SimpleNamespace(
            path=context_authority_path,
            sha256=context_authority_sha,
        )
        self.maximum_output_tokens = 128_000
        self.s0_phase_timeout_seconds = 2_400
        self.s1_phase_timeout_seconds = 13_200
        self.life_wall_timeout_seconds = 15_600
        self.tool_call_cap = 512
        self.s0_tool_call_cap = 64
        self.s1_tool_call_cap = 512
        self.host_phase_prompt_cap = 2
        self.host_context_steer_cap = 2
        self.provider_request_attempt_cap = 516
        self.extensions = tuple(
            SimpleNamespace(path=Path(name))
            for name in (
                "context-status.ts",
                "frontier-tools.ts",
                "lean-tools.ts",
            )
        )
        self.provider_transport_audit_path = (
            evidence_dir / f"{life_id}.provider-transport.jsonl"
        )
        self.workspace = evidence_dir.parent.parent / "workspaces" / life_id
        self.environment_overlay = {
            "PMW_CAMPAIGN_ID": campaign_id,
            "PMW_LIFE_ID": life_id,
            "PMW_PI_AUTH_FILE_PATH": str(credential_path),
            "PMW_PI_AUTH_FILE_SHA256": credential_sha,
            "PMW_REMOTE_ACTION_DEADLINES_JSON": json.dumps(
                dict(FROZEN_REMOTE_ACTION_DEADLINES_MS),
                separators=(",", ":"),
                sort_keys=True,
            ),
            "PMW_PROVIDER_REQUEST_ATTEMPT_CAP": "516",
            "PMW_BASH_OUTPUT_CAP": "1048576",
            "PMW_BASH_PROJECTION_BYTES_PER_STREAM": "4096",
            "PMW_MAXIMUM_RETAINED_TOOL_OUTPUT_BYTES_PER_LIFE": "67108864",
            "PMW_TOOL_RESULT_CONTEXT_MAXIMUM_BYTES": "32768",
            "PMW_TOOL_RESULT_CONTEXT_RESERVE_TOKENS": "8192",
            "PMW_TOOL_RESULT_HARD_STOP_TOKENS": "360000",
            "PMW_TOOL_OUTPUT_READ_MAXIMUM_BYTES": "16384",
            "PMW_EXPECTED_PROVIDER_REASONING_EFFORT": "max",
            "PMW_CONTEXT_AUTHORITY_PATH": str(context_authority_path),
            "PMW_CONTEXT_AUTHORITY_SHA256": context_authority_sha,
            "PMW_CONTEXT_SAFETY_MANIFEST": str(context_safety_path),
            "PMW_CONTEXT_SAFETY_MANIFEST_SHA256": context_safety_sha,
            "PMW_TOOL_OUTPUT_DIR": str(self.workspace / ".pmw-tool-output"),
            "PMW_TOOL_OUTPUT_AUDIT_PATH": str(
                evidence_dir / f"{life_id}.tool-output-capture.jsonl"
            ),
            "PMW_PROVIDER_TRANSPORT_AUDIT_PATH": str(
                self.provider_transport_audit_path
            ),
        }


class FakeSession:
    def __init__(self, config: FakeConfig) -> None:
        self.config = config
        self._closed = False

    async def finish(self, **_kwargs: object) -> dict[str, object]:
        self._closed = True
        return {"prompt_count": 0}


class FakeLaunchBroker:
    quiescence_timeout_seconds = 555.0

    def __init__(self) -> None:
        self.sealed: tuple[str, ...] | None = None

    def quiesce_and_wait(self, life_ids=None) -> None:
        self.sealed = life_ids

    def is_quiescent(self, life_ids) -> bool:
        return self.sealed == life_ids


class FakeAssembly:
    def __init__(self, fixture: LaunchFixture, spec: LaunchSpec) -> None:
        boundary = preflight_authorized_launch(spec)
        spec.run_root.mkdir(parents=True)
        (spec.run_root / "world").mkdir()
        (spec.run_root / "evidence").mkdir()
        self.run_root = spec.run_root
        self.campaign_id = "fixture-frontier-campaign"
        self.projection_sha256 = fixture.projection_sha
        self.eligible_target_ids = (
            (str(boundary["fixed_target_id"]),)
            if boundary["fixed_target_id"] is not None
            else tuple(fixture.target_ids)
        )
        self.campaign_pin = SimpleNamespace(root=fixture.root, commit=fixture.head)
        authorization = json.loads(spec.authorization_path.read_bytes())
        pi_runtime = authorization["pi_runtime"]
        self.context_authority = SimpleNamespace(
            path=spec.context_authority_path,
            sha256=fixture.context_authority_sha,
        )
        self.context_safety_manifest = SimpleNamespace(
            path=spec.context_safety_path,
            sha256=fixture.context_safety_sha,
        )
        self.runtime_inputs = SimpleNamespace(
            node=SimpleNamespace(
                path=Path(pi_runtime["node_path"]),
                sha256=pi_runtime["node_file_sha256"],
            ),
            pi_installation_tree_sha256=(
                pi_runtime["pi_installation_tree_sha256"]
            ),
            settings=SimpleNamespace(sha256=pi_runtime["pi_settings_sha256"]),
            models=(
                SimpleNamespace(
                    path=fixture.config / "models.json",
                    sha256=pi_runtime["pi_models_sha256"],
                ),
                SimpleNamespace(
                    path=fixture.config / "models-store.json",
                    sha256=pi_runtime["pi_models_store_sha256"],
                ),
            ),
            credential=SimpleNamespace(
                path=fixture.config / "auth.json",
                sha256=fixture.credential_sha,
            ),
        )
        lives = tuple(boundary["life_ids"])
        genesis = [
            {
                "content": {
                    "schema": "PMW_FRONTIER_TARGET_CARD_1",
                    "target_id": target_id,
                }
            }
            for target_id in self.eligible_target_ids
        ]
        self.world_snapshot_ref = "snapshot/sha256/" + "a" * 64
        self.released_ballots: dict[str, object] | None = None
        self.close_mutation: str | None = None

        def read_released_ballots(_life_id: str) -> dict[str, object]:
            if self.released_ballots is None:
                raise RuntimeError("fixture barrier not released")
            return json.loads(json.dumps(self.released_ballots))

        self.world = SimpleNamespace(
            life_ids=lives,
            root=spec.run_root / "world",
            phase="S0_SEALED_SELECTION",
            barrier_id="s0-barrier/wave-1",
            barrier_release_ref=None,
            host_records=lambda: genesis,
            audit=lambda: {
                "valid": True,
                "snapshot_ref": self.world_snapshot_ref,
                "counts": {"admissions": len(self.eligible_target_ids)},
            },
            current_snapshot_ref=lambda: self.world_snapshot_ref,
            read_released_ballots=read_released_ballots,
            portfolio_list=lambda _life: {
                "targets": [
                    {"target_id": target_id}
                    for target_id in self.eligible_target_ids
                ]
            },
        )
        self.phase_states = {life: "S0_ACTIVE" for life in lives}
        self.phase_gate = SimpleNamespace(
            snapshot=lambda: dict(sorted(self.phase_states.items()))
        )
        coordination_snapshot = "snapshot/sha256/" + "9" * 64

        def coordination_summary() -> dict[str, object]:
            return {
                "schema": "PMW_FRONTIER_COORDINATION_ACCOUNTING_1",
                "status": "PASS",
                "failure_life_ids": [],
                "read_watermark_semantics": (
                    "ONLY_COMPLETED_UNFILTERED_READS_ADVANCE_NEVER_MUTATION_SNAPSHOTS"
                ),
                "life_results": {
                    life: {
                        "status": "LIVE",
                        "orientation_snapshot_ref": coordination_snapshot,
                        "orientation_page_count": 1,
                        "orientation_record_count": len(genesis) + len(lives) + 2,
                        "last_fully_read_snapshot_ref": coordination_snapshot,
                        "delta_poll_count": 0,
                        "filtered_delta_poll_count": 0,
                        "delta_read_in_progress": False,
                    }
                    for life in lives
                },
            }

        self.authority = SimpleNamespace(
            world=self.world,
            phase_gate=self.phase_gate,
            coordination_summary=coordination_summary,
        )
        self.broker = FakeLaunchBroker()
        self.configs = {
            life: FakeConfig(
                fixture.credential_sha,
                fixture.config / "auth.json",
                campaign_id=self.campaign_id,
                life_id=life,
                evidence_dir=spec.run_root / "evidence" / life,
                context_authority_path=spec.context_authority_path,
                context_authority_sha=fixture.context_authority_sha,
                context_safety_path=spec.context_safety_path,
                context_safety_sha=fixture.context_safety_sha,
            )
            for life in lives
        }
        for config in self.configs.values():
            config.node = self.runtime_inputs.node
            config.pi_installation_root = Path(
                pi_runtime["pi_installation_root"]
            )
            config.pi_installation_tree_sha256 = pi_runtime[
                "pi_installation_tree_sha256"
            ]
            config.pi_entrypoint = Path(pi_runtime["pi_entrypoint_path"])
            config.pi_config_dir = Path(pi_runtime["pi_config_dir"])
            config.settings = self.runtime_inputs.settings
            config.models = self.runtime_inputs.models
            config.credential = self.runtime_inputs.credential
        self.sessions = {
            life: FakeSession(self.configs[life]) for life in lives
        }
        for config in self.configs.values():
            (config.workspace / ".pmw-tool-output").mkdir(parents=True)
        cache_wave_root = self.run_root.with_name(
            f".{self.run_root.name}.runtime-cache"
        )
        self.runtime_cache_roots = {
            life: cache_wave_root / life for life in lives
        }
        for root in self.runtime_cache_roots.values():
            root.mkdir(parents=True)
        cache_limits = {
            "maximum_total_bytes": 1_073_741_824,
            "maximum_entries": 100_000,
            "maximum_file_bytes": 67_108_864,
            "maximum_depth": 256,
            "audit_interval_seconds": 0.5,
            "byte_semantics": "CONSERVATIVE_LOGICAL_REGULAR_FILE_SIZE_UPPER_BOUND",
            "entry_semantics": "STABLE_AND_CHURN_OBSERVED_NON_ROOT_ENTRIES",
            "symlink_semantics": "UNTRUSTED_EPHEMERAL_CACHE_LINKS_RECORDED_NOT_FOLLOWED",
            "churn_semantics": "NOFOLLOW_FD_BOUND_BOUNDED_RETRY_CONSERVATIVE_ACCOUNTING",
        }
        self.runtime_cache_quota = SimpleNamespace(
            limits_record=lambda: dict(cache_limits)
        )
        self.runtime_cache_limits = cache_limits
        workspace_limits = WorkspaceQuotaLimits().record()
        self.workspace_quota = SimpleNamespace(
            limits=SimpleNamespace(record=lambda: dict(workspace_limits))
        )
        for config in self.configs.values():
            config.workspace_quota = self.workspace_quota
            config.runtime_cache_quota = self.runtime_cache_quota
            config.runtime_cache_root = self.runtime_cache_roots[config.environment_overlay["PMW_LIFE_ID"]]
            config.environment_overlay.update(
                runtime_cache_environment_bindings(config.runtime_cache_root)
            )
        self.live_launch_authorized = False
        self.model_calls = 0
        self.network_calls = 0
        self.identity_checks = 0
        self.closed = False
        self.resource_settlement = None
        self.artifacts = SimpleNamespace(
            maximum_artifact_bytes=67_108_864,
            maximum_retained_bytes_per_life=67_108_864,
        )
        self.long_jobs = SimpleNamespace(
            workspace_quota=self.workspace_quota,
            runtime_cache_quota=self.runtime_cache_quota,
            runtime_cache_roots=dict(self.runtime_cache_roots),
            environments={
                life: dict(self.configs[life].environment_overlay)
                for life in lives
            },
            limits=SimpleNamespace(
                maximum_output_bytes=67_108_864,
                maximum_retained_output_bytes_per_life=67_108_864,
            )
        )
        self.verifiers = SimpleNamespace(maximum_calls_per_life=8)

    def assert_zero_model_identity(self) -> None:
        self.identity_checks += 1

    def close(self) -> None:
        self.closed = True
        lives = tuple(sorted(self.sessions))
        now = "2026-08-14T00:00:00Z"
        workspace_limits = self.workspace_quota.limits.record()
        self.resource_settlement = {
            "schema": "PMW_FRONTIER_RETAINED_EVIDENCE_SETTLEMENT_3",
            "status": "PASS",
            "failure_codes": [],
            "artifact_retention": {
                "schema": "PMW_FRONTIER_ARTIFACT_RETENTION_SUMMARY_1",
                "status": "PASS",
                "accounting_basis": "LOGICAL_CAPTURED_PAYLOAD_BYTES_INCLUDING_DEDUPLICATES",
                "maximum_artifact_bytes_per_submission": 67_108_864,
                "maximum_retained_bytes_per_life": 67_108_864,
                "integrity_audit": {
                    "schema": "PMW_FRONTIER_ARTIFACT_INTEGRITY_AUDIT_1",
                    "status": "PASS",
                    "failure_codes": [],
                    "failed_life_ids": [],
                    "expected_receipt_count": 0,
                    "validated_receipt_count": 0,
                    "expected_object_count": 0,
                    "validated_object_count": 0,
                    "bounded_no_follow_validation": True,
                },
                "life_results": {
                    life: {
                        "captured_payload_bytes_charged": 0,
                        "successful_capture_count": 0,
                        "maximum_retained_bytes": 67_108_864,
                        "integrity_status": "PASS",
                        "within_limit": True,
                    }
                    for life in lives
                },
            },
            "long_job_retention": {
                "schema": "PMW_FRONTIER_LONG_JOB_RETENTION_SUMMARY_1",
                "maximum_output_bytes_per_job": 67_108_864,
                "maximum_retained_output_bytes_per_life": 67_108_864,
                "life_results": {
                    life: {
                        "retained_output_bytes": 0,
                        "job_count": 0,
                        "maximum_retained_output_bytes": 67_108_864,
                        "cleanup_status": "PASS",
                        "cleanup_failure_job_ids": [],
                        "evidence_integrity_status": "PASS",
                        "evidence_integrity_failure_job_ids": [],
                        "within_limit": True,
                    }
                    for life in lives
                },
            },
            "verifier_retention": {
                "schema": "PMW_FRONTIER_VERIFIER_RETENTION_SUMMARY_1",
                "maximum_calls_per_life": 8,
                "maximum_output_bytes_per_call": 4_194_304,
                "maximum_retained_logical_output_bytes_per_life": 33_554_432,
                "life_results": {
                    life: {
                        "verifier_call_attempts": 0,
                        "retained_logical_output_bytes": 0,
                        "maximum_retained_logical_output_bytes": 33_554_432,
                        "apparatus_status": "PASS",
                        "apparatus_failure_codes": [],
                        "evidence_integrity_status": "PASS",
                        "evidence_integrity_failure_codes": [],
                        "within_limit": True,
                    }
                    for life in lives
                },
            },
            "tool_output_retention": {
                "schema": "PMW_FRONTIER_TOOL_OUTPUT_RETENTION_SUMMARY_1",
                "status": "PASS",
                "accounting_basis": "PHYSICAL_PROTECTED_WORKSPACE_FILE_BYTES",
                "maximum_retained_output_bytes_per_life": 67_108_864,
                "failed_life_ids": [],
                "life_results": {
                    life: {
                        "status": "PASS",
                        "failure_codes": [],
                        "retained_output_bytes": 0,
                        "output_file_count": 0,
                        "maximum_retained_output_bytes": 67_108_864,
                        "manifest_sha256": "f" * 64,
                        "capture_audit_present": True,
                        "capture_receipt_count": 0,
                        "capture_receipt_bytes": 0,
                        "capture_audit_sha256": "1" * 64,
                        "capture_audit_chain_head": "2" * 64,
                        "census_matches_capture_audit": True,
                        "within_limit": True,
                    }
                    for life in lives
                },
            },
            "workspace_quota": {
                "schema": "PMW_FRONTIER_WORKSPACE_QUOTA_WAVE_SETTLEMENT_1",
                "settled_at": now,
                "limits": workspace_limits,
                "life_results": {
                    life: {
                        "schema": "PMW_FRONTIER_WORKSPACE_QUOTA_SETTLEMENT_1",
                        "life_id": life,
                        "status": "PASS",
                        "workspace_root": str(
                            (self.run_root / "workspaces" / life).resolve()
                        ),
                        "limits": workspace_limits,
                        "allowed_external_symlinks": {},
                        "audit_count": 1,
                        "audit_chain_head": "a" * 64,
                        "high_water": {
                            "total_bytes": 0,
                            "entry_count": 0,
                            "largest_file_bytes": 0,
                        },
                        "first_failure": None,
                        "latest_audit": {
                            "schema": "PMW_FRONTIER_WORKSPACE_AUDIT_1",
                            "life_id": life,
                            "ordinal": 1,
                            "observed_at": now,
                            "trigger": "SETTLEMENT_FINAL_RESCAN",
                            "status": "PASS",
                            "limits": workspace_limits,
                            "usage": {
                                "total_bytes": 0,
                                "entry_count": 0,
                                "regular_file_count": 0,
                                "directory_count": 0,
                                "allowed_symlink_count": 0,
                                "largest_file_bytes": 0,
                                "largest_file_path": None,
                                "tree_metadata_sha256": "d" * 64,
                            },
                            "failure_code": None,
                            "failure_detail": None,
                            "previous_audit_sha256": None,
                            "audit_sha256": "a" * 64,
                        },
                        "settled_at": now,
                        "audit_chain_verification": {
                            "schema": "PMW_FRONTIER_WORKSPACE_AUDIT_CHAIN_VERIFICATION_1",
                            "status": "PASS",
                            "life_id": life,
                            "audit_count": 1,
                            "audit_chain_head": "a" * 64,
                            "audit_log_sha256": "b" * 64,
                        },
                        "settlement_sha256": "c" * 64,
                    }
                    for life in lives
                },
                "settlement_sha256": "e" * 64,
            },
            "runtime_cache_quota": {
                "schema": "PMW_FRONTIER_RUNTIME_CACHE_QUOTA_WAVE_SETTLEMENT_1",
                "settled_at": now,
                "limits": self.runtime_cache_limits,
                "life_results": {
                    life: {
                        "schema": "PMW_FRONTIER_RUNTIME_CACHE_QUOTA_SETTLEMENT_1",
                        "life_id": life,
                        "status": "PASS",
                        "runtime_cache_root": str(
                            self.runtime_cache_roots[life].resolve()
                        ),
                        "limits": self.runtime_cache_limits,
                        "audit_count": 1,
                        "audit_chain_head": "1" * 64,
                        "high_water": {
                            "total_bytes": 0,
                            "entry_count": 0,
                            "largest_file_bytes": 0,
                        },
                        "observed_churn_events": 0,
                        "maximum_churn_events_per_audit": 0,
                        "first_failure": None,
                        "latest_audit": {
                            "schema": "PMW_FRONTIER_RUNTIME_CACHE_AUDIT_1",
                            "life_id": life,
                            "ordinal": 1,
                            "observed_at": now,
                            "trigger": "SETTLEMENT_FINAL_RESCAN",
                            "status": "PASS",
                            "limits": self.runtime_cache_limits,
                            "usage": {
                                "total_bytes": 0,
                                "entry_count": 0,
                                "regular_file_count": 0,
                                "directory_count": 0,
                                "symlink_count": 0,
                                "hardlink_entry_count": 0,
                                "largest_file_bytes": 0,
                                "largest_file_path": None,
                                "churn_event_count": 0,
                                "tree_metadata_sha256": "2" * 64,
                            },
                            "failure_code": None,
                            "failure_detail": None,
                            "previous_audit_sha256": None,
                            "audit_sha256": "1" * 64,
                        },
                        "settled_at": now,
                        "audit_chain_verification": {
                            "schema": "PMW_FRONTIER_RUNTIME_CACHE_AUDIT_CHAIN_VERIFICATION_1",
                            "status": "PASS",
                            "life_id": life,
                            "audit_count": 1,
                            "audit_chain_head": "1" * 64,
                            "audit_log_sha256": "3" * 64,
                        },
                        "settlement_sha256": "4" * 64,
                    }
                    for life in lives
                },
                "settlement_sha256": "5" * 64,
            },
        }
        if self.close_mutation == "wave":
            write_json(
                self.run_root / "evidence" / "wave.json",
                {"tampered_after_validation": True},
            )
        elif self.close_mutation == "world":
            self.world_snapshot_ref = "snapshot/sha256/" + "b" * 64
        elif self.close_mutation == "phase":
            life_id = next(iter(self.phase_states))
            self.phase_states[life_id] = "S1_ACTIVE"


class FakeCoordinator:
    def __init__(
        self,
        spec: LaunchSpec,
        assembly: FakeAssembly,
        *,
        fail: bool = False,
        failure_exception: BaseException | None = None,
        fixed_target_id: str | None = None,
        provider_requests_per_life: int = 2,
        oauth_usage_observations_per_life: int | None = None,
        logical_requests_per_life: int | None = None,
        poison_run_tree: bool = False,
        final_failure: bool = False,
        invalid_wall_receipt: bool = False,
        wave_failure: bool = False,
        wave_mutation: str | None = None,
    ) -> None:
        self.spec = spec
        self.assembly = assembly
        self.fail = fail
        self.failure_exception = failure_exception
        self.fixed_target_id = fixed_target_id
        self.enforces_fixed_target = fixed_target_id is not None
        self.campaign_id = assembly.campaign_id
        self.projection_sha256 = assembly.projection_sha256
        self.world = assembly.world
        self.phase_gate = assembly.phase_gate
        self.broker = assembly.broker
        self.sessions = dict(assembly.sessions)
        self.evidence_path = spec.run_root / "evidence" / "wave.json"
        self.provider_requests_per_life = provider_requests_per_life
        self.oauth_usage_observations_per_life = (
            provider_requests_per_life
            if oauth_usage_observations_per_life is None
            else oauth_usage_observations_per_life
        )
        self.logical_requests_per_life = (
            provider_requests_per_life
            if logical_requests_per_life is None
            else logical_requests_per_life
        )
        self.poison_run_tree = poison_run_tree
        self.final_failure = final_failure
        self.invalid_wall_receipt = invalid_wall_receipt
        self.wave_failure = wave_failure
        self.wave_mutation = wave_mutation

    async def run(self) -> dict[str, object]:
        if self.failure_exception is not None:
            raise self.failure_exception
        if self.fail:
            raise RuntimeError("fixture coordinator failure")
        usage_rows = {
            life: [
                {
                    "schema": "PMW_PI_OAUTH_PROVIDER_USAGE_OBSERVATION_1",
                    "measurement_authority": (
                        "OPENAI_CODEX_PROVIDER_REPORTED_USAGE"
                    ),
                    "request_ordinal": ordinal,
                    "phase": "S0" if ordinal == 1 else "S1",
                    "provider": "openai-codex",
                    "api": "openai-codex-responses",
                    "model": "gpt-5.6-sol",
                    "stop_reason": "stop",
                    "provider_uncached_input_tokens": 1_000,
                    "provider_cache_read_tokens": 0,
                    "provider_cache_write_tokens": 0,
                    "provider_input_tokens": 1_000,
                    "provider_output_tokens": 12,
                    "provider_total_tokens": 1_012,
                    "assistant_message_sha256": f"{ordinal:064x}",
                }
                for ordinal in range(
                    1,
                    min(self.oauth_usage_observations_per_life, 32) + 1,
                )
            ]
            for life in self.assembly.sessions
        }
        final = {
            life: {
                "prompt_count": 2,
                "host_phase_prompt_count": 2,
                "host_context_steer_count": 0,
                "provider_request_measurement_point": (
                    "AWAITED_PRE_HTTP_DISPATCH_AFTER_CONTEXT_GATE_BEFORE_CLIENT_REQUEST"
                ),
                "provider_request_attempt_count": self.provider_requests_per_life,
                "provider_response_count": self.provider_requests_per_life,
                "provider_error_response_count": 0,
                "unmatched_provider_request_attempt_count": 0,
                "oauth_provider_usage_measurement_authority": (
                    "OPENAI_CODEX_PROVIDER_REPORTED_USAGE"
                ),
                "oauth_provider_usage_observation_count": (
                    self.oauth_usage_observations_per_life
                ),
                "oauth_provider_usage_accounting_complete": True,
                "oauth_provider_usage_accounting": {
                    "schema": "PMW_PI_OAUTH_PROVIDER_USAGE_ACCOUNTING_1",
                    "measurement_authority": (
                        "OPENAI_CODEX_PROVIDER_REPORTED_USAGE"
                    ),
                    "provider_usage_observation_count": (
                        self.oauth_usage_observations_per_life
                    ),
                    "maximum_provider_input_tokens": 1_000,
                    "latest_provider_usage": (
                        usage_rows[life][-1] if usage_rows[life] else None
                    ),
                    "phase_provider_usage_observations": {
                        "S0": min(1, self.oauth_usage_observations_per_life),
                        "S1": max(
                            0,
                            self.oauth_usage_observations_per_life - 1,
                        ),
                    },
                    "complete": True,
                },
                "oauth_provider_usage_observations": usage_rows[life],
                "logical_provider_turn_start_count": self.logical_requests_per_life,
                "logical_assistant_response_count": self.logical_requests_per_life,
                "logical_assistant_error_response_count": 0,
                "unmatched_logical_provider_turn_count": 0,
                "provider_accounting_complete": True,
                "classification": "COMPLETED_TWO_PHASE",
                "failure": None,
                "same_session_across_phases": True,
                "life_wall_clock": {
                    "schema": "PMW_PI_LIFE_WALL_CLOCK_1",
                    "clock": "MONOTONIC",
                    "timer_start_boundary": (
                        "IMMEDIATELY_BEFORE_S0_PHASE_EXECUTION"
                    ),
                    "timer_end_boundary": (
                        "S1_PHASE_RECEIPT_OR_EARLIER_TERMINAL_FAILURE"
                    ),
                    "post_terminal_cleanup_excluded": True,
                    "budget_ms": 15_600_000,
                    "timer_armed": True,
                    "deadline_triggered": False,
                    "trigger": None,
                    "elapsed_ms": 3,
                    "remaining_ms": 15_599_997,
                    "within_budget": True,
                    "watchdog_cleanup_failure": None,
                    "phase_timings": [
                        {
                            "phase": "S0",
                            "phase_budget_ms": 2_400_000,
                            "life_elapsed_ms_at_start": 0,
                            "life_remaining_ms_at_start": 15_600_000,
                            "effective_budget_ms_at_start": 2_400_000,
                            "outcome": "COMPLETED",
                            "elapsed_ms": 1,
                            "life_elapsed_ms_at_end": 1,
                            "failure_code": None,
                        },
                        {
                            "phase": "S1",
                            "phase_budget_ms": 13_200_000,
                            "life_elapsed_ms_at_start": 2,
                            "life_remaining_ms_at_start": 15_599_998,
                            "effective_budget_ms_at_start": 13_200_000,
                            "outcome": "COMPLETED",
                            "elapsed_ms": 1,
                            "life_elapsed_ms_at_end": 3,
                            "failure_code": None,
                        },
                    ],
                },
            }
            for life in self.assembly.sessions
        }
        if self.invalid_wall_receipt:
            failed_life = next(iter(final))
            final[failed_life]["life_wall_clock"]["budget_ms"] = 15_600_001
        if self.final_failure:
            failed_life = next(iter(final))
            final[failed_life]["classification"] = "RUNTIME_FAILURE"
            final[failed_life]["failure"] = {
                "code": "WORKSPACE_AUDIT_FAILED",
                "detail": "fixture final audit failure",
            }
            final[failed_life]["same_session_across_phases"] = False
        failures: dict[str, dict[str, str]] = {}
        if self.wave_failure:
            failed_life = next(iter(final))
            failure = {
                "code": "PROVIDER_TERMINAL_FAILURE",
                "detail": "fixture terminal provider failure",
            }
            failures[failed_life] = failure
            final[failed_life]["classification"] = failure["code"]
            final[failed_life]["failure"] = failure
            final[failed_life]["same_session_across_phases"] = False
        barrier_release: dict[str, object] = {
            "schema": "PMW_FRONTIER_RELEASED_BALLOT_SET_1",
            "barrier_release_ref": "admission/sha256/" + "1" * 64,
            "ballot_set_sha256": "2" * 64,
            "snapshot_ref": "snapshot/sha256/" + "3" * 64,
            "ballots": [
                {
                    "life_id": life,
                    "primary_target_id": (
                        self.fixed_target_id
                        if self.fixed_target_id is not None
                        else "degree-diameter-3-9-record"
                    ),
                }
                for life in self.assembly.sessions
            ]
        }
        self.assembly.released_ballots = json.loads(json.dumps(barrier_release))
        self.assembly.world.phase = "S1_LIVE_RESEARCH"
        self.assembly.world.barrier_release_ref = barrier_release[
            "barrier_release_ref"
        ]
        if self.fixed_target_id is not None:
            life = next(iter(self.assembly.sessions))
            fixed = self.fixed_target_id
            self.assembly.world.host_records = lambda: [
                {
                    "content": {
                        "schema": "PMW_FRONTIER_ROUTE_COMMIT_1",
                        "life_id": life,
                        "decision": "KEEP_PRIMARY",
                        "target_id": fixed,
                    }
                },
                {
                    "content": {
                        "schema": "PMW_FRONTIER_RESEARCH_UPDATE_1",
                        "life_id": life,
                        "target_id": fixed,
                        "update_kind": "FINAL_HANDOFF",
                    }
                },
            ]
        for life in self.assembly.sessions:
            self.assembly.phase_states[life] = (
                "LIFE_FAILED" if life in failures else "LIFE_FINAL"
            )
        now = "2026-08-14T00:00:00Z"
        value = {
            "schema": "PMW_FRONTIER_TWO_PHASE_WAVE_RECEIPT_1",
            "campaign_id": "fixture-frontier-campaign",
            "started_at": now,
            "ended_at": now,
            "life_ids": list(self.assembly.sessions),
            "persistent_session_count": len(self.assembly.sessions),
            "retry_count": 0,
            "replacement_count": 0,
            "automatic_compaction": False,
            "host_summary": False,
            "profile_results": {
                life: {"status": "PASS"} for life in self.assembly.sessions
            },
            "s0_results": {
                life: {"status": "PASS"} for life in self.assembly.sessions
            },
            "barrier_release": barrier_release,
            "s1_results": {
                life: {"status": "PASS"} for life in self.assembly.sessions
            },
            "failures": failures,
            "final_results": final,
            "life_wall_clocks": {
                life: row["life_wall_clock"] for life, row in final.items()
            },
            "phase_gate_final": self.assembly.phase_gate.snapshot(),
            "world_snapshot_ref": self.assembly.world.current_snapshot_ref(),
            "world_audit": self.assembly.world.audit(),
        }
        if self.wave_mutation == "missing_world_audit":
            value.pop("world_audit")
        elif self.wave_mutation == "extra_field":
            value["unexpected"] = True
        elif self.wave_mutation == "invalid_world_audit":
            value["world_audit"] = {**value["world_audit"], "valid": False}
        elif self.wave_mutation == "snapshot_mismatch":
            value["world_snapshot_ref"] = "snapshot/sha256/" + "b" * 64
        elif self.wave_mutation == "phase_mismatch":
            life = next(iter(self.assembly.sessions))
            value["phase_gate_final"][life] = "S1_ACTIVE"
        elif self.wave_mutation == "foreign_failure":
            value["failures"]["foreign-life"] = {
                "code": "PROVIDER_TERMINAL_FAILURE",
                "detail": "foreign fixture life",
            }
        elif self.wave_mutation == "foreign_s0_result":
            value["s0_results"]["foreign-life"] = {"status": "PASS"}
        elif self.wave_mutation == "barrier_mismatch":
            value["barrier_release"] = {
                **value["barrier_release"],
                "ballot_set_sha256": "4" * 64,
            }
        elif self.wave_mutation == "barrier_foreign_ballot":
            value["barrier_release"] = {
                **value["barrier_release"],
                "ballots": [
                    *value["barrier_release"]["ballots"],
                    {"life_id": "foreign-life", "primary_target_id": "erdos-64"},
                ],
            }
        elif self.wave_mutation == "invalid_snapshot_type":
            value["world_snapshot_ref"] = 7
        elif self.wave_mutation == "empty_s0_results":
            value["s0_results"] = {}
        elif self.wave_mutation == "empty_s1_results":
            value["s1_results"] = {}
        elif self.wave_mutation == "cross_life_accounting_cancellation":
            first_life, second_life = sorted(self.assembly.sessions)[:2]
            for field in (
                "provider_request_attempt_count",
                "provider_response_count",
            ):
                value["final_results"][first_life][field] = 1
                value["final_results"][second_life][field] = 3
        elif self.wave_mutation == "finite_float_measurement":
            first_life = next(iter(self.assembly.sessions))
            value["final_results"][first_life]["runtime_measurements"] = {
                "cost": 0.42976400000000003,
                "percent": 10.756720430107528,
            }
        elif self.wave_mutation == "over_cap_provider_usage":
            failed_life = next(iter(self.assembly.sessions))
            row = value["final_results"][failed_life]
            observation = row["oauth_provider_usage_observations"][0]
            observation["provider_uncached_input_tokens"] = 360_000
            observation["provider_input_tokens"] = 360_000
            observation["provider_total_tokens"] = (
                360_000 + observation["provider_output_tokens"]
            )
            row["oauth_provider_usage_accounting"][
                "maximum_provider_input_tokens"
            ] = 360_000
        write_json(self.spec.run_root / "evidence" / "wave.json", value)
        if self.wave_mutation == "non_json_return":
            value["failures"] = {"not-json": {1}}
        if self.wave_mutation == "fresh_world_drift":
            prior = self.assembly.world.audit()
            self.assembly.world.audit = lambda: {
                **prior,
                "counts": {"admissions": prior["counts"]["admissions"] + 1},
            }
        if self.poison_run_tree:
            os.mkfifo(self.spec.run_root / "unsafe-evidence-fifo")
        return value


class LaunchBoundaryTests(unittest.TestCase):
    def test_m04_rejects_direct_m01_world_import(self) -> None:
        campaign_root = Path(__file__).resolve().parents[1]
        spec = LaunchSpec.from_manifest(campaign_root, "M04")
        manifest = json.loads((campaign_root / "campaign.json").read_bytes())
        manifest["treatments"]["M04"]["imports_m01_world"] = True

        with self.assertRaises(LaunchError) as raised:
            _validate_campaign_treatment(spec, manifest)

        self.assertEqual(raised.exception.code, "M01_M02_ISOLATION_INVALID")

    def test_frozen_workspace_limit_record_matches_production_producer(
        self,
    ) -> None:
        self.assertEqual(
            WorkspaceQuotaLimits().record(),
            FROZEN_WORKSPACE_LIMIT_RECORD,
        )

    def test_control_json_accepts_finite_runtime_measurements_only(self) -> None:
        selected = _strict_json_raw(
            b'{"cost":0.42976400000000003,"percent":10.75}',
            label="runtime evidence",
        )
        self.assertEqual(selected["percent"], 10.75)
        for raw in (
            b'{"value":NaN}',
            b'{"value":Infinity}',
            b'{"value":1e9999}',
            b'{"value":1,"value":2}',
        ):
            with self.subTest(raw=raw), self.assertRaises(LaunchError) as raised:
                _strict_json_raw(raw, label="runtime evidence")
            self.assertEqual(raised.exception.code, "INVALID_CONTROL_JSON")

    def test_run_evidence_tree_hash_accepts_empty_regular_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-empty-evidence-") as raw:
            root = Path(raw)
            (root / "empty.stderr").write_bytes(b"")
            (root / "nonempty.json").write_bytes(b"{}\n")
            observed = _tree_sha256(root)
            self.assertRegex(observed, r"^[0-9a-f]{64}$")
            self.assertEqual(observed, _tree_sha256(root))

    def test_emergency_finish_budget_covers_bounded_cleanup_chain(self) -> None:
        self.assertEqual(EMERGENCY_FINISH_TIMEOUT_SECONDS, 150.0)

    def test_build_authorization_matches_launch_authorization_schema(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-schema-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = LaunchSpec.from_manifest(fixture.root, "M01")
            now = datetime.now(timezone.utc) - timedelta(seconds=1)
            consent = consent_template(
                spec,
                acknowledges_openai_account_usage=True,
                issued_at=now,
                expires_at=now + timedelta(hours=4),
            )
            write_json(spec.billing_consent_path, consent, owner=True)

            authorization = build_authorization(spec)
            schema = json.loads(
                (
                    Path(__file__).parents[1]
                    / "schemas"
                    / "launch-authorization.schema.json"
                ).read_bytes()
            )
            assert_json_schema_instance(self, authorization, schema)
            isolation_contract = schema["$defs"]["isolation"]
            self.assertEqual(
                set(isolation_contract["required"]),
                set(isolation_contract["properties"]),
            )

            receipt_contract = schema["$defs"]["verifierReceipt"]
            self.assertEqual(len(authorization["verifier_receipts"]), 14)
            self.assertEqual(
                {
                    frozenset(receipt)
                    for receipt in authorization["verifier_receipts"]
                },
                {frozenset(receipt_contract["required"])},
            )

    def assert_schema_safe_terminal_settlement(
        self,
        spec: LaunchSpec,
        *,
        settlement_path: Path | None = None,
    ) -> dict[str, object]:
        """Check the schema bounds touched by hostile terminal projections.

        The repository deliberately has no runtime JSON-Schema dependency, so
        this helper reads the authoritative schema and checks its exact top-level
        and runtime-accounting shapes plus the formerly unsafe projected fields.
        """

        path = spec.settlement_path if settlement_path is None else settlement_path
        self.assertIsInstance(path, Path)
        settlement = json.loads(path.read_bytes())
        schema = json.loads(
            (Path(__file__).parents[1] / "schemas" / "launch-settlement.schema.json")
            .read_bytes()
        )
        self.assertEqual(set(settlement), set(schema["required"]))
        self.assertEqual(settlement["outcome"], "TERMINAL_FAILURE")
        json.dumps(settlement, ensure_ascii=False, allow_nan=False)

        snapshot_ref = settlement["world_snapshot_ref"]
        if snapshot_ref is not None:
            self.assertIs(type(snapshot_ref), str)
            self.assertRegex(snapshot_ref, r"^snapshot/sha256/[0-9a-f]{64}$")
        self.assertIs(type(settlement["wave_failures"]), dict)

        controller = settlement["controller_failure"]
        if controller is not None:
            self.assertEqual(set(controller), {"code", "type"})
            self.assertIs(type(controller["code"]), str)
            self.assertRegex(controller["code"], r"^[A-Z][A-Z0-9_]{1,127}$")
            self.assertIs(type(controller["type"]), str)
            self.assertTrue(1 <= len(controller["type"]) <= 200)

        runtime_schema = schema["properties"]["runtime_accounting"]
        runtime = settlement["runtime_accounting"]
        self.assertEqual(set(runtime), set(runtime_schema["required"]))
        for field, rule in runtime_schema["properties"].items():
            observed = runtime[field]
            if "const" in rule:
                self.assertEqual(observed, rule["const"], field)
            if rule.get("type") == "integer":
                self.assertIs(type(observed), int, field)
                self.assertGreaterEqual(observed, rule.get("minimum", observed), field)
                self.assertLessEqual(observed, rule.get("maximum", observed), field)
            elif rule.get("type") == "boolean":
                self.assertIs(type(observed), bool, field)

        for field in ("resource_accounting", "coordination_accounting"):
            observed = settlement[field]
            expected = schema["properties"][field]
            self.assertIs(type(observed), dict)
            self.assertEqual(set(observed), set(expected["required"]))
        return settlement

    def test_consumption_confirmation_names_actual_provider_request_budget(self) -> None:
        self.assertEqual(
            _confirmation("C0"),
            "CONSUME-C0-ONCE-UP-TO-516-PRE-HTTP-GENERATION-REQUEST-ATTEMPTS",
        )
        self.assertEqual(
            _confirmation("M01"),
            "CONSUME-M01-ONCE-UP-TO-2064-PRE-HTTP-GENERATION-REQUEST-ATTEMPTS",
        )
        self.assertEqual(
            _confirmation("M02"),
            "CONSUME-M02-ONCE-UP-TO-2064-PRE-HTTP-GENERATION-REQUEST-ATTEMPTS",
        )

    def test_missing_authorization_stops_before_runtime_factory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = LaunchSpec.from_manifest(fixture.root, "M01")
            calls = 0

            def factory():
                nonlocal calls
                calls += 1
                raise AssertionError("must not assemble")

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(spec, runtime_factory=factory)
                )
            self.assertEqual(raised.exception.code, "NO_LAUNCH_AUTHORIZATION")
            self.assertEqual(calls, 0)
            self.assertFalse(spec.consumption_path.exists())

    def test_authorization_binds_exact_modes_lives_budget_and_controls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            c0 = fixture.authorize("C0")
            m01 = fixture.authorize("M01")
            m02 = fixture.authorize("M02")
            c0_preflight = preflight_authorized_launch(c0)
            m01_preflight = preflight_authorized_launch(m01)
            m02_preflight = preflight_authorized_launch(m02)
            self.assertEqual(
                m02_preflight["schema"],
                "PMW_FRONTIER_AUTHORIZED_LAUNCH_PREFLIGHT_5",
            )
            self.assertEqual(c0_preflight["maximum_host_phase_prompts_total"], 2)
            self.assertEqual(
                c0_preflight["maximum_provider_request_attempts_total"], 516
            )
            self.assertEqual(c0_preflight["life_ids"], ["c0-a"])
            self.assertEqual(m01_preflight["maximum_host_phase_prompts_total"], 8)
            self.assertEqual(
                m01_preflight["maximum_provider_request_attempts_total"], 2064
            )
            self.assertEqual(m01_preflight["context_input_operational_cap"], 360_000)
            self.assertEqual(
                m01_preflight["context_input_gate_method"],
                "FULL_PAYLOAD_THEN_PROVIDER_BASELINE_PLUS_MONOTONE_SUFFIX_BOUND",
            )
            self.assertEqual(
                m01_preflight["provider_usage_measurement_authority"],
                "OPENAI_CODEX_PROVIDER_REPORTED_USAGE",
            )
            self.assertEqual(
                m01_preflight["provider_request_measurement_point"],
                "AWAITED_PRE_HTTP_DISPATCH_AFTER_CONTEXT_GATE_BEFORE_CLIENT_REQUEST",
            )
            self.assertEqual(
                m01_preflight["provider_request_cap_enforcement"],
                "PRE_HTTP_HOOK_APPENDS_BUDGET_BLOCKED_ABORTS_AND_RETURNS_BLOCKED_PAYLOAD",
            )
            self.assertEqual(
                m01_preflight["life_ids"],
                ["m01-a", "m01-b", "m01-c", "m01-d"],
            )
            self.assertEqual(
                m02_preflight["life_ids"],
                ["m02-a", "m02-b", "m02-c", "m02-d"],
            )
            self.assertEqual(
                m02_preflight["maximum_provider_request_attempts_total"], 2064
            )
            m01_authorization = json.loads(m01.authorization_path.read_bytes())
            m01_consent = json.loads(m01.billing_consent_path.read_bytes())
            m02_authorization = json.loads(m02.authorization_path.read_bytes())
            m02_consent = json.loads(m02.billing_consent_path.read_bytes())
            for receipt in (
                m01_authorization, m01_consent,
                m02_authorization, m02_consent,
            ):
                self.assertEqual(
                    receipt["budget"]["provider_request_measurement_point"],
                    "AWAITED_PRE_HTTP_DISPATCH_AFTER_CONTEXT_GATE_BEFORE_CLIENT_REQUEST",
                )
                self.assertEqual(
                    receipt["budget"]["provider_request_cap_enforcement"],
                    "PRE_HTTP_HOOK_APPENDS_BUDGET_BLOCKED_ABORTS_AND_RETURNS_BLOCKED_PAYLOAD",
                )
                self.assertEqual(
                    receipt["budget"]["context_input_operational_cap"],
                    360_000,
                )
                self.assertEqual(
                    receipt["budget"]["context_input_gate_semantics"],
                    "CONSERVATIVE_INPUT_UPPER_BOUND_MUST_BE_STRICTLY_LESS_THAN_OPERATIONAL_CAP_BEFORE_DISPATCH",
                )
                self.assertEqual(
                    receipt["budget"]["provider_usage_measurement_authority"],
                    "OPENAI_CODEX_PROVIDER_REPORTED_USAGE",
                )
                self.assertTrue(
                    receipt["budget"]["provider_usage_post_response_required"]
                )
                self.assertFalse(
                    receipt["budget"]["backend_capacity_canary_required"]
                )
                self.assertFalse(
                    receipt["budget"]["backend_capacity_observed_before_launch"]
                )
                self.assertFalse(receipt["budget"]["route_acceptance_claimed"])
                self.assertTrue(
                    receipt["budget"]["catalog_limits_are_treatment_configuration"]
                )
                self.assertEqual(
                    receipt["budget"]["maximum_workspace_total_bytes_per_life"],
                    4_294_967_296,
                )
                self.assertEqual(
                    receipt["budget"]["workspace_audit_interval_milliseconds"],
                    500,
                )
                self.assertEqual(
                    receipt["budget"]["maximum_retained_tool_output_bytes_per_life"],
                    67_108_864,
                )
                self.assertEqual(
                    receipt["budget"]["maximum_runtime_cache_total_bytes_per_life"],
                    1_073_741_824,
                )
                self.assertEqual(
                    receipt["provider_profile"]["thinking"], "max"
                )
                self.assertEqual(
                    receipt["provider_profile"]["provider_reasoning_effort"],
                    "max",
                )
            self.assertTrue(m01_consent["acknowledges_openai_account_usage"])
            self.assertTrue(
                m01_consent["acknowledges_provider_request_attempt_budget"]
            )
            self.assertTrue(
                m01_consent["acknowledges_unverified_account_route_capacity"]
            )
            self.assertEqual(
                m01_authorization["context_authority"]["sha256"],
                fixture.context_authority_sha,
            )
            self.assertEqual(
                m01_authorization["context_safety"]["sha256"],
                fixture.context_safety_sha,
            )
            self.assertEqual(
                m01_authorization["pi_runtime"][
                    "configured_context_window_tokens"
                ],
                1_050_000,
            )
            self.assertEqual(len(m01_authorization["verifier_receipts"]), 14)
            self.assertEqual(
                m01_authorization["pi_credential"]["sha256"], fixture.credential_sha
            )
            self.assertEqual(
                m01_authorization["pi_credential"]["account_id_sha256"],
                fixture.account_id_sha,
            )
            self.assertFalse(
                m01_authorization["isolation"]["m01_imports_c0_world"]
            )
            self.assertFalse(
                m02_authorization["isolation"]["m02_imports_c0_world"]
            )
            self.assertFalse(
                m02_authorization["isolation"]["m02_imports_m01_world"]
            )
            self.assertRegex(
                m01_authorization["authorization_ref"],
                r"^launch-authorization/sha256/",
            )
            self.assertRegex(
                m02_authorization["authorization_ref"],
                r"^launch-authorization/sha256/",
            )

    def test_false_or_stale_billing_consent_cannot_authorize(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0", acknowledgement=False)
            with self.assertRaises(LaunchError) as raised:
                build_authorization(spec)
            self.assertEqual(raised.exception.code, "BILLING_CONSENT_INVALID")

        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = LaunchSpec.from_manifest(fixture.root, "M02")
            now = datetime.now(timezone.utc) - timedelta(seconds=1)
            consent = consent_template(
                spec,
                acknowledges_openai_account_usage=True,
                issued_at=now,
                expires_at=now + timedelta(hours=4),
            )
            consent["acknowledges_unverified_account_route_capacity"] = False
            write_json(spec.billing_consent_path, consent, owner=True)
            with self.assertRaises(LaunchError) as raised:
                build_authorization(spec)
            self.assertEqual(raised.exception.code, "BILLING_CONSENT_INVALID")

    def test_credential_or_campaign_drift_invalidates_authorization(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")
            credential = json.loads((fixture.config / "auth.json").read_bytes())
            credential["openai-codex"]["refresh"] = "fixture-refresh-drift"
            write_json(fixture.config / "auth.json", credential, owner=True)
            with self.assertRaises(LaunchError) as raised:
                preflight_authorized_launch(spec)
            self.assertEqual(raised.exception.code, "BILLING_CONSENT_INVALID")

        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")
            (fixture.root / "campaign.json").write_bytes(fixture.manifest_raw + b" ")
            with self.assertRaises(LaunchError) as raised:
                preflight_authorized_launch(spec)
            self.assertEqual(raised.exception.code, "CAMPAIGN_NOT_CLEAN_COMMITTED")

    def test_context_authority_or_safety_drift_blocks_authorization(self) -> None:
        for relative, mutation in (
            (CONTEXT_AUTHORITY_RELATIVE_PATH, "route_acceptance"),
            (CONTEXT_SAFETY_RELATIVE_PATH, "derived_threshold"),
        ):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = LaunchSpec.from_manifest(fixture.root, "C0")
                now = datetime.now(timezone.utc) - timedelta(seconds=1)
                consent = consent_template(
                    spec,
                    acknowledges_openai_account_usage=True,
                    issued_at=now,
                    expires_at=now + timedelta(hours=4),
                )
                write_json(spec.billing_consent_path, consent, owner=True)

                path = fixture.root / relative
                value = json.loads(path.read_bytes())
                if mutation == "route_acceptance":
                    value["route_capacity"]["acceptance_claimed"] = True
                else:
                    value["thresholds"]["checkpoint_tokens"] = 794_001
                write_json(path, value)
                git(fixture.root, "add", relative)
                git(fixture.root, "commit", "-q", "-m", f"drift {mutation}")

                with self.assertRaises(LaunchError) as raised:
                    build_authorization(spec)
                self.assertEqual(raised.exception.code, "CONTEXT_AUTHORITY_INVALID")

    def test_pi_runtime_binding_or_profile_drift_blocks_m01(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")
            fixture.node.write_bytes(b"node drift\n")
            with self.assertRaises(LaunchError) as raised:
                preflight_authorized_launch(spec)
            self.assertEqual(raised.exception.code, "BILLING_CONSENT_INVALID")

        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")
            models = json.loads((fixture.config / "models.json").read_bytes())
            models["providers"]["openai-codex"]["modelOverrides"][
                "gpt-5.6-sol"
            ]["contextWindow"] = 1_049_999
            write_json(fixture.config / "models.json", models, owner=True)
            with self.assertRaises(LaunchError) as raised:
                preflight_authorized_launch(spec)
            self.assertEqual(raised.exception.code, "PI_RUNTIME_BINDING_INVALID")

    def test_m01_success_consumes_once_and_seals_settlement(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")
            assembly_holder: list[FakeAssembly] = []

            def runtime_factory() -> FakeAssembly:
                assembly = FakeAssembly(fixture, spec)
                assembly_holder.append(assembly)
                return assembly

            settlement = asyncio.run(
                launch_authorized_treatment(
                    spec,
                    runtime_factory=runtime_factory,
                    coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                        selected, assembly  # type: ignore[arg-type]
                    ),
                )
            )
            self.assertEqual(settlement["outcome"], "COMPLETED")
            self.assertEqual(
                settlement["runtime_accounting"]["host_phase_prompts"], 8
            )
            self.assertEqual(
                settlement["runtime_accounting"]["provider_request_attempts"], 8
            )
            self.assertTrue(settlement["runtime_accounting"]["complete"])
            self.assertEqual(
                settlement["coordination_accounting"]["status"], "PASS"
            )
            self.assertEqual(
                set(settlement["coordination_accounting"]["life_results"]),
                {"m01-a", "m01-b", "m01-c", "m01-d"},
            )
            self.assertTrue(spec.consumption_path.is_file())
            consumption = json.loads(spec.consumption_path.read_bytes())
            self.assertEqual(
                consumption["provider_request_measurement_point"],
                "AWAITED_PRE_HTTP_DISPATCH_AFTER_CONTEXT_GATE_BEFORE_CLIENT_REQUEST",
            )
            self.assertEqual(
                consumption["context_input_operational_cap"], 360_000
            )
            self.assertEqual(
                consumption["context_input_gate_method"],
                "FULL_PAYLOAD_THEN_PROVIDER_BASELINE_PLUS_MONOTONE_SUFFIX_BOUND",
            )
            self.assertEqual(
                consumption["provider_usage_measurement_authority"],
                "OPENAI_CODEX_PROVIDER_REPORTED_USAGE",
            )
            self.assertEqual(
                settlement["runtime_accounting"][
                    "oauth_provider_usage_observations"
                ],
                8,
            )
            self.assertEqual(
                settlement["runtime_accounting"][
                    "maximum_provider_input_tokens"
                ],
                1_000,
            )
            self.assertTrue(spec.settlement_path.is_file())
            self.assertTrue(assembly_holder[0].live_launch_authorized)
            self.assertTrue(assembly_holder[0].closed)
            self.assertEqual(assembly_holder[0].identity_checks, 2)
            for life_id, config in assembly_holder[0].configs.items():
                self.assertEqual(
                    config.provider_transport_audit_path,
                    spec.run_root
                    / "evidence"
                    / life_id
                    / f"{life_id}.provider-transport.jsonl",
                )
            calls = 0

            def forbidden_factory():
                nonlocal calls
                calls += 1
                raise AssertionError

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(spec, runtime_factory=forbidden_factory)
                )
            self.assertEqual(raised.exception.code, "AUTHORIZATION_ALREADY_CONSUMED")
            self.assertEqual(calls, 0)

    def test_finite_float_wave_is_read_and_settled_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")
            settlement = asyncio.run(
                launch_authorized_treatment(
                    spec,
                    runtime_factory=lambda: FakeAssembly(fixture, spec),
                    coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                        selected,
                        assembly,  # type: ignore[arg-type]
                        wave_mutation="finite_float_measurement",
                    ),
                )
            )
            self.assertEqual(settlement["outcome"], "COMPLETED")
            persisted = json.loads(
                (spec.run_root / "evidence" / "wave.json").read_bytes()
            )
            first_life = settlement["life_ids"][0]
            measurements = persisted["final_results"][first_life][
                "runtime_measurements"
            ]
            self.assertEqual(measurements["cost"], 0.42976400000000003)
            self.assertEqual(measurements["percent"], 10.756720430107528)

    def test_failure_after_consumption_is_terminal_and_settled(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")
            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=lambda: FakeAssembly(fixture, spec),
                        coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                            selected, assembly, fail=True  # type: ignore[arg-type]
                        ),
                    )
                )
            self.assertEqual(raised.exception.code, "AUTHORIZED_TREATMENT_TERMINATED")
            settlement = json.loads(spec.settlement_path.read_bytes())
            self.assertEqual(settlement["outcome"], "TERMINAL_FAILURE")
            self.assertTrue(spec.consumption_path.exists())

    def test_post_consumption_budget_mutation_cannot_prevent_terminal_settlement(
        self,
    ) -> None:
        for mutation in ("clear", "tamper"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("C0")
                original_budget = json.loads(spec.authorization_path.read_bytes())[
                    "budget"
                ]
                mutation_outcomes: list[str] = []

                class BudgetMutatingCoordinator(FakeCoordinator):
                    def __init__(self, *args: object, budget: object, **kwargs: object) -> None:
                        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
                        self.boundary_budget = budget

                    async def run(self) -> dict[str, object]:
                        try:
                            if mutation == "clear":
                                self.boundary_budget.clear()  # type: ignore[attr-defined]
                            else:
                                self.boundary_budget[
                                    "maximum_host_phase_prompts_total"
                                ] = "tampered"  # type: ignore[index]
                                self.boundary_budget["unexpected"] = True  # type: ignore[index]
                            mutation_outcomes.append(mutation)
                        except BaseException:
                            # An immutable boundary is an equally valid defense.
                            mutation_outcomes.append("blocked")
                        raise RuntimeError("post-consumption budget mutation")

                def coordinator_factory(
                    selected: LaunchSpec,
                    auth: object,
                    assembly: FakeAssembly,
                ) -> FakeCoordinator:
                    boundary = getattr(auth, "boundary")
                    return BudgetMutatingCoordinator(
                        selected,
                        assembly,
                        budget=boundary.budget,
                        fixed_target_id=boundary.fixed_target_id,
                    )

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=lambda: FakeAssembly(fixture, spec),
                            coordinator_factory=coordinator_factory,
                        )
                    )
                self.assertEqual(
                    raised.exception.code,
                    "AUTHORIZED_TREATMENT_TERMINATED",
                )
                self.assertEqual(len(mutation_outcomes), 1)
                self.assertIn(mutation_outcomes[0], {mutation, "blocked"})
                settlement = self.assert_schema_safe_terminal_settlement(spec)
                self.assertEqual(settlement["authorized_budget"], original_budget)
                self.assertTrue(spec.consumption_path.exists())

    def test_post_consumption_sessions_corruption_cannot_prevent_terminal_settlement(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")

            class SessionCorruptingCoordinator(FakeCoordinator):
                async def run(self) -> dict[str, object]:
                    self.assembly.sessions = None  # type: ignore[assignment]
                    raise RuntimeError("post-consumption sessions corruption")

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=lambda: FakeAssembly(fixture, spec),
                        coordinator_factory=lambda selected, auth, assembly: SessionCorruptingCoordinator(
                            selected,
                            assembly,  # type: ignore[arg-type]
                            fixed_target_id=auth.boundary.fixed_target_id,
                        ),
                    )
                )
            self.assertEqual(
                raised.exception.code,
                "AUTHORIZED_TREATMENT_TERMINATED",
            )
            settlement = self.assert_schema_safe_terminal_settlement(spec)
            self.assertEqual(
                settlement["controller_failure"],
                {"code": "HOST_RUNTIME_ERROR", "type": "RuntimeError"},
            )
            self.assertTrue(spec.consumption_path.exists())

    def test_post_consumption_launch_spec_path_mutation_uses_original_paths(
        self,
    ) -> None:
        for mutate_run_root in (False, True):
            with self.subTest(mutate_run_root=mutate_run_root), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("C0")
                original_settlement_path = spec.settlement_path
                original_consumption_path = spec.consumption_path

                class SpecPathMutatingCoordinator(FakeCoordinator):
                    async def run(self) -> dict[str, object]:
                        self.spec.__dict__["settlement_path"] = None
                        if mutate_run_root:
                            self.spec.__dict__["run_root"] = None
                        raise RuntimeError("post-consumption LaunchSpec path mutation")

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=lambda: FakeAssembly(fixture, spec),
                            coordinator_factory=lambda selected, auth, assembly: SpecPathMutatingCoordinator(
                                selected,
                                assembly,  # type: ignore[arg-type]
                                fixed_target_id=auth.boundary.fixed_target_id,
                            ),
                        )
                    )
                self.assertEqual(
                    raised.exception.code,
                    "AUTHORIZED_TREATMENT_TERMINATED",
                )
                settlement = self.assert_schema_safe_terminal_settlement(
                    spec,
                    settlement_path=original_settlement_path,
                )
                self.assertEqual(
                    settlement["controller_failure"],
                    {"code": "HOST_RUNTIME_ERROR", "type": "RuntimeError"},
                )
                self.assertTrue(original_consumption_path.exists())

    def test_falsey_or_truth_raising_base_exception_cannot_escape_terminal_settlement(
        self,
    ) -> None:
        for truth_behavior in ("false", "raise"):
            with self.subTest(truth_behavior=truth_behavior), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("C0")
                truth_checks: list[str] = []

                class HostileTruthError(BaseException):
                    def __bool__(self) -> bool:
                        truth_checks.append(truth_behavior)
                        if truth_behavior == "raise":
                            raise RuntimeError("exception truth value must not be read")
                        return False

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=lambda: FakeAssembly(fixture, spec),
                            coordinator_factory=lambda selected, auth, assembly: FakeCoordinator(
                                selected,
                                assembly,  # type: ignore[arg-type]
                                fixed_target_id=auth.boundary.fixed_target_id,
                                failure_exception=HostileTruthError(
                                    "hostile exception truth value"
                                ),
                            ),
                        )
                    )
                self.assertEqual(
                    raised.exception.code,
                    "AUTHORIZED_TREATMENT_TERMINATED",
                )
                self.assertEqual(truth_checks, [])
                settlement = self.assert_schema_safe_terminal_settlement(spec)
                self.assertEqual(
                    settlement["controller_failure"],
                    {"code": "HOST_RUNTIME_ERROR", "type": "HostileTruthError"},
                )
                self.assertTrue(spec.consumption_path.exists())

    def test_consumption_fsync_failure_still_seals_without_running_coordinator(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            assembly_holder: list[FakeAssembly] = []
            coordinator_holder: list[FakeCoordinator] = []

            class CountingCoordinator(FakeCoordinator):
                run_calls = 0

                async def run(self) -> dict[str, object]:
                    self.run_calls += 1
                    return await super().run()

            def runtime_factory() -> FakeAssembly:
                assembly = FakeAssembly(fixture, spec)
                assembly_holder.append(assembly)
                return assembly

            def coordinator_factory(
                selected: LaunchSpec,
                auth: object,
                assembly: FakeAssembly,
            ) -> FakeCoordinator:
                boundary = getattr(auth, "boundary")
                coordinator = CountingCoordinator(
                    selected,
                    assembly,
                    fixed_target_id=boundary.fixed_target_id,
                )
                coordinator_holder.append(coordinator)
                return coordinator

            real_fsync = os.fsync
            fsync_calls = 0

            def fail_first_fsync(descriptor: int) -> None:
                nonlocal fsync_calls
                fsync_calls += 1
                if fsync_calls == 1:
                    raise OSError("injected consumption fsync failure")
                real_fsync(descriptor)

            with mock.patch("host.launch.os.fsync", side_effect=fail_first_fsync):
                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=runtime_factory,
                            coordinator_factory=coordinator_factory,
                        )
                    )
            self.assertEqual(
                raised.exception.code,
                "AUTHORIZATION_CONSUMPTION_PERSISTENCE_FAILED",
            )
            self.assertGreaterEqual(fsync_calls, 2)
            self.assertEqual(len(coordinator_holder), 1)
            self.assertEqual(coordinator_holder[0].run_calls, 0)
            self.assertEqual(len(assembly_holder), 1)
            self.assertEqual(assembly_holder[0].model_calls, 0)
            self.assertEqual(assembly_holder[0].network_calls, 0)
            self.assertTrue(spec.consumption_path.exists())
            consumption = json.loads(spec.consumption_path.read_bytes())
            self.assertEqual(consumption["status"], "STARTED")
            settlement = self.assert_schema_safe_terminal_settlement(spec)
            self.assertEqual(
                settlement["controller_failure"],
                {
                    "code": "AUTHORIZATION_CONSUMPTION_PERSISTENCE_FAILED",
                    "type": "LaunchError",
                },
            )

    def test_post_consumption_clock_failure_uses_consumed_at_for_settlement(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            coordinator_holder: list[FakeCoordinator] = []
            consumed_at = "2026-08-14T12:34:56Z"
            clock_calls = 0

            class CountingCoordinator(FakeCoordinator):
                run_calls = 0

                async def run(self) -> dict[str, object]:
                    self.run_calls += 1
                    return await super().run()

            def coordinator_factory(
                selected: LaunchSpec,
                auth: object,
                assembly: FakeAssembly,
            ) -> FakeCoordinator:
                boundary = getattr(auth, "boundary")
                coordinator = CountingCoordinator(
                    selected,
                    assembly,
                    fixed_target_id=boundary.fixed_target_id,
                )
                coordinator_holder.append(coordinator)
                return coordinator

            def fail_after_consumed_at() -> str:
                nonlocal clock_calls
                clock_calls += 1
                if clock_calls == 1:
                    return consumed_at
                raise OSError("injected post-consumption clock failure")

            with mock.patch(
                "host.launch._utc_now",
                side_effect=fail_after_consumed_at,
            ):
                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=lambda: FakeAssembly(fixture, spec),
                            coordinator_factory=coordinator_factory,
                        )
                    )
            self.assertEqual(
                raised.exception.code,
                "AUTHORIZED_TREATMENT_TERMINATED",
            )
            self.assertGreaterEqual(clock_calls, 3)
            self.assertEqual(len(coordinator_holder), 1)
            self.assertEqual(coordinator_holder[0].run_calls, 0)
            self.assertTrue(spec.consumption_path.exists())
            consumption = json.loads(spec.consumption_path.read_bytes())
            self.assertEqual(consumption["consumed_at"], consumed_at)
            settlement = self.assert_schema_safe_terminal_settlement(spec)
            self.assertEqual(settlement["started_at"], consumed_at)
            self.assertEqual(settlement["ended_at"], consumed_at)
            self.assertEqual(
                settlement["controller_failure"],
                {"code": "HOST_RUNTIME_ERROR", "type": "OSError"},
            )

    def test_normal_ended_at_clock_failure_cannot_complete_or_reverse_time(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            consumed_at = "2026-08-14T12:34:56Z"
            started_at = "2026-08-14T12:34:57Z"
            clock_calls = 0

            def fail_only_normal_ended_at() -> str:
                nonlocal clock_calls
                clock_calls += 1
                if clock_calls == 1:
                    return consumed_at
                if clock_calls == 2:
                    return started_at
                raise OSError("injected normal ended_at clock failure")

            with mock.patch(
                "host.launch._utc_now",
                side_effect=fail_only_normal_ended_at,
            ):
                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=lambda: FakeAssembly(fixture, spec),
                            coordinator_factory=lambda selected, auth, assembly: FakeCoordinator(
                                selected,
                                assembly,  # type: ignore[arg-type]
                                fixed_target_id=auth.boundary.fixed_target_id,
                            ),
                        )
                    )
            self.assertEqual(
                raised.exception.code,
                "AUTHORIZED_TREATMENT_TERMINATED",
            )
            self.assertEqual(clock_calls, 3)
            self.assertTrue(spec.consumption_path.exists())
            settlement = self.assert_schema_safe_terminal_settlement(spec)
            self.assertEqual(settlement["started_at"], started_at)
            self.assertEqual(settlement["ended_at"], started_at)
            self.assertEqual(
                settlement["controller_failure"],
                {"code": "HOST_RUNTIME_ERROR", "type": "OSError"},
            )

    def test_empty_partial_consumption_marker_binds_actual_bytes_in_settlement(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            real_fdopen = os.fdopen
            injected = False
            coordinator_holder: list[FakeCoordinator] = []

            class EmptyWriteStream:
                def __init__(self, stream: object) -> None:
                    self.stream = stream

                def __enter__(self) -> EmptyWriteStream:
                    self.stream.__enter__()  # type: ignore[attr-defined]
                    return self

                def __exit__(self, *args: object) -> object:
                    return self.stream.__exit__(*args)  # type: ignore[attr-defined]

                def write(self, _raw: bytes) -> int:
                    return 0

                def flush(self) -> None:
                    self.stream.flush()  # type: ignore[attr-defined]

                def fileno(self) -> int:
                    return self.stream.fileno()  # type: ignore[attr-defined,no-any-return]

            def empty_first_binary_write(
                descriptor: int,
                mode: str = "r",
                *args: object,
                **kwargs: object,
            ) -> object:
                nonlocal injected
                stream = real_fdopen(descriptor, mode, *args, **kwargs)
                if mode == "wb" and not injected:
                    injected = True
                    return EmptyWriteStream(stream)
                return stream

            def coordinator_factory(
                selected: LaunchSpec,
                auth: object,
                assembly: FakeAssembly,
            ) -> FakeCoordinator:
                coordinator = FakeCoordinator(
                    selected,
                    assembly,
                    fixed_target_id=getattr(auth, "boundary").fixed_target_id,
                )
                coordinator_holder.append(coordinator)
                return coordinator

            with mock.patch(
                "host.launch.os.fdopen",
                side_effect=empty_first_binary_write,
            ):
                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=lambda: FakeAssembly(fixture, spec),
                            coordinator_factory=coordinator_factory,
                        )
                    )
            self.assertEqual(
                raised.exception.code,
                "AUTHORIZATION_CONSUMPTION_PERSISTENCE_FAILED",
            )
            self.assertTrue(injected)
            self.assertEqual(len(coordinator_holder), 1)
            marker_raw = spec.consumption_path.read_bytes()
            self.assertEqual(marker_raw, b"")
            settlement = self.assert_schema_safe_terminal_settlement(spec)
            self.assertEqual(
                settlement["consumption"]["sha256"],  # type: ignore[index]
                hashlib.sha256(marker_raw).hexdigest(),
            )
            self.assertEqual(
                settlement["controller_failure"],
                {
                    "code": "AUTHORIZATION_CONSUMPTION_PERSISTENCE_FAILED",
                    "type": "LaunchError",
                },
            )

    def test_emergency_finish_timeout_cannot_prevent_close_or_settlement(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            assembly_holder: list[FakeAssembly] = []
            hanging_sessions: list[object] = []

            class HangingSession:
                def __init__(self, config: FakeConfig) -> None:
                    self.config = config
                    self._closed = False
                    self.finish_started = False
                    self.finish_cancelled = False

                async def finish(self, **_kwargs: object) -> dict[str, object]:
                    self.finish_started = True
                    try:
                        await asyncio.Event().wait()
                    finally:
                        self.finish_cancelled = True
                    raise AssertionError("unreachable")

            def runtime_factory() -> FakeAssembly:
                assembly = FakeAssembly(fixture, spec)
                sessions = {
                    life_id: HangingSession(assembly.configs[life_id])
                    for life_id in assembly.sessions
                }
                assembly.sessions = sessions  # type: ignore[assignment]
                assembly_holder.append(assembly)
                hanging_sessions.extend(sessions.values())
                return assembly

            with mock.patch(
                "host.launch.EMERGENCY_FINISH_TIMEOUT_SECONDS",
                0.001,
            ):
                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=runtime_factory,
                            coordinator_factory=lambda selected, auth, assembly: FakeCoordinator(
                                selected,
                                assembly,  # type: ignore[arg-type]
                                fail=True,
                                fixed_target_id=auth.boundary.fixed_target_id,
                            ),
                        )
                    )
            self.assertEqual(
                raised.exception.code,
                "AUTHORIZED_TREATMENT_TERMINATED",
            )
            self.assertEqual(len(assembly_holder), 1)
            self.assertTrue(assembly_holder[0].closed)
            self.assertEqual(len(hanging_sessions), 1)
            hanging = hanging_sessions[0]
            self.assertTrue(getattr(hanging, "finish_started"))
            self.assertTrue(getattr(hanging, "finish_cancelled"))
            self.assertTrue(spec.consumption_path.exists())
            settlement = self.assert_schema_safe_terminal_settlement(spec)
            self.assertEqual(
                settlement["controller_failure"],
                {"code": "HOST_RUNTIME_ERROR", "type": "RuntimeError"},
            )

    def test_unclean_final_receipt_cannot_settle_as_completed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")
            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=lambda: FakeAssembly(fixture, spec),
                        coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                            selected,
                            assembly,  # type: ignore[arg-type]
                            final_failure=True,
                        ),
                    )
                )
            self.assertEqual(raised.exception.code, "COORDINATOR_RECEIPT_INVALID")
            settlement = json.loads(spec.settlement_path.read_bytes())
            self.assertEqual(settlement["outcome"], "TERMINAL_FAILURE")
            self.assertTrue(spec.consumption_path.exists())

    def test_wall_clock_receipt_must_bind_the_authorized_total_budget(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")
            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=lambda: FakeAssembly(fixture, spec),
                        coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                            selected,
                            assembly,  # type: ignore[arg-type]
                            invalid_wall_receipt=True,
                        ),
                    )
                )
            self.assertEqual(raised.exception.code, "COORDINATOR_RECEIPT_INVALID")
            settlement = json.loads(spec.settlement_path.read_bytes())
            self.assertEqual(settlement["outcome"], "TERMINAL_FAILURE")
            self.assertTrue(spec.consumption_path.exists())

    def test_wave_receipt_is_exact_and_bound_to_fresh_host_state(self) -> None:
        mutations = (
            "missing_world_audit",
            "extra_field",
            "invalid_world_audit",
            "snapshot_mismatch",
            "phase_mismatch",
            "fresh_world_drift",
            "foreign_failure",
            "foreign_s0_result",
            "barrier_mismatch",
            "barrier_foreign_ballot",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("M01")
                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=lambda: FakeAssembly(fixture, spec),
                            coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                                selected,
                                assembly,  # type: ignore[arg-type]
                                wave_mutation=mutation,
                            ),
                        )
                    )
                self.assertEqual(
                    raised.exception.code, "COORDINATOR_RECEIPT_INVALID"
                )
                settlement = json.loads(spec.settlement_path.read_bytes())
                self.assertEqual(settlement["outcome"], "TERMINAL_FAILURE")
                self.assertTrue(spec.consumption_path.exists())

    def test_invalid_or_non_json_wave_still_seals_schema_safe_terminal_settlement(
        self,
    ) -> None:
        for mutation in ("invalid_snapshot_type", "non_json_return"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("C0")
                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=lambda: FakeAssembly(fixture, spec),
                            coordinator_factory=lambda selected, auth, assembly: FakeCoordinator(
                                selected,
                                assembly,  # type: ignore[arg-type]
                                fixed_target_id=auth.boundary.fixed_target_id,
                                wave_mutation=mutation,
                            ),
                        )
                    )
                self.assertEqual(
                    raised.exception.code,
                    "COORDINATOR_RECEIPT_INVALID",
                )
                settlement = self.assert_schema_safe_terminal_settlement(spec)
                self.assertEqual(settlement["wave_failures"], {})
                if mutation == "invalid_snapshot_type":
                    self.assertIsNone(settlement["world_snapshot_ref"])
                self.assertTrue(spec.consumption_path.exists())

    def test_bad_exception_code_is_normalized_only_in_terminal_settlement(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=lambda: FakeAssembly(fixture, spec),
                        coordinator_factory=lambda selected, auth, assembly: FakeCoordinator(
                            selected,
                            assembly,  # type: ignore[arg-type]
                            fixed_target_id=auth.boundary.fixed_target_id,
                            failure_exception=LaunchError("bad-code"),
                        ),
                    )
                )
            self.assertEqual(raised.exception.code, "bad-code")
            settlement = self.assert_schema_safe_terminal_settlement(spec)
            self.assertEqual(
                settlement["controller_failure"],
                {"code": "HOST_RUNTIME_ERROR", "type": "LaunchError"},
            )

    def test_oversized_runtime_counters_are_safely_represented_on_failure(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=lambda: FakeAssembly(fixture, spec),
                        coordinator_factory=lambda selected, auth, assembly: FakeCoordinator(
                            selected,
                            assembly,  # type: ignore[arg-type]
                            fixed_target_id=auth.boundary.fixed_target_id,
                            provider_requests_per_life=400_001,
                        ),
                    )
                )
            self.assertEqual(
                raised.exception.code,
                "COORDINATOR_RECEIPT_INVALID",
            )
            settlement = self.assert_schema_safe_terminal_settlement(spec)
            self.assertIs(settlement["runtime_accounting"]["complete"], False)

    def test_close_cannot_mutate_validated_wave_world_or_phase_into_completion(
        self,
    ) -> None:
        expected_codes = {
            "wave": "COORDINATOR_RECEIPT_INVALID",
            "world": "COORDINATOR_RECEIPT_INVALID",
            "phase": "COORDINATOR_RECEIPT_INVALID",
        }
        for mutation, expected_code in expected_codes.items():
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("C0")

                def runtime_factory() -> FakeAssembly:
                    assembly = FakeAssembly(fixture, spec)
                    assembly.close_mutation = mutation
                    return assembly

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=runtime_factory,
                            coordinator_factory=lambda selected, auth, assembly: FakeCoordinator(
                                selected,
                                assembly,  # type: ignore[arg-type]
                                fixed_target_id=auth.boundary.fixed_target_id,
                            ),
                        )
                    )
                self.assertEqual(raised.exception.code, expected_code)
                self.assert_schema_safe_terminal_settlement(spec)

    def test_successful_wave_requires_every_s0_and_s1_result(self) -> None:
        for mutation in ("empty_s0_results", "empty_s1_results"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("M01")
                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=lambda: FakeAssembly(fixture, spec),
                            coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                                selected,
                                assembly,  # type: ignore[arg-type]
                                wave_mutation=mutation,
                            ),
                        )
                    )
                self.assertEqual(
                    raised.exception.code,
                    "COORDINATOR_RECEIPT_INVALID",
                )
                self.assert_schema_safe_terminal_settlement(spec)

    def test_wave_failures_are_settled_but_return_nonzero(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")
            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=lambda: FakeAssembly(fixture, spec),
                        coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                            selected,
                            assembly,  # type: ignore[arg-type]
                            wave_failure=True,
                        ),
                    )
                )
            self.assertEqual(
                raised.exception.code, "AUTHORIZED_TREATMENT_TERMINATED"
            )
            settlement = json.loads(spec.settlement_path.read_bytes())
            self.assertEqual(settlement["outcome"], "TERMINAL_FAILURE")
            self.assertEqual(
                set(settlement["wave_failures"]), {"m01-a"}
            )
            self.assertIsNone(settlement["controller_failure"])

    def test_failed_resource_settlement_cannot_settle_as_completed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")

            def runtime_factory() -> FakeAssembly:
                assembly = FakeAssembly(fixture, spec)
                clean_close = assembly.close

                def failed_close() -> None:
                    clean_close()
                    assembly.resource_settlement["status"] = "FAILED_CLOSED"
                    assembly.resource_settlement["failure_codes"] = [
                        "workspace-quota:FAILED_CLOSED"
                    ]

                assembly.close = failed_close  # type: ignore[method-assign]
                return assembly

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=runtime_factory,
                        coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                            selected, assembly  # type: ignore[arg-type]
                        ),
                    )
                )
            self.assertEqual(raised.exception.code, "RESOURCE_ACCOUNTING_FAILED")
            settlement = json.loads(spec.settlement_path.read_bytes())
            self.assertEqual(settlement["outcome"], "TERMINAL_FAILURE")
            self.assertEqual(
                settlement["resource_accounting"]["status"], "FAILED_CLOSED"
            )

    def test_malformed_resource_settlement_is_captured_and_sealed(self) -> None:
        malformed_values = ({"not_json": {1}}, {"schema": "wrong"})
        for malformed_value in malformed_values:
            with self.subTest(kind=type(next(iter(malformed_value.values()))).__name__), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("M01")

                def runtime_factory() -> FakeAssembly:
                    assembly = FakeAssembly(fixture, spec)
                    clean_close = assembly.close

                    def malformed_close() -> None:
                        clean_close()
                        assembly.resource_settlement = malformed_value

                    assembly.close = malformed_close  # type: ignore[method-assign]
                    return assembly

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=runtime_factory,
                            coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                                selected, assembly  # type: ignore[arg-type]
                            ),
                        )
                    )
                self.assertEqual(
                    raised.exception.code, "RESOURCE_ACCOUNTING_FAILED"
                )
                settlement = json.loads(spec.settlement_path.read_bytes())
                self.assertEqual(settlement["outcome"], "TERMINAL_FAILURE")
                self.assertEqual(
                    settlement["resource_accounting"],
                    {
                        "schema": "PMW_FRONTIER_RETAINED_EVIDENCE_SETTLEMENT_3",
                        "status": "FAILED_CLOSED",
                        "failure_codes": ["RESOURCE_SETTLEMENT_MALFORMED"],
                        "artifact_retention": None,
                        "long_job_retention": None,
                        "verifier_retention": None,
                        "tool_output_retention": None,
                        "workspace_quota": None,
                        "runtime_cache_quota": None,
                    },
                )

    def test_coordination_accounting_is_strict_and_required_for_success(self) -> None:
        mutations = (
            "filtered_exceeds_total",
            "summary_extra_field",
            "summary_raises",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("M01")

                def runtime_factory() -> FakeAssembly:
                    assembly = FakeAssembly(fixture, spec)
                    if mutation == "filtered_exceeds_total":
                        summary = assembly.authority.coordination_summary()
                        row = summary["life_results"]["m01-a"]
                        row["filtered_delta_poll_count"] = 1
                        assembly.authority.coordination_summary = lambda: summary
                    elif mutation == "summary_extra_field":
                        summary = assembly.authority.coordination_summary()
                        summary["unexpected"] = True
                        assembly.authority.coordination_summary = lambda: summary
                    else:
                        def raise_summary() -> dict[str, object]:
                            raise RuntimeError("fixture coordination failure")

                        assembly.authority.coordination_summary = raise_summary
                    return assembly

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=runtime_factory,
                            coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                                selected, assembly  # type: ignore[arg-type]
                            ),
                        )
                    )
                self.assertEqual(
                    raised.exception.code, "COORDINATION_ACCOUNTING_FAILED"
                )
                settlement = json.loads(spec.settlement_path.read_bytes())
                self.assertEqual(settlement["outcome"], "TERMINAL_FAILURE")
                self.assertEqual(
                    set(settlement["coordination_accounting"]["life_results"]),
                    {"m01-a", "m01-b", "m01-c", "m01-d"},
                )
                self.assertEqual(
                    settlement["coordination_accounting"]["status"],
                    "FAILED_CLOSED",
                )
                self.assertNotIn(
                    "unexpected", settlement["coordination_accounting"]
                )

    def test_nested_evidence_failure_cannot_hide_behind_pass_aggregate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")

            def runtime_factory() -> FakeAssembly:
                assembly = FakeAssembly(fixture, spec)
                clean_close = assembly.close

                def forged_close() -> None:
                    clean_close()
                    artifact = assembly.resource_settlement["artifact_retention"]
                    artifact["integrity_audit"]["status"] = "FAILED_CLOSED"
                    # Deliberately retain the forged PASS aggregate and per-life
                    # within_limit flag: strict nested validation must still reject.

                assembly.close = forged_close  # type: ignore[method-assign]
                return assembly

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=runtime_factory,
                        coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                            selected,
                            assembly,  # type: ignore[arg-type]
                            fixed_target_id="degree-diameter-3-9-record",
                        ),
                    )
                )
            self.assertEqual(raised.exception.code, "RESOURCE_ACCOUNTING_FAILED")
            settlement = json.loads(spec.settlement_path.read_bytes())
            self.assertEqual(settlement["outcome"], "TERMINAL_FAILURE")

    def test_tool_output_capture_accounting_is_strictly_validated(self) -> None:
        mutations = (
            "wrong_basis",
            "missing_life",
            "bad_manifest_hash",
            "extra_field",
            "receipt_count_mismatch",
            "retained_bytes_over_limit",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-launch-tool-output-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("C0")

                def runtime_factory() -> FakeAssembly:
                    assembly = FakeAssembly(fixture, spec)
                    clean_close = assembly.close

                    def forged_close() -> None:
                        clean_close()
                        summary = assembly.resource_settlement["tool_output_retention"]
                        rows = summary["life_results"]
                        row = rows["c0-a"]
                        if mutation == "wrong_basis":
                            summary["accounting_basis"] = "UNTRUSTED"
                        elif mutation == "missing_life":
                            rows.clear()
                        elif mutation == "bad_manifest_hash":
                            row["manifest_sha256"] = "bad"
                        elif mutation == "extra_field":
                            row["unexpected"] = True
                        elif mutation == "receipt_count_mismatch":
                            row["capture_receipt_count"] = 1
                        else:
                            row["retained_output_bytes"] = 67_108_865

                    assembly.close = forged_close  # type: ignore[method-assign]
                    return assembly

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=runtime_factory,
                            coordinator_factory=lambda selected, auth, assembly: FakeCoordinator(
                                selected,
                                assembly,  # type: ignore[arg-type]
                                fixed_target_id=auth.boundary.fixed_target_id,
                            ),
                        )
                    )
                self.assertEqual(
                    raised.exception.code, "RESOURCE_ACCOUNTING_FAILED"
                )
                self.assert_schema_safe_terminal_settlement(spec)

    def test_runtime_cache_accounting_is_strictly_validated(self) -> None:
        mutations = (
            "wrong_root",
            "missing_life",
            "float_audit_count",
            "limit_semantics_drift",
            "usage_over_limit",
            "extra_field",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-launch-runtime-cache-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("C0")

                def runtime_factory() -> FakeAssembly:
                    assembly = FakeAssembly(fixture, spec)
                    clean_close = assembly.close

                    def forged_close() -> None:
                        clean_close()
                        summary = assembly.resource_settlement["runtime_cache_quota"]
                        rows = summary["life_results"]
                        row = rows["c0-a"]
                        if mutation == "wrong_root":
                            row["runtime_cache_root"] = str(
                                (spec.run_root / "workspaces" / "c0-a").resolve()
                            )
                        elif mutation == "missing_life":
                            rows.clear()
                        elif mutation == "float_audit_count":
                            row["audit_count"] = 1.0
                        elif mutation == "limit_semantics_drift":
                            summary["limits"] = {
                                **summary["limits"],
                                "symlink_semantics": "FOLLOW_LINKS",
                            }
                        elif mutation == "usage_over_limit":
                            row["latest_audit"]["usage"]["total_bytes"] = (
                                1_073_741_825
                            )
                        else:
                            row["unexpected"] = True

                    assembly.close = forged_close  # type: ignore[method-assign]
                    return assembly

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=runtime_factory,
                            coordinator_factory=lambda selected, auth, assembly: FakeCoordinator(
                                selected,
                                assembly,  # type: ignore[arg-type]
                                fixed_target_id=auth.boundary.fixed_target_id,
                            ),
                        )
                    )
                self.assertEqual(
                    raised.exception.code, "RESOURCE_ACCOUNTING_FAILED"
                )
                self.assert_schema_safe_terminal_settlement(spec)

    def test_provider_requests_are_counted_separately_from_phase_prompts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")
            settlement = asyncio.run(
                launch_authorized_treatment(
                    spec,
                    runtime_factory=lambda: FakeAssembly(fixture, spec),
                    coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                        selected,
                        assembly,  # type: ignore[arg-type]
                        provider_requests_per_life=17,
                    ),
                )
            )
            accounting = settlement["runtime_accounting"]
            self.assertEqual(
                accounting["provider_request_measurement_point"],
                "AWAITED_PRE_HTTP_DISPATCH_AFTER_CONTEXT_GATE_BEFORE_CLIENT_REQUEST",
            )
            self.assertEqual(accounting["host_phase_prompts"], 8)
            self.assertEqual(accounting["provider_request_attempts"], 68)
            self.assertEqual(accounting["provider_responses"], 68)
            self.assertEqual(accounting["logical_provider_turn_starts"], 68)
            self.assertEqual(accounting["logical_assistant_responses"], 68)
            self.assertEqual(
                settlement["authorized_budget"][
                    "maximum_provider_request_attempts_total"
                ],
                2064,
            )

    def test_clean_wave_requires_transport_and_logical_lifecycles_to_agree(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=lambda: FakeAssembly(fixture, spec),
                        coordinator_factory=lambda selected, auth, assembly: FakeCoordinator(
                            selected,
                            assembly,  # type: ignore[arg-type]
                            fixed_target_id=auth.boundary.fixed_target_id,
                            provider_requests_per_life=17,
                            logical_requests_per_life=16,
                        ),
                    )
                )
            self.assertEqual(
                raised.exception.code, "COORDINATOR_RECEIPT_INVALID"
            )
            settlement = self.assert_schema_safe_terminal_settlement(spec)
            self.assertEqual(
                settlement["runtime_accounting"]["provider_request_attempts"], 0
            )
            self.assertEqual(
                settlement["runtime_accounting"]["logical_provider_turn_starts"],
                0,
            )
            self.assertIs(settlement["runtime_accounting"]["complete"], False)

    def test_clean_wave_rejects_cross_life_accounting_cancellation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")
            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=lambda: FakeAssembly(fixture, spec),
                        coordinator_factory=lambda selected, _auth, assembly: FakeCoordinator(
                            selected,
                            assembly,  # type: ignore[arg-type]
                            wave_mutation="cross_life_accounting_cancellation",
                        ),
                    )
                )
            self.assertEqual(
                raised.exception.code,
                "COORDINATOR_RECEIPT_INVALID",
            )
            settlement = self.assert_schema_safe_terminal_settlement(spec)
            self.assertIs(settlement["runtime_accounting"]["complete"], False)

    def test_transport_audit_environment_binding_fails_before_consumption(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")

            def runtime_factory() -> FakeAssembly:
                assembly = FakeAssembly(fixture, spec)
                config = assembly.configs["c0-a"]
                config.environment_overlay = {
                    **config.environment_overlay,
                    "PMW_PROVIDER_REQUEST_ATTEMPT_CAP": "515",
                }
                return assembly

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=runtime_factory,
                    )
                )
            self.assertEqual(
                raised.exception.code, "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH"
            )
            self.assertFalse(spec.consumption_path.exists())
            self.assertFalse(spec.settlement_path.exists())

    def test_oauth_credential_overlay_drift_fails_before_consumption(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")

            def runtime_factory() -> FakeAssembly:
                assembly = FakeAssembly(fixture, spec)
                config = assembly.configs["c0-a"]
                config.environment_overlay = {
                    **config.environment_overlay,
                    "PMW_PI_AUTH_FILE_SHA256": "0" * 64,
                }
                return assembly

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=runtime_factory,
                    )
                )
            self.assertEqual(
                raised.exception.code, "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH"
            )
            self.assertFalse(spec.consumption_path.exists())
            self.assertFalse(spec.settlement_path.exists())

    def test_runtime_cache_environment_drift_fails_before_consumption(self) -> None:
        mutations = (
            ("config", "CLANG_MODULE_CACHE_PATH"),
            ("config", "PI_LEAN_TOOLS_CACHE_DIR"),
            ("long_job", "SWIFT_MODULECACHE_PATH"),
        )
        for surface, variable in mutations:
            with self.subTest(surface=surface, variable=variable), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("C0")

                def runtime_factory() -> FakeAssembly:
                    assembly = FakeAssembly(fixture, spec)
                    workspace_value = str(assembly.configs["c0-a"].workspace)
                    if surface == "config":
                        assembly.configs["c0-a"].environment_overlay[variable] = (
                            workspace_value
                        )
                    else:
                        assembly.long_jobs.environments["c0-a"][variable] = (
                            workspace_value
                        )
                    return assembly

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=runtime_factory,
                        )
                    )
                self.assertEqual(
                    raised.exception.code,
                    "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH",
                )
                self.assertFalse(spec.consumption_path.exists())
                self.assertFalse(spec.settlement_path.exists())

    def test_runtime_cache_root_cannot_be_consistently_rebound_to_workspace(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")

            def runtime_factory() -> FakeAssembly:
                assembly = FakeAssembly(fixture, spec)
                life_id = "c0-a"
                workspace = assembly.configs[life_id].workspace
                rebound = runtime_cache_environment_bindings(workspace)
                assembly.runtime_cache_roots[life_id] = workspace
                assembly.configs[life_id].runtime_cache_root = workspace
                assembly.configs[life_id].environment_overlay.update(rebound)
                assembly.long_jobs.runtime_cache_roots[life_id] = workspace
                assembly.long_jobs.environments[life_id].update(rebound)
                return assembly

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=runtime_factory,
                    )
                )
            self.assertEqual(
                raised.exception.code,
                "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH",
            )
            self.assertFalse(spec.consumption_path.exists())
            self.assertFalse(spec.settlement_path.exists())

    def test_runtime_assembly_binds_authority_and_workspace_quota_identity(self) -> None:
        mutations = ("authority_world", "authority_phase_gate", "long_job_quota")
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("C0")

                def runtime_factory() -> FakeAssembly:
                    assembly = FakeAssembly(fixture, spec)
                    if mutation == "authority_world":
                        assembly.authority.world = object()
                    elif mutation == "authority_phase_gate":
                        assembly.authority.phase_gate = object()
                    else:
                        assembly.long_jobs.workspace_quota = object()
                    return assembly

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=runtime_factory,
                        )
                    )
                self.assertEqual(
                    raised.exception.code,
                    "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH",
                )
                self.assertFalse(spec.consumption_path.exists())
                self.assertFalse(spec.settlement_path.exists())

    def test_predirty_runtime_world_barrier_or_phase_is_rejected_before_consumption(
        self,
    ) -> None:
        for mutation in ("world_phase", "barrier", "phase_gate"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("C0")

                def runtime_factory() -> FakeAssembly:
                    assembly = FakeAssembly(fixture, spec)
                    if mutation == "world_phase":
                        assembly.world.phase = "S1_LIVE_RESEARCH"
                    elif mutation == "barrier":
                        assembly.world.barrier_release_ref = (
                            "admission/sha256/" + "1" * 64
                        )
                    else:
                        assembly.phase_states["c0-a"] = "S1_ACTIVE"
                    return assembly

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=runtime_factory,
                        )
                    )
                self.assertEqual(
                    raised.exception.code,
                    "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH",
                )
                self.assertFalse(spec.consumption_path.exists())
                self.assertFalse(spec.settlement_path.exists())

    def test_coordinator_factory_cannot_dirty_runtime_before_consumption(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("M01")

            def coordinator_factory(
                selected: LaunchSpec,
                _auth: object,
                assembly: FakeAssembly,
            ) -> FakeCoordinator:
                assembly.world.phase = "S1_LIVE_RESEARCH"
                assembly.world.barrier_release_ref = (
                    "admission/sha256/" + "1" * 64
                )
                for life_id in assembly.phase_states:
                    assembly.phase_states[life_id] = "S1_ACTIVE"
                return FakeCoordinator(selected, assembly)

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=lambda: FakeAssembly(fixture, spec),
                        coordinator_factory=coordinator_factory,
                    )
                )
            self.assertEqual(
                raised.exception.code,
                "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH",
            )
            self.assertFalse(spec.consumption_path.exists())
            self.assertFalse(spec.settlement_path.exists())

    def test_coordinator_factory_cannot_mutate_fresh_genesis_before_consumption(
        self,
    ) -> None:
        for mutation in ("host_records", "admission_count"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("C0")

                def coordinator_factory(
                    selected: LaunchSpec,
                    auth: object,
                    assembly: FakeAssembly,
                ) -> FakeCoordinator:
                    if mutation == "host_records":
                        prior_records = assembly.world.host_records()
                        assembly.world.host_records = lambda: [
                            *prior_records,
                            {
                                "content": {
                                    "schema": "PMW_FRONTIER_RESEARCH_UPDATE_1",
                                    "target_id": "degree-diameter-3-9-record",
                                }
                            },
                        ]
                    else:
                        prior_audit = assembly.world.audit()
                        assembly.world.audit = lambda: {
                            **prior_audit,
                            "counts": {
                                **prior_audit["counts"],
                                "admissions": prior_audit["counts"]["admissions"]
                                + 1,
                            },
                        }
                    boundary = getattr(auth, "boundary")
                    return FakeCoordinator(
                        selected,
                        assembly,
                        fixed_target_id=boundary.fixed_target_id,
                    )

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=lambda: FakeAssembly(fixture, spec),
                            coordinator_factory=coordinator_factory,
                        )
                    )
                self.assertEqual(
                    raised.exception.code,
                    "FRESH_WORLD_RUNTIME_INVALID",
                )
                self.assertFalse(spec.consumption_path.exists())
                self.assertFalse(spec.settlement_path.exists())

    def test_coordinator_must_bind_the_authorized_runtime_assembly(self) -> None:
        for mutation in ("world", "phase_gate", "sessions", "evidence_path"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("C0")

                def coordinator_factory(
                    selected: LaunchSpec,
                    auth: object,
                    assembly: FakeAssembly,
                ) -> FakeCoordinator:
                    fixed_target_id = getattr(auth, "boundary").fixed_target_id
                    coordinator = FakeCoordinator(
                        selected,
                        assembly,
                        fixed_target_id=fixed_target_id,
                    )
                    if mutation == "world":
                        coordinator.world = object()
                    elif mutation == "phase_gate":
                        coordinator.phase_gate = object()
                    elif mutation == "sessions":
                        coordinator.sessions["c0-a"] = object()
                    else:
                        coordinator.evidence_path = selected.run_root / "foreign.json"
                    return coordinator

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=lambda: FakeAssembly(fixture, spec),
                            coordinator_factory=coordinator_factory,
                        )
                    )
                self.assertEqual(raised.exception.code, "COORDINATOR_INVALID")
                self.assertFalse(spec.consumption_path.exists())
                self.assertFalse(spec.settlement_path.exists())

    def test_clean_wave_requires_one_provider_usage_observation_per_generation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=lambda: FakeAssembly(fixture, spec),
                        coordinator_factory=lambda selected, auth, assembly: FakeCoordinator(
                            selected,
                            assembly,  # type: ignore[arg-type]
                            fixed_target_id=auth.boundary.fixed_target_id,
                            provider_requests_per_life=17,
                            oauth_usage_observations_per_life=16,
                        ),
                    )
                )
            self.assertEqual(
                raised.exception.code, "COORDINATOR_RECEIPT_INVALID"
            )
            settlement = self.assert_schema_safe_terminal_settlement(spec)
            accounting = settlement["runtime_accounting"]
            self.assertEqual(accounting["provider_request_attempts"], 0)
            self.assertEqual(accounting["oauth_provider_usage_observations"], 0)
            self.assertIs(accounting["complete"], False)

    def test_provider_usage_cap_is_rechecked_by_clean_life_and_aggregate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-aggregate-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            assembly = FakeAssembly(fixture, spec)
            coordinator = FakeCoordinator(
                spec,
                assembly,  # type: ignore[arg-type]
                fixed_target_id="degree-diameter-3-9-record",
                wave_mutation="over_cap_provider_usage",
            )
            wave = asyncio.run(coordinator.run())
            aggregate = _runtime_accounting(wave)
            self.assertIs(aggregate["complete"], False)
            self.assertEqual(aggregate["maximum_provider_input_tokens"], 0)
            assembly.close()

        with tempfile.TemporaryDirectory(prefix="pmw-launch-clean-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=lambda: FakeAssembly(fixture, spec),
                        coordinator_factory=lambda selected, auth, live_assembly: FakeCoordinator(
                            selected,
                            live_assembly,  # type: ignore[arg-type]
                            fixed_target_id=auth.boundary.fixed_target_id,
                            wave_mutation="over_cap_provider_usage",
                        ),
                    )
                )
            self.assertEqual(raised.exception.code, "COORDINATOR_RECEIPT_INVALID")

    def test_oauth_provider_profile_binding_fails_before_consumption(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")

            def runtime_factory() -> FakeAssembly:
                assembly = FakeAssembly(fixture, spec)
                config = assembly.configs["c0-a"]
                config.base_url = "https://api.openai.com/v1"
                return assembly

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=runtime_factory,
                    )
                )
            self.assertEqual(
                raised.exception.code, "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH"
            )
            self.assertFalse(spec.consumption_path.exists())
            self.assertFalse(spec.settlement_path.exists())

    def test_executed_session_must_use_the_validated_config_object(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")

            def runtime_factory() -> FakeAssembly:
                assembly = FakeAssembly(fixture, spec)
                assembly.sessions["c0-a"] = FakeSession(  # type: ignore[assignment]
                    SimpleNamespace()  # type: ignore[arg-type]
                )
                return assembly

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=runtime_factory,
                    )
                )
            self.assertEqual(
                raised.exception.code,
                "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH",
            )
            self.assertFalse(spec.consumption_path.exists())
            self.assertFalse(spec.settlement_path.exists())

    def test_context_threshold_config_drift_fails_before_consumption(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")

            def runtime_factory() -> FakeAssembly:
                assembly = FakeAssembly(fixture, spec)
                assembly.configs["c0-a"].context_thresholds = SimpleNamespace(
                    checkpoint_tokens=794_001,
                    finalize_tokens=330_000,
                    hard_stop_tokens=360_000,
                )
                return assembly

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=runtime_factory,
                    )
                )
            self.assertEqual(
                raised.exception.code,
                "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH",
            )
            self.assertFalse(spec.consumption_path.exists())
            self.assertFalse(spec.settlement_path.exists())

    def test_phase_budget_config_drift_fails_before_consumption(self) -> None:
        mutations = {
            "s0_phase_timeout_seconds": 1_200,
            "s1_phase_timeout_seconds": 14_400,
            "s0_tool_call_cap": 24,
            "s1_tool_call_cap": 511,
        }
        for attribute, value in mutations.items():
            with self.subTest(attribute=attribute), tempfile.TemporaryDirectory(
                prefix="pmw-launch-"
            ) as raw:
                fixture = LaunchFixture(Path(raw))
                spec = fixture.authorize("C0")

                def runtime_factory() -> FakeAssembly:
                    assembly = FakeAssembly(fixture, spec)
                    setattr(assembly.configs["c0-a"], attribute, value)
                    return assembly

                with self.assertRaises(LaunchError) as raised:
                    asyncio.run(
                        launch_authorized_treatment(
                            spec,
                            runtime_factory=runtime_factory,
                        )
                    )
                self.assertEqual(
                    raised.exception.code,
                    "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH",
                )
                self.assertFalse(spec.consumption_path.exists())
                self.assertFalse(spec.settlement_path.exists())

    def test_config_runtime_pin_identity_fails_before_consumption(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")

            def runtime_factory() -> FakeAssembly:
                assembly = FakeAssembly(fixture, spec)
                assembly.configs["c0-a"].node = SimpleNamespace(
                    path=assembly.runtime_inputs.node.path,
                    sha256=assembly.runtime_inputs.node.sha256,
                )
                return assembly

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=runtime_factory,
                    )
                )
            self.assertEqual(
                raised.exception.code,
                "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH",
            )
            self.assertFalse(spec.consumption_path.exists())
            self.assertFalse(spec.settlement_path.exists())

    def test_context_gate_must_precede_provider_accounting_extension(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")

            def runtime_factory() -> FakeAssembly:
                assembly = FakeAssembly(fixture, spec)
                config = assembly.configs["c0-a"]
                config.extensions = tuple(reversed(config.extensions))
                return assembly

            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=runtime_factory,
                    )
                )
            self.assertEqual(
                raised.exception.code, "RUNTIME_ASSEMBLY_AUTHORIZATION_MISMATCH"
            )
            self.assertFalse(spec.consumption_path.exists())

    def test_run_evidence_audit_failure_still_seals_terminal_settlement(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            with self.assertRaises(LaunchError) as raised:
                asyncio.run(
                    launch_authorized_treatment(
                        spec,
                        runtime_factory=lambda: FakeAssembly(fixture, spec),
                        coordinator_factory=lambda selected, auth, assembly: FakeCoordinator(
                            selected,
                            assembly,  # type: ignore[arg-type]
                            fixed_target_id=auth.boundary.fixed_target_id,
                            poison_run_tree=True,
                        ),
                    )
                )
            self.assertEqual(raised.exception.code, "RUN_EVIDENCE_AUDIT_FAILED")
            settlement = json.loads(spec.settlement_path.read_bytes())
            self.assertEqual(settlement["outcome"], "TERMINAL_FAILURE")
            self.assertIsNone(settlement["run_evidence"]["tree_sha256"])
            self.assertEqual(
                settlement["run_evidence"]["audit_failure"]["code"],
                "RUN_EVIDENCE_AUDIT_FAILED",
            )
            self.assertTrue(spec.consumption_path.exists())

    def test_c0_production_default_is_fixed_target_coordinator(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            assembly = FakeAssembly(fixture, spec)
            authorized = _inspect_authorization(spec, require_run_absent=False)
            coordinator = _default_coordinator(spec, authorized, assembly)
            self.assertIsInstance(coordinator, FixedTargetCoordinator)
            self.assertEqual(
                coordinator.fixed_target_id, "degree-diameter-3-9-record"
            )
            self.assertFalse(spec.consumption_path.exists())

    def test_c0_requires_and_accepts_explicit_fixed_target_enforcement(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-launch-") as raw:
            fixture = LaunchFixture(Path(raw))
            spec = fixture.authorize("C0")
            settlement = asyncio.run(
                launch_authorized_treatment(
                    spec,
                    runtime_factory=lambda: FakeAssembly(fixture, spec),
                    coordinator_factory=lambda selected, auth, assembly: FakeCoordinator(
                        selected,
                        assembly,  # type: ignore[arg-type]
                        fixed_target_id=auth.boundary.fixed_target_id,
                    ),
                )
            )
            self.assertEqual(
                settlement["runtime_accounting"]["host_phase_prompts"], 2
            )
            self.assertEqual(
                settlement["fixed_target_id"], "degree-diameter-3-9-record"
            )
            self.assertFalse(settlement["isolation"]["c0_may_seed_m01"])


if __name__ == "__main__":
    unittest.main()
