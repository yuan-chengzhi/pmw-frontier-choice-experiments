from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock

from host.context_authority import ContextAuthorityError


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "frontier_choice_readiness", ROOT / "scripts" / "readiness.py"
)
assert SPEC is not None and SPEC.loader is not None
readiness = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(readiness)


class ReadinessTests(unittest.TestCase):
    def test_readiness_uses_official_context_authority_without_canary(self) -> None:
        manifest = readiness.load_json(ROOT / "campaign.json")
        blockers: list[dict[str, str]] = []
        authority_present, safety_present = readiness._context_authority(
            manifest, blockers
        )
        self.assertTrue(authority_present)
        self.assertTrue(safety_present)
        self.assertEqual(blockers, [])

        source = (ROOT / "scripts" / "readiness.py").read_text(encoding="utf-8")
        for legacy in (
            "host.context_canary",
            "host.context_probe",
            "context_capability_receipt_path",
            "context_capability_attempt_path",
            "context_canary_transport_audit_path",
        ):
            with self.subTest(legacy=legacy):
                self.assertNotIn(legacy, source)

    def test_every_tracked_contract_json_parses(self) -> None:
        manifest = readiness.load_json(ROOT / "campaign.json")
        paths = [
            ROOT / "campaign.json",
            ROOT / manifest["portfolio"]["projection_path"],
            ROOT / manifest["runtime"]["context_authority_path"],
            ROOT / manifest["runtime"]["context_safety_manifest_path"],
            ROOT / "evidence/openai-model-spec/gpt-5.6-sol-2026-08-15.json",
        ]
        paths.extend(sorted((ROOT / "schemas").glob("*.json")))
        for path in paths:
            with self.subTest(path=path.name):
                value = json.loads(path.read_text(encoding="utf-8"))
                self.assertIsInstance(value, dict)

    def test_readiness_has_exact_frozen_blockers(self) -> None:
        report = readiness.audit()
        self.assertEqual(report["schema"], "PMW_FRONTIER_READINESS_REPORT_5")
        self.assertEqual(report["status"], "BLOCKED")
        self.assertTrue(report["zero_model_calls"])
        self.assertTrue(report["zero_network_calls"])
        self.assertEqual(report["treatment"], "M04")
        self.assertEqual(
            report["experiment_id"],
            "pmw-live-pi-frontier-choice-14-m04-v9-official-context-2026-08-15",
        )
        self.assertEqual(
            report["experiment_id"],
            readiness.load_json(ROOT / "campaign.json")["experiment_id"],
        )
        self.assertEqual(report["eligible_target_count"], 14)
        self.assertEqual(
            report["portfolio_role_counts"],
            {"audited_active": 3, "experimental_active": 11},
        )
        self.assertEqual(
            report["manifest_integrity_and_offline_execution_receipt_count"], 14
        )
        self.assertEqual(report["independent_red_team_pass_count"], 3)
        self.assertEqual(
            report["experimental_passing_candidate_claim_ceiling"],
            "EXACT_FROZEN_PREDICATE_ACCEPTED_NOT_STRICT_RESEARCH_CONCLUSION",
        )
        self.assertTrue(report["context_authority_present"])
        self.assertTrue(report["context_safety_manifest_present"])
        self.assertFalse(report["launch_authorization_ready"])
        self.assertTrue(report["source_pins_verified"])
        self.assertTrue(report["compute_kit_ready"])
        self.assertEqual(
            report["compute_kit_identity"]["runtime_tree_sha256"],
            "af195fc42b0221a3ab8ff9d86592801b37cd605573356a7562ba12a6504da873",
        )
        self.assertTrue(report["fresh_world_boundary_verified"])
        self.assertTrue(report["forbidden_runtime_state_absent"])
        self.assertEqual(
            tuple(item["code"] for item in report["blockers"]),
            readiness.EXPECTED_CURRENT_BLOCKERS,
        )

    def test_context_authority_and_runtime_drift_fail_closed(self) -> None:
        mutations = (
            ("context_window_tokens", 1_049_999),
            ("maximum_input_tokens", 921_999),
            ("maximum_output_tokens", 127_999),
            ("backend_capacity_canary_required", True),
            ("backend_capacity_observed_before_launch", True),
            ("required_context_authority", "UNREVIEWED_ROUTE_CLAIM"),
        )
        for field, replacement in mutations:
            with self.subTest(field=field):
                manifest = readiness.load_json(ROOT / "campaign.json")
                manifest["runtime"][field] = replacement
                blockers: list[dict[str, str]] = []
                self.assertEqual(
                    readiness._context_authority(manifest, blockers),
                    (False, False),
                )
                self.assertEqual(blockers[0]["code"], "CONTEXT_AUTHORITY_INVALID")

        manifest = readiness.load_json(ROOT / "campaign.json")
        blockers = []
        with mock.patch.object(
            readiness,
            "load_context_authority",
            side_effect=ContextAuthorityError("hash drift"),
        ):
            self.assertEqual(
                readiness._context_authority(manifest, blockers),
                (False, False),
            )
        self.assertEqual(blockers[0]["code"], "CONTEXT_AUTHORITY_INVALID")

    def test_projection_is_complete_neutral_and_candidate_executable(self) -> None:
        manifest = readiness.load_json(ROOT / "campaign.json")
        projection = readiness.load_json(ROOT / manifest["portfolio"]["projection_path"])
        self.assertEqual(
            projection["schema"],
            "PMW_NEUTRAL_EXPERIMENTAL_TARGET_PROJECTION_4",
        )
        self.assertEqual(projection["selection_stage"], "experimental_eligible")
        self.assertEqual(projection["eligible_target_count"], 14)
        self.assertEqual(len(projection["targets"]), 14)
        self.assertEqual(
            {
                role: sum(row["portfolio_role"] == role for row in projection["targets"])
                for role in ("audited_active", "experimental_active")
            },
            {"audited_active": 3, "experimental_active": 11},
        )
        aim = next(
            row for row in projection["targets"]
            if row["target_id"] == "aim-60-first-prime"
        )
        self.assertEqual(aim["portfolio_role"], "experimental_active")
        self.assertEqual(aim["hard_gates"]["open_status"], "fail")
        for row in projection["targets"]:
            contract = row["candidate_contract"]
            self.assertEqual(contract["media_type"], "application/schema+json")
            self.assertEqual(contract["schema"]["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertFalse(readiness._contains_forbidden_field(projection["targets"]))

    def test_experimental_receipt_cannot_forge_red_team_pass(self) -> None:
        manifest = readiness.load_json(ROOT / "campaign.json")
        projection = readiness.load_json(ROOT / manifest["portfolio"]["projection_path"])
        original = readiness.load_json

        def forged(path: Path) -> dict[str, object]:
            value = original(path)
            if path.name == "aim-60-first-prime.json":
                value["independent_red_team"] = {
                    "status": "PASS",
                    "independent_reviewer": "invented-reviewer",
                    "test_vector_sha256": "a" * 64,
                    "source_receipt_path": "invented.json",
                    "source_receipt_sha256": "b" * 64,
                }
            return value

        blockers: list[dict[str, str]] = []
        with mock.patch.object(readiness, "load_json", side_effect=forged):
            valid, red_team = readiness._verifier_receipts(
                manifest, projection["targets"], blockers
            )
        self.assertLess(valid, 14)
        self.assertEqual(red_team, 3)
        self.assertIn(
            "VERIFIER_ASSURANCE_INFLATED",
            {item["code"] for item in blockers},
        )

    def test_no_authorization_is_claimed_before_owner_consent(self) -> None:
        manifest = readiness.load_json(ROOT / "campaign.json")
        self.assertFalse(manifest["readiness"]["authorization_created"])
        self.assertFalse(manifest["readiness"]["launch_permitted"])
        authority = manifest["authority"]
        self.assertTrue(
            authority["all_target_candidate_paths_are_exact_executable"]
        )
        self.assertFalse(authority["lean_root_admission_implemented"])
        self.assertEqual(
            authority["proof_assistant_level_semantics"],
            "PINNED_UPSTREAM_STATEMENT_METADATA_NOT_A_CURRENT_CLOSURE_PATH",
        )
        for path in readiness.FORBIDDEN_RUNTIME_PATHS:
            self.assertFalse(path.exists(), path)

    def test_compute_kit_drift_is_a_readiness_blocker(self) -> None:
        blockers: list[dict[str, str]] = []
        with mock.patch.object(
            readiness,
            "load_compute_kit",
            side_effect=readiness.ComputeKitError("COMPUTE_KIT_TREE_DRIFT"),
        ):
            ready, identity = readiness._compute_kit_audit(blockers)
        self.assertFalse(ready)
        self.assertIsNone(identity)
        self.assertEqual(blockers[0]["code"], "COMPUTE_KIT_INVALID")

    def test_untracked_source_file_is_a_readiness_blocker(self) -> None:
        manifest = readiness.load_json(ROOT / "campaign.json")
        original_git = readiness.git

        def with_untracked(repo: Path, *arguments: str, text: bool = True):
            if arguments == (
                "status", "--porcelain=v1", "--untracked-files=all"
            ) and repo == Path(
                manifest["source_pins"]["agent_math_frontier"]["path"]
            ):
                return "?? injected-untracked-file"
            return original_git(repo, *arguments, text=text)

        blockers: list[dict[str, str]] = []
        with mock.patch.object(readiness, "git", side_effect=with_untracked):
            _portfolio, verified = readiness._source_audit(manifest, blockers)
        self.assertFalse(verified)
        self.assertIn(
            "SOURCE_WORKTREE_DIRTY",
            {item["code"] for item in blockers},
        )

    def test_agent_args_and_canonical_envelope_are_separate(self) -> None:
        manifest = readiness.load_json(ROOT / "campaign.json")
        adapter = manifest["tool_adapter"]
        self.assertFalse(adapter["canonical_records_are_tool_arguments"])
        self.assertTrue(adapter["host_envelope_required"])
        host_fields = set(adapter["host_filled_fields"])
        self.assertTrue({
            "campaign_id",
            "life_id",
            "projection_sha256",
            "selection_ballot_ref",
            "route_commit_ref",
            "attempt_ref",
            "target_card_ref",
        } <= host_fields)

        tool_schema = readiness.load_json(ROOT / adapter["agent_args_schema_path"])
        rendered = json.dumps(tool_schema, sort_keys=True)
        self.assertIn("seal_selection", rendered)
        self.assertIn("publish_update", rendered)
        self.assertIn("context_status", rendered)
        # Agent arguments must not offer protocol identity coordinates.
        seal = tool_schema["$defs"]["seal_selection"]["properties"]["arguments"]
        self.assertFalse({
            "campaign_id",
            "life_id",
            "projection_sha256",
            "selection_ballot_ref",
            "route_commit_ref",
            "attempt_ref",
            "target_card_ref",
        } & set(seal["properties"]))

    def test_frankl_is_reference_not_world_lineage(self) -> None:
        manifest = readiness.load_json(ROOT / "campaign.json")
        lineage = manifest["lineage"]
        self.assertTrue(lineage["new_campaign"])
        self.assertFalse(lineage["frankl_campaign_continuation"])
        self.assertFalse(lineage["frankl_world_inherited"])
        self.assertIsNone(lineage["predecessor_snapshot_ref"])
        self.assertEqual(lineage["predecessor_admission_refs"], [])
        self.assertEqual(
            manifest["source_pins"]["frankl_runtime_reference"]["allowed_use"],
            "RUNTIME_DESIGN_REFERENCE_ONLY",
        )


if __name__ == "__main__":
    unittest.main()
