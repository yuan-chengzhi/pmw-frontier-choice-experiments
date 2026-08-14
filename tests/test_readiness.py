from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "frontier_choice_readiness", ROOT / "scripts" / "readiness.py"
)
assert SPEC is not None and SPEC.loader is not None
readiness = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(readiness)


class ReadinessTests(unittest.TestCase):
    def test_every_tracked_contract_json_parses(self) -> None:
        paths = [ROOT / "campaign.json", ROOT / "portfolio" / "active-targets.json"]
        paths.extend(sorted((ROOT / "schemas").glob("*.json")))
        for path in paths:
            with self.subTest(path=path.name):
                value = json.loads(path.read_text(encoding="utf-8"))
                self.assertIsInstance(value, dict)

    def test_readiness_has_exact_frozen_blockers(self) -> None:
        report = readiness.audit()
        self.assertEqual(report["status"], "BLOCKED")
        self.assertTrue(report["zero_model_calls"])
        self.assertTrue(report["zero_network_calls"])
        self.assertEqual(report["treatment"], "C0")
        self.assertEqual(report["active_target_count"], 3)
        self.assertEqual(report["valid_verifier_receipt_count"], 3)
        self.assertFalse(report["context_capability_receipt_present"])
        self.assertFalse(report["context_safety_manifest_present"])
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

    def test_handwritten_minimal_context_receipt_is_rejected(self) -> None:
        forged = {
            "schema": "PMW_PI_CONTEXT_CAPABILITY_PROBE_1",
            "status": "PASS",
            "provider": "openai",
            "api": "openai-responses",
            "context_window_tokens": 1_050_000,
            "observed_input_tokens": 900_000,
            "all_sentinels_exact": True,
            "retry_count": 0,
            "tool_call_count": 0,
            "automatic_compaction": False,
            "session_reuse": False,
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "context-capability-probe.json"
            path.write_text(json.dumps(forged), encoding="utf-8")
            manifest = readiness.load_json(ROOT / "campaign.json")
            manifest["runtime"]["context_capability_receipt_path"] = str(path)
            blockers: list[dict[str, str]] = []
            self.assertFalse(readiness._context_receipt(manifest, blockers))
        self.assertEqual(blockers[0]["code"], "CONTEXT_CAPABILITY_RECEIPT_INVALID")

    def test_projection_is_complete_neutral_and_candidate_executable(self) -> None:
        projection = readiness.load_json(ROOT / "portfolio" / "active-targets.json")
        self.assertEqual(projection["selection_stage"], "active")
        self.assertEqual(projection["active_target_count"], 3)
        self.assertEqual(
            [row["target_id"] for row in projection["targets"]],
            ["degree-diameter-3-9-record", "erdos-64", "frontier-stretched-lr"],
        )
        for row in projection["targets"]:
            contract = row["candidate_contract"]
            self.assertEqual(contract["media_type"], "application/schema+json")
            self.assertEqual(contract["schema"]["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertFalse(readiness._contains_forbidden_field(projection["targets"]))

    def test_no_authorization_is_claimed_before_owner_consent(self) -> None:
        manifest = readiness.load_json(ROOT / "campaign.json")
        self.assertFalse(manifest["readiness"]["authorization_created"])
        self.assertFalse(manifest["readiness"]["launch_permitted"])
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
