from __future__ import annotations

import json
from pathlib import Path
import unittest


ROOT = Path(__file__).parents[1]
SCHEMA_PATH = ROOT / "schemas" / "launch-settlement.schema.json"


class LaunchSettlementSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def conditional(self, field: str, value: object) -> dict[str, object]:
        matches = [
            branch
            for branch in self.schema["allOf"]
            if branch.get("if", {}).get("properties", {}).get(field, {}).get("const")
            == value
        ]
        self.assertEqual(len(matches), 1, (field, value))
        return matches[0]

    def test_coordination_accounting_has_exact_host_shape(self) -> None:
        self.assertEqual(
            self.schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema",
        )
        self.assertEqual(
            self.schema["properties"]["schema"]["const"],
            "PMW_FRONTIER_TREATMENT_SETTLEMENT_5",
        )
        self.assertIn("coordination_accounting", self.schema["required"])
        coordination = self.schema["properties"]["coordination_accounting"]
        self.assertFalse(coordination["additionalProperties"])
        self.assertEqual(
            set(coordination["required"]),
            {
                "schema",
                "status",
                "failure_life_ids",
                "read_watermark_semantics",
                "life_results",
            },
        )
        self.assertEqual(set(coordination["properties"]), set(coordination["required"]))
        self.assertEqual(
            coordination["properties"]["schema"]["const"],
            "PMW_FRONTIER_COORDINATION_ACCOUNTING_1",
        )
        self.assertEqual(
            coordination["properties"]["status"]["enum"],
            ["PASS", "FAILED_CLOSED"],
        )
        self.assertEqual(
            coordination["properties"]["read_watermark_semantics"]["const"],
            "ONLY_COMPLETED_UNFILTERED_READS_ADVANCE_NEVER_MUTATION_SNAPSHOTS",
        )

        row = self.schema["$defs"]["coordinationLifeResult"]
        expected_row_fields = {
            "status",
            "orientation_snapshot_ref",
            "orientation_page_count",
            "orientation_record_count",
            "last_fully_read_snapshot_ref",
            "delta_poll_count",
            "filtered_delta_poll_count",
            "delta_read_in_progress",
        }
        self.assertFalse(row["additionalProperties"])
        self.assertEqual(set(row["required"]), expected_row_fields)
        self.assertEqual(set(row["properties"]), expected_row_fields)
        self.assertEqual(
            row["properties"]["status"]["enum"],
            ["ROUTE_PENDING", "ROUTE_COMMITTED", "ORIENTATION_IN_PROGRESS", "LIVE"],
        )
        for field in (
            "orientation_page_count",
            "orientation_record_count",
            "delta_poll_count",
            "filtered_delta_poll_count",
        ):
            self.assertEqual(row["properties"][field]["minimum"], 0)
            self.assertEqual(row["properties"][field]["maximum"], 100_000)
        self.assertIn(
            "filtered_delta_poll_count <= delta_poll_count",
            row["$comment"],
        )
        self.assertNotIn('"$data"', json.dumps(self.schema, sort_keys=True))

    def test_treatments_require_the_exact_coordination_life_set(self) -> None:
        expected = {
            "C0": {
                "life_ids": ["c0-a"],
                "mode": "C0_ONE_LIFE_FIXED_TARGET_APPARATUS_CANARY",
                "fixed_target_id": "degree-diameter-3-9-record",
            },
            "M01": {
                "life_ids": ["m01-a", "m01-b", "m01-c", "m01-d"],
                "mode": "M01_FOUR_LIFE_SEALED_CHOICE_LIVE_RESEARCH",
                "fixed_target_id": None,
            },
            "M02": {
                "life_ids": ["m02-a", "m02-b", "m02-c", "m02-d"],
                "mode": "M02_FOUR_LIFE_SEALED_CHOICE_LIVE_RESEARCH",
                "fixed_target_id": None,
            },
            "M03": {
                "life_ids": ["m03-a", "m03-b", "m03-c", "m03-d"],
                "mode": "M03_FOUR_LIFE_SEALED_CHOICE_LIVE_RESEARCH",
                "fixed_target_id": None,
            },
            "M04": {
                "life_ids": ["m04-a", "m04-b", "m04-c", "m04-d"],
                "mode": "M04_FOUR_LIFE_INFORMED_SELECTION_LIVE_RESEARCH",
                "fixed_target_id": None,
            },
        }
        # Every declared treatment must have exactly one conditional branch;
        # no treatment may settle through an unbound shape.
        self.assertEqual(
            set(self.schema["properties"]["treatment"]["enum"]), set(expected)
        )
        self.assertEqual(
            set(self.schema["properties"]["mode"]["enum"]),
            {binding["mode"] for binding in expected.values()},
        )
        for treatment, binding in expected.items():
            with self.subTest(treatment=treatment):
                branch = self.conditional("treatment", treatment)
                properties = branch["then"]["properties"]
                life_ids = binding["life_ids"]
                self.assertEqual(properties["mode"]["const"], binding["mode"])
                self.assertEqual(properties["life_ids"]["const"], life_ids)
                if binding["fixed_target_id"] is None:
                    self.assertEqual(properties["fixed_target_id"]["type"], "null")
                else:
                    self.assertEqual(
                        properties["fixed_target_id"]["const"],
                        binding["fixed_target_id"],
                    )
                life_results = properties[
                    "coordination_accounting"
                ]["properties"]["life_results"]
                self.assertEqual(life_results["required"], life_ids)
                self.assertEqual(life_results["minProperties"], len(life_ids))
                self.assertEqual(life_results["maxProperties"], len(life_ids))

    def test_wave_failures_have_bounded_exact_records(self) -> None:
        failures = self.schema["properties"]["wave_failures"]
        self.assertEqual(failures["maxProperties"], 4)
        self.assertEqual(
            failures["additionalProperties"]["$ref"],
            "#/$defs/waveFailure",
        )
        record = self.schema["$defs"]["waveFailure"]
        self.assertFalse(record["additionalProperties"])
        self.assertEqual(set(record["required"]), {"code", "detail"})
        self.assertEqual(set(record["properties"]), {"code", "detail"})

    def test_completed_branch_requires_every_success_authority(self) -> None:
        branch = self.conditional("outcome", "COMPLETED")
        self.assertNotIn("else", branch)
        completed = branch["then"]["properties"]

        runtime = completed["runtime_accounting"]["properties"]
        self.assertIs(runtime["complete"]["const"], True)
        runtime_contract = self.schema["properties"]["runtime_accounting"]
        self.assertIn(
            "oauth_provider_usage_measurement_authority",
            runtime_contract["required"],
        )
        self.assertIn(
            "oauth_provider_usage_observations",
            runtime_contract["required"],
        )
        self.assertIn(
            "maximum_provider_input_tokens",
            runtime_contract["required"],
        )
        self.assertFalse(
            any(
                field.startswith("input_token_count")
                for field in runtime_contract["required"]
            )
        )
        zero_runtime_failures = {
            "provider_error_responses",
            "unmatched_provider_request_attempts",
            "logical_assistant_error_responses",
            "unmatched_logical_provider_turns",
        }
        self.assertEqual(set(runtime) - {"complete"}, zero_runtime_failures)
        for field in zero_runtime_failures:
            self.assertEqual(runtime[field]["const"], 0, field)

        resources = completed["resource_accounting"]["properties"]
        self.assertEqual(resources["status"]["const"], "PASS")
        self.assertEqual(resources["failure_codes"]["const"], [])
        resource_schemas = {
            "artifact_retention": "PMW_FRONTIER_ARTIFACT_RETENTION_SUMMARY_1",
            "long_job_retention": "PMW_FRONTIER_LONG_JOB_RETENTION_SUMMARY_1",
            "verifier_retention": "PMW_FRONTIER_VERIFIER_RETENTION_SUMMARY_1",
            "tool_output_retention": "PMW_FRONTIER_TOOL_OUTPUT_RETENTION_SUMMARY_1",
            "workspace_quota": "PMW_FRONTIER_WORKSPACE_QUOTA_WAVE_SETTLEMENT_1",
            "runtime_cache_quota": "PMW_FRONTIER_RUNTIME_CACHE_QUOTA_WAVE_SETTLEMENT_1",
        }
        for field, schema in resource_schemas.items():
            self.assertEqual(resources[field]["type"], "object")
            self.assertIn("schema", resources[field]["required"])
            self.assertIn("life_results", resources[field]["required"])
            self.assertEqual(
                resources[field]["properties"]["schema"]["const"], schema
            )

        coordination = completed["coordination_accounting"]["properties"]
        self.assertEqual(coordination["status"]["const"], "PASS")
        self.assertEqual(coordination["failure_life_ids"]["const"], [])
        self.assertEqual(
            coordination["life_results"]["additionalProperties"]["$ref"],
            "#/$defs/completedCoordinationLifeResult",
        )
        completed_row = self.schema["$defs"]["completedCoordinationLifeResult"][
            "properties"
        ]
        self.assertEqual(completed_row["status"]["const"], "LIVE")
        for field in (
            "orientation_snapshot_ref",
            "last_fully_read_snapshot_ref",
        ):
            self.assertEqual(completed_row[field]["type"], "string")
            self.assertEqual(
                completed_row[field]["pattern"],
                "^snapshot/sha256/[0-9a-f]{64}$",
            )
        for field in ("orientation_page_count", "orientation_record_count"):
            self.assertEqual(completed_row[field]["minimum"], 1)
        for field in ("delta_poll_count", "filtered_delta_poll_count"):
            self.assertEqual(completed_row[field]["minimum"], 0)
        self.assertIs(completed_row["delta_read_in_progress"]["const"], False)

        self.assertEqual(completed["wave_receipt"]["type"], "object")
        self.assertEqual(
            completed["wave_receipt"]["$ref"],
            "launch-authorization.schema.json#/$defs/binding",
        )
        self.assertEqual(completed["world_snapshot_ref"]["type"], "string")
        self.assertEqual(completed["wave_failures"]["const"], {})
        self.assertEqual(completed["controller_failure"]["type"], "null")
        run_evidence = completed["run_evidence"]["properties"]
        self.assertEqual(run_evidence["tree_sha256"]["type"], "string")
        self.assertEqual(run_evidence["audit_failure"]["type"], "null")

    def test_terminal_failure_remains_representable(self) -> None:
        self.assertIn("TERMINAL_FAILURE", self.schema["properties"]["outcome"]["enum"])
        self.assertNotIn("else", self.conditional("outcome", "COMPLETED"))

        runtime_complete = self.schema["properties"]["runtime_accounting"][
            "properties"
        ]["complete"]
        self.assertEqual(runtime_complete["type"], "boolean")

        resources = self.schema["properties"]["resource_accounting"]["properties"]
        self.assertIn("FAILED_CLOSED", resources["status"]["enum"])
        for field in (
            "artifact_retention",
            "long_job_retention",
            "verifier_retention",
            "tool_output_retention",
            "workspace_quota",
            "runtime_cache_quota",
        ):
            contract = resources[field]
            if "type" in contract:
                self.assertIn("null", contract["type"])
            else:
                self.assertTrue(
                    any(option.get("type") == "null" for option in contract["oneOf"])
                )

        self.assertTrue(
            any(option.get("type") == "null" for option in self.schema["properties"]["wave_receipt"]["oneOf"])
        )
        self.assertIn("null", self.schema["properties"]["world_snapshot_ref"]["type"])
        self.assertTrue(
            any(option.get("type") == "object" for option in self.schema["properties"]["controller_failure"]["oneOf"])
        )
        run_evidence = self.schema["properties"]["run_evidence"]["properties"]
        self.assertIn("null", run_evidence["tree_sha256"]["type"])
        self.assertTrue(
            any(option.get("type") == "object" for option in run_evidence["audit_failure"]["oneOf"])
        )
        coordination = self.schema["properties"]["coordination_accounting"][
            "properties"
        ]
        self.assertIn("FAILED_CLOSED", coordination["status"]["enum"])
        row = self.schema["$defs"]["coordinationLifeResult"]["properties"]
        self.assertIn("ROUTE_PENDING", row["status"]["enum"])
        self.assertIn("null", row["orientation_snapshot_ref"]["type"])
        self.assertIn("null", row["last_fully_read_snapshot_ref"]["type"])


if __name__ == "__main__":
    unittest.main()
