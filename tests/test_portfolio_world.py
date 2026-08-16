from __future__ import annotations

import json
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock

from host.portfolio_world import (
    PortfolioWorld,
    PortfolioWorldError,
    S1,
    WORLD_REF,
)


def target_cards() -> list[dict[str, object]]:
    return [
        {
            "target_id": f"target-{index}",
            "target_card_sha256": str(index) * 64,
            "target_card_ref": f"target-card/sha256/{str(index) * 64}",
            "stage": "experimental_eligible",
            "portfolio_role": "audited_active",
            "strict_stage": "active",
            "hard_gates": {
                "exact_target": "pass",
                "open_status": "pass",
                "reproducibility": "pass",
                "valuable_partial_progress": "pass",
                "verification_path": "pass",
            },
            "formalization_level": "executable_spec",
            "claim_scope": "FULL_PROBLEM",
            "verification_mode": "fixture_exact",
            "canonical_statement": f"Find a certified object for target {index}.",
            "verification_contract": {
                "kind": "EXACT_EXECUTABLE",
                "verifier_id": f"fixture.target-{index}.v1",
            },
        }
        for index in range(1, 4)
    ]


def ballot(primary: str = "target-1") -> dict[str, object]:
    ranked = [primary] + [
        item for item in ("target-1", "target-2", "target-3") if item != primary
    ]
    return {
        "decision": "ATTACK",
        "primary_target_id": primary,
        "ranked_target_ids": ranked,
        "serious_alternatives": [
            {
                "target_id": ranked[1],
                "reason_not_selected": "The first route has denser immediate feedback.",
                "reversal_evidence": "A failed baseline reproduction would reverse the choice.",
            },
            {
                "target_id": ranked[2],
                "reason_not_selected": "The verifier cost is less predictable.",
                "reversal_evidence": "A cheaper exact certificate path would reverse the choice.",
            },
        ],
        "judgment": {
            "expected_mathematical_delta": "A strictly improved certified finite construction.",
            "decisive_unknown": "Whether the local search landscape has useful signal.",
            "verification_path": "Independent exact executable checker.",
            "resource_profile": "Bounded local search and a small certificate.",
            "selection_risks": ["The public baseline may have moved."],
            "stop_or_pivot_condition": "Pivot after reproducing the baseline if no improving move exists.",
        },
        "source_refs": ["source://frozen-target-card"],
    }


def route(target_id: str) -> dict[str, object]:
    return {
        "decision": "KEEP_PRIMARY",
        "target_id": target_id,
        "peer_trigger_refs": [],
        "route": f"Build and check a compact certificate for {target_id}.",
        "decisive_unknown": "Whether the constrained construction exists.",
        "stop_or_pivot_condition": "Pivot after the frozen search budget is exhausted.",
        "replication_intent": "INDEPENDENT",
    }


def update(*, relations: list[dict[str, str]] | None = None) -> dict[str, object]:
    return {
        "update_kind": "CHECKPOINT",
        "title": "Reusable exact checkpoint",
        "summary": "A bounded subcase has been checked.",
        "body": "The retained artifact and exact assumptions delimit the checked subcase.",
        "modality": "COMPUTATION",
        "evidence_status": "COMPUTATIONALLY_CHECKED_BY_AGENT",
        "claim_ceiling": "Agent-local exact computation; not yet host verified.",
        "relations": [] if relations is None else relations,
        "artifact_submission_refs": [],
        "next_needs": ["Independent reproduction."],
    }


def final_update() -> dict[str, object]:
    value = update()
    value.update({
        "update_kind": "FINAL_HANDOFF",
        "title": "Final life handoff",
        "summary": "This life is ending with an agent-local result.",
        "body": "No host verification or mathematical closure is asserted.",
        "evidence_status": "ARGUED",
        "claim_ceiling": "Agent-local handoff only.",
        "next_needs": ["Independent verification by a successor."],
    })
    return value


def artifact_receipt(
    life_id: str = "life-a", *, payload: bytes = b"candidate artifact",
    submission_kind: str = "TARGET_CANDIDATE",
) -> dict[str, object]:
    sha256 = hashlib.sha256(payload).hexdigest()
    core = {
        "schema": "PMW_HOST_ARTIFACT_RECEIPT_2",
        "life_id": life_id,
        "source_relative_path": "candidate.txt",
        "submission_kind": submission_kind,
        "claim_kind": "NATURAL_ARGUMENT",
        "statement": "A captured candidate, not mathematical authority.",
        "bytes": len(payload),
        "sha256": sha256,
        "artifact_ref": f"artifact/sha256/{sha256}",
        "capture_authority": "HOST_NOFOLLOW_EXACT_BYTE_COPY",
        "mathematical_authority": "NONE_UNTIL_SEPARATE_VERIFICATION",
        "captured_at": "2026-08-14T00:00:00Z",
    }
    body = json.dumps(
        core,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return {
        **core,
        "receipt_ref": f"artifact-receipt/sha256/{hashlib.sha256(body).hexdigest()}",
    }


def verifier_result(
    receipt: dict[str, object],
    *,
    target_id: str = "target-1",
    status: str = "PASS",
) -> dict[str, object]:
    return {
        "schema": "PMW_TARGET_VERIFIER_RESULT_2",
        "status": status,
        "target_id": target_id,
        "artifact_ref": receipt["artifact_ref"],
        "verifier_id": f"fixture.{target_id}.v1",
        "receipt_ref": (
            None
            if status == "NOT_RUN"
            else f"verifier-receipt/sha256/{'d' * 64}"
        ),
        "claim_ceiling": "Target-scoped verifier observation only.",
        "feedback": {
            "diagnostic_code": (
                "NOT_RUN" if status == "NOT_RUN"
                else "ACCEPTED" if status == "PASS"
                else "CANDIDATE_REJECTED" if status == "REJECTED"
                else "FIXTURE_ERROR"
            ),
            "process_state": "NOT_RUN" if status == "NOT_RUN" else "COMPLETED",
            "exit_code": None if status == "NOT_RUN" else (0 if status == "PASS" else 1),
            "verifier_output": None if status == "NOT_RUN" else {"accepted": status == "PASS"},
            "stdout_log_ref": None if status == "NOT_RUN" else f"verifier-log/sha256/{'e' * 64}",
            "stderr_log_ref": None if status == "NOT_RUN" else f"verifier-log/sha256/{'f' * 64}",
        },
    }


def auxiliary_verifier_result(
    receipt: dict[str, object], *, target_id: str = "target-1"
) -> dict[str, object]:
    result = verifier_result(receipt, target_id=target_id, status="NOT_RUN")
    result["claim_ceiling"] = (
        "Exact auxiliary bytes only; no target verification or closure."
    )
    result["feedback"]["diagnostic_code"] = "AUXILIARY_CAPTURE_ONLY"
    return result


class PortfolioWorldTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="frontier-world-test-")
        self.world = PortfolioWorld(
            root=Path(self.temporary.name) / "slice",
            campaign_id="frontier-choice-test",
            projection_sha256="a" * 64,
            life_ids=("life-a", "life-b"),
            active_target_cards=target_cards(),
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def assert_code(self, code: str, call) -> None:
        with self.assertRaises(PortfolioWorldError) as raised:
            call()
        self.assertEqual(raised.exception.code, code)

    def release(self) -> None:
        self.world.seal_selection("life-a", ballot("target-1"))
        self.world.seal_selection("life-b", ballot("target-2"))
        self.assertEqual(self.world.phase, S1)

    def test_fresh_genesis_seeds_only_active_target_cards(self) -> None:
        records = self.world.host_records()
        self.assertEqual(len(records), 3)
        refs = [row["admission"]["admission_ref"] for row in records]
        self.assertEqual(refs, sorted(refs))
        self.assertEqual(
            {row["content"]["schema"] for row in records},
            {"PMW_FRONTIER_TARGET_CARD_1"},
        )
        self.assertEqual(
            {row["admission"]["principal_ref"] for row in records},
            {"principal/pmw-frontier-choice/host"},
        )
        self.assertTrue(all("frankl" not in str(row).lower() for row in records))
        audited = self.world.audit()
        self.assertTrue(audited["valid"])
        self.assertEqual(audited["counts"]["admissions"], 3)

    def test_frozen_fourteen_target_four_life_rotation_has_one_set_and_no_rank(self) -> None:
        campaign_root = Path(__file__).resolve().parents[1]
        projection = json.loads(
            (campaign_root / "portfolio" / "eligible-targets.json").read_bytes()
        )
        cards = [
            {**target, "stage": "experimental_eligible"}
            for target in projection["targets"]
        ]
        life_ids = ("m01-a", "m01-b", "m01-c", "m01-d")
        world = PortfolioWorld(
            root=Path(self.temporary.name) / "world-14x4",
            campaign_id="frontier-14x4-rotation-test",
            projection_sha256=hashlib.sha256(
                (campaign_root / "portfolio" / "eligible-targets.json").read_bytes()
            ).hexdigest(),
            life_ids=life_ids,
            active_target_cards=cards,
        )
        canonical = sorted(target["target_id"] for target in cards)
        expected_offsets = [0, 3, 7, 10]
        order_hashes: set[str] = set()
        for life_id, offset in zip(life_ids, expected_offsets, strict=True):
            page = world.portfolio_list(life_id)
            observed = [row["target_id"] for row in page["targets"]]
            self.assertEqual(observed, canonical[offset:] + canonical[:offset])
            self.assertEqual(set(observed), set(canonical))
            self.assertEqual(page["presentation_offset"], offset)
            self.assertEqual(
                page["presentation_order_policy"],
                "LIFE_SPECIFIC_DETERMINISTIC_ROTATION_NO_PRIORITY",
            )
            self.assertRegex(page["presentation_order_sha256"], r"^[0-9a-f]{64}$")
            order_hashes.add(page["presentation_order_sha256"])
        self.assertEqual(len(order_hashes), 4)

        bad_ballot = ballot()
        bad_ballot["primary_target_id"] = canonical[0]
        bad_ballot["ranked_target_ids"] = canonical[:3]
        bad_ballot["serious_alternatives"][0]["target_id"] = canonical[1]
        bad_ballot["serious_alternatives"][1]["target_id"] = canonical[3]
        with self.assertRaises(PortfolioWorldError) as raised:
            world.seal_selection("m01-a", bad_ballot)
        self.assertEqual(raised.exception.code, "MALFORMED_AGENT_ARGUMENTS")

    def test_s0_rejects_public_writes_routes_and_graph(self) -> None:
        # The record read is open in S0 but narrowed to the selection
        # surface, which in a world with no predecessor wave is exactly the
        # frozen cards (see test_predecessor_import for the inherited case).
        self.assertEqual(
            {row["content"]["schema"] for row in self.world.pmw_records("life-a")},
            {"PMW_FRONTIER_TARGET_CARD_1"},
        )
        self.assertEqual(
            self.world.pmw_records("life-a"), self.world.host_records()
        )
        self.assert_code(
            "BARRIER_NOT_RELEASED",
            lambda: self.world.read_released_ballots("life-a"),
        )
        self.assert_code(
            "BARRIER_NOT_RELEASED",
            lambda: self.world.raw_propose(
                "life-a", content="premature", parent_refs=[]
            ),
        )
        self.assert_code(
            "BARRIER_NOT_RELEASED",
            lambda: self.world.commit_route("life-a", route("target-1")),
        )
        target_ref = self.world.portfolio_list("life-a")["targets"][0][
            "target_card_admission_ref"
        ]
        self.assert_code(
            "BARRIER_NOT_RELEASED",
            lambda: self.world.graph_children("life-a", target_ref),
        )

    def test_private_ballot_is_not_a_pmw_record_and_duplicate_rejects(self) -> None:
        self.world.seal_selection("life-a", ballot())
        records = self.world.host_records()
        self.assertEqual(len(records), 3)
        self.assertNotIn(
            "PMW_FRONTIER_SELECTION_BALLOT_1",
            {row["content"]["schema"] for row in records},
        )
        self.assert_code(
            "DUPLICATE_BALLOT",
            lambda: self.world.seal_selection("life-a", ballot()),
        )

    def test_last_ballot_releases_complete_set_then_barrier(self) -> None:
        first = self.world.seal_selection("life-a", ballot("target-1"))
        self.assertFalse(first["released"])
        second = self.world.seal_selection("life-b", ballot("target-2"))
        self.assertTrue(second["released"])
        self.assertIsNotNone(second["barrier_release_ref"])

        records = self.world.host_records()
        by_schema = {}
        for row in records:
            by_schema.setdefault(row["content"]["schema"], []).append(row)
        self.assertEqual(len(by_schema["PMW_FRONTIER_TARGET_CARD_1"]), 3)
        self.assertEqual(len(by_schema["PMW_FRONTIER_SELECTION_BALLOT_1"]), 2)
        self.assertEqual(len(by_schema["PMW_FRONTIER_BALLOT_BARRIER_RELEASE_1"]), 1)
        ballots = by_schema["PMW_FRONTIER_SELECTION_BALLOT_1"]
        self.assertEqual(
            {
                row["content"]["life_id"]: row["admission"]["principal_ref"]
                for row in ballots
            },
            {
                "life-a": "principal/pmw-frontier-choice/life-a",
                "life-b": "principal/pmw-frontier-choice/life-b",
            },
        )
        ballot_refs = {row["admission"]["admission_ref"] for row in ballots}
        release = by_schema["PMW_FRONTIER_BALLOT_BARRIER_RELEASE_1"][0]
        self.assertEqual(set(release["admission"]["parent_refs"]), ballot_refs)
        self.assertEqual(
            release["admission"]["principal_ref"],
            "principal/pmw-frontier-choice/host",
        )
        released = self.world.read_released_ballots("life-a")
        self.assertEqual(len(released["ballots"]), 2)
        self.assertEqual(
            {item["life_id"] for item in released["ballots"]},
            {"life-a", "life-b"},
        )

    def test_unknown_targets_fail_before_canonical_admission(self) -> None:
        bad = ballot()
        bad["primary_target_id"] = "target-missing"
        bad["ranked_target_ids"][0] = "target-missing"
        self.assert_code(
            "UNKNOWN_OR_INCOMPLETE_TARGET_SELECTION",
            lambda: self.world.seal_selection("life-a", bad),
        )
        self.release()
        self.assert_code(
            "UNKNOWN_TARGET",
            lambda: self.world.commit_route("life-a", route("target-missing")),
        )

    def test_route_is_once_and_agent_cannot_supply_internal_route_ref(self) -> None:
        self.release()
        committed = self.world.commit_route("life-a", route("target-1"))
        self.assertTrue(committed["route_commit_ref"].startswith("admission/sha256/"))
        self.assert_code(
            "DUPLICATE_ROUTE_COMMIT",
            lambda: self.world.commit_route("life-a", route("target-1")),
        )
        malicious = update()
        malicious["route_commit_ref"] = committed["route_commit_ref"]
        self.assert_code(
            "MALFORMED_AGENT_ARGUMENTS",
            lambda: self.world.publish_update("life-a", malicious),
        )

    def test_same_target_relations_parent_but_cross_target_dependencies_reject(self) -> None:
        self.release()
        self.world.commit_route("life-a", route("target-1"))
        self.world.commit_route("life-b", route("target-2"))
        first = self.world.publish_update("life-a", update())
        same = update(relations=[{
            "ref": first["admission_ref"],
            "kind": "USES",
            "note": "Same-target dependency.",
        }])
        second = self.world.publish_update("life-a", same)
        second_row = next(
            row for row in self.world.host_records()
            if row["admission"]["admission_ref"] == second["admission_ref"]
        )
        self.assertIn(first["admission_ref"], second_row["admission"]["parent_refs"])

        cross = update(relations=[{
            "ref": first["admission_ref"],
            "kind": "USES",
            "note": "Attempted cross-target dependency.",
        }])
        self.assert_code(
            "CROSS_TARGET_DEPENDENCY",
            lambda: self.world.publish_update("life-b", cross),
        )
        self.assert_code(
            "CROSS_TARGET_PARENT",
            lambda: self.world.raw_propose(
                "life-b", content="cross target", parent_refs=[first["admission_ref"]]
            ),
        )
        self.assert_code(
            "CROSS_TARGET_PARENT",
            lambda: self.world.pivot("life-b", {
                "target_id": "target-2",
                "route": "Illegally make a target-1 update a route parent.",
                "reason": "Boundary test.",
                "trigger_refs": [first["admission_ref"]],
                "stop_or_pivot_condition": "Stop immediately.",
            }),
        )

    def test_cross_target_synthesis_is_explicit_but_not_a_graph_parent(self) -> None:
        self.release()
        self.world.commit_route("life-a", route("target-1"))
        self.world.commit_route("life-b", route("target-2"))
        first = self.world.publish_update("life-a", update())
        synthesis = update(relations=[{
            "ref": first["admission_ref"],
            "kind": "SYNTHESIZES",
            "note": "Compare the two constructions without merging authority.",
        }])
        admitted = self.world.publish_update("life-b", synthesis)
        row = next(
            item for item in self.world.host_records()
            if item["admission"]["admission_ref"] == admitted["admission_ref"]
        )
        self.assertEqual(row["content"]["relations"], synthesis["relations"])
        self.assertNotIn(first["admission_ref"], row["admission"]["parent_refs"])

    def test_pivot_appends_route_without_mutating_old_route(self) -> None:
        self.release()
        first = self.world.commit_route("life-a", route("target-1"))
        before = {
            row["admission"]["admission_ref"]: row["content"]
            for row in self.world.host_records()
        }[first["route_commit_ref"]]
        pivoted = self.world.pivot("life-a", {
            "target_id": "target-1",
            "route": "Use a different exact representation on the same target.",
            "reason": "The original encoding produced no useful feedback.",
            "trigger_refs": [],
            "stop_or_pivot_condition": "Stop after the second frozen budget.",
        })
        self.assertEqual(pivoted["route_version"], 2)
        self.assertNotEqual(pivoted["route_commit_ref"], first["route_commit_ref"])
        after = {
            row["admission"]["admission_ref"]: row
            for row in self.world.host_records()
        }
        self.assertEqual(after[first["route_commit_ref"]]["content"], before)
        self.assertIn(
            first["route_commit_ref"],
            after[pivoted["route_commit_ref"]]["admission"]["parent_refs"],
        )

    def test_abstain_is_one_valid_route_without_a_research_target(self) -> None:
        self.release()
        abstain = route("target-1")
        abstain.update({
            "decision": "ABSTAIN",
            "target_id": None,
            "route": "Abstain pending a statement audit.",
            "replication_intent": "NONE",
        })
        committed = self.world.commit_route("life-a", abstain)
        self.assertIsNone(committed["target_id"])
        row = next(
            item for item in self.world.host_records()
            if item["admission"]["admission_ref"] == committed["route_commit_ref"]
        )
        self.assertIsNone(row["content"]["target_id"])
        self.assertIsNone(row["content"]["target_card_ref"])
        self.assert_code(
            "ABSTENTION_FINAL_HANDOFF_ONLY",
            lambda: self.world.publish_update("life-a", update()),
        )
        final = final_update()
        final["title"] = "Abstention handoff"
        final["summary"] = "No target was responsibly attackable without a new audit."
        final["body"] = "The successor should resolve the missing status evidence first."
        final["relations"] = []
        final["artifact_submission_refs"] = []
        admitted = self.world.publish_update("life-a", final)
        self.assertIsNone(admitted["target_id"])
        final_row = next(
            item for item in self.world.host_records()
            if item["admission"]["admission_ref"] == admitted["admission_ref"]
        )
        self.assertIsNone(final_row["content"]["target_card_ref"])
        self.assertEqual(final_row["content"]["update_kind"], "FINAL_HANDOFF")

    def test_release_failure_stays_observationally_fail_closed(self) -> None:
        self.world.seal_selection("life-a", ballot("target-1"))
        original = self.world._admit

        def injected_failure(**kwargs):
            if kwargs["call_kind"] == "release-ballot" and kwargs["actor_id"] == "life-b":
                raise PortfolioWorldError("INJECTED_RELEASE_FAILURE")
            return original(**kwargs)

        self.world._admit = injected_failure
        self.assert_code(
            "INJECTED_RELEASE_FAILURE",
            lambda: self.world.seal_selection("life-b", ballot("target-2")),
        )
        self.assertNotEqual(self.world.phase, S1)
        schemas = [row["content"]["schema"] for row in self.world.host_records()]
        self.assertEqual(schemas.count("PMW_FRONTIER_SELECTION_BALLOT_1"), 1)
        self.assertNotIn("PMW_FRONTIER_BALLOT_BARRIER_RELEASE_1", schemas)
        self.assert_code(
            "WORLD_ACCESS_BLOCKED",
            lambda: self.world.portfolio_list("life-a"),
        )
        self.assertEqual(self.world.phase, "FAILED_CLOSED")
        self.assert_code(
            "BARRIER_NOT_RELEASED",
            lambda: self.world.pmw_records("life-a"),
        )

    def test_emitted_typed_records_match_canonical_schema_envelopes(self) -> None:
        self.release()
        self.world.commit_route("life-a", route("target-1"))
        self.world.publish_update("life-a", update())
        schema_files = {
            "PMW_FRONTIER_SELECTION_BALLOT_1": "selection-ballot.schema.json",
            "PMW_FRONTIER_BALLOT_BARRIER_RELEASE_1": "barrier-release.schema.json",
            "PMW_FRONTIER_ROUTE_COMMIT_1": "route-commit.schema.json",
            "PMW_FRONTIER_RESEARCH_UPDATE_1": "research-update.schema.json",
        }
        schemas = {
            name: json.loads((Path(__file__).parents[1] / "schemas" / filename).read_text())
            for name, filename in schema_files.items()
        }
        seen = set()
        for row in self.world.host_records():
            content = row["content"]
            name = content["schema"]
            if name not in schemas:
                continue
            schema = schemas[name]
            seen.add(name)
            self.assertEqual(set(content), set(schema["properties"]), name)
            self.assertLessEqual(set(schema["required"]), set(content), name)
            for field, contract in schema["properties"].items():
                value = content[field]
                if "const" in contract:
                    self.assertEqual(value, contract["const"], f"{name}.{field}")
                if "enum" in contract:
                    self.assertIn(value, contract["enum"], f"{name}.{field}")
                if "pattern" in contract and isinstance(value, str):
                    self.assertIsNotNone(
                        re.fullmatch(contract["pattern"], value),
                        f"{name}.{field}",
                    )
        self.assertEqual(seen, set(schema_files))

    def test_same_wave_update_is_immediately_visible_after_release(self) -> None:
        self.release()
        self.world.commit_route("life-a", route("target-1"))
        self.world.commit_route("life-b", route("target-2"))
        deposited = self.world.publish_update("life-a", update())
        visible = self.world.pmw_records("life-b")
        self.assertIn(
            deposited["admission_ref"],
            {row["admission"]["admission_ref"] for row in visible},
        )
        exact = next(
            row
            for row in visible
            if row["admission"]["admission_ref"] == deposited["admission_ref"]
        )
        self.assertEqual(exact["content"]["target_id"], "target-1")
        self.assertEqual(exact["content"]["life_id"], "life-a")
        self.assertEqual(
            exact["admission"]["principal_ref"],
            "principal/pmw-frontier-choice/life-a",
        )
        self.assertEqual(
            exact["content"]["attempt_ref"],
            exact["content"]["route_commit_ref"],
        )


class PortfolioWorldClosureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="frontier-closure-test-")
        self.root = Path(self.temporary.name) / "slice"
        self.world = PortfolioWorld(
            root=self.root,
            campaign_id="frontier-closure-test",
            projection_sha256="c" * 64,
            life_ids=("life-a", "life-b"),
            active_target_cards=target_cards(),
        )
        self.world.seal_selection("life-a", ballot("target-1"))
        self.world.seal_selection("life-b", ballot("target-2"))
        self.route_a = self.world.commit_route("life-a", route("target-1"))
        self.route_b = self.world.commit_route("life-b", route("target-2"))

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def assert_code(self, code: str, call) -> None:
        with self.assertRaises(PortfolioWorldError) as raised:
            call()
        self.assertEqual(raised.exception.code, code)

    def test_agent_cannot_self_assert_host_or_independent_evidence(self) -> None:
        for forbidden in ("HOST_VERIFIED", "INDEPENDENTLY_REVIEWED"):
            arguments = update()
            arguments["evidence_status"] = forbidden
            with self.subTest(forbidden=forbidden):
                self.assert_code(
                    "MALFORMED_AGENT_ARGUMENTS",
                    lambda arguments=arguments: self.world.publish_update(
                        "life-a", arguments
                    ),
                )
        for allowed in (
            "CONJECTURAL", "ARGUED", "COMPUTATIONALLY_CHECKED_BY_AGENT",
            "FORMALLY_CHECKED_BY_AGENT",
        ):
            arguments = update()
            arguments["evidence_status"] = allowed
            self.world.publish_update("life-a", arguments)

    def test_current_context_is_read_only_and_host_resolved(self) -> None:
        snapshot = self.world.current_snapshot_ref()
        context = self.world.current_context("life-a")
        self.assertEqual(context, {
            "schema": "PMW_FRONTIER_CURRENT_CONTEXT_1",
            "life_id": "life-a",
            "phase": S1,
            "target_id": "target-1",
            "target_card_ref": f"target-card/sha256/{'1' * 64}",
            "route_commit_ref": self.route_a["route_commit_ref"],
            "final_handoff_ref": None,
            "current_snapshot_ref": snapshot,
        })
        self.assertEqual(self.world.current_snapshot_ref(), snapshot)

    def test_final_handoff_is_once_and_terminal_for_one_life(self) -> None:
        final = self.world.publish_update("life-a", final_update())
        context = self.world.current_context("life-a")
        self.assertEqual(context["final_handoff_ref"], final["admission_ref"])

        attempts = [
            lambda: self.world.publish_update("life-a", final_update()),
            lambda: self.world.publish_update("life-a", update()),
            lambda: self.world.pivot("life-a", {
                "target_id": "target-1",
                "route": "Forbidden post-final pivot.",
                "reason": "Terminal-state test.",
                "trigger_refs": [],
                "stop_or_pivot_condition": "Stop.",
            }),
            lambda: self.world.raw_propose(
                "life-a", content="forbidden", parent_refs=[]
            ),
            lambda: self.world.record_artifact_submission(
                "life-a",
                artifact_receipt("life-a"),
                verifier_result(artifact_receipt("life-a")),
            ),
        ]
        for attempt in attempts:
            self.assert_code("LIFE_FINALIZED", attempt)

        # Finality is life-local, not a campaign-wide stop.
        self.world.publish_update("life-b", update())

    def test_host_artifact_submission_is_target_rooted_and_not_promoted(self) -> None:
        receipt = artifact_receipt("life-a")
        result = verifier_result(receipt, target_id="target-1", status="PASS")
        admitted = self.world.record_artifact_submission(
            "life-a", receipt, result
        )
        row = next(
            item for item in self.world.host_records()
            if item["admission"]["admission_ref"]
            == admitted["artifact_submission_ref"]
        )
        target_root = self.world.target_get("life-a", "target-1")[
            "target_card_admission_ref"
        ]
        self.assertEqual(
            row["admission"]["parent_refs"],
            [target_root, self.route_a["route_commit_ref"]],
        )
        self.assertEqual(
            row["admission"]["principal_ref"],
            "principal/pmw-frontier-choice/host",
        )
        self.assertEqual(row["content"]["verifier_result"]["status"], "PASS")
        self.assertEqual(
            row["content"]["authority_effect"],
            "RECORDED_WITHOUT_MATHEMATICAL_CLOSURE_PROMOTION",
        )
        feedback = self.world.verifier_feedback(
            "life-a", admitted["artifact_submission_ref"]
        )
        self.assertEqual(feedback["verifier_result"], result)
        self.assertEqual(feedback["verification_scope"], "EXACT_TARGET_AND_ARTIFACT_ONLY")

    def test_update_resolves_same_target_peer_candidates_and_deduplicates_artifacts(self) -> None:
        receipt_a = artifact_receipt("life-a", payload=b"shared exact bytes")
        artifact_submission_a = self.world.record_artifact_submission(
            "life-a", receipt_a, verifier_result(receipt_a)
        )
        self.world.pivot("life-b", {
            "target_id": "target-1",
            "route": "Independently inspect the peer candidate on its target.",
            "reason": "The exact candidate provides a useful same-target lead.",
            "trigger_refs": [artifact_submission_a["artifact_submission_ref"]],
            "stop_or_pivot_condition": "Stop after an exact independent check.",
        })
        receipt_b = artifact_receipt("life-b", payload=b"shared exact bytes")
        artifact_submission_b = self.world.record_artifact_submission(
            "life-b",
            receipt_b,
            verifier_result(receipt_b, target_id="target-1"),
        )
        arguments = update()
        arguments["artifact_submission_refs"] = [
            artifact_submission_a["artifact_submission_ref"],
            artifact_submission_b["artifact_submission_ref"],
        ]
        admitted = self.world.publish_update("life-b", arguments)
        row = next(
            item for item in self.world.host_records()
            if item["admission"]["admission_ref"] == admitted["admission_ref"]
        )
        self.assertEqual(
            row["content"]["artifact_refs"], [receipt_a["artifact_ref"]]
        )
        self.assertNotIn("artifact_submission_refs", row["content"])
        self.assertEqual(
            row["admission"]["parent_refs"][-2:],
            [
                artifact_submission_a["artifact_submission_ref"],
                artifact_submission_b["artifact_submission_ref"],
            ],
        )

        reopened = PortfolioWorld.open_existing(root=self.root)
        recovered = next(
            item for item in reopened.host_records()
            if item["admission"]["admission_ref"] == admitted["admission_ref"]
        )
        self.assertEqual(
            recovered["content"]["artifact_refs"], [receipt_a["artifact_ref"]]
        )

    def test_artifact_submission_references_fail_closed_on_shape_type_target_and_overlap(self) -> None:
        receipt = artifact_receipt("life-a")
        artifact_submission = self.world.record_artifact_submission(
            "life-a", receipt, verifier_result(receipt)
        )

        legacy_name = update()
        legacy_name.pop("artifact_submission_refs")
        legacy_name["candidate_refs"] = [
            artifact_submission["artifact_submission_ref"]
        ]
        self.assert_code(
            "MALFORMED_AGENT_ARGUMENTS",
            lambda: self.world.publish_update("life-a", legacy_name),
        )

        malformed = update()
        malformed["artifact_submission_refs"] = ["not-an-admission-ref"]
        self.assert_code(
            "MALFORMED_ARTIFACT_SUBMISSION_REF",
            lambda: self.world.publish_update("life-a", malformed),
        )

        wrong_type = update()
        wrong_type["artifact_submission_refs"] = [
            self.route_a["route_commit_ref"]
        ]
        self.assert_code(
            "NOT_ARTIFACT_SUBMISSION",
            lambda: self.world.publish_update("life-a", wrong_type),
        )

        cross_target = update()
        cross_target["artifact_submission_refs"] = [
            artifact_submission["artifact_submission_ref"]
        ]
        self.assert_code(
            "CROSS_TARGET_ARTIFACT",
            lambda: self.world.publish_update("life-b", cross_target),
        )

        overlap = update(relations=[{
            "ref": artifact_submission["artifact_submission_ref"],
            "kind": "USES",
            "note": "Use the exact same candidate as evidence.",
        }])
        overlap["artifact_submission_refs"] = [
            artifact_submission["artifact_submission_ref"]
        ]
        self.assert_code(
            "DUPLICATE_RELATION_AND_ARTIFACT_SUBMISSION_REF",
            lambda: self.world.publish_update("life-a", overlap),
        )

    def test_artifact_and_verifier_envelopes_fail_closed(self) -> None:
        receipt = artifact_receipt("life-a")
        bad_hash = dict(receipt)
        bad_hash["sha256"] = "0" * 64
        self.assert_code(
            "MALFORMED_ARTIFACT_RECEIPT",
            lambda: self.world.record_artifact_submission(
                "life-a", bad_hash, verifier_result(receipt)
            ),
        )
        wrong_life = artifact_receipt("life-b")
        self.assert_code(
            "MALFORMED_ARTIFACT_RECEIPT",
            lambda: self.world.record_artifact_submission(
                "life-a", wrong_life, verifier_result(wrong_life)
            ),
        )
        cross_target = verifier_result(receipt, target_id="target-2")
        self.assert_code(
            "MALFORMED_VERIFIER_RESULT",
            lambda: self.world.record_artifact_submission(
                "life-a", receipt, cross_target
            ),
        )
        wrong_artifact = verifier_result(receipt)
        wrong_artifact["artifact_ref"] = f"artifact/sha256/{'f' * 64}"
        self.assert_code(
            "MALFORMED_VERIFIER_RESULT",
            lambda: self.world.record_artifact_submission(
                "life-a", receipt, wrong_artifact
            ),
        )

    def test_artifact_submission_and_verifier_authority_must_match(self) -> None:
        auxiliary = artifact_receipt("life-a", submission_kind="AUXILIARY")
        self.assert_code(
            "ARTIFACT_VERIFICATION_KIND_MISMATCH",
            lambda: self.world.record_artifact_submission(
                "life-a", auxiliary, verifier_result(auxiliary)
            ),
        )
        wrong_not_run = verifier_result(auxiliary, status="NOT_RUN")
        self.assert_code(
            "ARTIFACT_VERIFICATION_KIND_MISMATCH",
            lambda: self.world.record_artifact_submission(
                "life-a", auxiliary, wrong_not_run
            ),
        )

        candidate = artifact_receipt("life-a")
        disguised = auxiliary_verifier_result(candidate)
        self.assert_code(
            "ARTIFACT_VERIFICATION_KIND_MISMATCH",
            lambda: self.world.record_artifact_submission(
                "life-a", candidate, disguised
            ),
        )

        admitted = self.world.record_artifact_submission(
            "life-a", auxiliary, auxiliary_verifier_result(auxiliary)
        )
        feedback = self.world.verifier_feedback(
            "life-a", admitted["artifact_submission_ref"]
        )
        self.assertEqual(feedback["verifier_result"]["status"], "NOT_RUN")

    def test_not_run_is_recordable_but_has_no_verifier_receipt(self) -> None:
        receipt = artifact_receipt("life-a")
        result = verifier_result(receipt, status="NOT_RUN")
        admitted = self.world.record_artifact_submission(
            "life-a", receipt, result
        )
        feedback = self.world.verifier_feedback(
            "life-a", admitted["artifact_submission_ref"]
        )
        self.assertEqual(feedback["verifier_result"]["status"], "NOT_RUN")
        self.assertIsNone(feedback["verifier_result"]["receipt_ref"])

    def test_verifier_feedback_accepts_only_owned_artifact_submissions(self) -> None:
        receipt = artifact_receipt("life-a")
        admitted = self.world.record_artifact_submission(
            "life-a", receipt, verifier_result(receipt)
        )
        self.assert_code(
            "NOT_ARTIFACT_SUBMISSION",
            lambda: self.world.verifier_feedback(
                "life-a", self.route_a["route_commit_ref"]
            ),
        )
        self.assert_code(
            "NOT_ARTIFACT_SUBMISSION",
            lambda: self.world.verifier_feedback(
                "life-b", admitted["artifact_submission_ref"]
            ),
        )
        self.assert_code(
            "MALFORMED_ARTIFACT_SUBMISSION_REF",
            lambda: self.world.verifier_feedback("life-a", "not-a-ref"),
        )

    def test_artifact_and_finality_survive_strict_recovery(self) -> None:
        receipt = artifact_receipt("life-a")
        artifact_submission = self.world.record_artifact_submission(
            "life-a", receipt, verifier_result(receipt)
        )
        arguments = final_update()
        arguments["artifact_submission_refs"] = [
            artifact_submission["artifact_submission_ref"]
        ]
        final = self.world.publish_update("life-a", arguments)
        final_row = next(
            item for item in self.world.host_records()
            if item["admission"]["admission_ref"] == final["admission_ref"]
        )
        self.assertIn(
            artifact_submission["artifact_submission_ref"],
            final_row["admission"]["parent_refs"],
        )
        self.assertEqual(final_row["content"]["artifact_refs"], [receipt["artifact_ref"]])
        reopened = PortfolioWorld.open_existing(root=self.root)
        self.assertEqual(
            reopened.current_context("life-a")["final_handoff_ref"],
            final["admission_ref"],
        )
        self.assertEqual(
            reopened.verifier_feedback(
                "life-a", artifact_submission["artifact_submission_ref"]
            )[
                "verifier_result"
            ]["status"],
            "PASS",
        )
        self.assert_code(
            "LIFE_FINALIZED",
            lambda: reopened.record_artifact_submission(
                "life-a", receipt, verifier_result(receipt)
            ),
        )


class PortfolioWorldRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="frontier-recovery-test-")
        self.root = Path(self.temporary.name) / "slice"
        self.world = PortfolioWorld(
            root=self.root,
            campaign_id="frontier-recovery-test",
            projection_sha256="b" * 64,
            life_ids=("life-a", "life-b"),
            active_target_cards=target_cards(),
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def assert_code(self, code: str, call) -> None:
        with self.assertRaises(PortfolioWorldError) as raised:
            call()
        self.assertEqual(raised.exception.code, code)

    @property
    def state_path(self) -> Path:
        return self.root / "host-sealed" / "state.json"

    def write_state(self, value: object) -> None:
        self.state_path.write_text(
            json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        self.state_path.chmod(0o600)

    def release(self) -> None:
        self.world.seal_selection("life-a", ballot("target-1"))
        self.world.seal_selection("life-b", ballot("target-2"))

    def test_s0_reopens_and_continues_to_release(self) -> None:
        self.world.seal_selection("life-a", ballot("target-1"))
        before_state = self.state_path.read_bytes()
        before_snapshot = self.world._broker.current_snapshot_ref()
        reopened = PortfolioWorld.open_existing(root=self.root)
        self.assertEqual(reopened.phase, "S0_SEALED_SELECTION")
        self.assertEqual(self.state_path.read_bytes(), before_state)
        self.assertEqual(reopened._broker.current_snapshot_ref(), before_snapshot)
        self.assert_code(
            "DUPLICATE_BALLOT",
            lambda: reopened.seal_selection("life-a", ballot("target-1")),
        )
        result = reopened.seal_selection("life-b", ballot("target-2"))
        self.assertTrue(result["released"])
        self.assertEqual(reopened.phase, S1)

    def test_s1_rebuilds_indices_and_continues_live_research(self) -> None:
        self.release()
        first_route = self.world.commit_route("life-a", route("target-1"))
        first_update = self.world.publish_update("life-a", update())
        pivoted = self.world.pivot("life-a", {
            "target_id": "target-1",
            "route": "Continue with a second exact encoding.",
            "reason": "The first encoding exposed a reusable obstruction.",
            "trigger_refs": [first_update["admission_ref"]],
            "stop_or_pivot_condition": "Stop after the second fixed budget.",
        })
        raw = self.world.raw_propose(
            "life-a", content="Exploratory note after pivot.", parent_refs=[]
        )
        before_count = len(self.world.host_records())

        reopened = PortfolioWorld.open_existing(root=self.root)
        self.assertEqual(reopened.phase, S1)
        self.assertEqual(len(reopened.host_records()), before_count)
        self.assertEqual(
            reopened._current_route["life-a"], pivoted["route_commit_ref"]
        )
        self.assertEqual(
            reopened._target_by_ref[raw["admission_ref"]], "target-1"
        )
        reopened.publish_update("life-a", update())
        reopened.commit_route("life-b", route("target-2"))
        reopened.publish_update("life-b", update())
        self.assertGreater(len(reopened.host_records()), before_count)
        self.assertIn(first_route["route_commit_ref"], reopened._record_by_ref)

    def test_partial_releasing_crash_reopens_audit_only_without_mutation(self) -> None:
        self.world.seal_selection("life-a", ballot("target-1"))
        original_admit = self.world._admit

        def abrupt_death(**kwargs):
            if kwargs["call_kind"] == "release-ballot" and kwargs["actor_id"] == "life-b":
                raise KeyboardInterrupt()
            return original_admit(**kwargs)

        self.world._admit = abrupt_death
        with self.assertRaises(KeyboardInterrupt):
            self.world.seal_selection("life-b", ballot("target-2"))
        state_before = self.state_path.read_bytes()
        snapshot_before = self.world._broker.current_snapshot_ref()

        reopened = PortfolioWorld.open_existing(root=self.root)
        self.assertEqual(reopened.phase, "S0_RELEASING")
        self.assertEqual(reopened._dispatchers, {})
        self.assertEqual(self.state_path.read_bytes(), state_before)
        self.assertEqual(reopened._broker.current_snapshot_ref(), snapshot_before)
        self.assertEqual(
            sum(
                row["content"]["schema"] == "PMW_FRONTIER_SELECTION_BALLOT_1"
                for row in reopened.host_records()
            ),
            1,
        )
        self.assert_code(
            "WORLD_ACCESS_BLOCKED", lambda: reopened.portfolio_list("life-a")
        )
        self.assert_code(
            "BARRIER_NOT_RELEASED",
            lambda: reopened.pmw_records("life-a"),
        )

    def test_crash_after_complete_release_stays_releasing_audit_only(self) -> None:
        self.world.seal_selection("life-a", ballot("target-1"))
        original_persist = self.world._persist_state

        def die_after_durable_release():
            original_persist()
            if (
                self.world.phase == "S0_RELEASING"
                and self.world.barrier_release_ref is not None
            ):
                raise KeyboardInterrupt()

        self.world._persist_state = die_after_durable_release
        with self.assertRaises(KeyboardInterrupt):
            self.world.seal_selection("life-b", ballot("target-2"))
        snapshot_before = self.world._broker.current_snapshot_ref()
        reopened = PortfolioWorld.open_existing(root=self.root)
        self.assertEqual(reopened.phase, "S0_RELEASING")
        self.assertEqual(reopened._dispatchers, {})
        self.assertIsNotNone(reopened.barrier_release_ref)
        self.assertEqual(reopened._broker.current_snapshot_ref(), snapshot_before)
        self.assert_code(
            "BARRIER_NOT_RELEASED",
            lambda: reopened.commit_route("life-a", route("target-1")),
        )

    def test_failed_closed_reopens_for_host_audit_only(self) -> None:
        self.world.seal_selection("life-a", ballot("target-1"))
        original_admit = self.world._admit

        def injected_failure(**kwargs):
            if kwargs["call_kind"] == "release-ballot" and kwargs["actor_id"] == "life-b":
                raise PortfolioWorldError("INJECTED_RELEASE_FAILURE")
            return original_admit(**kwargs)

        self.world._admit = injected_failure
        self.assert_code(
            "INJECTED_RELEASE_FAILURE",
            lambda: self.world.seal_selection("life-b", ballot("target-2")),
        )
        reopened = PortfolioWorld.open_existing(root=self.root)
        self.assertEqual(reopened.phase, "FAILED_CLOSED")
        self.assertEqual(reopened._dispatchers, {})
        self.assertTrue(reopened.audit()["valid"])
        self.assert_code(
            "WORLD_ACCESS_BLOCKED", lambda: reopened.target_get("life-a", "target-1")
        )

    def test_state_reader_rejects_unsafe_or_unbounded_files(self) -> None:
        original = self.state_path.read_bytes()
        self.state_path.write_bytes(b'{"schema":1,"schema":2}\n')
        self.state_path.chmod(0o600)
        self.assert_code(
            "INVALID_HOST_STATE",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )

        self.state_path.write_bytes(b" " * (1_048_576 + 1))
        self.state_path.chmod(0o600)
        self.assert_code(
            "STATE_LIMIT_EXCEEDED",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )

        self.state_path.write_bytes(original)
        self.state_path.chmod(0o644)
        self.assert_code(
            "UNSAFE_HOST_STATE",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )

        outside = Path(self.temporary.name) / "outside-state.json"
        outside.write_bytes(original)
        outside.chmod(0o600)
        self.state_path.unlink()
        os.symlink(outside, self.state_path)
        self.assert_code(
            "UNSAFE_HOST_STATE",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )

    def test_incomplete_state_replace_is_detected_without_cleanup(self) -> None:
        temporary_state = self.root / "host-sealed" / "state.tmp"
        temporary_state.write_bytes(b'{"incomplete":true}\n')
        temporary_state.chmod(0o600)
        self.assert_code(
            "INCOMPLETE_OR_UNEXPECTED_HOST_STATE",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )
        self.assertTrue(temporary_state.exists())

    def test_semantic_state_drift_rejects(self) -> None:
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        state["campaign_id"] = "tampered-campaign"
        self.write_state(state)
        self.assert_code(
            "WORLD_STATE_DRIFT",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )

    def test_partial_world_reference_missing_from_state_rejects(self) -> None:
        self.world.seal_selection("life-a", ballot("target-1"))
        original_admit = self.world._admit

        def abrupt_death(**kwargs):
            if kwargs["call_kind"] == "release-ballot" and kwargs["actor_id"] == "life-b":
                raise KeyboardInterrupt()
            return original_admit(**kwargs)

        self.world._admit = abrupt_death
        with self.assertRaises(KeyboardInterrupt):
            self.world.seal_selection("life-b", ballot("target-2"))
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        state["ballot_refs"] = {}
        self.write_state(state)
        self.assert_code(
            "WORLD_STATE_DRIFT",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )

    def test_route_history_order_tamper_rejects(self) -> None:
        self.release()
        first = self.world.commit_route("life-a", route("target-1"))
        checkpoint = self.world.publish_update("life-a", update())
        second = self.world.pivot("life-a", {
            "target_id": "target-1",
            "route": "Second immutable route.",
            "reason": "First checkpoint changed the plan.",
            "trigger_refs": [checkpoint["admission_ref"]],
            "stop_or_pivot_condition": "Stop after a second fixed budget.",
        })
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        state["route_history"]["life-a"] = [
            second["route_commit_ref"], first["route_commit_ref"],
        ]
        state["current_route"]["life-a"] = first["route_commit_ref"]
        self.write_state(state)
        self.assert_code(
            "WORLD_STATE_DRIFT",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )

    def test_final_handoff_state_reference_tamper_rejects(self) -> None:
        self.release()
        self.world.commit_route("life-a", route("target-1"))
        self.world.publish_update("life-a", final_update())
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        state["final_handoff_ref"] = {}
        self.write_state(state)
        self.assert_code(
            "WORLD_STATE_DRIFT",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )

    def test_artifact_reference_without_candidate_parent_rejects_on_recovery(self) -> None:
        self.release()
        committed = self.world.commit_route("life-a", route("target-1"))
        receipt = artifact_receipt("life-a")
        self.world.record_artifact_submission(
            "life-a", receipt, verifier_result(receipt)
        )
        card = self.world.target_get("life-a", "target-1")
        arguments = update()
        arguments.pop("artifact_submission_refs")
        self.world._admit(
            actor_id="life-a",
            record={
                "schema": "PMW_FRONTIER_RESEARCH_UPDATE_1",
                "campaign_id": "frontier-recovery-test",
                "life_id": "life-a",
                "target_id": "target-1",
                "target_card_ref": card["target_card_ref"],
                "route_commit_ref": committed["route_commit_ref"],
                "attempt_ref": committed["route_commit_ref"],
                **arguments,
                "artifact_refs": [receipt["artifact_ref"]],
            },
            parent_refs=[
                card["target_card_admission_ref"],
                committed["route_commit_ref"],
            ],
            target_id="target-1",
            call_kind="candidate-binding-injection",
        )
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        state["world_snapshot_ref"] = self.world.current_snapshot_ref()
        self.write_state(state)
        self.assert_code(
            "WORLD_STATE_DRIFT",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )

    def test_auxiliary_with_forged_verifier_pass_rejects_on_recovery(self) -> None:
        self.release()
        committed = self.world.commit_route("life-a", route("target-1"))
        card = self.world.target_get("life-a", "target-1")
        receipt = artifact_receipt("life-a", submission_kind="AUXILIARY")
        self.world._admit(
            actor_id="host",
            record={
                "schema": "PMW_FRONTIER_ARTIFACT_SUBMISSION_1",
                "campaign_id": "frontier-recovery-test",
                "life_id": "life-a",
                "target_id": "target-1",
                "target_card_ref": card["target_card_ref"],
                "route_commit_ref": committed["route_commit_ref"],
                "artifact_receipt": receipt,
                "verifier_result": verifier_result(receipt),
                "verification_scope": "EXACT_TARGET_AND_ARTIFACT_ONLY",
                "authority_effect": (
                    "RECORDED_WITHOUT_MATHEMATICAL_CLOSURE_PROMOTION"
                ),
            },
            parent_refs=[
                card["target_card_admission_ref"],
                committed["route_commit_ref"],
            ],
            target_id="target-1",
            call_kind="forged-artifact-pair-injection",
        )
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        state["world_snapshot_ref"] = self.world.current_snapshot_ref()
        self.write_state(state)
        self.assert_code(
            "WORLD_STATE_DRIFT",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )

    def test_post_final_world_write_is_rejected_during_recovery(self) -> None:
        self.release()
        committed = self.world.commit_route("life-a", route("target-1"))
        self.world.publish_update("life-a", final_update())
        card = self.world.target_get("life-a", "target-1")
        self.world._admit(
            actor_id="life-a",
            record={
                "schema": "PMW_FRONTIER_RAW_RESEARCH_1",
                "campaign_id": "frontier-recovery-test",
                "life_id": "life-a",
                "target_id": "target-1",
                "target_card_ref": card["target_card_ref"],
                "route_commit_ref": committed["route_commit_ref"],
                "content": "Injected after the final handoff.",
            },
            parent_refs=[
                card["target_card_admission_ref"],
                committed["route_commit_ref"],
            ],
            target_id="target-1",
            call_kind="post-final-injection",
        )
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        state["world_snapshot_ref"] = self.world.current_snapshot_ref()
        self.write_state(state)
        self.assert_code(
            "WORLD_STATE_DRIFT",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )

    def test_unknown_but_intrinsically_valid_world_record_rejects(self) -> None:
        self.world._admit(
            actor_id="host",
            record={
                "schema": "UNVERSIONED_HOST_INJECTION",
                "campaign_id": "frontier-recovery-test",
            },
            parent_refs=[],
            target_id=None,
            call_kind="test-drift",
        )
        self.assert_code(
            "WORLD_STATE_DRIFT",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )

    def test_valid_pmw_history_rollback_rejects_against_sealed_snapshot(self) -> None:
        repository = self.root / "world.git"
        parent = subprocess.run(
            ["git", "--git-dir", str(repository), "rev-parse", f"{WORLD_REF}^"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout.decode("ascii").strip()
        subprocess.run(
            ["git", "--git-dir", str(repository), "update-ref", WORLD_REF, parent],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assert_code(
            "WORLD_STATE_DRIFT",
            lambda: PortfolioWorld.open_existing(root=self.root),
        )

    def test_dirty_pmw_source_rejects_before_open(self) -> None:
        real_run = subprocess.run

        def fake_run(command, *args, **kwargs):
            if "status" in command:
                return subprocess.CompletedProcess(
                    command, 0, stdout=b"?? injected-drift\n", stderr=b""
                )
            return real_run(command, *args, **kwargs)

        with mock.patch("host.portfolio_world.subprocess.run", side_effect=fake_run):
            self.assert_code(
                "PMW_SOURCE_DIRTY",
                lambda: PortfolioWorld.open_existing(root=self.root),
            )


if __name__ == "__main__":
    unittest.main()
