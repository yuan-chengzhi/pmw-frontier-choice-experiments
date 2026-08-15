from __future__ import annotations

from pathlib import Path
import hashlib
import json
import tempfile
import types
import unittest
from unittest import mock

from host.portfolio_world import PortfolioWorld
from host.tool_authority import FrontierToolAuthority, LifeToolGate, REMOTE_ACTIONS
from host.tool_broker import ToolBrokerError
from tests.test_portfolio_world import (
    artifact_receipt,
    ballot,
    final_update,
    route,
    target_cards,
    update,
    verifier_result,
)


class FakeArtifacts:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.write_bytes(b"candidate artifact")

    def capture(
        self, *, life_id, relative_path, submission_kind, claim_kind, statement
    ):
        receipt = artifact_receipt(life_id, submission_kind=submission_kind)
        receipt["source_relative_path"] = relative_path
        receipt["submission_kind"] = submission_kind
        receipt["claim_kind"] = claim_kind
        receipt["statement"] = statement
        core = {key: value for key, value in receipt.items() if key != "receipt_ref"}
        encoded = json.dumps(
            core, ensure_ascii=False, allow_nan=False, separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        receipt["receipt_ref"] = (
            "artifact-receipt/sha256/" + hashlib.sha256(encoded).hexdigest()
        )
        return receipt

    def object_path(self, _artifact_ref: str) -> Path:
        return self.path


class FakeVerifiers:
    def __init__(self) -> None:
        self.run_calls = 0
        self.bindings = {
            f"target-{index}": types.SimpleNamespace(
                verifier_id=f"fixture.target-{index}.v1",
                timeout_seconds=5,
            )
            for index in range(1, 4)
        }

    def run(
        self, *, life_id, target_id, artifact_receipt, artifact_path,
        deadline_monotonic,
    ):
        self.run_calls += 1
        del life_id, artifact_path, deadline_monotonic
        value = verifier_result(artifact_receipt, target_id=target_id)
        value["verifier_id"] = self.bindings[target_id].verifier_id
        return value


class FakeWeb:
    def web_search(self, life_id, arguments):
        return {"ok": True, "provider": "fixture", "life_id": life_id, **arguments}

    def web_fetch(self, life_id, arguments):
        return {"ok": True, "provider": "fixture", "life_id": life_id, **arguments}

    def web_download(self, life_id, arguments):
        return {"ok": True, "provider": "fixture", "life_id": life_id, **arguments}


class FakeJobs:
    def start(self, *, life_id, command, timeout_seconds):
        return {"job_id": "job-000001-0123456789abcdef", "life_id": life_id, "command": command, "timeout_seconds": timeout_seconds}

    def status(self, *, life_id, job_id, wait_ms):
        return {"job_id": job_id, "life_id": life_id, "wait_ms": wait_ms, "state": "COMPLETED"}

    def cancel(self, *, life_id, job_id):
        return {"job_id": job_id, "life_id": life_id, "accepted": True}


class ToolAuthorityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="frontier-authority-")
        root = Path(self.temporary.name)
        self.world = PortfolioWorld(
            root=root / "world",
            campaign_id="frontier-authority-test",
            projection_sha256="a" * 64,
            life_ids=("life-a", "life-b"),
            active_target_cards=target_cards(),
        )
        self.faults: list[dict[str, object]] = []
        self.phase_gate = LifeToolGate(("life-a", "life-b"))
        self.verifiers = FakeVerifiers()
        self.authority = FrontierToolAuthority(
            world=self.world,
            artifacts=FakeArtifacts(root / "captured.bin"),
            verifiers=self.verifiers,
            safe_web=FakeWeb(),
            long_jobs=FakeJobs(),
            phase_gate=self.phase_gate,
            fatal_sink=self.faults.append,
        )
        self.a = self.authority.handlers_for("life-a")
        self.b = self.authority.handlers_for("life-b")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def review_s0_portfolio(self, life_id: str, tools) -> None:
        cursor = None
        observed: set[str] = set()
        while True:
            arguments = {"limit": 2}
            if cursor is not None:
                arguments["cursor"] = cursor
            page = tools["portfolio_list"](life_id, arguments)
            for item in page["items"]:
                target_id = item["target_id"]
                observed.add(target_id)
                tools["target_get"](life_id, {"target_id": target_id})
            cursor = page["next_cursor"]
            if cursor is None:
                break
        self.assertEqual(observed, {"target-1", "target-2", "target-3"})

    def release_and_route(self, *, orient: bool = True) -> None:
        self.review_s0_portfolio("life-a", self.a)
        self.review_s0_portfolio("life-b", self.b)
        self.a["seal_selection"]("life-a", ballot("target-1"))
        self.b["seal_selection"]("life-b", ballot("target-2"))
        self.phase_gate.s0_settled("life-a")
        self.phase_gate.s0_settled("life-b")
        self.phase_gate.release_s1()
        with self.assertRaisesRegex(ToolBrokerError, "BALLOT_SET_NOT_FULLY_READ"):
            self.a["commit_route"]("life-a", route("target-1"))
        self.a["read_released_ballots"]("life-a", {})
        self.b["read_released_ballots"]("life-b", {})
        self.a["commit_route"]("life-a", route("target-1"))
        self.b["commit_route"]("life-b", route("target-2"))
        if orient:
            for life_id, tools in (("life-a", self.a), ("life-b", self.b)):
                page = tools["pmw_list"](life_id, {})
                self.assertIsNone(page["next_cursor"])
                self.assertEqual(page["orientation_status"], "LIVE")

    def test_surface_owner_binding_and_stable_portfolio_pagination(self) -> None:
        self.assertEqual(set(self.a), REMOTE_ACTIONS)
        first = self.a["portfolio_list"]("life-a", {"limit": 2})
        self.assertEqual([item["target_id"] for item in first["items"]], ["target-1", "target-2"])
        self.assertEqual(
            first["presentation_order_policy"],
            "LIFE_SPECIFIC_DETERMINISTIC_ROTATION_NO_PRIORITY",
        )
        self.assertEqual(first["presentation_offset"], 0)
        second = self.a["portfolio_list"](
            "life-a", {"limit": 2, "cursor": first["next_cursor"]}
        )
        self.assertEqual([item["target_id"] for item in second["items"]], ["target-3"])
        self.assertRegex(first["presentation_order_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            first["presentation_order_sha256"],
            second["presentation_order_sha256"],
        )
        with self.assertRaisesRegex(ToolBrokerError, "CURSOR_SNAPSHOT_MISMATCH"):
            self.b["portfolio_list"](
                "life-b", {"limit": 2, "cursor": first["next_cursor"]}
            )
        rotated = self.b["portfolio_list"]("life-b", {})
        self.assertEqual(
            [item["target_id"] for item in rotated["items"]],
            ["target-2", "target-3", "target-1"],
        )
        self.assertEqual(rotated["presentation_offset"], 1)
        self.assertNotEqual(
            first["presentation_order_sha256"],
            rotated["presentation_order_sha256"],
        )
        with self.assertRaisesRegex(
            ToolBrokerError, "S0_PORTFOLIO_ORIENTATION_INCOMPLETE"
        ):
            self.a["seal_selection"]("life-a", ballot("target-1"))
        with self.assertRaisesRegex(ToolBrokerError, "AUTHENTICATION_FAILED"):
            self.a["portfolio_list"]("life-b", {})

    def test_real_candidate_contracts_round_trip_through_target_get(self) -> None:
        campaign_root = Path(__file__).resolve().parents[1]
        campaign = json.loads((campaign_root / "campaign.json").read_text())
        frontier_root = Path(
            campaign["source_pins"]["agent_math_frontier"]["path"]
        )
        projection = json.loads(
            (campaign_root / "portfolio" / "eligible-targets.json").read_text()
        )
        with tempfile.TemporaryDirectory(prefix="frontier-real-cards-") as raw:
            world = PortfolioWorld(
                root=Path(raw) / "world",
                campaign_id="candidate-contract-roundtrip",
                projection_sha256=hashlib.sha256(
                    (campaign_root / "portfolio" / "eligible-targets.json").read_bytes()
                ).hexdigest(),
                life_ids=("life-a",),
                active_target_cards=[
                    {**target, "stage": "experimental_eligible"}
                    for target in projection["targets"]
                ],
            )
            for expected in projection["targets"]:
                observed = world.target_get("life-a", expected["target_id"])
                contract = observed["candidate_contract"]
                raw_schema = (frontier_root / contract["source_path"]).read_bytes()
                self.assertEqual(hashlib.sha256(raw_schema).hexdigest(), contract["source_sha256"])
                self.assertEqual(len(raw_schema), contract["source_bytes"])
                self.assertEqual(json.loads(raw_schema), contract["schema"])

    def test_pmw_is_barred_in_s0_then_searchable_and_navigable_in_s1(self) -> None:
        with self.assertRaisesRegex(ToolBrokerError, "BARRIER_NOT_RELEASED"):
            self.a["pmw_list"]("life-a", {})
        self.review_s0_portfolio("life-a", self.a)
        self.review_s0_portfolio("life-b", self.b)
        self.a["seal_selection"]("life-a", ballot("target-1"))
        self.b["seal_selection"]("life-b", ballot("target-2"))
        self.phase_gate.s0_settled("life-a")
        self.phase_gate.s0_settled("life-b")
        self.phase_gate.release_s1()
        with self.assertRaisesRegex(ToolBrokerError, "ROUTE_NOT_COMMITTED"):
            self.a["pmw_list"]("life-a", {})
        with self.assertRaisesRegex(ToolBrokerError, "ROUTE_NOT_COMMITTED"):
            self.a["pmw_search"]("life-a", {"query": "peer", "limit": 8})
        with self.assertRaisesRegex(ToolBrokerError, "ROUTE_NOT_COMMITTED"):
            self.a["publish_update"]("life-a", update())
        self.a["read_released_ballots"]("life-a", {})
        self.b["read_released_ballots"]("life-b", {})
        self.a["commit_route"]("life-a", route("target-1"))
        self.b["commit_route"]("life-b", route("target-2"))
        with self.assertRaisesRegex(ToolBrokerError, "GLOBAL_ORIENTATION_REQUIRED"):
            self.a["publish_update"]("life-a", update())
        self.a["pmw_list"]("life-a", {})
        self.b["pmw_list"]("life-b", {})
        admitted = self.a["publish_update"]("life-a", update())
        search = self.b["pmw_search"](
            "life-b", {"query": "bounded subcase", "limit": 8}
        )
        self.assertIn(admitted["admission_ref"], {
            item["admission_ref"] for item in search["matches"]
        })
        exact = self.b["pmw_get"](
            "life-b", {"admission_ref": admitted["admission_ref"]}
        )
        self.assertEqual(exact["record"]["content"]["title"], "Reusable exact checkpoint")
        ancestors = self.b["pmw_graph_ancestors"](
            "life-b", {"subject_ref": admitted["admission_ref"], "maximum_depth": 4}
        )
        self.assertGreaterEqual(ancestors["total"], 2)

    def test_writes_return_real_snapshots_and_delta_poll_is_set_based(self) -> None:
        self.release_and_route()
        baseline = self.authority.coordination_summary()["life_results"]["life-a"][
            "last_fully_read_snapshot_ref"
        ]
        first = self.a["publish_update"]("life-a", update())
        self.assertEqual(first["snapshot_ref"], self.world.current_snapshot_ref())

        second_payload = update()
        second_payload["title"] = "Independent target-two checkpoint"
        second_payload["summary"] = "Target-two evidence arrived after the cursor."
        second = self.b["publish_update"]("life-b", second_payload)
        third_payload = update()
        third_payload["title"] = "Second target-two checkpoint"
        third_payload["summary"] = "A second admission belongs to the frozen page."
        third = self.b["publish_update"]("life-b", third_payload)
        delta = self.a["pmw_updates_since"]("life-a", {
            "since_snapshot_ref": baseline,
            "target_id": "target-2",
            "limit": 1,
        })
        self.assertEqual(delta["snapshot_ref"], third["snapshot_ref"])
        self.assertIsNotNone(delta["next_cursor"])
        late_payload = update()
        late_payload["title"] = "Late target-two checkpoint"
        late_payload["summary"] = "This must not enter the already frozen page."
        late = self.b["publish_update"]("life-b", late_payload)
        continuation = self.a["pmw_updates_since"]("life-a", {
            "since_snapshot_ref": baseline,
            "snapshot_ref": delta["snapshot_ref"],
            "target_id": "target-2",
            "cursor": delta["next_cursor"],
            "limit": 1,
        })
        observed = {
            delta["items"][0]["admission_ref"],
            continuation["items"][0]["admission_ref"],
        }
        self.assertEqual(observed, {second["admission_ref"], third["admission_ref"]})
        self.assertNotIn(late["admission_ref"], observed)
        self.assertEqual(continuation["snapshot_ref"], delta["snapshot_ref"])
        self.assertIsNone(continuation["next_cursor"])
        with self.assertRaisesRegex(ToolBrokerError, "DELTA_CURSOR_MISMATCH"):
            self.a["pmw_updates_since"]("life-a", {
                "since_snapshot_ref": baseline,
                "snapshot_ref": delta["snapshot_ref"],
                "target_id": "target-1",
                "cursor": delta["next_cursor"],
                "limit": 1,
            })
        with self.assertRaisesRegex(ToolBrokerError, "SNAPSHOT_UNAVAILABLE"):
            self.a["pmw_updates_since"]("life-a", {
                "since_snapshot_ref": baseline,
                "snapshot_ref": "snapshot/sha256/" + "f" * 64,
                "limit": 1,
            })
        self.assertEqual(
            delta["delta_semantics"],
            "SET_DIFFERENCE_ONLY_NO_CHRONOLOGY_OR_IMPORTANCE_ORDER",
        )
        self.assertFalse(continuation["read_watermark_advanced"])
        self.assertEqual(
            continuation["last_fully_read_snapshot_ref"], baseline
        )
        with self.assertRaisesRegex(ToolBrokerError, "READ_WATERMARK_MISMATCH"):
            self.a["pmw_updates_since"]("life-a", {
                "since_snapshot_ref": first["snapshot_ref"],
                "limit": 8,
            })

        unfiltered = self.a["pmw_updates_since"]("life-a", {
            "since_snapshot_ref": baseline,
            "limit": 64,
        })
        self.assertTrue(unfiltered["read_watermark_advanced"])
        self.assertEqual(
            unfiltered["last_fully_read_snapshot_ref"],
            unfiltered["snapshot_ref"],
        )

        released = self.a["read_released_ballots"]("life-a", {})
        self.assertRegex(
            released["snapshot_ref"], r"^snapshot/sha256/[0-9a-f]{64}$"
        )
        self.assertNotEqual(
            released["snapshot_ref"],
            f"snapshot/sha256/{released['ballot_set_sha256']}",
        )

    def test_pmw_list_pagination_freezes_one_global_orientation_snapshot(self) -> None:
        self.release_and_route(orient=False)
        before = self.authority.coordination_summary()
        self.assertEqual(before["status"], "FAILED_CLOSED")
        self.assertEqual(before["failure_life_ids"], ["life-a", "life-b"])
        self.b["pmw_list"]("life-b", {})
        first = self.a["pmw_list"]("life-a", {"limit": 1})
        self.assertIsNotNone(first["next_cursor"])
        self.assertEqual(first["orientation_status"], "ORIENTATION_IN_PROGRESS")
        self.assertIsNone(first["last_fully_read_snapshot_ref"])
        frozen_snapshot = first["snapshot_ref"]
        during = self.authority.coordination_summary()
        self.assertEqual(during["status"], "FAILED_CLOSED")
        self.assertEqual(during["failure_life_ids"], ["life-a"])
        self.assertTrue(
            during["life_results"]["life-a"]["orientation_page_count"] >= 1
        )
        with self.assertRaisesRegex(ToolBrokerError, "GLOBAL_ORIENTATION_REQUIRED"):
            self.a["pmw_search"]("life-a", {"query": "peer", "limit": 8})
        with self.assertRaisesRegex(ToolBrokerError, "GLOBAL_ORIENTATION_REQUIRED"):
            self.a["publish_update"]("life-a", update())

        late_payload = update()
        late_payload["title"] = "Admission after global orientation began"
        late_payload["summary"] = "This row belongs only to a later snapshot."
        late = self.b["publish_update"]("life-b", late_payload)

        observed = {first["items"][0]["admission_ref"]}
        cursor = first["next_cursor"]
        final_page = first
        while cursor is not None:
            page = self.a["pmw_list"]("life-a", {
                "snapshot_ref": frozen_snapshot,
                "cursor": cursor,
                "limit": 1,
            })
            self.assertEqual(page["snapshot_ref"], frozen_snapshot)
            observed.update(item["admission_ref"] for item in page["items"])
            cursor = page["next_cursor"]
            final_page = page
        self.assertNotIn(late["admission_ref"], observed)
        self.assertEqual(final_page["orientation_status"], "LIVE")
        self.assertEqual(
            final_page["last_fully_read_snapshot_ref"], frozen_snapshot
        )
        settled = self.authority.coordination_summary()
        self.assertEqual(settled["status"], "PASS")
        self.assertEqual(settled["failure_life_ids"], [])
        self.assertEqual(
            settled["life_results"]["life-a"]["orientation_record_count"],
            first["total"],
        )

        with self.assertRaisesRegex(ToolBrokerError, "CURSOR_SNAPSHOT_MISMATCH"):
            self.a["pmw_list"]("life-a", {
                "snapshot_ref": late["snapshot_ref"],
                "cursor": first["next_cursor"],
                "limit": 1,
            })

    def test_unfiltered_delta_advances_only_after_stable_complete_pagination(self) -> None:
        self.release_and_route()
        baseline = self.authority.coordination_summary()["life_results"]["life-a"][
            "last_fully_read_snapshot_ref"
        ]
        first_payload = update()
        first_payload["title"] = "First peer update before frozen delta"
        first = self.b["publish_update"]("life-b", first_payload)
        second_payload = update()
        second_payload["title"] = "Second peer update before frozen delta"
        second = self.b["publish_update"]("life-b", second_payload)

        page = self.a["pmw_updates_since"]("life-a", {
            "since_snapshot_ref": baseline,
            "limit": 1,
        })
        self.assertIsNotNone(page["next_cursor"])
        self.assertFalse(page["read_watermark_advanced"])
        frozen_upper = page["snapshot_ref"]
        self.assertEqual(page["last_fully_read_snapshot_ref"], baseline)
        pending = self.authority.coordination_summary()
        self.assertEqual(pending["status"], "FAILED_CLOSED")
        self.assertEqual(pending["failure_life_ids"], ["life-a"])
        self.assertTrue(
            pending["life_results"]["life-a"]["delta_read_in_progress"]
        )

        own_payload = update()
        own_payload["title"] = "Own mutation while the upper snapshot is frozen"
        own = self.a["publish_update"]("life-a", own_payload)
        late_payload = update()
        late_payload["title"] = "Peer mutation after the upper snapshot froze"
        late = self.b["publish_update"]("life-b", late_payload)
        self.assertNotEqual(own["snapshot_ref"], frozen_upper)
        self.assertEqual(
            self.authority.coordination_summary()["life_results"]["life-a"][
                "last_fully_read_snapshot_ref"
            ],
            baseline,
        )
        with self.assertRaisesRegex(ToolBrokerError, "DELTA_READ_INCOMPLETE"):
            self.a["publish_update"]("life-a", final_update())

        observed = {item["admission_ref"] for item in page["items"]}
        cursor = page["next_cursor"]
        final_page = page
        while cursor is not None:
            continuation = self.a["pmw_updates_since"]("life-a", {
                "since_snapshot_ref": baseline,
                "snapshot_ref": frozen_upper,
                "cursor": cursor,
                "limit": 1,
            })
            self.assertEqual(continuation["snapshot_ref"], frozen_upper)
            observed.update(
                item["admission_ref"] for item in continuation["items"]
            )
            cursor = continuation["next_cursor"]
            final_page = continuation

        self.assertEqual(observed, {first["admission_ref"], second["admission_ref"]})
        self.assertNotIn(own["admission_ref"], observed)
        self.assertNotIn(late["admission_ref"], observed)
        self.assertTrue(final_page["read_watermark_advanced"])
        self.assertEqual(
            final_page["last_fully_read_snapshot_ref"], frozen_upper
        )
        settled = self.authority.coordination_summary()
        self.assertEqual(settled["status"], "PASS")
        self.assertFalse(
            settled["life_results"]["life-a"]["delta_read_in_progress"]
        )

        following = self.a["pmw_updates_since"]("life-a", {
            "since_snapshot_ref": frozen_upper,
            "limit": 64,
        })
        following_refs = {
            item["admission_ref"] for item in following["items"]
        }
        self.assertEqual(following_refs, {own["admission_ref"], late["admission_ref"]})
        self.assertTrue(following["read_watermark_advanced"])

    def test_last_ballot_does_not_expose_released_ballots_inside_s0_turn(self) -> None:
        self.review_s0_portfolio("life-a", self.a)
        self.review_s0_portfolio("life-b", self.b)
        self.a["seal_selection"]("life-a", ballot("target-1"))
        self.b["seal_selection"]("life-b", ballot("target-2"))
        self.assertEqual(self.world.phase, "S1_LIVE_RESEARCH")
        with self.assertRaisesRegex(ToolBrokerError, "S0_LIFE_FROZEN"):
            self.a["read_released_ballots"]("life-a", {})
        with self.assertRaisesRegex(ToolBrokerError, "S0_LIFE_FROZEN"):
            self.b["read_released_ballots"]("life-b", {})
        self.phase_gate.s0_settled("life-a")
        self.phase_gate.s0_settled("life-b")
        self.phase_gate.release_s1()
        released = self.a["read_released_ballots"]("life-a", {})
        self.assertEqual(released["total"], 2)

    def test_artifact_candidate_two_step_chain_and_terminal_final(self) -> None:
        self.release_and_route()
        candidate = self.a["submit_artifact"]("life-a", {
            "path": "candidate.txt",
            "submission_kind": "TARGET_CANDIDATE",
            "claim_kind": "CERTIFICATE",
            "statement": "Exact target candidate.",
        })
        self.assertEqual(candidate["verifier_status"], "PASS")
        self.assertEqual(self.verifiers.run_calls, 1)
        payload = update()
        payload["artifact_submission_refs"] = [
            candidate["artifact_submission_ref"]
        ]
        admitted = self.a["publish_update"]("life-a", payload)
        exact = self.a["pmw_get"](
            "life-a", {"admission_ref": admitted["admission_ref"]}
        )["record"]["content"]
        self.assertEqual(len(exact["artifact_refs"]), 1)

        final = final_update()
        final["artifact_submission_refs"] = [
            candidate["artifact_submission_ref"]
        ]
        self.a["publish_update"]("life-a", final)
        with self.assertRaisesRegex(ToolBrokerError, "LIFE_FINALIZED"):
            self.a["long_job_start"](
                "life-a", {"command": "true", "timeout_seconds": 1}
            )

    def test_artifact_submission_kind_not_claim_kind_controls_verification(self) -> None:
        self.release_and_route()
        auxiliary = self.a["submit_artifact"]("life-a", {
            "path": "proof.lean",
            "submission_kind": "AUXILIARY",
            "claim_kind": "LEAN",
            "statement": "A checked auxiliary lemma, not the target candidate format.",
        })
        self.assertEqual(auxiliary["verifier_status"], "NOT_RUN")
        self.assertEqual(self.verifiers.run_calls, 0)
        feedback = self.a["verifier_feedback"](
            "life-a",
            {
                "artifact_submission_ref": auxiliary[
                    "artifact_submission_ref"
                ]
            },
        )
        self.assertEqual(
            feedback["verifier_result"]["feedback"]["diagnostic_code"],
            "AUXILIARY_CAPTURE_ONLY",
        )
        with self.assertRaisesRegex(ToolBrokerError, "MALFORMED_ARGUMENTS"):
            self.a["verifier_feedback"](
                "life-a",
                {"candidate_ref": auxiliary["artifact_submission_ref"]},
            )
        self.assertIn("cannot establish target closure", auxiliary["claim_ceiling"])

        candidate = self.a["submit_artifact"]("life-a", {
            "path": "candidate.txt",
            "submission_kind": "TARGET_CANDIDATE",
            "claim_kind": "NATURAL_ARGUMENT",
            "statement": "Exact bytes in the target verifier's candidate format.",
        })
        self.assertEqual(candidate["verifier_status"], "PASS")
        self.assertEqual(self.verifiers.run_calls, 1)

    def test_irreversible_artifact_admission_is_not_reported_as_timeout(self) -> None:
        self.release_and_route()
        original_record = self.world.record_artifact_submission
        clock = iter((100.0, 100.1, 100.2, 200.0))

        def commit_record(*args, **kwargs):
            return original_record(*args, **kwargs)

        with (
            mock.patch(
                "host.tool_authority.time.monotonic",
                side_effect=lambda: next(clock),
            ),
            mock.patch.object(
                self.world,
                "record_artifact_submission",
                side_effect=commit_record,
            ),
        ):
            admitted = self.a["submit_artifact"]("life-a", {
                "path": "proof.lean",
                "submission_kind": "AUXILIARY",
                "claim_kind": "LEAN",
                "statement": "Irreversible admission response contract.",
            })
        self.assertEqual(next(clock), 200.0)
        self.assertEqual(admitted["verifier_status"], "NOT_RUN")
        exact = self.a["pmw_get"](
            "life-a", {"admission_ref": admitted["artifact_submission_ref"]}
        )
        self.assertEqual(
            exact["record"]["content"]["artifact_receipt"]["artifact_ref"],
            artifact_receipt("life-a")["artifact_ref"],
        )

    def test_fixed_target_authority_structurally_enforces_c0_transitions(self) -> None:
        root = Path(self.temporary.name)
        world = PortfolioWorld(
            root=root / "fixed-world",
            campaign_id="frontier-fixed-authority-test",
            projection_sha256="b" * 64,
            life_ids=("c0-a",),
            active_target_cards=(target_cards()[0],),
        )
        gate = LifeToolGate(("c0-a",))
        authority = FrontierToolAuthority(
            world=world,
            artifacts=FakeArtifacts(root / "fixed-captured.bin"),
            verifiers=self.verifiers,
            safe_web=FakeWeb(),
            long_jobs=FakeJobs(),
            phase_gate=gate,
            fixed_target_id="target-1",
        )
        tools = authority.handlers_for("c0-a")

        abstain = ballot("target-1")
        abstain.update({
            "decision": "ABSTAIN_NEEDS_AUDIT",
            "primary_target_id": None,
            "ranked_target_ids": [],
            "serious_alternatives": [],
        })
        with self.assertRaisesRegex(
            ToolBrokerError, "C0_FIXED_TARGET_PROTOCOL_VIOLATION"
        ):
            tools["seal_selection"]("c0-a", abstain)

        fixed_ballot = ballot("target-1")
        fixed_ballot["ranked_target_ids"] = ["target-1"]
        fixed_ballot["serious_alternatives"] = []
        fixed_page = tools["portfolio_list"]("c0-a", {})
        self.assertEqual([row["target_id"] for row in fixed_page["items"]], ["target-1"])
        tools["target_get"]("c0-a", {"target_id": "target-1"})
        tools["seal_selection"]("c0-a", fixed_ballot)
        gate.s0_settled("c0-a")
        gate.release_s1()
        tools["read_released_ballots"]("c0-a", {})
        wrong_route = route("target-1")
        wrong_route["decision"] = "ABSTAIN"
        wrong_route["target_id"] = None
        with self.assertRaisesRegex(
            ToolBrokerError, "C0_FIXED_TARGET_PROTOCOL_VIOLATION"
        ):
            tools["commit_route"]("c0-a", wrong_route)
        accepted = tools["commit_route"]("c0-a", route("target-1"))
        self.assertEqual(accepted["target_id"], "target-1")


if __name__ == "__main__":
    unittest.main()
