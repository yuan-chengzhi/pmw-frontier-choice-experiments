from __future__ import annotations

import asyncio
from pathlib import Path
import tempfile
import unittest

from host.coordinator import CoordinatorError, FixedTargetCoordinator, TwoPhaseCoordinator
from host.portfolio_world import PortfolioWorld
from host.tool_authority import LIFE_FINAL, LifeToolGate
from tests.test_portfolio_world import ballot, final_update, route, target_cards


class FakePersistentLife:
    def __init__(
        self, *, life_id, world, gate, fail_s0=False, omit_final=False,
        fail_during_finish=False, invalid_wall_receipt=False,
    ):
        self.life_id = life_id
        self.world = world
        self.gate = gate
        self.fail_s0 = fail_s0
        self.omit_final = omit_final
        self.fail_during_finish = fail_during_finish
        self.invalid_wall_receipt = invalid_wall_receipt
        self.identity = object()
        self.phases = []
        self.finished = None

    async def start(self):
        return {"status": "PASS", "zero_model_calls": True}

    async def run_phase(self, phase, prompt):
        self.phases.append((phase, prompt, self.identity))
        await asyncio.sleep(0)
        if phase == "S0":
            if self.fail_s0:
                raise RuntimeError("fixture S0 failure")
            visible = self.world.portfolio_list(self.life_id)["targets"]
            primary = (
                visible[0]["target_id"]
                if len(visible) == 1
                else ("target-1" if self.life_id.endswith("a") else "target-2")
            )
            selected = ballot(primary)
            if len(visible) == 1:
                selected["ranked_target_ids"] = [primary]
                selected["serious_alternatives"] = []
            result = self.world.seal_selection(self.life_id, selected)
            self.gate.selection_sealed(self.life_id)
            return {"phase": phase, "result": result}
        released = self.world.read_released_ballots(self.life_id)
        visible = self.world.portfolio_list(self.life_id)["targets"]
        primary = (
            visible[0]["target_id"]
            if len(visible) == 1
            else ("target-1" if self.life_id.endswith("a") else "target-2")
        )
        self.world.commit_route(self.life_id, route(primary))
        if not self.omit_final:
            self.world.publish_update(self.life_id, final_update())
            self.gate.finalized(self.life_id)
        return {"phase": phase, "ballot_set_sha256": released["ballot_set_sha256"]}

    async def finish(self, *, classification="COMPLETED_TWO_PHASE", failure=None):
        if failure is None and self.fail_during_finish:
            classification = "RUNTIME_FAILURE"
            failure = {"code": "WORKSPACE_AUDIT_FAILED", "detail": "fixture"}
        self.finished = {"classification": classification, "failure": failure}
        self.finished.update({
            "schema": "PMW_PI_PERSISTENT_TWO_PHASE_RECEIPT_1",
            "run_id": self.life_id,
            "same_session_across_phases": failure is None,
            "life_wall_clock": {
                "schema": "PMW_PI_LIFE_WALL_CLOCK_1",
                "clock": "MONOTONIC",
                "timer_start_boundary": "IMMEDIATELY_BEFORE_S0_PHASE_EXECUTION",
                "timer_end_boundary": (
                    "S1_PHASE_RECEIPT_OR_EARLIER_TERMINAL_FAILURE"
                ),
                "post_terminal_cleanup_excluded": True,
                "budget_ms": 15_600_000,
                "timer_armed": True,
                "deadline_triggered": False,
                "trigger": None,
                "elapsed_ms": 10,
                "remaining_ms": 15_599_990,
                "within_budget": True,
                "watchdog_cleanup_failure": None,
                "phase_timings": [
                    {
                        "phase": phase,
                        "phase_budget_ms": budget,
                        "effective_budget_ms_at_start": budget,
                        "outcome": "COMPLETED",
                        "failure_code": None,
                    }
                    for phase, budget in (("S0", 1_200_000), ("S1", 14_400_000))
                ],
            },
        })
        if self.invalid_wall_receipt:
            self.finished["life_wall_clock"]["timer_armed"] = False
        return self.finished


class FakeQuiescenceBroker:
    def __init__(self, *, fail: bool = False) -> None:
        self.sealed: tuple[str, ...] | None = None
        self.fail = fail

    def quiesce_and_wait(self, life_ids=None) -> None:
        if self.fail:
            raise RuntimeError("fixture drain timeout")
        self.sealed = life_ids

    def is_quiescent(self, life_ids) -> bool:
        return self.sealed == life_ids


class CoordinatorTests(unittest.IsolatedAsyncioTestCase):
    async def test_quiescence_failure_prevents_wave_snapshot_and_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frontier-coordinator-") as raw:
            root = Path(raw)
            world = PortfolioWorld(
                root=root / "world",
                campaign_id="coordinator-test",
                projection_sha256="9" * 64,
                life_ids=("life-a",),
                active_target_cards=target_cards(),
            )
            gate = LifeToolGate(world.life_ids)
            session = FakePersistentLife(
                life_id="life-a", world=world, gate=gate
            )
            with self.assertRaisesRegex(CoordinatorError, "BROKER_QUIESCENCE_FAILED"):
                await TwoPhaseCoordinator(
                    campaign_id="coordinator-test",
                    projection_sha256="9" * 64,
                    world=world,
                    phase_gate=gate,
                    broker=FakeQuiescenceBroker(fail=True),
                    sessions={"life-a": session},
                    evidence_path=root / "wave.json",
                ).run()
            self.assertFalse((root / "wave.json").exists())

    async def test_same_sessions_cross_real_settlement_barrier(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frontier-coordinator-") as raw:
            root = Path(raw)
            world = PortfolioWorld(
                root=root / "world",
                campaign_id="coordinator-test",
                projection_sha256="a" * 64,
                life_ids=("life-a", "life-b"),
                active_target_cards=target_cards(),
            )
            gate = LifeToolGate(world.life_ids)
            sessions = {
                life: FakePersistentLife(life_id=life, world=world, gate=gate)
                for life in world.life_ids
            }
            receipt = await TwoPhaseCoordinator(
                campaign_id="coordinator-test",
                projection_sha256="a" * 64,
                world=world,
                phase_gate=gate,
                broker=FakeQuiescenceBroker(),
                sessions=sessions,
                evidence_path=root / "wave.json",
            ).run()
            self.assertEqual(receipt["failures"], {})
            self.assertEqual(receipt["phase_gate_final"], {
                "life-a": LIFE_FINAL, "life-b": LIFE_FINAL,
            })
            self.assertTrue((root / "wave.json").is_file())
            for session in sessions.values():
                self.assertEqual([row[0] for row in session.phases], ["S0", "S1"])
                self.assertIs(session.phases[0][2], session.phases[1][2])
                self.assertIsNone(session.finished["failure"])

    async def test_one_s0_failure_aborts_wave_without_s1_or_replacement(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frontier-coordinator-") as raw:
            root = Path(raw)
            world = PortfolioWorld(
                root=root / "world",
                campaign_id="coordinator-test",
                projection_sha256="b" * 64,
                life_ids=("life-a", "life-b"),
                active_target_cards=target_cards(),
            )
            gate = LifeToolGate(world.life_ids)
            sessions = {
                "life-a": FakePersistentLife(life_id="life-a", world=world, gate=gate),
                "life-b": FakePersistentLife(
                    life_id="life-b", world=world, gate=gate, fail_s0=True
                ),
            }
            receipt = await TwoPhaseCoordinator(
                campaign_id="coordinator-test",
                projection_sha256="b" * 64,
                world=world,
                phase_gate=gate,
                broker=FakeQuiescenceBroker(),
                sessions=sessions,
                evidence_path=root / "wave.json",
            ).run()
            self.assertEqual(receipt["barrier_release"], None)
            self.assertEqual(receipt["s1_results"], {})
            self.assertEqual(receipt["retry_count"], 0)
            self.assertEqual(receipt["replacement_count"], 0)
            self.assertEqual([row[0] for row in sessions["life-a"].phases], ["S0"])
            self.assertEqual([row[0] for row in sessions["life-b"].phases], ["S0"])
            self.assertTrue(receipt["failures"])

    async def test_missing_final_handoff_is_terminal_protocol_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frontier-coordinator-") as raw:
            root = Path(raw)
            world = PortfolioWorld(
                root=root / "world",
                campaign_id="coordinator-test",
                projection_sha256="c" * 64,
                life_ids=("life-a",),
                active_target_cards=target_cards(),
            )
            gate = LifeToolGate(world.life_ids)
            session = FakePersistentLife(
                life_id="life-a", world=world, gate=gate, omit_final=True
            )
            receipt = await TwoPhaseCoordinator(
                campaign_id="coordinator-test",
                projection_sha256="c" * 64,
                world=world,
                phase_gate=gate,
                broker=FakeQuiescenceBroker(),
                sessions={"life-a": session},
                evidence_path=root / "wave.json",
            ).run()
            self.assertEqual(
                receipt["failures"]["life-a"]["code"], "MISSING_FINAL_HANDOFF"
            )

    async def test_failure_discovered_during_finish_marks_wave_failed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frontier-coordinator-") as raw:
            root = Path(raw)
            world = PortfolioWorld(
                root=root / "world",
                campaign_id="coordinator-test",
                projection_sha256="f" * 64,
                life_ids=("life-a",),
                active_target_cards=target_cards(),
            )
            gate = LifeToolGate(world.life_ids)
            session = FakePersistentLife(
                life_id="life-a", world=world, gate=gate,
                fail_during_finish=True,
            )
            receipt = await TwoPhaseCoordinator(
                campaign_id="coordinator-test",
                projection_sha256="f" * 64,
                world=world,
                phase_gate=gate,
                broker=FakeQuiescenceBroker(),
                sessions={"life-a": session},
                evidence_path=root / "wave.json",
            ).run()
            self.assertEqual(
                receipt["failures"]["life-a"]["code"],
                "WORKSPACE_AUDIT_FAILED",
            )
            self.assertEqual(receipt["phase_gate_final"]["life-a"], "LIFE_FAILED")

    async def test_missing_clean_life_wall_evidence_marks_wave_failed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frontier-coordinator-") as raw:
            root = Path(raw)
            world = PortfolioWorld(
                root=root / "world",
                campaign_id="coordinator-test",
                projection_sha256="f" * 64,
                life_ids=("life-a",),
                active_target_cards=target_cards(),
                barrier_id="s0-barrier/test",
            )
            gate = LifeToolGate(world.life_ids)
            session = FakePersistentLife(
                life_id="life-a",
                world=world,
                gate=gate,
                invalid_wall_receipt=True,
            )
            receipt = await TwoPhaseCoordinator(
                campaign_id="coordinator-test",
                projection_sha256="f" * 64,
                world=world,
                phase_gate=gate,
                broker=FakeQuiescenceBroker(),
                sessions={"life-a": session},
                evidence_path=root / "wave.json",
            ).run()

            self.assertEqual(
                receipt["failures"]["life-a"]["code"],
                "SESSION_FINISH_RECEIPT_INVALID",
            )
            self.assertEqual(receipt["phase_gate_final"]["life-a"], "LIFE_FAILED")

    async def test_c0_coordinator_exposes_and_keeps_only_fixed_target(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frontier-c0-coordinator-") as raw:
            root = Path(raw)
            world = PortfolioWorld(
                root=root / "world",
                campaign_id="coordinator-test",
                projection_sha256="d" * 64,
                life_ids=("c0-a",),
                active_target_cards=target_cards()[:1],
                barrier_id="s0-barrier/c0",
            )
            gate = LifeToolGate(world.life_ids)
            session = FakePersistentLife(life_id="c0-a", world=world, gate=gate)
            coordinator = FixedTargetCoordinator(
                campaign_id="coordinator-test",
                projection_sha256="d" * 64,
                world=world,
                phase_gate=gate,
                broker=FakeQuiescenceBroker(),
                sessions={"c0-a": session},
                evidence_path=root / "wave.json",
                fixed_target_id="target-1",
            )
            receipt = await coordinator.run()
            self.assertEqual(receipt["failures"], {})
            self.assertTrue(coordinator.enforces_fixed_target)
            self.assertEqual(coordinator.fixed_target_id, "target-1")
            self.assertIn("fixed-target apparatus orientation", session.phases[0][1])
            self.assertIn("target `target-1`", session.phases[1][1])
            routes = [
                row["content"]
                for row in world.host_records()
                if row["content"].get("schema") == "PMW_FRONTIER_ROUTE_COMMIT_1"
            ]
            self.assertEqual([row["target_id"] for row in routes], ["target-1"])

    def test_c0_coordinator_rejects_multi_target_world(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frontier-c0-coordinator-") as raw:
            root = Path(raw)
            world = PortfolioWorld(
                root=root / "world",
                campaign_id="coordinator-test",
                projection_sha256="e" * 64,
                life_ids=("c0-a",),
                active_target_cards=target_cards(),
                barrier_id="s0-barrier/c0",
            )
            gate = LifeToolGate(world.life_ids)
            session = FakePersistentLife(life_id="c0-a", world=world, gate=gate)
            with self.assertRaisesRegex(ValueError, "coordinator/world mismatch"):
                FixedTargetCoordinator(
                    campaign_id="coordinator-test",
                    projection_sha256="e" * 64,
                    world=world,
                    phase_gate=gate,
                    broker=FakeQuiescenceBroker(),
                    sessions={"c0-a": session},
                    evidence_path=root / "wave.json",
                    fixed_target_id="target-1",
                )


if __name__ == "__main__":
    unittest.main()
