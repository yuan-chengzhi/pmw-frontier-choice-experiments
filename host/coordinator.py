"""Concurrent two-phase wave coordinator with a real S0 settlement barrier."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Mapping, Protocol

from host.pi_session import atomic_json, utc_now
from host.portfolio_world import PortfolioWorld, S1
from host.prompts import render_c0_s0, render_c0_s1, render_s0, render_s1
from host.tool_authority import LIFE_FINAL, LifeToolGate


class CoordinatorError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail[:2_000]
        super().__init__(f"{code}: {self.detail}" if self.detail else code)


class PhaseSession(Protocol):
    async def start(self) -> Mapping[str, object]: ...
    async def run_phase(self, phase: str, prompt: str) -> Mapping[str, object]: ...
    async def finish(
        self,
        *,
        classification: str = "COMPLETED_TWO_PHASE",
        failure: dict[str, str] | None = None,
    ) -> Mapping[str, object]: ...


class QuiescenceBroker(Protocol):
    def quiesce_and_wait(self, life_ids: tuple[str, ...] | None = None) -> None: ...
    def is_quiescent(self, life_ids: tuple[str, ...]) -> bool: ...


def _failure(error: BaseException, fallback: str) -> dict[str, str]:
    code = getattr(error, "code", None)
    detail = getattr(error, "detail", None)
    return {
        "code": code if type(code) is str else fallback,
        "detail": detail[:2_000] if type(detail) is str else repr(error)[:2_000],
    }


def _clean_life_wall_receipt(row: Mapping[str, object]) -> bool:
    wall = row.get("life_wall_clock")
    if type(wall) is not dict:
        return False
    budget = wall.get("budget_ms")
    elapsed = wall.get("elapsed_ms")
    timings = wall.get("phase_timings")
    if (
        wall.get("schema") != "PMW_PI_LIFE_WALL_CLOCK_1"
        or wall.get("clock") != "MONOTONIC"
        or wall.get("timer_start_boundary")
        != "IMMEDIATELY_BEFORE_S0_PHASE_EXECUTION"
        or wall.get("timer_end_boundary")
        != "S1_PHASE_RECEIPT_OR_EARLIER_TERMINAL_FAILURE"
        or wall.get("post_terminal_cleanup_excluded") is not True
        or wall.get("timer_armed") is not True
        or wall.get("deadline_triggered") is not False
        or wall.get("trigger") is not None
        or wall.get("within_budget") is not True
        or wall.get("watchdog_cleanup_failure") is not None
        or type(budget) is not int
        or budget <= 0
        or type(elapsed) is not int
        or not 0 <= elapsed <= budget
        or type(timings) is not list
        or len(timings) != 2
    ):
        return False
    for phase, timing in zip(("S0", "S1"), timings, strict=True):
        if (
            type(timing) is not dict
            or timing.get("phase") != phase
            or timing.get("outcome") != "COMPLETED"
            or timing.get("failure_code") is not None
            or type(timing.get("phase_budget_ms")) is not int
            or timing["phase_budget_ms"] <= 0
            or type(timing.get("effective_budget_ms_at_start")) is not int
            or not 0 <= timing["effective_budget_ms_at_start"] <= budget
        ):
            return False
    return True


class TwoPhaseCoordinator:
    """Run one fixed set of persistent sessions with no retry or replacement."""

    enforces_fixed_target = False
    fixed_target_id: str | None = None

    def __init__(
        self,
        *,
        campaign_id: str,
        projection_sha256: str,
        world: PortfolioWorld,
        phase_gate: LifeToolGate,
        broker: QuiescenceBroker,
        sessions: Mapping[str, PhaseSession],
        evidence_path: Path,
    ) -> None:
        self.campaign_id = campaign_id
        self.projection_sha256 = projection_sha256
        self.world = world
        self.phase_gate = phase_gate
        self.broker = broker
        self.sessions = dict(sessions)
        self.evidence_path = Path(evidence_path)
        expected = set(world.life_ids)
        if (
            not self.evidence_path.is_absolute()
            or self.evidence_path.exists()
            or set(self.sessions) != expected
            or set(self.phase_gate.snapshot()) != expected
            or not callable(getattr(self.broker, "quiesce_and_wait", None))
            or not callable(getattr(self.broker, "is_quiescent", None))
            or not expected
        ):
            raise ValueError("coordinator life/evidence configuration mismatch")

    def _s0_prompt(self, life_id: str) -> str:
        return render_s0(
            campaign_id=self.campaign_id,
            life_id=life_id,
            life_count=len(self.sessions),
            projection_sha256=self.projection_sha256,
        )

    def _s1_prompt(self, life_id: str, release: Mapping[str, object]) -> str:
        return render_s1(
            campaign_id=self.campaign_id,
            life_id=life_id,
            life_count=len(self.sessions),
            barrier_release_ref=str(release["barrier_release_ref"]),
            ballot_set_sha256=str(release["ballot_set_sha256"]),
        )

    async def _parallel(self, operation: str, prompts: Mapping[str, str] | None = None) -> dict[str, object]:
        async def invoke(life_id: str) -> object:
            session = self.sessions[life_id]
            if operation == "start":
                return await session.start()
            assert prompts is not None
            return await session.run_phase(operation, prompts[life_id])

        life_ids = tuple(sorted(self.sessions))
        values = await asyncio.gather(
            *(invoke(life_id) for life_id in life_ids),
            return_exceptions=True,
        )
        return dict(zip(life_ids, values, strict=True))

    async def _finish_all(
        self,
        failures: Mapping[str, dict[str, str]],
    ) -> dict[str, object]:
        async def finish(life_id: str) -> object:
            failure = failures.get(life_id)
            try:
                return await self.sessions[life_id].finish(
                    classification=(
                        "COMPLETED_TWO_PHASE" if failure is None else failure["code"]
                    ),
                    failure=failure,
                )
            except BaseException as exc:  # preserve every other life's cleanup
                return exc

        life_ids = tuple(sorted(self.sessions))
        rows = await asyncio.gather(*(finish(life_id) for life_id in life_ids))
        return dict(zip(life_ids, rows, strict=True))

    async def run(self) -> dict[str, object]:
        started_at = utc_now()
        failures: dict[str, dict[str, str]] = {}
        profile_rows = await self._parallel("start")
        for life_id, row in profile_rows.items():
            if isinstance(row, BaseException):
                failures[life_id] = _failure(row, "PROFILE_START_FAILED")

        if not failures:
            s0_prompts = {
                life_id: self._s0_prompt(life_id)
                for life_id in self.sessions
            }
            s0_rows = await self._parallel("S0", s0_prompts)
            for life_id, row in s0_rows.items():
                if isinstance(row, BaseException):
                    failures[life_id] = _failure(row, "S0_PHASE_FAILED")
                    self.phase_gate.failed(life_id)
                    continue
                try:
                    self.phase_gate.s0_settled(life_id)
                except BaseException as exc:
                    failures[life_id] = _failure(exc, "S0_BALLOT_NOT_SEALED")
                    self.phase_gate.failed(life_id)
        else:
            s0_rows = {}

        release: dict[str, object] | None = None
        if not failures and self.world.phase == S1:
            try:
                release = self.world.read_released_ballots(sorted(self.sessions)[0])
                if (
                    release.get("barrier_release_ref") != self.world.barrier_release_ref
                    or type(release.get("ballot_set_sha256")) is not str
                    or len(release.get("ballots", [])) != len(self.sessions)
                ):
                    raise CoordinatorError("BARRIER_RELEASE_INVALID")
                self.phase_gate.release_s1()
            except BaseException as exc:
                failures = {
                    life_id: _failure(exc, "BARRIER_RELEASE_FAILED")
                    for life_id in self.sessions
                }
        elif not failures:
            failures = {
                life_id: {"code": "BARRIER_NOT_RELEASED", "detail": self.world.phase}
                for life_id in self.sessions
            }

        if failures:
            for life_id in self.sessions:
                if life_id not in failures:
                    failures[life_id] = {
                        "code": "WAVE_ABORTED_BEFORE_S1",
                        "detail": "another admitted life failed before barrier release",
                    }
                self.phase_gate.failed(life_id)
            s1_rows: dict[str, object] = {}
        else:
            assert release is not None
            s1_prompts = {
                life_id: self._s1_prompt(life_id, release)
                for life_id in self.sessions
            }
            s1_rows = await self._parallel("S1", s1_prompts)
            for life_id, row in s1_rows.items():
                if isinstance(row, BaseException):
                    failures[life_id] = _failure(row, "S1_PHASE_FAILED")
                elif self.phase_gate.snapshot()[life_id] != LIFE_FINAL:
                    failures[life_id] = {
                        "code": "MISSING_FINAL_HANDOFF",
                        "detail": "S1 settled without the required terminal typed update",
                    }
                if life_id in failures:
                    self.phase_gate.failed(life_id)

        final_rows = await self._finish_all(failures)
        for life_id, row in final_rows.items():
            if isinstance(row, BaseException):
                failures.setdefault(
                    life_id, _failure(row, "SESSION_FINISH_FAILED")
                )
                self.phase_gate.failed(life_id)
                continue
            if type(row) is not dict:
                failures.setdefault(life_id, {
                    "code": "SESSION_FINISH_RECEIPT_INVALID",
                    "detail": "finish returned no receipt object",
                })
                self.phase_gate.failed(life_id)
                continue
            # A failure discovered during final workspace/runtime/audit/close
            # checks is authoritative even when both research phases settled.
            # PersistentPiSession deliberately returns this evidence instead
            # of throwing so it can still preserve the final receipt.
            returned_failure = row.get("failure")
            clean_finish = (
                row.get("classification") == "COMPLETED_TWO_PHASE"
                and returned_failure is None
                and row.get("same_session_across_phases") is True
                and _clean_life_wall_receipt(row)
            )
            if life_id not in failures and not clean_finish:
                if type(returned_failure) is dict:
                    code = returned_failure.get("code")
                    detail = returned_failure.get("detail")
                else:
                    code = detail = None
                failures[life_id] = {
                    "code": (
                        str(code)
                        if type(code) is str and code
                        else "SESSION_FINISH_RECEIPT_INVALID"
                    ),
                    "detail": (
                        str(detail)[:2_000]
                        if type(detail) is str
                        else "non-clean final session receipt"
                    ),
                }
                self.phase_gate.failed(life_id)
        try:
            await asyncio.to_thread(
                self.broker.quiesce_and_wait, tuple(sorted(self.sessions))
            )
        except BaseException as exc:
            raise CoordinatorError(
                "BROKER_QUIESCENCE_FAILED", type(exc).__name__
            ) from exc
        if not self.broker.is_quiescent(tuple(sorted(self.sessions))):
            raise CoordinatorError("BROKER_QUIESCENCE_FAILED", "state mismatch")
        receipt = {
            "schema": "PMW_FRONTIER_TWO_PHASE_WAVE_RECEIPT_1",
            "campaign_id": self.campaign_id,
            "started_at": started_at,
            "ended_at": utc_now(),
            "life_ids": sorted(self.sessions),
            "persistent_session_count": len(self.sessions),
            "retry_count": 0,
            "replacement_count": 0,
            "automatic_compaction": False,
            "host_summary": False,
            "profile_results": {
                key: (
                    {"error": _failure(value, "PROFILE_START_FAILED")}
                    if isinstance(value, BaseException) else value
                )
                for key, value in profile_rows.items()
            },
            "s0_results": {
                key: (
                    {"error": _failure(value, "S0_PHASE_FAILED")}
                    if isinstance(value, BaseException) else value
                )
                for key, value in s0_rows.items()
            },
            "barrier_release": release,
            "s1_results": {
                key: (
                    {"error": _failure(value, "S1_PHASE_FAILED")}
                    if isinstance(value, BaseException) else value
                )
                for key, value in s1_rows.items()
            },
            "failures": dict(sorted(failures.items())),
            "final_results": {
                key: (
                    {"error": _failure(value, "SESSION_FINISH_FAILED")}
                    if isinstance(value, BaseException) else value
                )
                for key, value in final_rows.items()
            },
            "life_wall_clocks": {
                key: (
                    value.get("life_wall_clock")
                    if type(value) is dict
                    else None
                )
                for key, value in final_rows.items()
            },
            "phase_gate_final": self.phase_gate.snapshot(),
            "world_snapshot_ref": self.world.current_snapshot_ref(),
            "world_audit": self.world.audit(),
        }
        atomic_json(self.evidence_path, receipt)
        return receipt


class FixedTargetCoordinator(TwoPhaseCoordinator):
    """One-life C0 runner whose world and prompts expose only one fixed target."""

    enforces_fixed_target = True

    def __init__(
        self,
        *,
        fixed_target_id: str,
        campaign_id: str,
        projection_sha256: str,
        world: PortfolioWorld,
        phase_gate: LifeToolGate,
        broker: QuiescenceBroker,
        sessions: Mapping[str, PhaseSession],
        evidence_path: Path,
    ) -> None:
        self.fixed_target_id = fixed_target_id
        super().__init__(
            campaign_id=campaign_id,
            projection_sha256=projection_sha256,
            world=world,
            phase_gate=phase_gate,
            broker=broker,
            sessions=sessions,
            evidence_path=evidence_path,
        )
        if len(self.sessions) != 1:
            raise ValueError("fixed-target coordinator requires exactly one life")
        life_id = next(iter(self.sessions))
        visible = self.world.portfolio_list(life_id).get("targets")
        if (
            type(visible) is not list
            or len(visible) != 1
            or type(visible[0]) is not dict
            or visible[0].get("target_id") != fixed_target_id
        ):
            raise ValueError("fixed-target coordinator/world mismatch")

    def _s0_prompt(self, life_id: str) -> str:
        return render_c0_s0(
            campaign_id=self.campaign_id,
            life_id=life_id,
            life_count=len(self.sessions),
            projection_sha256=self.projection_sha256,
            fixed_target_id=self.fixed_target_id,
        )

    def _s1_prompt(self, life_id: str, release: Mapping[str, object]) -> str:
        return render_c0_s1(
            campaign_id=self.campaign_id,
            life_id=life_id,
            life_count=len(self.sessions),
            barrier_release_ref=str(release["barrier_release_ref"]),
            ballot_set_sha256=str(release["ballot_set_sha256"]),
            fixed_target_id=self.fixed_target_id,
        )
