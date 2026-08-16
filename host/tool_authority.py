"""Compose world, artifact, verifier, web and long-job authorities.

This is the only handler map installed behind the authenticated Pi tool
broker.  It translates small agent argument objects into host-resolved actions,
adds stable pagination, and preserves the distinct authority ceilings of PMW
authorship, exact-byte capture and target-specific executable verification.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import re
import threading
import time
from typing import Callable, Mapping, Sequence

from host.artifacts import ArtifactError, ArtifactStore
from host.long_jobs import LongJobError, LongJobManager
from host.portfolio_world import PortfolioWorld, PortfolioWorldError
from host.safe_web import SafeWeb, SafeWebError
from host.tool_broker import ToolBrokerError, ToolHandler
from host.verifier_runner import VerifierRunner, VerifierRunnerError


SUBMIT_ARTIFACT_NONVERIFIER_OVERHEAD_SECONDS = 30


REMOTE_ACTIONS = frozenset({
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

_ADMISSION_REF = re.compile(r"^admission/sha256/[0-9a-f]{64}$")
_SNAPSHOT_REF = re.compile(r"^snapshot/sha256/[0-9a-f]{64}$")
_CURSOR = re.compile(r"^c1\.([A-Za-z0-9_-]{1,1024})\.([0-9a-f]{16})$")
_TARGET_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,127}$")

S0_ACTIVE = "S0_ACTIVE"
S0_SEALED = "S0_SEALED"
S0_SETTLED = "S0_SETTLED"
S1_ACTIVE = "S1_ACTIVE"
LIFE_FINAL = "LIFE_FINAL"
LIFE_FAILED = "LIFE_FAILED"

_SELECTION_READ_ACTIONS = frozenset({"pmw_list", "pmw_get", "pmw_search"})
_S0_REMOTE_ACTIONS = frozenset({
    "portfolio_list", "target_get", "seal_selection",
    "web_download", "web_fetch", "web_search",
}) | _SELECTION_READ_ACTIONS

_ORIENTATION_GATED_ACTIONS = frozenset({
    "long_job_start",
    "pivot",
    "pmw_get",
    "pmw_graph_ancestors",
    "pmw_graph_children",
    "pmw_graph_descendants",
    "pmw_propose",
    "pmw_query_relations",
    "pmw_search",
    "pmw_updates_since",
    "publish_update",
    "submit_artifact",
    "verifier_feedback",
})


class LifeToolGate:
    """Host-controlled per-life barrier, independent of the global PMW phase.

    The last ballot may release the global world while earlier S0 model turns
    are still settling.  A life that has sealed is therefore frozen here until
    the coordinator observes every S0 turn settle and explicitly opens S1.
    """

    def __init__(self, life_ids: Sequence[str]) -> None:
        if not life_ids or len(life_ids) != len(set(life_ids)):
            raise ValueError("invalid life set")
        self._states = {life_id: S0_ACTIVE for life_id in life_ids}
        self._lock = threading.RLock()

    def require(self, life_id: str, action: str) -> None:
        with self._lock:
            state = self._states.get(life_id)
            if state is None:
                raise ToolBrokerError("UNKNOWN_LIFE")
            if state == S0_ACTIVE and action in _S0_REMOTE_ACTIONS:
                return
            if state == S0_ACTIVE:
                raise ToolBrokerError("BARRIER_NOT_RELEASED")
            if state == S1_ACTIVE and action != "seal_selection":
                return
            if state in {LIFE_FINAL, LIFE_FAILED}:
                raise ToolBrokerError("LIFE_FINALIZED")
            if state in {S0_SEALED, S0_SETTLED}:
                raise ToolBrokerError("S0_LIFE_FROZEN")
            raise ToolBrokerError("ACTION_NOT_AVAILABLE_IN_PHASE")

    def selection_sealed(self, life_id: str) -> None:
        with self._lock:
            if self._states.get(life_id) != S0_ACTIVE:
                raise ToolBrokerError("PHASE_GATE_DRIFT")
            self._states[life_id] = S0_SEALED

    def s0_settled(self, life_id: str) -> None:
        with self._lock:
            if self._states.get(life_id) != S0_SEALED:
                raise ToolBrokerError("S0_BALLOT_NOT_SEALED")
            self._states[life_id] = S0_SETTLED

    def release_s1(self) -> None:
        with self._lock:
            if not self._states or any(
                state != S0_SETTLED for state in self._states.values()
            ):
                raise ToolBrokerError("S0_WAVE_NOT_SETTLED")
            for life_id in self._states:
                self._states[life_id] = S1_ACTIVE

    def finalized(self, life_id: str) -> None:
        with self._lock:
            if self._states.get(life_id) != S1_ACTIVE:
                raise ToolBrokerError("PHASE_GATE_DRIFT")
            self._states[life_id] = LIFE_FINAL

    def failed(self, life_id: str) -> None:
        with self._lock:
            if life_id not in self._states:
                raise ToolBrokerError("UNKNOWN_LIFE")
            self._states[life_id] = LIFE_FAILED

    def snapshot(self) -> dict[str, str]:
        with self._lock:
            return dict(sorted(self._states.items()))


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
        raise ToolBrokerError("HANDLER_PROTOCOL_ERROR") from exc


def _exact(arguments: Mapping[str, object], allowed: set[str]) -> dict[str, object]:
    if type(arguments) is not dict or set(arguments) - allowed:
        raise ToolBrokerError("MALFORMED_ARGUMENTS")
    return dict(arguments)


def _translate(error: BaseException) -> ToolBrokerError:
    code = getattr(error, "code", None)
    if type(code) is str and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", code):
        return ToolBrokerError(code)
    return ToolBrokerError("INTERNAL_ERROR")


def _cursor_encode(namespace: str, snapshot_ref: str, offset: int) -> str:
    payload = {"namespace": namespace, "offset": offset, "snapshot_ref": snapshot_ref}
    raw = _canonical(payload)
    encoded = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    tag = hashlib.sha256(b"PMW_FRONTIER_PAGE_CURSOR_1\0" + raw).hexdigest()[:16]
    return f"c1.{encoded}.{tag}"


def _cursor_offset(
    value: object, *, namespace: str, snapshot_ref: str, row_count: int
) -> int:
    if value is None:
        return 0
    if type(value) is not str:
        raise ToolBrokerError("MALFORMED_CURSOR")
    match = _CURSOR.fullmatch(value)
    if match is None:
        raise ToolBrokerError("MALFORMED_CURSOR")
    encoded, tag = match.groups()
    try:
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        if hashlib.sha256(b"PMW_FRONTIER_PAGE_CURSOR_1\0" + raw).hexdigest()[:16] != tag:
            raise ValueError("tag")
        payload = json.loads(raw.decode("utf-8", errors="strict"))
    except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
        raise ToolBrokerError("MALFORMED_CURSOR") from exc
    if (
        type(payload) is not dict
        or set(payload) != {"namespace", "offset", "snapshot_ref"}
        or payload["namespace"] != namespace
        or payload["snapshot_ref"] != snapshot_ref
        or type(payload["offset"]) is not int
        or not 0 <= payload["offset"] <= row_count
    ):
        raise ToolBrokerError("CURSOR_SNAPSHOT_MISMATCH")
    return payload["offset"]


def _page(
    rows: Sequence[object],
    *,
    arguments: Mapping[str, object],
    namespace: str,
    snapshot_ref: str,
) -> dict[str, object]:
    limit = arguments.get("limit", 32)
    if type(limit) is not int or not 1 <= limit <= 64:
        raise ToolBrokerError("MALFORMED_ARGUMENTS")
    offset = _cursor_offset(
        arguments.get("cursor"),
        namespace=namespace,
        snapshot_ref=snapshot_ref,
        row_count=len(rows),
    )
    selected = list(rows[offset:offset + limit])
    following = offset + len(selected)
    return {
        "snapshot_ref": snapshot_ref,
        "items": selected,
        "next_cursor": (
            None
            if following >= len(rows)
            else _cursor_encode(namespace, snapshot_ref, following)
        ),
        "returned": len(selected),
        "total": len(rows),
    }


class FrontierToolAuthority:
    def __init__(
        self,
        *,
        world: PortfolioWorld,
        artifacts: ArtifactStore,
        verifiers: VerifierRunner,
        safe_web: SafeWeb,
        long_jobs: LongJobManager,
        phase_gate: LifeToolGate,
        fixed_target_id: str | None = None,
        fatal_sink: Callable[[dict[str, object]], None] | None = None,
    ) -> None:
        self.world = world
        self.artifacts = artifacts
        self.verifiers = verifiers
        self.safe_web = safe_web
        self.long_jobs = long_jobs
        self.phase_gate = phase_gate
        self.fixed_target_id = fixed_target_id
        self._released_ballots_seen = {
            life_id: set() for life_id in self.world.life_ids
        }
        self._coordination_lock = threading.RLock()
        self._coordination = {
            life_id: {
                "status": "ROUTE_PENDING",
                "orientation_snapshot_ref": None,
                "orientation_next_cursor": None,
                "orientation_page_count": 0,
                "orientation_record_count": 0,
                "last_fully_read_snapshot_ref": None,
                "delta_poll_count": 0,
                "filtered_delta_poll_count": 0,
                "delta_in_progress": None,
            }
            for life_id in self.world.life_ids
        }
        self._selection_orientation: dict[str, dict[str, object]] = {}
        eligible_target_ids: frozenset[str] | None = None
        for life_id in self.world.life_ids:
            view = self.world.portfolio_list(life_id)
            rows = view.get("targets")
            if type(rows) is not list or any(type(row) is not dict for row in rows):
                raise ValueError("invalid portfolio orientation view")
            ordered = tuple(str(row.get("target_id")) for row in rows)
            visible = frozenset(ordered)
            if (
                not ordered
                or len(ordered) != len(visible)
                or any(_TARGET_ID.fullmatch(target_id) is None for target_id in ordered)
                or view.get("presentation_order_policy")
                != "LIFE_SPECIFIC_DETERMINISTIC_ROTATION_NO_PRIORITY"
                or type(view.get("presentation_offset")) is not int
                or type(view.get("presentation_order_sha256")) is not str
                or re.fullmatch(
                    r"[0-9a-f]{64}", str(view.get("presentation_order_sha256"))
                ) is None
            ):
                raise ValueError("invalid portfolio orientation view")
            if eligible_target_ids is None:
                eligible_target_ids = visible
            elif visible != eligible_target_ids:
                raise ValueError("life portfolio sets differ")
            self._selection_orientation[life_id] = {
                "expected": visible,
                "listed": set(),
                "cards_read": set(),
                "presentation_offset": view["presentation_offset"],
                "presentation_order_sha256": view["presentation_order_sha256"],
            }
        assert eligible_target_ids is not None
        self._eligible_target_ids = eligible_target_ids
        if set(self.phase_gate.snapshot()) != set(self.world.life_ids):
            raise ValueError("phase-gate life set differs from world")
        if fixed_target_id is not None:
            if (
                type(fixed_target_id) is not str
                or self._eligible_target_ids != frozenset({fixed_target_id})
            ):
                raise ValueError("fixed-target authority/world mismatch")
        self.fatal_sink = fatal_sink or (lambda _event: None)

    def handlers_for(self, life_id: str) -> dict[str, ToolHandler]:
        # Bind the life at broker construction and check it again on delivery;
        # a handler map can never be reused to cross an owner boundary.
        def bound(method: Callable[[str, Mapping[str, object]], dict[str, object]]) -> ToolHandler:
            def dispatch(delivered_life: str, arguments: Mapping[str, object]) -> dict[str, object]:
                if delivered_life != life_id:
                    raise ToolBrokerError("AUTHENTICATION_FAILED")
                try:
                    action = method.__name__.removeprefix("_")
                    self.phase_gate.require(delivered_life, action)
                    self._require_coordination_stage(delivered_life, action)
                    result = method(delivered_life, arguments)
                    _canonical(result)
                    return result
                except ToolBrokerError:
                    raise
                except (PortfolioWorldError, ArtifactError, VerifierRunnerError, SafeWebError, LongJobError) as exc:
                    raise _translate(exc) from exc

            return dispatch

        mapping = {
            "portfolio_list": self._portfolio_list,
            "target_get": self._target_get,
            "seal_selection": self._seal_selection,
            "read_released_ballots": self._read_released_ballots,
            "commit_route": self._commit_route,
            "pivot": self._pivot,
            "publish_update": self._publish_update,
            "pmw_list": self._pmw_list,
            "pmw_get": self._pmw_get,
            "pmw_search": self._pmw_search,
            "pmw_updates_since": self._pmw_updates_since,
            "pmw_propose": self._pmw_propose,
            "pmw_graph_children": self._pmw_graph_children,
            "pmw_graph_ancestors": self._pmw_graph_ancestors,
            "pmw_graph_descendants": self._pmw_graph_descendants,
            "pmw_query_relations": self._pmw_query_relations,
            "submit_artifact": self._submit_artifact,
            "verifier_feedback": self._verifier_feedback,
            "web_search": self._web_search,
            "web_fetch": self._web_fetch,
            "web_download": self._web_download,
            "long_job_start": self._long_job_start,
            "long_job_status": self._long_job_status,
            "long_job_cancel": self._long_job_cancel,
        }
        if set(mapping) != REMOTE_ACTIONS:
            raise RuntimeError("remote tool authority surface drift")
        return {name: bound(method) for name, method in mapping.items()}

    def _require_coordination_stage(self, life_id: str, action: str) -> None:
        """Enforce ballot -> route -> full global orientation before research.

        This guard is deliberately limited to shared-PMW reads and durable
        research mutations.  Route-neutral local/Web scouting remains
        available, while no life can observe a faster peer's public route or
        research before committing its own route.
        """

        if action not in _ORIENTATION_GATED_ACTIONS:
            return
        with self._coordination_lock:
            state = self._coordination[life_id]
            status = state["status"]
        if status == "ROUTE_PENDING":
            # The problem cards and inherited-wave records form the
            # mathematical situation a route is chosen within, so the read
            # surface is open before commitment; _records applies the
            # selection whitelist so no same-wave state leaks.
            if action in _SELECTION_READ_ACTIONS:
                return
            raise ToolBrokerError("ROUTE_NOT_COMMITTED")
        if status != "LIVE":
            raise ToolBrokerError("GLOBAL_ORIENTATION_REQUIRED")

    def coordination_summary(self) -> dict[str, object]:
        """Return host-owned S1 ordering and read-watermark telemetry."""

        with self._coordination_lock:
            rows = {
                life_id: {
                    "status": state["status"],
                    "orientation_snapshot_ref": state[
                        "orientation_snapshot_ref"
                    ],
                    "orientation_page_count": state[
                        "orientation_page_count"
                    ],
                    "orientation_record_count": state[
                        "orientation_record_count"
                    ],
                    "last_fully_read_snapshot_ref": state[
                        "last_fully_read_snapshot_ref"
                    ],
                    "delta_poll_count": state["delta_poll_count"],
                    "filtered_delta_poll_count": state[
                        "filtered_delta_poll_count"
                    ],
                    "delta_read_in_progress": (
                        state["delta_in_progress"] is not None
                    ),
                }
                for life_id, state in sorted(self._coordination.items())
            }
        failures = sorted(
            life_id
            for life_id, row in rows.items()
            if row["status"] != "LIVE" or row["delta_read_in_progress"] is not False
        )
        return {
            "schema": "PMW_FRONTIER_COORDINATION_ACCOUNTING_1",
            "status": "PASS" if not failures else "FAILED_CLOSED",
            "failure_life_ids": failures,
            "read_watermark_semantics": (
                "ONLY_COMPLETED_UNFILTERED_READS_ADVANCE_NEVER_MUTATION_SNAPSHOTS"
            ),
            "life_results": rows,
        }

    def _portfolio_list(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        args = _exact(arguments, {"cursor", "limit"})
        result = self.world.portfolio_list(life_id)
        order_sha = result["presentation_order_sha256"]
        page = _page(
            result["targets"],
            arguments=args,
            namespace=f"portfolio:{life_id}:{order_sha}",
            snapshot_ref=f"snapshot/sha256/{result['projection_sha256']}",
        )
        with self._coordination_lock:
            orientation = self._selection_orientation[life_id]
            if (
                result["presentation_offset"] != orientation["presentation_offset"]
                or order_sha != orientation["presentation_order_sha256"]
            ):
                raise ToolBrokerError("PORTFOLIO_PRESENTATION_DRIFT")
            listed = orientation["listed"]
            assert type(listed) is set
            listed.update(str(item["target_id"]) for item in page["items"])
        return {
            **page,
            "schema": result["schema"],
            "projection_sha256": result["projection_sha256"],
            "presentation_order_policy": result["presentation_order_policy"],
            "presentation_offset": result["presentation_offset"],
            "presentation_order_sha256": order_sha,
        }

    def _target_get(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        args = _exact(arguments, {"target_id"})
        if type(args.get("target_id")) is not str:
            raise ToolBrokerError("MALFORMED_ARGUMENTS")
        result = self.world.target_get(life_id, args["target_id"])
        with self._coordination_lock:
            cards_read = self._selection_orientation[life_id]["cards_read"]
            assert type(cards_read) is set
            cards_read.add(args["target_id"])
        return result

    def _seal_selection(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        if self.fixed_target_id is not None and not (
            arguments.get("decision") == "ATTACK"
            and arguments.get("primary_target_id") == self.fixed_target_id
            and arguments.get("ranked_target_ids") == [self.fixed_target_id]
            and arguments.get("serious_alternatives") == []
        ):
            raise ToolBrokerError("C0_FIXED_TARGET_PROTOCOL_VIOLATION")
        with self._coordination_lock:
            orientation = self._selection_orientation[life_id]
            expected = orientation["expected"]
            listed = orientation["listed"]
            cards_read = orientation["cards_read"]
            if listed != expected or cards_read != expected:
                raise ToolBrokerError("S0_PORTFOLIO_ORIENTATION_INCOMPLETE")
        result = self.world.seal_selection(life_id, arguments)
        self.phase_gate.selection_sealed(life_id)
        return result

    def _read_released_ballots(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        args = _exact(arguments, {"cursor", "limit"})
        result = self.world.read_released_ballots(life_id)
        snapshot = result["snapshot_ref"]
        page = _page(
            result["ballots"],
            arguments=args,
            namespace="released-ballots",
            snapshot_ref=snapshot,
        )
        visible_lives: set[str] = set()
        for ballot in page["items"]:
            if (
                type(ballot) is not dict
                or type(ballot.get("life_id")) is not str
                or ballot["life_id"] not in self._released_ballots_seen
            ):
                raise ToolBrokerError("HANDLER_PROTOCOL_ERROR")
            visible_lives.add(str(ballot["life_id"]))
        self._released_ballots_seen[life_id].update(visible_lives)
        return {
            **page,
            "schema": result["schema"],
            "barrier_release_ref": result["barrier_release_ref"],
            "ballot_set_sha256": result["ballot_set_sha256"],
        }

    def _commit_route(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        if self._released_ballots_seen[life_id] != set(self.world.life_ids):
            raise ToolBrokerError("BALLOT_SET_NOT_FULLY_READ")
        if self.fixed_target_id is not None and not (
            arguments.get("decision") == "KEEP_PRIMARY"
            and arguments.get("target_id") == self.fixed_target_id
        ):
            raise ToolBrokerError("C0_FIXED_TARGET_PROTOCOL_VIOLATION")
        result = self.world.commit_route(life_id, arguments)
        with self._coordination_lock:
            state = self._coordination[life_id]
            if state["status"] != "ROUTE_PENDING":
                raise ToolBrokerError("COORDINATION_STATE_DRIFT")
            state["status"] = "ROUTE_COMMITTED"
        return result

    def _pivot(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        return self.world.pivot(life_id, arguments)

    def _publish_update(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        if arguments.get("update_kind") == "FINAL_HANDOFF":
            with self._coordination_lock:
                if self._coordination[life_id]["delta_in_progress"] is not None:
                    raise ToolBrokerError("DELTA_READ_INCOMPLETE")
        result = self.world.publish_update(life_id, arguments)
        if arguments.get("update_kind") == "FINAL_HANDOFF":
            self.phase_gate.finalized(life_id)
        return result

    def _selected_snapshot(self, value: object) -> str:
        if value is None:
            return self.world.current_snapshot_ref()
        if type(value) is not str or _SNAPSHOT_REF.fullmatch(value) is None:
            raise ToolBrokerError("MALFORMED_SNAPSHOT_REF")
        return value

    def _records(
        self, life_id: str, snapshot_ref: str
    ) -> list[dict[str, object]]:
        rows = self.world.pmw_records(life_id, snapshot_ref=snapshot_ref)
        with self._coordination_lock:
            route_pending = (
                self._coordination[life_id]["status"] == "ROUTE_PENDING"
            )
        if route_pending:
            # Belt and braces with the world-level S0 filter: after barrier
            # release the world phase is S1, but a life that has not yet
            # committed its route must still see only the selection surface
            # (cards and inherited-wave records), never a faster peer's
            # route or research.
            rows = [
                row
                for row in rows
                if type(row.get("content")) is dict
                and (
                    row["content"].get("schema") == "PMW_FRONTIER_TARGET_CARD_1"
                    or str(row["content"].get("schema", "")).startswith(
                        "PMW_FRONTIER_PREDECESSOR_"
                    )
                )
            ]
        return rows

    @staticmethod
    def _record_ref(row: Mapping[str, object]) -> str:
        admission = row.get("admission")
        if type(admission) is not dict or type(admission.get("admission_ref")) is not str:
            raise ToolBrokerError("HANDLER_PROTOCOL_ERROR")
        return admission["admission_ref"]

    @staticmethod
    def _record_summary(row: Mapping[str, object]) -> dict[str, object]:
        admission = row["admission"]
        content = row["content"]
        summary: dict[str, object] = {
            "admission_ref": admission["admission_ref"],
            "parent_refs": admission["parent_refs"],
        }
        if type(content) is dict:
            for key in (
                "schema", "target_id", "life_id", "update_kind", "title", "summary",
                "decision", "modality", "evidence_status", "claim_ceiling",
            ):
                if key in content:
                    summary[key] = content[key]
        else:
            summary["content_kind"] = "RAW_TEXT"
        return summary

    def _pmw_list(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        args = _exact(arguments, {"snapshot_ref", "cursor", "limit"})
        starting_orientation = False
        with self._coordination_lock:
            state = self._coordination[life_id]
            status = state["status"]
            if status == "ROUTE_PENDING":
                # Selection-surface paging: plain reads over the whitelist
                # that _records enforces, with no orientation semantics.
                snapshot = None
            elif status == "ROUTE_COMMITTED":
                if args.get("snapshot_ref") is not None or args.get("cursor") is not None:
                    raise ToolBrokerError("GLOBAL_ORIENTATION_MUST_START_CURRENT")
                starting_orientation = True
                snapshot = None
            elif status == "ORIENTATION_IN_PROGRESS":
                snapshot = state["orientation_snapshot_ref"]
                if (
                    args.get("snapshot_ref") != snapshot
                    or args.get("cursor") != state["orientation_next_cursor"]
                ):
                    raise ToolBrokerError("ORIENTATION_CURSOR_MISMATCH")
            else:
                snapshot = None
        if starting_orientation:
            snapshot = self._selected_snapshot(None)
        elif status in {"LIVE", "ROUTE_PENDING"}:
            snapshot = self._selected_snapshot(args.get("snapshot_ref"))
        assert type(snapshot) is str
        rows = [self._record_summary(row) for row in self._records(life_id, snapshot)]
        page = _page(rows, arguments=args, namespace="pmw-list", snapshot_ref=snapshot)
        with self._coordination_lock:
            state = self._coordination[life_id]
            if starting_orientation:
                if state["status"] != "ROUTE_COMMITTED":
                    raise ToolBrokerError("COORDINATION_STATE_DRIFT")
                state["status"] = "ORIENTATION_IN_PROGRESS"
                state["orientation_snapshot_ref"] = snapshot
            if state["status"] == "ORIENTATION_IN_PROGRESS":
                if state["orientation_snapshot_ref"] != snapshot:
                    raise ToolBrokerError("COORDINATION_STATE_DRIFT")
                state["orientation_page_count"] += 1
                state["orientation_record_count"] += page["returned"]
                state["orientation_next_cursor"] = page["next_cursor"]
                if page["next_cursor"] is None:
                    if state["orientation_record_count"] != page["total"]:
                        raise ToolBrokerError("ORIENTATION_ACCOUNTING_MISMATCH")
                    state["status"] = "LIVE"
                    state["last_fully_read_snapshot_ref"] = snapshot
            orientation_status = state["status"]
            watermark = state["last_fully_read_snapshot_ref"]
        return {
            "schema": "PMW_FRONTIER_RECORD_INDEX_PAGE_1",
            **page,
            "orientation_status": orientation_status,
            "last_fully_read_snapshot_ref": watermark,
        }

    def _pmw_updates_since(
        self, life_id: str, arguments: Mapping[str, object]
    ) -> dict[str, object]:
        """Return a stable set difference between two genuine PMW snapshots.

        PF4 deliberately does not expose transaction ordinals in its public
        derived view.  This tool therefore promises only set difference, never
        chronology, salience, or truth ranking.
        """

        args = _exact(
            arguments,
            {
                "since_snapshot_ref", "snapshot_ref", "target_id", "cursor",
                "limit",
            },
        )
        since = args.get("since_snapshot_ref")
        target_id = args.get("target_id")
        if type(since) is not str or _SNAPSHOT_REF.fullmatch(since) is None:
            raise ToolBrokerError("MALFORMED_SNAPSHOT_REF")
        if target_id is not None:
            if type(target_id) is not str:
                raise ToolBrokerError("MALFORMED_ARGUMENTS")
            # Fail closed on plausible-looking identifiers that are not in the
            # frozen portfolio, without leaking any hidden source data.
            self.world.target_get(life_id, target_id)

        with self._coordination_lock:
            state = self._coordination[life_id]
            pending = state["delta_in_progress"]
            if pending is None:
                if since != state["last_fully_read_snapshot_ref"]:
                    raise ToolBrokerError("READ_WATERMARK_MISMATCH")
                if args.get("cursor") is not None:
                    raise ToolBrokerError("DELTA_CURSOR_MISMATCH")
                snapshot = None
            else:
                snapshot = pending["snapshot_ref"]
                if (
                    since != pending["since_snapshot_ref"]
                    or args.get("snapshot_ref") != snapshot
                    or target_id != pending["target_id"]
                    or args.get("cursor") != pending["next_cursor"]
                ):
                    raise ToolBrokerError("DELTA_CURSOR_MISMATCH")
        if pending is None:
            snapshot = self._selected_snapshot(args.get("snapshot_ref"))
            pending = {
                "since_snapshot_ref": since,
                "snapshot_ref": snapshot,
                "target_id": target_id,
                "next_cursor": None,
            }
        assert type(snapshot) is str
        prior_refs = {
            self._record_ref(row) for row in self._records(life_id, since)
        }
        current_rows = self._records(life_id, snapshot)
        current_refs = {self._record_ref(row) for row in current_rows}
        if not prior_refs <= current_refs:
            raise ToolBrokerError("SNAPSHOT_NOT_ANCESTOR")
        rows = [
            self._record_summary(row)
            for row in current_rows
            if self._record_ref(row) not in prior_refs
            and (
                target_id is None
                or (
                    type(row.get("content")) is dict
                    and row["content"].get("target_id") == target_id
                )
            )
        ]
        namespace_digest = hashlib.sha256(_canonical({
            "since_snapshot_ref": since,
            "target_id": target_id,
        })).hexdigest()
        page = _page(
            rows,
            arguments=args,
            namespace=f"pmw-updates-since-{namespace_digest}",
            snapshot_ref=snapshot,
        )
        with self._coordination_lock:
            state = self._coordination[life_id]
            if page["next_cursor"] is None:
                state["delta_poll_count"] += 1
                if target_id is None:
                    state["last_fully_read_snapshot_ref"] = snapshot
                    advanced = True
                else:
                    state["filtered_delta_poll_count"] += 1
                    advanced = False
                state["delta_in_progress"] = None
            else:
                pending["next_cursor"] = page["next_cursor"]
                state["delta_in_progress"] = pending
                advanced = False
            watermark = state["last_fully_read_snapshot_ref"]
        return {
            "schema": "PMW_FRONTIER_SNAPSHOT_DELTA_PAGE_1",
            "since_snapshot_ref": since,
            "target_id": target_id,
            "delta_semantics": "SET_DIFFERENCE_ONLY_NO_CHRONOLOGY_OR_IMPORTANCE_ORDER",
            **page,
            "read_watermark_advanced": advanced,
            "last_fully_read_snapshot_ref": watermark,
        }

    def _pmw_get(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        args = _exact(arguments, {"admission_ref", "snapshot_ref"})
        ref = args.get("admission_ref")
        if type(ref) is not str or _ADMISSION_REF.fullmatch(ref) is None:
            raise ToolBrokerError("MALFORMED_ADMISSION_REF")
        snapshot = self._selected_snapshot(args.get("snapshot_ref"))
        for row in self._records(life_id, snapshot):
            if self._record_ref(row) == ref:
                return {"schema": "PMW_FRONTIER_EXACT_RECORD_1", "snapshot_ref": snapshot, "record": row}
        raise ToolBrokerError("UNKNOWN_ADMISSION_REF")

    def _pmw_search(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        args = _exact(arguments, {"query", "limit"})
        query = args.get("query")
        limit = args.get("limit", 32)
        if (
            type(query) is not str
            or not query
            or len(query.encode("utf-8", errors="strict")) > 256
            or type(limit) is not int
            or not 1 <= limit <= 64
        ):
            raise ToolBrokerError("MALFORMED_ARGUMENTS")
        snapshot = self.world.current_snapshot_ref()
        needle = query.casefold()
        matches = []
        for row in self._records(life_id, snapshot):
            if needle in _canonical(row["content"]).decode("utf-8").casefold():
                matches.append(self._record_summary(row))
                if len(matches) >= limit:
                    break
        return {
            "schema": "PMW_FRONTIER_LITERAL_SEARCH_1",
            "snapshot_ref": snapshot,
            "query": query,
            "matches": matches,
            "returned": len(matches),
            "search_semantics": "UNICODE_CASEFOLD_LITERAL_NONAUTHORITATIVE",
        }

    def _pmw_propose(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        args = _exact(arguments, {"content", "parent_refs"})
        if type(args.get("content")) is not str or type(args.get("parent_refs")) is not list:
            raise ToolBrokerError("MALFORMED_ARGUMENTS")
        return self.world.raw_propose(
            life_id, content=args["content"], parent_refs=args["parent_refs"]
        )

    def _graph_rows(
        self, life_id: str
    ) -> tuple[str, list[dict[str, object]], dict[str, dict[str, object]]]:
        snapshot = self.world.current_snapshot_ref()
        rows = self._records(life_id, snapshot)
        by_ref = {self._record_ref(row): row for row in rows}
        return snapshot, rows, by_ref

    def _graph_page(
        self,
        life_id: str,
        arguments: Mapping[str, object],
        *,
        direction: str,
    ) -> dict[str, object]:
        args = _exact(arguments, {"subject_ref", "cursor", "limit", "maximum_depth"})
        subject = args.get("subject_ref")
        depth = args.get("maximum_depth", 8)
        if (
            type(subject) is not str
            or _ADMISSION_REF.fullmatch(subject) is None
            or type(depth) is not int
            or not 1 <= depth <= 64
        ):
            raise ToolBrokerError("MALFORMED_ARGUMENTS")
        snapshot, rows, by_ref = self._graph_rows(life_id)
        if subject not in by_ref:
            raise ToolBrokerError("UNKNOWN_ADMISSION_REF")
        parents = {
            ref: list(row["admission"]["parent_refs"]) for ref, row in by_ref.items()
        }
        children: dict[str, list[str]] = {ref: [] for ref in by_ref}
        for child, parent_refs in parents.items():
            for parent in parent_refs:
                if parent in children:
                    children[parent].append(child)
        for values in children.values():
            values.sort()
        if direction == "children":
            found = children[subject]
            effective_depth = 1
        else:
            adjacency = parents if direction == "ancestors" else children
            found = []
            seen = {subject}
            frontier = [subject]
            for _level in range(depth):
                following = sorted({item for ref in frontier for item in adjacency[ref] if item not in seen})
                if not following:
                    break
                found.extend(following)
                seen.update(following)
                frontier = following
            effective_depth = depth
        page = _page(
            found,
            arguments=args,
            namespace=f"graph-{direction}-{subject}-{effective_depth}",
            snapshot_ref=snapshot,
        )
        return {
            "schema": "PMW_FRONTIER_GRAPH_PAGE_1",
            "subject_ref": subject,
            "direction": direction.upper(),
            "maximum_depth": effective_depth,
            **page,
        }

    def _pmw_graph_children(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        return self._graph_page(life_id, arguments, direction="children")

    def _pmw_graph_ancestors(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        return self._graph_page(life_id, arguments, direction="ancestors")

    def _pmw_graph_descendants(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        return self._graph_page(life_id, arguments, direction="descendants")

    def _pmw_query_relations(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        args = _exact(arguments, {"subject_ref", "direction", "cursor", "limit"})
        subject = args.get("subject_ref")
        direction = args.get("direction")
        if (
            type(subject) is not str
            or _ADMISSION_REF.fullmatch(subject) is None
            or direction not in {"INCOMING", "OUTGOING", "BOTH"}
        ):
            raise ToolBrokerError("MALFORMED_ARGUMENTS")
        snapshot, rows, by_ref = self._graph_rows(life_id)
        if subject not in by_ref:
            raise ToolBrokerError("UNKNOWN_ADMISSION_REF")
        relations: list[dict[str, object]] = []
        for row in rows:
            source = self._record_ref(row)
            content = row["content"]
            declared = content.get("relations", []) if type(content) is dict else []
            if type(declared) is not list:
                continue
            for relation in declared:
                if type(relation) is not dict or type(relation.get("ref")) is not str:
                    continue
                target = relation["ref"]
                if (
                    direction in {"OUTGOING", "BOTH"} and source == subject
                ) or (
                    direction in {"INCOMING", "BOTH"} and target == subject
                ):
                    relations.append({
                        "source_ref": source,
                        "target_ref": target,
                        "kind": relation.get("kind"),
                        "note": relation.get("note"),
                    })
        relations.sort(key=lambda item: (str(item["source_ref"]), str(item["target_ref"]), str(item["kind"])))
        return {
            "schema": "PMW_FRONTIER_RELATION_PAGE_1",
            "subject_ref": subject,
            "direction": direction,
            **_page(
                relations,
                arguments=args,
                namespace=f"relations-{direction}-{subject}",
                snapshot_ref=snapshot,
            ),
        }

    def _submit_artifact(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        args = _exact(
            arguments, {"path", "submission_kind", "claim_kind", "statement"}
        )
        context = self.world.current_context(life_id)
        if context.get("phase") != "S1_LIVE_RESEARCH":
            raise ToolBrokerError("BARRIER_NOT_RELEASED")
        if context.get("final_handoff_ref") is not None:
            raise ToolBrokerError("LIFE_FINALIZED")
        target_id = context.get("target_id")
        if type(target_id) is not str:
            raise ToolBrokerError("ROUTE_NOT_COMMITTED")
        binding = self.verifiers.bindings.get(target_id)
        if binding is None:
            raise ToolBrokerError("UNKNOWN_TARGET")
        action_deadline = (
            time.monotonic()
            + binding.timeout_seconds
            + 3 * SUBMIT_ARTIFACT_NONVERIFIER_OVERHEAD_SECONDS
        )

        def require_action_deadline(*, reserve_seconds: float = 0) -> None:
            if time.monotonic() >= action_deadline - reserve_seconds:
                raise ToolBrokerError("SUBMIT_ARTIFACT_HOST_TOTAL_TIMEOUT")

        receipt = self.artifacts.capture(
            life_id=life_id,
            relative_path=args.get("path"),
            submission_kind=args.get("submission_kind"),
            claim_kind=args.get("claim_kind"),
            statement=args.get("statement"),
        )
        require_action_deadline()
        verifier_error: str | None = None
        if args["submission_kind"] == "TARGET_CANDIDATE":
            try:
                verification = self.verifiers.run(
                    life_id=life_id,
                    target_id=target_id,
                    artifact_receipt=receipt,
                    artifact_path=self.artifacts.object_path(str(receipt["artifact_ref"])),
                    deadline_monotonic=(
                        action_deadline
                        - SUBMIT_ARTIFACT_NONVERIFIER_OVERHEAD_SECONDS
                    ),
                )
            except VerifierRunnerError as exc:
                verifier_error = exc.code
                self.fatal_sink({
                    "schema": "PMW_FRONTIER_APPARATUS_FAULT_1",
                    "life_id": life_id,
                    "target_id": target_id,
                    "action": "submit_artifact",
                    "code": exc.code,
                    "artifact_ref": receipt["artifact_ref"],
                })
                verification = {
                    "schema": "PMW_TARGET_VERIFIER_RESULT_2",
                    "status": "NOT_RUN",
                    "target_id": target_id,
                    "artifact_ref": receipt["artifact_ref"],
                    "verifier_id": binding.verifier_id,
                    "receipt_ref": None,
                    "claim_ceiling": "Artifact bytes were captured, but target verification did not run because the host apparatus failed closed.",
                    "feedback": {
                        "diagnostic_code": exc.code,
                        "process_state": "NOT_RUN",
                        "exit_code": None,
                        "verifier_output": None,
                        "stdout_log_ref": None,
                        "stderr_log_ref": None,
                    },
                }
        else:
            verification = {
                "schema": "PMW_TARGET_VERIFIER_RESULT_2",
                "status": "NOT_RUN",
                "target_id": target_id,
                "artifact_ref": receipt["artifact_ref"],
                "verifier_id": binding.verifier_id,
                "receipt_ref": None,
                "claim_ceiling": "Exact bytes are preserved as auxiliary research material only. They were not submitted as the target verifier's candidate format and cannot establish target closure.",
                "feedback": {
                    "diagnostic_code": "AUXILIARY_CAPTURE_ONLY",
                    "process_state": "NOT_RUN",
                    "exit_code": None,
                    "verifier_output": None,
                    "stdout_log_ref": None,
                    "stderr_log_ref": None,
                },
            }
        # Do not begin the irreversible PMW admission unless its frozen
        # commit/delivery tail is still available.  Once the world commit has
        # started, broker quiescence—not a post-commit clock check—owns the
        # terminal boundary: an admitted artifact must never be reported as a
        # failed tool call merely because local persistence crossed the clock.
        require_action_deadline(
            reserve_seconds=SUBMIT_ARTIFACT_NONVERIFIER_OVERHEAD_SECONDS
        )
        admitted = self.world.record_artifact_submission(life_id, receipt, verification)
        return {
            **admitted,
            "artifact_receipt_ref": receipt["receipt_ref"],
            "verifier_receipt_ref": verification["receipt_ref"],
            "claim_ceiling": verification["claim_ceiling"],
            "apparatus_error": verifier_error,
        }

    def _verifier_feedback(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        args = _exact(arguments, {"artifact_submission_ref"})
        if type(args.get("artifact_submission_ref")) is not str:
            raise ToolBrokerError("MALFORMED_ARGUMENTS")
        return self.world.verifier_feedback(
            life_id, args["artifact_submission_ref"]
        )

    def _web_search(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        return self.safe_web.web_search(life_id, arguments)

    def _web_fetch(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        return self.safe_web.web_fetch(life_id, arguments)

    def _web_download(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        return self.safe_web.web_download(life_id, arguments)

    def _require_live_research(self, life_id: str) -> None:
        context = self.world.current_context(life_id)
        if context["phase"] != "S1_LIVE_RESEARCH":
            raise ToolBrokerError("BARRIER_NOT_RELEASED")
        if context["final_handoff_ref"] is not None:
            raise ToolBrokerError("LIFE_FINALIZED")

    def _long_job_start(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        args = _exact(arguments, {"command", "timeout_seconds"})
        self._require_live_research(life_id)
        return self.long_jobs.start(
            life_id=life_id,
            command=args.get("command"),
            timeout_seconds=args.get("timeout_seconds"),
        )

    def _long_job_status(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        args = _exact(arguments, {"job_id", "wait_ms"})
        return self.long_jobs.status(
            life_id=life_id,
            job_id=args.get("job_id"),
            wait_ms=args.get("wait_ms", 0),
        )

    def _long_job_cancel(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        args = _exact(arguments, {"job_id"})
        return self.long_jobs.cancel(life_id=life_id, job_id=args.get("job_id"))
