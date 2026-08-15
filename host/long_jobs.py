"""Bounded asynchronous shell jobs owned by one experiment host.

This is an execution primitive, not research state. Jobs may outlive one model
turn but never the campaign host. The host owns logs and process groups; agent
workspaces cannot rewrite terminal evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import threading
import time
from typing import Mapping

from host.runtime_cache_quota import (
    RuntimeCacheQuotaError,
    RuntimeCacheQuotaManager,
)
from host.sandboxing import runtime_cache_environment_bindings
from host.workspace_quota import WorkspaceQuotaError, WorkspaceQuotaManager


_LIFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_JOB_ID = re.compile(r"^job-[0-9]{6}-[0-9a-f]{16}$")
_SENSITIVE_ENVIRONMENT_NAME = re.compile(
    r"(?:^|_)(?:API_KEY|ACCESS_KEY|SECRET|TOKEN|PASSWORD|CREDENTIALS?)(?:$|_)"
)


class LongJobError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _atomic_json(path: Path, value: object) -> None:
    body = _canonical(value) + b"\n"
    temporary = path.with_name(
        f".{path.name}.tmp-{os.getpid()}-{threading.get_ident()}-{os.urandom(8).hex()}"
    )
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _regular_absolute(path: Path, label: str) -> Path:
    if not path.is_absolute():
        raise LongJobError("INVALID_CONFIG", f"{label} must be absolute")
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise LongJobError("INVALID_CONFIG", f"{label} unavailable") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise LongJobError("INVALID_CONFIG", f"{label} must be a regular file")
    return path


def _write_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    written = 0
    while written < len(view):
        try:
            count = os.write(descriptor, view[written:])
        except OSError as exc:
            raise LongJobError("LONG_JOB_LOG_WRITE_FAILED", repr(exc)) from exc
        if count <= 0:
            raise LongJobError("LONG_JOB_LOG_WRITE_FAILED", "short zero-byte write")
        written += count


@dataclass(frozen=True)
class LongJobLimits:
    maximum_concurrent_total: int = 4
    maximum_concurrent_per_life: int = 2
    maximum_command_bytes: int = 32_768
    maximum_output_bytes: int = 67_108_864
    maximum_retained_output_bytes_per_life: int = 67_108_864
    maximum_tail_bytes: int = 16_384
    maximum_wall_seconds: int = 21_600
    terminate_grace_seconds: float = 3.0

    def __post_init__(self) -> None:
        integer_fields = (
            self.maximum_concurrent_total,
            self.maximum_concurrent_per_life,
            self.maximum_command_bytes,
            self.maximum_output_bytes,
            self.maximum_retained_output_bytes_per_life,
            self.maximum_tail_bytes,
            self.maximum_wall_seconds,
        )
        if any(type(item) is not int or item <= 0 for item in integer_fields):
            raise LongJobError("INVALID_CONFIG", "job limits must be positive integers")
        if self.maximum_concurrent_per_life > self.maximum_concurrent_total:
            raise LongJobError("INVALID_CONFIG", "per-life concurrency exceeds total")
        if self.maximum_tail_bytes > self.maximum_output_bytes:
            raise LongJobError("INVALID_CONFIG", "tail exceeds output cap")
        if self.maximum_output_bytes > self.maximum_retained_output_bytes_per_life:
            raise LongJobError("INVALID_CONFIG", "job output cap exceeds per-life retention cap")
        if not 0.1 <= self.terminate_grace_seconds <= 30:
            raise LongJobError("INVALID_CONFIG", "invalid termination grace")


@dataclass
class _Job:
    job_id: str
    life_id: str
    command: str
    timeout_seconds: int
    started_at: str
    started_ns: int
    process: subprocess.Popen[bytes]
    log_path: Path
    state_path: Path
    log_stream: object
    terminal: threading.Event = field(default_factory=threading.Event)
    cancel_requested: bool = False
    state: str = "RUNNING"
    exit_code: int | None = None
    output_bytes: int = 0
    output_sha256: str | None = None
    ended_at: str | None = None
    elapsed_ms: int | None = None
    forced_termination: bool = False
    process_tree_cleanup: bool = False
    process_group_scan_count: int = 0
    known_process_groups: set[int] = field(default_factory=set)
    cleanup_attempted: bool = False
    cleanup_complete: bool = False
    cleanup_failure: str | None = None
    workspace_quota_failure_code: str | None = None
    workspace_quota_audit_sha256: str | None = None
    runtime_cache_quota_failure_code: str | None = None
    runtime_cache_quota_audit_sha256: str | None = None
    monitor_thread: threading.Thread | None = None
    lock: threading.RLock = field(default_factory=threading.RLock)


class LongJobManager:
    """Run bounded commands under one already-reviewed sandbox profile."""

    START_TOTAL_TIMEOUT_SECONDS = 15
    STATUS_TOTAL_TIMEOUT_SECONDS = 60

    @staticmethod
    def _require_action_deadline(deadline: float, code: str) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise LongJobError(code)
        return remaining

    def __init__(
        self,
        *,
        jobs_root: Path,
        workspaces: Mapping[str, Path],
        sandbox_exec: Path,
        sandbox_profiles: Mapping[str, Path],
        environments: Mapping[str, Mapping[str, str]],
        workspace_quota: WorkspaceQuotaManager,
        runtime_cache_roots: Mapping[str, Path],
        runtime_cache_quota: RuntimeCacheQuotaManager,
        limits: LongJobLimits = LongJobLimits(),
    ) -> None:
        self.jobs_root = Path(jobs_root)
        if not self.jobs_root.is_absolute() or self.jobs_root.exists():
            raise LongJobError("INVALID_CONFIG", "jobs_root must be a new absolute path")
        self.jobs_root.mkdir(parents=True, mode=0o700)
        self.sandbox_exec = _regular_absolute(Path(sandbox_exec), "sandbox_exec")
        self.workspaces: dict[str, Path] = {}
        self.sandbox_profiles: dict[str, Path] = {}
        if (
            not workspaces
            or set(workspaces) != set(sandbox_profiles)
            or set(workspaces) != set(environments)
            or set(workspaces) != set(runtime_cache_roots)
        ):
            raise LongJobError(
                "INVALID_CONFIG", "workspace/profile/environment life sets differ"
            )
        for life_id, workspace in workspaces.items():
            if _LIFE_ID.fullmatch(life_id) is None:
                raise LongJobError("INVALID_CONFIG", "invalid life id")
            selected = Path(workspace)
            if not selected.is_absolute() or not selected.is_dir():
                raise LongJobError("INVALID_CONFIG", "workspace unavailable")
            self.workspaces[life_id] = selected.resolve(strict=True)
            self.sandbox_profiles[life_id] = _regular_absolute(
                Path(sandbox_profiles[life_id]), "sandbox profile"
            )
        self.environments: dict[str, dict[str, str]] = {}
        self.runtime_cache_roots: dict[str, Path] = {}
        for life_id in workspaces:
            try:
                raw_cache_root = Path(runtime_cache_roots[life_id])
                cache_metadata = raw_cache_root.lstat()
                selected_cache_root = raw_cache_root.resolve(strict=True)
            except (OSError, RuntimeError, TypeError, ValueError) as exc:
                raise LongJobError(
                    "INVALID_CONFIG", "runtime cache root is unavailable"
                ) from exc
            selected_workspace = self.workspaces[life_id]
            if (
                not raw_cache_root.is_absolute()
                or stat.S_ISLNK(cache_metadata.st_mode)
                or not stat.S_ISDIR(cache_metadata.st_mode)
                or selected_cache_root == selected_workspace
                or selected_cache_root.is_relative_to(selected_workspace)
                or selected_workspace.is_relative_to(selected_cache_root)
            ):
                raise LongJobError(
                    "INVALID_CONFIG", "runtime cache must be isolated from workspace"
                )
            self.runtime_cache_roots[life_id] = selected_cache_root
        required_environment = {
            "HOME", "TMPDIR", "PATH", "ELAN_HOME", "LANG", "LC_ALL",
            "WORKSPACE", "LEAN_PROJECT", "PMW_RUNTIME_CACHE_ROOT",
            "XDG_CACHE_HOME", "CLANG_MODULE_CACHE_PATH",
            "SWIFT_MODULECACHE_PATH", "SWIFTPM_MODULECACHE_OVERRIDE",
            "PI_LEAN_TOOLS_CACHE_DIR", "PMW_BASH_HOME", "PMW_BASH_TMPDIR",
        }
        for life_id, supplied in environments.items():
            selected = dict(supplied)
            try:
                selected_workspace = Path(selected.get("WORKSPACE", "")).resolve(
                    strict=True
                )
                selected_project = Path(selected.get("LEAN_PROJECT", "")).resolve(
                    strict=True
                )
                selected_home = Path(selected.get("HOME", "")).resolve(strict=True)
                selected_tmp = Path(selected.get("TMPDIR", "")).resolve(strict=True)
                selected_cache = Path(
                    selected.get("PMW_RUNTIME_CACHE_ROOT", "")
                ).resolve(strict=True)
                expected_cache_environment = runtime_cache_environment_bindings(
                    self.runtime_cache_roots[life_id]
                )
            except (OSError, RuntimeError, TypeError, ValueError) as exc:
                raise LongJobError(
                    "INVALID_CONFIG", "job environment path is unavailable"
                ) from exc
            if (
                any(
                    type(key) is not str or type(value) is not str
                    for key, value in selected.items()
                )
                or not required_environment <= set(selected)
                or selected_workspace != self.workspaces[life_id]
                or selected_project != self.workspaces[life_id]
                or selected_cache != self.runtime_cache_roots[life_id]
                or selected_home != (selected_cache / "home").resolve(strict=True)
                or selected_tmp != (selected_cache / "tmp").resolve(strict=True)
                or any(
                    selected.get(key) != value
                    for key, value in expected_cache_environment.items()
                )
            ):
                raise LongJobError(
                    "INVALID_CONFIG", "job environment is not the per-life research environment"
                )
            forbidden_environment = sorted(
                key
                for key in selected
                if _SENSITIVE_ENVIRONMENT_NAME.search(key.upper()) is not None
            )
            if forbidden_environment:
                raise LongJobError(
                    "INVALID_CONFIG",
                    "job environment contains provider/authentication material",
                )
            self.environments[life_id] = selected
        if not isinstance(workspace_quota, WorkspaceQuotaManager) or any(
            not workspace_quota.owns(life_id, workspace)
            for life_id, workspace in self.workspaces.items()
        ):
            raise LongJobError(
                "INVALID_CONFIG", "workspace quota authority does not own every life"
            )
        self.workspace_quota = workspace_quota
        if not isinstance(runtime_cache_quota, RuntimeCacheQuotaManager) or any(
            not runtime_cache_quota.owns(life_id, cache_root)
            for life_id, cache_root in self.runtime_cache_roots.items()
        ):
            raise LongJobError(
                "INVALID_CONFIG", "runtime cache quota authority does not own every life"
            )
        self.runtime_cache_quota = runtime_cache_quota
        self.limits = limits
        self._lock = threading.RLock()
        self._sequence = 0
        self._jobs: dict[str, _Job] = {}
        self._retained_output_bytes_by_life = {
            life_id: 0 for life_id in self.workspaces
        }
        self._closed = False

    def _retain_output(
        self,
        *,
        job: _Job,
        chunk: bytes,
        digest: "hashlib._Hash",
    ) -> str | None:
        """Atomically retain a chunk under both job and life byte caps."""

        with self._lock:
            remaining_job = self.limits.maximum_output_bytes - job.output_bytes
            life_used = self._retained_output_bytes_by_life[job.life_id]
            remaining_life = (
                self.limits.maximum_retained_output_bytes_per_life - life_used
            )
            retained = chunk[: max(0, min(remaining_job, remaining_life))]
            if retained:
                _write_all(job.log_stream.fileno(), retained)
                digest.update(retained)
                job.output_bytes += len(retained)
                self._retained_output_bytes_by_life[job.life_id] += len(retained)
            if len(chunk) == len(retained):
                return None
            if remaining_life <= remaining_job:
                return "RETAINED_OUTPUT_LIFE_LIMIT_EXCEEDED"
            return "OUTPUT_LIMIT_EXCEEDED"

    def _audit_workspace(
        self,
        *,
        life_id: str,
        trigger: str,
        job: _Job | None = None,
    ) -> dict[str, object]:
        workspace_row: dict[str, object] | None = None
        for resource, quota in (
            ("WORKSPACE", self.workspace_quota),
            ("RUNTIME_CACHE", self.runtime_cache_quota),
        ):
            try:
                row = quota.audit(
                    life_id=life_id,
                    trigger=(trigger if resource == "WORKSPACE" else f"CACHE:{trigger}"),
                )
            except (WorkspaceQuotaError, RuntimeCacheQuotaError) as exc:
                if job is not None:
                    with job.lock:
                        if resource == "WORKSPACE":
                            if job.workspace_quota_failure_code is None:
                                job.workspace_quota_failure_code = exc.code
                        else:
                            if job.runtime_cache_quota_failure_code is None:
                                job.runtime_cache_quota_failure_code = exc.code
                        if exc.audit is not None:
                            digest = exc.audit.get("audit_sha256")
                            if type(digest) is str:
                                if (
                                    resource == "WORKSPACE"
                                    and job.workspace_quota_audit_sha256 is None
                                ):
                                    job.workspace_quota_audit_sha256 = digest
                                elif (
                                    resource == "RUNTIME_CACHE"
                                    and job.runtime_cache_quota_audit_sha256 is None
                                ):
                                    job.runtime_cache_quota_audit_sha256 = digest
                is_limit = exc.is_limit_exceeded
                if (
                    isinstance(exc, WorkspaceQuotaError)
                    and exc.code == "WORKSPACE_QUOTA_LATCHED"
                    and exc.audit is not None
                ):
                    is_limit = exc.audit.get("code") in {
                        "WORKSPACE_DEPTH_LIMIT_EXCEEDED",
                        "WORKSPACE_ENTRY_LIMIT_EXCEEDED",
                        "WORKSPACE_FILE_SIZE_EXCEEDED",
                        "WORKSPACE_TOTAL_BYTES_EXCEEDED",
                    }
                if resource == "RUNTIME_CACHE":
                    limit_code = "RUNTIME_CACHE_QUOTA_EXCEEDED"
                    audit_code = "RUNTIME_CACHE_AUDIT_FAILED"
                else:
                    limit_code = "WORKSPACE_QUOTA_EXCEEDED"
                    audit_code = "WORKSPACE_AUDIT_FAILED"
                raise LongJobError(
                    limit_code if is_limit else audit_code,
                    f"{resource}:{exc.code}",
                ) from exc
            if resource == "WORKSPACE":
                workspace_row = row
        assert workspace_row is not None
        return workspace_row

    def start(
        self,
        *,
        life_id: str,
        command: str,
        timeout_seconds: int,
    ) -> dict[str, object]:
        action_deadline = time.monotonic() + self.START_TOTAL_TIMEOUT_SECONDS
        if life_id not in self.workspaces:
            raise LongJobError("UNKNOWN_LIFE")
        if (
            type(command) is not str
            or not command
            or "\x00" in command
            or len(command.encode("utf-8", errors="strict"))
            > self.limits.maximum_command_bytes
        ):
            raise LongJobError("MALFORMED_COMMAND")
        if (
            type(timeout_seconds) is not int
            or not 1 <= timeout_seconds <= self.limits.maximum_wall_seconds
        ):
            raise LongJobError("INVALID_TIMEOUT")
        self._audit_workspace(life_id=life_id, trigger="LONG_JOB_START_PRE")
        # A slow quota scan may fail this request, but it may never create a
        # job after the host action budget has expired.
        self._require_action_deadline(
            action_deadline, "LONG_JOB_START_TOTAL_TIMEOUT"
        )
        with self._lock:
            if self._closed:
                raise LongJobError("MANAGER_CLOSED")
            running = [item for item in self._jobs.values() if not item.terminal.is_set()]
            if len(running) >= self.limits.maximum_concurrent_total:
                raise LongJobError("TOTAL_CONCURRENCY_LIMIT")
            if sum(item.life_id == life_id for item in running) >= self.limits.maximum_concurrent_per_life:
                raise LongJobError("LIFE_CONCURRENCY_LIMIT")
            self._sequence += 1
            entropy = os.urandom(8).hex()
            job_id = f"job-{self._sequence:06d}-{entropy}"

            life_root = self.jobs_root / life_id
            life_root.mkdir(mode=0o700, exist_ok=True)
            log_path = life_root / f"{job_id}.log"
            state_path = life_root / f"{job_id}.json"
            log_fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            log_stream = os.fdopen(log_fd, "wb", buffering=0)
            argv = (
                str(self.sandbox_exec),
                "-f",
                str(self.sandbox_profiles[life_id]),
                "/bin/zsh",
                "-f",
                "-c",
                command,
            )
            self._require_action_deadline(
                action_deadline, "LONG_JOB_START_TOTAL_TIMEOUT"
            )
            try:
                process = subprocess.Popen(
                    argv,
                    cwd=self.workspaces[life_id],
                    env=self.environments[life_id],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            except BaseException:
                log_stream.close()
                raise
            job = _Job(
                job_id=job_id,
                life_id=life_id,
                command=command,
                timeout_seconds=timeout_seconds,
                started_at=_utc_now(),
                started_ns=time.monotonic_ns(),
                process=process,
                log_path=log_path,
                state_path=state_path,
                log_stream=log_stream,
                known_process_groups={process.pid},
            )
            self._jobs[job_id] = job
            self._persist(job)
            thread = threading.Thread(
                target=self._monitor,
                args=(job,),
                name=f"pmw-long-job-{job_id}",
                daemon=False,
            )
            job.monitor_thread = thread
            thread.start()
        return {
            "schema": "PMW_LONG_JOB_START_1",
            "job_id": job_id,
            "state": "RUNNING",
            "timeout_seconds": timeout_seconds,
        }

    def _latch_cleanup_failure(self, job: _Job, detail: str) -> None:
        with job.lock:
            if job.cleanup_failure is None:
                job.cleanup_failure = detail
            job.cleanup_complete = False

    def _discover_descendant_process_groups(self, job: _Job) -> tuple[int, ...]:
        """Snapshot detached descendant groups while the leader still owns them.

        This is cooperative macOS containment rather than a cgroup.  Keeping a
        union of observed descendant PGIDs closes the ordinary ``setsid`` escape
        without claiming that a child which forks, closes every inherited
        descriptor, and reparents entirely between two snapshots is impossible.
        """

        if job.process.poll() is not None:
            return ()
        try:
            completed = subprocess.run(
                ["/bin/ps", "-axo", "pid=,ppid=,pgid="],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
                check=False,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise LongJobError("PROCESS_GROUP_DISCOVERY_FAILED", repr(exc)) from exc
        if completed.returncode != 0 or len(completed.stdout) > 16_777_216:
            raise LongJobError(
                "PROCESS_GROUP_DISCOVERY_FAILED",
                f"ps-returncode={completed.returncode}",
            )
        children: dict[int, list[tuple[int, int]]] = {}
        try:
            for raw in completed.stdout.decode("ascii", errors="strict").splitlines():
                fields = raw.split()
                if len(fields) != 3:
                    raise ValueError("malformed ps row")
                pid, parent, group = map(int, fields)
                if pid <= 0 or parent < 0 or group <= 0:
                    raise ValueError("invalid ps identity")
                children.setdefault(parent, []).append((pid, group))
        except (UnicodeError, ValueError) as exc:
            raise LongJobError("PROCESS_GROUP_DISCOVERY_FAILED", repr(exc)) from exc
        pending = [job.process.pid]
        seen = {job.process.pid}
        groups: set[int] = set()
        while pending:
            parent = pending.pop()
            for pid, group in children.get(parent, ()):
                if pid in seen:
                    continue
                seen.add(pid)
                pending.append(pid)
                groups.add(group)
        host_group = os.getpgrp()
        if host_group in groups:
            raise LongJobError(
                "PROCESS_GROUP_IDENTITY_FAILURE",
                "refusing to signal a descendant in the host process group",
            )
        return tuple(sorted(groups))

    def _remember_descendant_process_groups(self, job: _Job) -> None:
        groups = self._discover_descendant_process_groups(job)
        with job.lock:
            job.process_group_scan_count += 1
            job.known_process_groups.update(groups)

    def _wait_for_groups_absent(
        self, job: _Job, groups: tuple[int, ...]
    ) -> tuple[int, ...]:
        deadline = time.monotonic() + self.limits.terminate_grace_seconds
        surviving = tuple(group for group in groups if self._group_exists(group))
        while surviving and time.monotonic() < deadline:
            # Reap the known leader as soon as it exits.  An unreaped zombie
            # can otherwise keep killpg(pgid, 0) positive even though no code
            # remains capable of running.
            job.process.poll()
            job_sleep = min(0.02, max(0.001, deadline - time.monotonic()))
            time.sleep(job_sleep)
            surviving = tuple(group for group in groups if self._group_exists(group))
        return surviving

    def _terminate_process_group(self, job: _Job) -> None:
        """Terminate every observed job PGID and prove that each disappeared."""

        discovery_failure: LongJobError | None = None
        try:
            self._remember_descendant_process_groups(job)
        except LongJobError as exc:
            discovery_failure = exc
            self._latch_cleanup_failure(job, exc.code)
        with job.lock:
            job.cleanup_attempted = True
            groups = tuple(sorted(job.known_process_groups))
        existing = tuple(group for group in groups if self._group_exists(group))
        if existing:
            job.process_tree_cleanup = True
        for group in existing:
            try:
                os.killpg(group, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except PermissionError as exc:
                # Darwin can report EPERM in the narrow race where killpg(0)
                # observed a sandboxed group and its last member disappeared
                # before the real signal.  Recheck once; a stable EPERM remains
                # a fail-closed cleanup error.
                if not self._wait_for_groups_absent(job, (group,)):
                    continue
                self._latch_cleanup_failure(
                    job, "PROCESS_GROUP_SIGNAL_PERMISSION_DENIED"
                )
                raise LongJobError("PROCESS_GROUP_CLEANUP_FAILED", repr(exc)) from exc
        surviving = self._wait_for_groups_absent(job, existing)
        if surviving:
            for group in surviving:
                try:
                    os.killpg(group, signal.SIGKILL)
                    job.forced_termination = True
                except ProcessLookupError:
                    pass
                except PermissionError as exc:
                    if not self._wait_for_groups_absent(job, (group,)):
                        continue
                    self._latch_cleanup_failure(
                        job, "PROCESS_GROUP_SIGNAL_PERMISSION_DENIED"
                    )
                    raise LongJobError("PROCESS_GROUP_CLEANUP_FAILED", repr(exc)) from exc
            surviving = self._wait_for_groups_absent(job, surviving)
        if surviving:
            self._latch_cleanup_failure(job, "PROCESS_GROUP_CLEANUP_FAILED")
            raise LongJobError(
                "PROCESS_GROUP_CLEANUP_FAILED",
                "process group survived SIGKILL",
            )
        if discovery_failure is not None:
            raise discovery_failure
        with job.lock:
            if job.cleanup_failure is None:
                job.cleanup_complete = True

    @staticmethod
    def _group_exists(process_group: int) -> bool:
        try:
            os.killpg(process_group, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    def _monitor(self, job: _Job) -> None:
        assert job.process.stdout is not None
        descriptor = job.process.stdout.fileno()
        os.set_blocking(descriptor, False)
        selector = selectors.DefaultSelector()
        selector.register(descriptor, selectors.EVENT_READ)
        digest = hashlib.sha256()
        terminal_reason: str | None = None
        next_workspace_audit = 0.0
        next_process_group_scan = 0.0
        inherited_pipe_open = False
        try:
            while True:
                elapsed = (time.monotonic_ns() - job.started_ns) / 1_000_000_000
                with job.lock:
                    cancelled = job.cancel_requested
                if cancelled and terminal_reason is None:
                    terminal_reason = "CANCELLED"
                    try:
                        self._terminate_process_group(job)
                    except LongJobError as exc:
                        terminal_reason = exc.code
                elif elapsed > job.timeout_seconds and terminal_reason is None:
                    terminal_reason = "TIMEOUT"
                    try:
                        self._terminate_process_group(job)
                    except LongJobError as exc:
                        terminal_reason = exc.code

                if (
                    terminal_reason is None
                    and job.process.poll() is None
                    and time.monotonic() >= next_process_group_scan
                ):
                    try:
                        self._remember_descendant_process_groups(job)
                    except LongJobError as exc:
                        terminal_reason = exc.code
                        self._latch_cleanup_failure(job, exc.code)
                        try:
                            self._terminate_process_group(job)
                        except LongJobError:
                            pass
                    next_process_group_scan = time.monotonic() + 0.1

                if time.monotonic() >= next_workspace_audit:
                    try:
                        self._audit_workspace(
                            life_id=job.life_id,
                            trigger="LONG_JOB_MONITOR_POLL",
                            job=job,
                        )
                    except LongJobError as exc:
                        terminal_reason = exc.code
                        try:
                            self._terminate_process_group(job)
                        except LongJobError as cleanup_exc:
                            terminal_reason = cleanup_exc.code
                    next_workspace_audit = (
                        time.monotonic()
                        + min(
                            self.workspace_quota.audit_interval_seconds,
                            self.runtime_cache_quota.audit_interval_seconds,
                        )
                    )

                for _key, _mask in selector.select(timeout=0.05):
                    try:
                        chunk = os.read(descriptor, 65_536)
                    except BlockingIOError:
                        chunk = b""
                    if chunk:
                        output_failure = self._retain_output(
                            job=job, chunk=chunk, digest=digest
                        )
                        if output_failure is not None:
                            terminal_reason = output_failure
                            try:
                                self._terminate_process_group(job)
                            except LongJobError as exc:
                                terminal_reason = exc.code

                return_code = job.process.poll()
                if return_code is not None:
                    # Drain the bounded pipe after process exit.
                    while True:
                        try:
                            chunk = os.read(descriptor, 65_536)
                        except BlockingIOError:
                            inherited_pipe_open = True
                            break
                        if not chunk:
                            break
                        output_failure = self._retain_output(
                            job=job, chunk=chunk, digest=digest
                        )
                        if output_failure is not None:
                            terminal_reason = output_failure
                    break
        finally:
            try:
                self._terminate_process_group(job)
            except LongJobError as exc:
                terminal_reason = exc.code
            if inherited_pipe_open:
                pipe_deadline = time.monotonic() + min(
                    0.25, self.limits.terminate_grace_seconds
                )
                while time.monotonic() < pipe_deadline:
                    try:
                        trailing = os.read(descriptor, 65_536)
                    except BlockingIOError:
                        time.sleep(0.01)
                        continue
                    if not trailing:
                        inherited_pipe_open = False
                        break
                    output_failure = self._retain_output(
                        job=job, chunk=trailing, digest=digest
                    )
                    if output_failure is not None:
                        terminal_reason = output_failure
                if inherited_pipe_open:
                    self._latch_cleanup_failure(
                        job, "UNTRACKED_DESCENDANT_PIPE_OPEN"
                    )
                    terminal_reason = "PROCESS_GROUP_CLEANUP_FAILED"
            selector.close()
            try:
                job.process.stdout.close()
            except OSError:
                pass
            try:
                job.process.wait(timeout=self.limits.terminate_grace_seconds)
            except subprocess.TimeoutExpired:
                self._latch_cleanup_failure(job, "PROCESS_GROUP_CLEANUP_FAILED")
                terminal_reason = "PROCESS_GROUP_CLEANUP_FAILED"
            job.log_stream.flush()
            os.fsync(job.log_stream.fileno())
            job.log_stream.close()

        try:
            self._audit_workspace(
                life_id=job.life_id,
                trigger="LONG_JOB_TERMINAL_POST",
                job=job,
            )
        except LongJobError as exc:
            terminal_reason = exc.code

        with job.lock:
            job.exit_code = job.process.returncode
            if job.cleanup_failure is not None:
                job.state = "PROCESS_GROUP_CLEANUP_FAILED"
            elif terminal_reason is not None:
                job.state = terminal_reason
            elif job.process_tree_cleanup:
                job.state = "PROCESS_TREE_LEAK"
            elif job.exit_code == 0:
                job.state = "COMPLETED"
            else:
                job.state = "FAILED"
            job.output_sha256 = digest.hexdigest()
            job.ended_at = _utc_now()
            job.elapsed_ms = max(
                0, (time.monotonic_ns() - job.started_ns) // 1_000_000
            )
            self._persist(job)
            job.terminal.set()

    def _record(self, job: _Job) -> dict[str, object]:
        return {
            "schema": "PMW_LONG_JOB_STATE_1",
            "job_id": job.job_id,
            "life_id": job.life_id,
            "command_sha256": hashlib.sha256(job.command.encode("utf-8")).hexdigest(),
            "timeout_seconds": job.timeout_seconds,
            "state": job.state,
            "started_at": job.started_at,
            "ended_at": job.ended_at,
            "elapsed_ms": job.elapsed_ms,
            "exit_code": job.exit_code,
            "output_bytes": job.output_bytes,
            "output_sha256": job.output_sha256,
            "forced_termination": job.forced_termination,
            "process_tree_cleanup": job.process_tree_cleanup,
            "process_group_scan_count": job.process_group_scan_count,
            "known_process_group_count": len(job.known_process_groups),
            "cleanup_attempted": job.cleanup_attempted,
            "cleanup_complete": job.cleanup_complete,
            "cleanup_failure": job.cleanup_failure,
            "workspace_quota_failure_code": job.workspace_quota_failure_code,
            "workspace_quota_audit_sha256": job.workspace_quota_audit_sha256,
            "runtime_cache_quota_failure_code": (
                job.runtime_cache_quota_failure_code
            ),
            "runtime_cache_quota_audit_sha256": (
                job.runtime_cache_quota_audit_sha256
            ),
        }

    def _validate_terminal_evidence(self, job: _Job) -> bool:
        if not job.terminal.is_set() or job.output_sha256 is None:
            return False
        try:
            log_metadata = job.log_path.lstat()
            state_metadata = job.state_path.lstat()
            if any(
                not stat.S_ISREG(item.st_mode)
                or stat.S_ISLNK(item.st_mode)
                or item.st_uid != os.getuid()
                or item.st_nlink != 1
                or item.st_mode & 0o777 != 0o600
                for item in (log_metadata, state_metadata)
            ):
                return False
            if log_metadata.st_size != job.output_bytes:
                return False
            descriptor = os.open(
                job.log_path,
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0),
            )
            try:
                digest = hashlib.sha256()
                observed = 0
                while chunk := os.read(descriptor, 1_048_576):
                    observed += len(chunk)
                    if observed > self.limits.maximum_output_bytes:
                        return False
                    digest.update(chunk)
            finally:
                os.close(descriptor)
            if observed != job.output_bytes or digest.hexdigest() != job.output_sha256:
                return False
            expected_state = _canonical(self._record(job)) + b"\n"
            if state_metadata.st_size != len(expected_state):
                return False
            descriptor = os.open(
                job.state_path,
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0),
            )
            try:
                actual_state = b""
                while len(actual_state) <= len(expected_state):
                    chunk = os.read(descriptor, len(expected_state) + 1 - len(actual_state))
                    if not chunk:
                        break
                    actual_state += chunk
            finally:
                os.close(descriptor)
            return actual_state == expected_state
        except (OSError, ValueError, TypeError):
            return False

    def _persist(self, job: _Job) -> None:
        _atomic_json(job.state_path, self._record(job))

    def status(
        self,
        *,
        life_id: str,
        job_id: str,
        wait_ms: int = 0,
    ) -> dict[str, object]:
        action_deadline = time.monotonic() + self.STATUS_TOTAL_TIMEOUT_SECONDS
        if _JOB_ID.fullmatch(job_id) is None or type(wait_ms) is not int or not 0 <= wait_ms <= 30_000:
            raise LongJobError("MALFORMED_STATUS_REQUEST")
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None or job.life_id != life_id:
            raise LongJobError("UNKNOWN_JOB")
        job.terminal.wait(
            min(wait_ms / 1000, self._require_action_deadline(
                action_deadline, "LONG_JOB_STATUS_TOTAL_TIMEOUT"
            ))
        )
        self._require_action_deadline(
            action_deadline, "LONG_JOB_STATUS_TOTAL_TIMEOUT"
        )
        if not job.terminal.is_set():
            try:
                self._audit_workspace(
                    life_id=life_id,
                    trigger="LONG_JOB_STATUS_POLL",
                    job=job,
                )
            except LongJobError:
                self._terminate_process_group(job)
                job.terminal.wait(self.limits.terminate_grace_seconds + 1)
            self._require_action_deadline(
                action_deadline, "LONG_JOB_STATUS_TOTAL_TIMEOUT"
            )
        with job.lock:
            result = self._record(job)
        result["tail"] = self._tail(job.log_path)
        self._require_action_deadline(
            action_deadline, "LONG_JOB_STATUS_TOTAL_TIMEOUT"
        )
        return result

    def _tail(self, path: Path) -> str:
        try:
            descriptor = os.open(
                path,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0),
            )
            try:
                metadata = os.fstat(descriptor)
                if not stat.S_ISREG(metadata.st_mode):
                    return ""
                offset = max(0, metadata.st_size - self.limits.maximum_tail_bytes)
                os.lseek(descriptor, offset, os.SEEK_SET)
                raw = os.read(descriptor, self.limits.maximum_tail_bytes)
            finally:
                os.close(descriptor)
        except OSError:
            return ""
        return raw.decode("utf-8", errors="replace")

    def cancel(self, *, life_id: str, job_id: str) -> dict[str, object]:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None or job.life_id != life_id:
            raise LongJobError("UNKNOWN_JOB")
        with job.lock:
            if job.terminal.is_set():
                raise LongJobError("JOB_ALREADY_TERMINAL")
            job.cancel_requested = True
        return {"schema": "PMW_LONG_JOB_CANCEL_1", "job_id": job_id, "accepted": True}

    def summary(self) -> dict[str, object]:
        with self._lock:
            jobs = list(self._jobs.values())
            life_rows = {}
            for life_id in sorted(self.workspaces):
                selected = [job for job in jobs if job.life_id == life_id]
                cleanup_failures = sorted(
                    job.job_id
                    for job in selected
                    if (
                        not job.terminal.is_set()
                        or not job.cleanup_complete
                        or job.cleanup_failure is not None
                        or (
                            job.monitor_thread is not None
                            and job.monitor_thread.is_alive()
                        )
                    )
                )
                cleanup_status = "PASS" if not cleanup_failures else "FAILED_CLOSED"
                evidence_failures = sorted(
                    job.job_id
                    for job in selected
                    if not self._validate_terminal_evidence(job)
                )
                evidence_status = "PASS" if not evidence_failures else "FAILED_CLOSED"
                life_rows[life_id] = {
                    "retained_output_bytes": self._retained_output_bytes_by_life[life_id],
                    "job_count": len(selected),
                    "maximum_retained_output_bytes": (
                        self.limits.maximum_retained_output_bytes_per_life
                    ),
                    "cleanup_status": cleanup_status,
                    "cleanup_failure_job_ids": cleanup_failures,
                    "evidence_integrity_status": evidence_status,
                    "evidence_integrity_failure_job_ids": evidence_failures,
                    "within_limit": (
                        self._retained_output_bytes_by_life[life_id]
                        <= self.limits.maximum_retained_output_bytes_per_life
                        and cleanup_status == "PASS"
                        and evidence_status == "PASS"
                    ),
                }
        return {
            "schema": "PMW_FRONTIER_LONG_JOB_RETENTION_SUMMARY_1",
            "maximum_output_bytes_per_job": self.limits.maximum_output_bytes,
            "maximum_retained_output_bytes_per_life": (
                self.limits.maximum_retained_output_bytes_per_life
            ),
            "life_results": life_rows,
        }

    def shutdown(self) -> dict[str, object]:
        with self._lock:
            self._closed = True
            jobs = list(self._jobs.values())
        for job in jobs:
            with job.lock:
                if not job.terminal.is_set():
                    job.cancel_requested = True
        for job in jobs:
            job.terminal.wait(self.limits.terminate_grace_seconds + 2)
            thread = job.monitor_thread
            if thread is not None:
                thread.join(timeout=self.limits.terminate_grace_seconds + 2)
        if any(
            not job.terminal.is_set()
            or not job.cleanup_complete
            or job.cleanup_failure is not None
            or (job.monitor_thread is not None and job.monitor_thread.is_alive())
            for job in jobs
        ):
            raise LongJobError("SHUTDOWN_INCOMPLETE")
        return self.summary()
