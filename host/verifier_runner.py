"""Pinned, offline target-verifier execution for captured artifacts.

The runner accepts only host-captured immutable bytes and a target binding from
the frozen portfolio.  It rechecks the exact source Git commit, manifest and
all manifest source artifacts before every invocation, runs the manifest under
the reviewed no-network sandbox profile, and emits an immutable execution
receipt.  A passing executable result is target/artifact scoped; it does not
by itself establish novelty or a broader open-problem claim.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import signal
import stat
import subprocess
import threading
import time
from typing import Mapping, Sequence


_TARGET_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,127}$")
_LIFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_VERIFIER_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,110}\.v[1-9][0-9]{0,15}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_GIT_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_ARTIFACT_REF = re.compile(r"^artifact/sha256/[0-9a-f]{64}$")
_MAXIMUM_MANIFEST_BYTES = 1_048_576
_MAXIMUM_RECEIPT_BYTES = 1_048_576
HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES = 4_194_304
HOST_VERIFIER_CALL_OVERHEAD_SECONDS = 60


class VerifierRunnerError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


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
        raise VerifierRunnerError("INVALID_VERIFIER_DATA") from exc


def _sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _bounded_regular(path: Path, maximum: int, code: str) -> bytes:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise VerifierRunnerError(code) from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise VerifierRunnerError(code)
    if metadata.st_size <= 0 or metadata.st_size > maximum:
        raise VerifierRunnerError(code)
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
        )
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            raw = stream.read(maximum + 1)
    except OSError as exc:
        raise VerifierRunnerError(code) from exc
    if len(raw) != metadata.st_size or len(raw) > maximum:
        raise VerifierRunnerError(code)
    return raw


def _strict_object(raw: bytes, code: str) -> dict[str, object]:
    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        value = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_float=lambda _value: (_ for _ in ()).throw(ValueError("float")),
            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("constant")),
        )
    except (UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise VerifierRunnerError(code) from exc
    if type(value) is not dict:
        raise VerifierRunnerError(code)
    _canonical(value)
    return value


def _safe_relative(root: Path, value: object, code: str) -> Path:
    if type(value) is not str or not value or "\x00" in value or "\\" in value:
        raise VerifierRunnerError(code)
    selected = PurePosixPath(value)
    if selected.is_absolute() or any(item in {"", ".", ".."} for item in selected.parts):
        raise VerifierRunnerError(code)
    path = root.joinpath(*selected.parts)
    try:
        path.resolve(strict=True).relative_to(root.resolve(strict=True))
    except (OSError, RuntimeError, ValueError) as exc:
        raise VerifierRunnerError(code) from exc
    return path


def _atomic_exclusive(
    path: Path, raw: bytes, *, maximum_bytes: int = _MAXIMUM_RECEIPT_BYTES
) -> None:
    if len(raw) > maximum_bytes:
        raise VerifierRunnerError("RECEIPT_LIMIT_EXCEEDED")
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise
    directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _store_blob(directory: Path, raw: bytes) -> dict[str, object]:
    digest = _sha(raw)
    path = directory / digest
    try:
        _atomic_exclusive(
            path, raw, maximum_bytes=HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES
        )
    except FileExistsError:
        try:
            metadata = path.lstat()
            existing = path.read_bytes()
        except OSError as exc:
            raise VerifierRunnerError("VERIFIER_LOG_STORE_CORRUPT") from exc
        if (
            stat.S_ISLNK(metadata.st_mode)
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_size != len(raw)
            or existing != raw
        ):
            raise VerifierRunnerError("VERIFIER_LOG_STORE_CORRUPT")
    return {
        "ref": f"verifier-log/sha256/{digest}",
        "bytes": len(raw),
        "sha256": digest,
    }


@dataclass(frozen=True)
class TargetVerifierBinding:
    target_id: str
    target_card_sha256: str
    verifier_id: str
    manifest_path: str
    manifest_sha256: str
    timeout_seconds: int
    portfolio_role: str
    strict_stage: str
    claim_scope: str
    formalization_level: str
    verification_mode: str
    hard_gates_sha256: str

    def __post_init__(self) -> None:
        if (
            _TARGET_ID.fullmatch(self.target_id) is None
            or _SHA256.fullmatch(self.target_card_sha256) is None
            or _VERIFIER_ID.fullmatch(self.verifier_id) is None
            or _SHA256.fullmatch(self.manifest_sha256) is None
            or type(self.timeout_seconds) is not int
            or not 1 <= self.timeout_seconds <= 86_400
            or self.portfolio_role not in {"audited_active", "experimental_active"}
            or self.strict_stage not in {"active", "curated"}
            or (self.portfolio_role == "audited_active") != (self.strict_stage == "active")
            or self.claim_scope not in {
                "FULL_PROBLEM", "RECORD_IMPROVEMENT", "BOUNDED_COUNTEREXAMPLE",
                "FINITE_INSTANCE", "PARAMETER_RANGE", "SUBCLASS_RESULT",
                "FORMALIZATION_MILESTONE",
            }
            or self.formalization_level not in {"proof_assistant", "executable_spec"}
            or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", self.verification_mode) is None
            or _SHA256.fullmatch(self.hard_gates_sha256) is None
        ):
            raise ValueError("invalid target verifier binding")


@dataclass(frozen=True)
class _ProcessResult:
    state: str
    exit_code: int | None
    signal_name: str | None
    elapsed_ms: int
    stdout: bytes
    stderr: bytes
    stdout_bytes: int
    stderr_bytes: int
    process_tree_cleanup: bool
    cleanup_complete: bool
    cleanup_failure: str | None
    known_process_group_count: int


class VerifierRunner:
    def __init__(
        self,
        *,
        receipt_root: Path,
        source_root: Path,
        source_commit: str,
        bindings: Sequence[TargetVerifierBinding],
        sandbox_exec: Path,
        sandbox_profile: Path,
        environment: Mapping[str, str],
        maximum_calls_per_life: int,
    ) -> None:
        self.receipt_root = Path(receipt_root)
        self.source_root = Path(source_root)
        self.sandbox_exec = Path(sandbox_exec)
        self.sandbox_profile = Path(sandbox_profile)
        if not self.receipt_root.is_absolute() or self.receipt_root.exists():
            raise ValueError("receipt root must be new and absolute")
        if _GIT_COMMIT.fullmatch(source_commit) is None or not bindings:
            raise ValueError("invalid verifier source configuration")
        if type(maximum_calls_per_life) is not int or maximum_calls_per_life <= 0:
            raise ValueError("invalid verifier call limit")
        self.source_commit = source_commit
        self.bindings = {item.target_id: item for item in bindings}
        if len(self.bindings) != len(bindings):
            raise ValueError("duplicate target verifier binding")
        for selected in (self.source_root, self.sandbox_exec, self.sandbox_profile):
            try:
                metadata = selected.lstat()
            except OSError as exc:
                raise ValueError("verifier source or sandbox is unavailable") from exc
            expected_directory = selected == self.source_root
            if stat.S_ISLNK(metadata.st_mode) or (
                expected_directory and not stat.S_ISDIR(metadata.st_mode)
            ) or (not expected_directory and not stat.S_ISREG(metadata.st_mode)):
                raise ValueError("verifier source or sandbox has unsafe type")
        if not os.access(self.sandbox_exec, os.X_OK):
            raise ValueError("sandbox executable is not executable")
        self.environment = dict(environment)
        forbidden = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|AUTH|CREDENTIAL)")
        if any(
            type(key) is not str
            or type(value) is not str
            or forbidden.search(key.upper()) is not None
            for key, value in self.environment.items()
        ):
            raise ValueError("verifier environment contains invalid or sensitive values")
        self.maximum_calls_per_life = maximum_calls_per_life
        self._counts: dict[str, int] = {}
        self._retained_log_bytes: dict[str, int] = {}
        self._apparatus_failures: dict[str, set[str]] = {}
        self._execution_receipts: dict[
            str, list[tuple[Path, dict[str, object]]]
        ] = {}
        self._lock = threading.RLock()
        self.receipt_root.mkdir(mode=0o700)
        self.log_root = self.receipt_root / "logs" / "sha256"
        (self.receipt_root / "logs").mkdir(mode=0o700)
        self.log_root.mkdir(mode=0o700)
        self._verify_source()
        for binding in self.bindings.values():
            self._load_manifest(binding)

    @staticmethod
    def _require_deadline(deadline: float) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise VerifierRunnerError("VERIFIER_HOST_TOTAL_TIMEOUT")
        return remaining

    def _git(self, *arguments: str, deadline: float | None = None) -> str:
        timeout = 20.0 if deadline is None else min(
            20.0, self._require_deadline(deadline)
        )
        try:
            completed = subprocess.run(
                ["git", "-C", str(self.source_root), *arguments],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=timeout,
                env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
            )
        except subprocess.TimeoutExpired as exc:
            raise VerifierRunnerError("VERIFIER_HOST_TOTAL_TIMEOUT") from exc
        if completed.returncode != 0:
            raise VerifierRunnerError("VERIFIER_SOURCE_UNAVAILABLE")
        return completed.stdout.decode("utf-8", errors="strict").strip()

    def _verify_source(self, *, deadline: float | None = None) -> None:
        if self._git("rev-parse", "HEAD", deadline=deadline) != self.source_commit:
            raise VerifierRunnerError("VERIFIER_SOURCE_PIN_MISMATCH")
        if self._git(
            "status", "--porcelain", "--untracked-files=all", deadline=deadline
        ):
            raise VerifierRunnerError("VERIFIER_SOURCE_DIRTY")

    def _load_manifest(self, binding: TargetVerifierBinding) -> dict[str, object]:
        path = _safe_relative(
            self.source_root, binding.manifest_path, "VERIFIER_MANIFEST_UNAVAILABLE"
        )
        raw = _bounded_regular(path, _MAXIMUM_MANIFEST_BYTES, "VERIFIER_MANIFEST_UNAVAILABLE")
        if _sha(raw) != binding.manifest_sha256:
            raise VerifierRunnerError("VERIFIER_MANIFEST_HASH_MISMATCH")
        manifest = _strict_object(raw, "VERIFIER_MANIFEST_INVALID")
        expected = {
            "schema", "verifier_id", "binds_verification_mode", "version",
            "command", "working_directory", "timeout_seconds",
            "maximum_output_bytes", "network", "source_artifacts",
        }
        if (
            set(manifest) != expected
            or manifest["schema"] != "AMF_VERIFIER_MANIFEST_1"
            or manifest["verifier_id"] != binding.verifier_id
            or manifest["timeout_seconds"] != binding.timeout_seconds
            or manifest["network"] is not False
            or type(manifest["timeout_seconds"]) is not int
            or not 1 <= manifest["timeout_seconds"] <= 86_400
            or type(manifest["maximum_output_bytes"]) is not int
            or not 1 <= manifest["maximum_output_bytes"] <= HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES
        ):
            raise VerifierRunnerError("VERIFIER_MANIFEST_INVALID")
        command = manifest["command"]
        if (
            type(command) is not list
            or not command
            or len(command) > 64
            or any(type(item) is not str or not item or "\x00" in item for item in command)
            or sum(item.count("{candidate_path}") for item in command) != 1
            or any("{" in item.replace("{candidate_path}", "") or "}" in item.replace("{candidate_path}", "") for item in command)
        ):
            raise VerifierRunnerError("VERIFIER_MANIFEST_INVALID")
        working = _safe_relative(
            self.source_root, manifest["working_directory"], "VERIFIER_MANIFEST_INVALID"
        )
        if not working.is_dir() or working.is_symlink():
            raise VerifierRunnerError("VERIFIER_MANIFEST_INVALID")
        executable = command[0]
        if "{candidate_path}" in executable:
            raise VerifierRunnerError("VERIFIER_MANIFEST_INVALID")
        executable_path = _safe_relative(working, executable, "VERIFIER_MANIFEST_INVALID")
        if not os.access(executable_path, os.X_OK):
            raise VerifierRunnerError("VERIFIER_MANIFEST_INVALID")
        artifacts = manifest["source_artifacts"]
        if type(artifacts) is not list or not artifacts or len(artifacts) > 256:
            raise VerifierRunnerError("VERIFIER_MANIFEST_INVALID")
        bound_paths: set[Path] = set()
        for item in artifacts:
            if type(item) is not dict or set(item) != {"path", "bytes", "sha256"}:
                raise VerifierRunnerError("VERIFIER_MANIFEST_INVALID")
            artifact_path = _safe_relative(
                self.source_root, item["path"], "VERIFIER_SOURCE_ARTIFACT_INVALID"
            )
            if artifact_path in bound_paths:
                raise VerifierRunnerError("VERIFIER_MANIFEST_INVALID")
            bound_paths.add(artifact_path)
            raw_artifact = _bounded_regular(
                artifact_path, 1_073_741_824, "VERIFIER_SOURCE_ARTIFACT_INVALID"
            )
            if (
                type(item["bytes"]) is not int
                or item["bytes"] != len(raw_artifact)
                or type(item["sha256"]) is not str
                or item["sha256"] != _sha(raw_artifact)
            ):
                raise VerifierRunnerError("VERIFIER_SOURCE_ARTIFACT_INVALID")
        if executable_path not in bound_paths:
            raise VerifierRunnerError("VERIFIER_EXECUTABLE_NOT_BOUND")
        return manifest

    @staticmethod
    def _group_exists(process_group: int) -> bool:
        try:
            os.killpg(process_group, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    @classmethod
    def _wait_groups_absent(
        cls,
        process: subprocess.Popen[bytes],
        groups: tuple[int, ...],
        *,
        timeout: float = 2,
    ) -> tuple[int, ...]:
        deadline = time.monotonic() + timeout
        surviving = tuple(group for group in groups if cls._group_exists(group))
        while surviving and time.monotonic() < deadline:
            process.poll()
            time.sleep(min(0.02, max(0.001, deadline - time.monotonic())))
            surviving = tuple(group for group in groups if cls._group_exists(group))
        return surviving

    @classmethod
    def _terminate_groups(
        cls,
        process: subprocess.Popen[bytes],
        groups: tuple[int, ...],
    ) -> tuple[bool, bool, str | None]:
        existing = tuple(group for group in groups if cls._group_exists(group))
        attempted = bool(existing)
        for group in existing:
            try:
                os.killpg(group, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except PermissionError:
                if cls._wait_groups_absent(process, (group,)):
                    return attempted, False, "PROCESS_GROUP_SIGNAL_PERMISSION_DENIED"
        surviving = cls._wait_groups_absent(process, existing)
        if surviving:
            for group in surviving:
                try:
                    os.killpg(group, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    if cls._wait_groups_absent(process, (group,)):
                        return attempted, False, "PROCESS_GROUP_SIGNAL_PERMISSION_DENIED"
            surviving = cls._wait_groups_absent(process, surviving)
        if surviving:
            return attempted, False, "PROCESS_GROUP_SURVIVED_SIGKILL"
        return attempted, True, None

    @staticmethod
    def _discover_descendant_groups(
        process: subprocess.Popen[bytes],
    ) -> tuple[int, ...]:
        if process.poll() is not None:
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
            raise VerifierRunnerError("PROCESS_GROUP_DISCOVERY_FAILED", repr(exc)) from exc
        if completed.returncode != 0 or len(completed.stdout) > 16_777_216:
            raise VerifierRunnerError("PROCESS_GROUP_DISCOVERY_FAILED")
        children: dict[int, list[tuple[int, int]]] = {}
        try:
            for raw in completed.stdout.decode("ascii", errors="strict").splitlines():
                fields = raw.split()
                if len(fields) != 3:
                    raise ValueError("malformed ps row")
                pid, parent, group = map(int, fields)
                if pid <= 0 or parent < 0 or group <= 0:
                    raise ValueError("invalid ps row")
                children.setdefault(parent, []).append((pid, group))
        except (UnicodeError, ValueError) as exc:
            raise VerifierRunnerError("PROCESS_GROUP_DISCOVERY_FAILED", repr(exc)) from exc
        pending = [process.pid]
        seen = {process.pid}
        groups: set[int] = set()
        while pending:
            parent = pending.pop()
            for pid, group in children.get(parent, ()):
                if pid in seen:
                    continue
                seen.add(pid)
                pending.append(pid)
                groups.add(group)
        if os.getpgrp() in groups:
            raise VerifierRunnerError("PROCESS_GROUP_IDENTITY_FAILURE")
        return tuple(sorted(groups))

    def _latch_apparatus_failure(self, life_id: str, code: str) -> None:
        with self._lock:
            self._apparatus_failures.setdefault(life_id, set()).add(code)

    def _run_bounded(
        self,
        *,
        argv: Sequence[str],
        cwd: Path,
        timeout_seconds: int,
        output_cap: int,
        temporary: Path,
    ) -> _ProcessResult:
        started = time.monotonic_ns()
        process = subprocess.Popen(
            [str(self.sandbox_exec), "-f", str(self.sandbox_profile), *argv],
            cwd=cwd,
            env={**self.environment, "TMPDIR": str(temporary)},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        assert process.stdout is not None and process.stderr is not None
        selector = selectors.DefaultSelector()
        stdout_fd = process.stdout.fileno()
        stderr_fd = process.stderr.fileno()
        streams = {
            stdout_fd: (process.stdout, bytearray()),
            stderr_fd: (process.stderr, bytearray()),
        }
        for descriptor, (stream, _buffer) in streams.items():
            os.set_blocking(descriptor, False)
            selector.register(descriptor, selectors.EVENT_READ, stream)
        state: str | None = None
        terminal_started: float | None = None
        cleanup = False
        cleanup_complete = False
        cleanup_failure: str | None = None
        known_groups = {process.pid}
        next_group_scan = 0.0
        counts = {stdout_fd: 0, stderr_fd: 0}
        try:
            while selector.get_map():
                if (
                    state is None
                    and process.poll() is None
                    and time.monotonic() >= next_group_scan
                ):
                    try:
                        known_groups.update(self._discover_descendant_groups(process))
                    except VerifierRunnerError as exc:
                        state = "PROCESS_GROUP_CLEANUP_FAILED"
                        cleanup_failure = exc.code
                        terminal_started = time.monotonic()
                    next_group_scan = time.monotonic() + 0.1
                if state is None and time.monotonic_ns() - started > timeout_seconds * 1_000_000_000:
                    state = "TIMEOUT"
                    terminal_started = time.monotonic()
                    attempted, complete, failure = self._terminate_groups(
                        process, tuple(sorted(known_groups))
                    )
                    cleanup = attempted or cleanup
                    cleanup_complete = complete
                    cleanup_failure = cleanup_failure or failure
                events = selector.select(timeout=0.02)
                for key, _mask in events:
                    descriptor = key.fd
                    try:
                        chunk = os.read(descriptor, 65_536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(descriptor)
                        continue
                    counts[descriptor] += len(chunk)
                    total_retained = sum(len(item[1]) for item in streams.values())
                    room = max(0, output_cap - total_retained)
                    streams[descriptor][1].extend(chunk[:room])
                    if len(chunk) > room and state is None:
                        state = "OUTPUT_LIMIT_EXCEEDED"
                        terminal_started = time.monotonic()
                        attempted, complete, failure = self._terminate_groups(
                            process, tuple(sorted(known_groups))
                        )
                        cleanup = attempted or cleanup
                        cleanup_complete = complete
                        cleanup_failure = cleanup_failure or failure
                if terminal_started is not None and time.monotonic() - terminal_started > 3:
                    # A descendant that escaped the process group must not keep
                    # inherited pipe descriptors open forever.
                    for descriptor in list(selector.get_map()):
                        selector.unregister(descriptor)
                    state = "PROCESS_TREE_LEAK"
                    break
                if (
                    process.poll() is not None
                    and state is None
                    and any(self._group_exists(group) for group in known_groups)
                ):
                    state = "PROCESS_TREE_LEAK"
                    terminal_started = time.monotonic()
                    attempted, complete, failure = self._terminate_groups(
                        process, tuple(sorted(known_groups))
                    )
                    cleanup = attempted or cleanup
                    cleanup_complete = complete
                    cleanup_failure = cleanup_failure or failure
                if process.poll() is not None and not events:
                    # Pipes receive EOF on the next short selector cycle.
                    continue
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            state = state or "PROCESS_TREE_LEAK"
            attempted, complete, failure = self._terminate_groups(
                process, tuple(sorted(known_groups))
            )
            cleanup = attempted or cleanup
            cleanup_complete = complete
            cleanup_failure = cleanup_failure or failure
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                cleanup_complete = False
                cleanup_failure = cleanup_failure or "VERIFIER_LEADER_NOT_REAPED"
        finally:
            selector.close()
            process.stdout.close()
            process.stderr.close()
        if any(self._group_exists(group) for group in known_groups):
            state = state or "PROCESS_TREE_LEAK"
            attempted, complete, failure = self._terminate_groups(
                process, tuple(sorted(known_groups))
            )
            cleanup = attempted or cleanup
            cleanup_complete = complete
            cleanup_failure = cleanup_failure or failure
        elif cleanup_failure is None:
            cleanup_complete = True
        if cleanup_failure is not None or not cleanup_complete:
            state = "PROCESS_GROUP_CLEANUP_FAILED"
        if state is None:
            state = "COMPLETED" if process.returncode in {0, 1} else "FAILED"
        signal_name = None
        if process.returncode is not None and process.returncode < 0:
            try:
                signal_name = signal.Signals(-process.returncode).name
            except ValueError:
                signal_name = f"SIG{-process.returncode}"
        return _ProcessResult(
            state=state,
            exit_code=process.returncode,
            signal_name=signal_name,
            elapsed_ms=max(0, (time.monotonic_ns() - started) // 1_000_000),
            stdout=bytes(streams[stdout_fd][1]),
            stderr=bytes(streams[stderr_fd][1]),
            stdout_bytes=counts[stdout_fd],
            stderr_bytes=counts[stderr_fd],
            process_tree_cleanup=cleanup,
            cleanup_complete=cleanup_complete,
            cleanup_failure=cleanup_failure,
            known_process_group_count=len(known_groups),
        )

    def run(
        self,
        *,
        life_id: str,
        target_id: str,
        artifact_receipt: Mapping[str, object],
        artifact_path: Path,
        deadline_monotonic: float | None = None,
    ) -> dict[str, object]:
        try:
            return self._run(
                life_id=life_id,
                target_id=target_id,
                artifact_receipt=artifact_receipt,
                artifact_path=artifact_path,
                deadline_monotonic=deadline_monotonic,
            )
        except VerifierRunnerError as exc:
            if exc.code != "VERIFIER_CALL_LIMIT":
                self._latch_apparatus_failure(life_id, exc.code)
            raise

    def _run(
        self,
        *,
        life_id: str,
        target_id: str,
        artifact_receipt: Mapping[str, object],
        artifact_path: Path,
        deadline_monotonic: float | None,
    ) -> dict[str, object]:
        if _LIFE_ID.fullmatch(life_id) is None:
            raise VerifierRunnerError("UNKNOWN_LIFE")
        binding = self.bindings.get(target_id)
        if binding is None:
            raise VerifierRunnerError("UNKNOWN_TARGET")
        deadline = (
            time.monotonic()
            + binding.timeout_seconds
            + HOST_VERIFIER_CALL_OVERHEAD_SECONDS
            if deadline_monotonic is None
            else deadline_monotonic
        )
        self._require_deadline(deadline)
        with self._lock:
            count = self._counts.get(life_id, 0)
            if count >= self.maximum_calls_per_life:
                raise VerifierRunnerError("VERIFIER_CALL_LIMIT")
            self._counts[life_id] = count + 1
        self._verify_source(deadline=deadline)
        manifest = self._load_manifest(binding)
        self._require_deadline(deadline)
        expected_receipt_fields = {"artifact_ref", "sha256", "bytes", "life_id"}
        if not expected_receipt_fields <= set(artifact_receipt):
            raise VerifierRunnerError("MALFORMED_ARTIFACT_RECEIPT")
        artifact_ref = artifact_receipt["artifact_ref"]
        digest = artifact_receipt["sha256"]
        size = artifact_receipt["bytes"]
        if (
            artifact_receipt["life_id"] != life_id
            or type(artifact_ref) is not str
            or _ARTIFACT_REF.fullmatch(artifact_ref) is None
            or type(digest) is not str
            or _SHA256.fullmatch(digest) is None
            or artifact_ref != f"artifact/sha256/{digest}"
            or type(size) is not int
            or size <= 0
        ):
            raise VerifierRunnerError("MALFORMED_ARTIFACT_RECEIPT")
        raw_artifact = _bounded_regular(
            Path(artifact_path), min(1_073_741_824, size), "ARTIFACT_STORE_CORRUPT"
        )
        if len(raw_artifact) != size or _sha(raw_artifact) != digest:
            raise VerifierRunnerError("ARTIFACT_STORE_CORRUPT")
        self._require_deadline(deadline)

        working = _safe_relative(
            self.source_root, manifest["working_directory"], "VERIFIER_MANIFEST_INVALID"
        )
        manifest_command = list(manifest["command"])
        executable = _safe_relative(
            working, manifest_command[0], "VERIFIER_MANIFEST_INVALID"
        )
        command = [
            str(executable) if index == 0 else item.replace("{candidate_path}", str(artifact_path))
            for index, item in enumerate(manifest_command)
        ]
        started_at = _utc_now()
        temporary = self.receipt_root / (
            f"tmp-{os.getpid()}-{threading.get_ident()}-{os.urandom(12).hex()}"
        )
        temporary.mkdir(mode=0o700)
        try:
            process = self._run_bounded(
                argv=command,
                cwd=working,
                timeout_seconds=min(
                    float(manifest["timeout_seconds"]),
                    self._require_deadline(deadline),
                ),
                output_cap=int(manifest["maximum_output_bytes"]),
                temporary=temporary,
            )
        finally:
            try:
                temporary.rmdir()
            except OSError:
                pass
        self._require_deadline(deadline)

        with self._lock:
            retained = len(process.stdout) + len(process.stderr)
            updated = self._retained_log_bytes.get(life_id, 0) + retained
            maximum = (
                self.maximum_calls_per_life
                * HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES
            )
            if updated > maximum:
                raise VerifierRunnerError("VERIFIER_RETENTION_ACCOUNTING_EXCEEDED")
            self._retained_log_bytes[life_id] = updated
        if process.cleanup_failure is not None or not process.cleanup_complete:
            self._latch_apparatus_failure(
                life_id,
                process.cleanup_failure or "PROCESS_GROUP_CLEANUP_FAILED",
            )

        parsed: dict[str, object] | None = None
        status = "ERROR"
        if process.state == "COMPLETED" and not process.stderr:
            try:
                parsed = _strict_object(process.stdout, "VERIFIER_OUTPUT_INVALID")
                if (
                    parsed.get("schema") != "AMF_VERIFIER_RESULT_1"
                    or parsed.get("verifier_id") != binding.verifier_id
                    or type(parsed.get("accepted")) is not bool
                ):
                    raise VerifierRunnerError("VERIFIER_OUTPUT_INVALID")
                if parsed["accepted"] is True and process.exit_code == 0:
                    status = "PASS"
                elif parsed["accepted"] is False and process.exit_code == 1:
                    status = "REJECTED"
            except VerifierRunnerError:
                parsed = None
        if status == "ERROR":
            apparatus_code = (
                process.cleanup_failure
                or (
                    process.state
                    if process.state != "COMPLETED"
                    else "VERIFIER_STDERR_NONEMPTY"
                    if process.stderr
                    else "VERIFIER_OUTPUT_INVALID"
                )
            )
            self._latch_apparatus_failure(life_id, apparatus_code)

        stdout_log = _store_blob(self.log_root, process.stdout)
        stderr_log = _store_blob(self.log_root, process.stderr)
        core = {
            "schema": "PMW_TARGET_VERIFIER_EXECUTION_RECEIPT_1",
            "invocation_id": os.urandom(16).hex(),
            "life_id": life_id,
            "target_id": target_id,
            "target_card_sha256": binding.target_card_sha256,
            "artifact_ref": artifact_ref,
            "artifact_sha256": digest,
            "artifact_bytes": size,
            "source_commit": self.source_commit,
            "verifier_id": binding.verifier_id,
            "manifest_path": binding.manifest_path,
            "manifest_sha256": binding.manifest_sha256,
            "portfolio_role": binding.portfolio_role,
            "strict_stage": binding.strict_stage,
            "claim_scope": binding.claim_scope,
            "formalization_level": binding.formalization_level,
            "verification_mode": binding.verification_mode,
            "hard_gates_sha256": binding.hard_gates_sha256,
            "command_sha256": _sha(_canonical(command)),
            "sandbox_profile_sha256": _sha(_bounded_regular(
                self.sandbox_profile, _MAXIMUM_MANIFEST_BYTES, "SANDBOX_PROFILE_UNAVAILABLE"
            )),
            "network": False,
            "started_at": started_at,
            "ended_at": _utc_now(),
            "elapsed_ms": process.elapsed_ms,
            "process_state": process.state,
            "exit_code": process.exit_code,
            "signal": process.signal_name,
            "stdout_observed_bytes": process.stdout_bytes,
            "stdout_log": stdout_log,
            "stderr_observed_bytes": process.stderr_bytes,
            "stderr_log": stderr_log,
            "process_tree_cleanup": process.process_tree_cleanup,
            "cleanup_complete": process.cleanup_complete,
            "cleanup_failure": process.cleanup_failure,
            "known_process_group_count": process.known_process_group_count,
            "verifier_output": parsed,
            "status": status,
        }
        receipt_hash = _sha(_canonical(core))
        receipt_ref = f"verifier-receipt/sha256/{receipt_hash}"
        receipt = {**core, "receipt_ref": receipt_ref}
        _atomic_exclusive(
            self.receipt_root / f"{receipt_hash}.json", _canonical(receipt) + b"\n"
        )
        self._require_deadline(deadline)
        with self._lock:
            self._execution_receipts.setdefault(life_id, []).append(
                (
                    self.receipt_root / f"{receipt_hash}.json",
                    json.loads(_canonical(receipt).decode("utf-8")),
                )
            )
        if status == "PASS":
            role_ceiling = (
                "This is not a strict research conclusion because the target is "
                "experimental_active and lacks the full independent audit tier."
                if binding.portfolio_role == "experimental_active"
                else "The target is audited_active, but current novelty and any "
                "promotion to a strict research conclusion still require independent settlement."
            )
            ceiling = (
                f"EXACT_FROZEN_PREDICATE_ACCEPTED: exact artifact accepted by "
                f"{binding.verifier_id} for frozen target {target_id} with claim scope "
                f"{binding.claim_scope}. {role_ceiling} Machine acceptance is not "
                "a no-sorry Lean root closure and establishes no broader claim."
            )
        elif status == "REJECTED":
            ceiling = "Exact target verifier rejected this artifact; no target claim is established."
        else:
            ceiling = "Verifier execution was not authoritative because the apparatus or output failed."
        diagnostic_code = (
            "ACCEPTED"
            if status == "PASS"
            else "CANDIDATE_REJECTED"
            if status == "REJECTED"
            else (
                process.state
                if process.state != "COMPLETED"
                else "VERIFIER_OUTPUT_INVALID"
            )
        )
        return {
            "schema": "PMW_TARGET_VERIFIER_RESULT_2",
            "status": status,
            "target_id": target_id,
            "artifact_ref": artifact_ref,
            "verifier_id": binding.verifier_id,
            "receipt_ref": receipt_ref,
            "claim_ceiling": ceiling,
            "feedback": {
                "diagnostic_code": diagnostic_code,
                "process_state": process.state,
                "exit_code": process.exit_code,
                "verifier_output": parsed,
                "stdout_log_ref": stdout_log["ref"],
                "stderr_log_ref": stderr_log["ref"],
            },
        }

    def _validate_execution_evidence(
        self,
        life_id: str,
        receipts: list[tuple[Path, dict[str, object]]],
    ) -> tuple[bool, list[str]]:
        failures: list[str] = []
        logical_output = 0
        if len(receipts) != self._counts.get(life_id, 0):
            failures.append("EXECUTION_RECEIPT_COUNT_MISMATCH")
        for path, receipt in receipts:
            receipt_ref = receipt.get("receipt_ref")
            label = (
                str(receipt_ref)
                if type(receipt_ref) is str
                else path.name
            )
            try:
                metadata = path.lstat()
                expected = _canonical(receipt) + b"\n"
                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or stat.S_ISLNK(metadata.st_mode)
                    or metadata.st_uid != os.getuid()
                    or metadata.st_nlink != 1
                    or metadata.st_mode & 0o777 != 0o600
                    or metadata.st_size != len(expected)
                    or _bounded_regular(
                        path, _MAXIMUM_RECEIPT_BYTES, "VERIFIER_EVIDENCE_CORRUPT"
                    )
                    != expected
                ):
                    raise VerifierRunnerError("VERIFIER_EVIDENCE_CORRUPT")
                for key in ("stdout_log", "stderr_log"):
                    binding = receipt.get(key)
                    if type(binding) is not dict or set(binding) != {
                        "ref", "bytes", "sha256"
                    }:
                        raise VerifierRunnerError("VERIFIER_EVIDENCE_CORRUPT")
                    digest = binding.get("sha256")
                    size = binding.get("bytes")
                    if (
                        type(digest) is not str
                        or _SHA256.fullmatch(digest) is None
                        or binding.get("ref") != f"verifier-log/sha256/{digest}"
                        or type(size) is not int
                        or not 0 <= size <= HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES
                    ):
                        raise VerifierRunnerError("VERIFIER_EVIDENCE_CORRUPT")
                    log_path = self.log_root / digest
                    log_metadata = log_path.lstat()
                    if (
                        not stat.S_ISREG(log_metadata.st_mode)
                        or stat.S_ISLNK(log_metadata.st_mode)
                        or log_metadata.st_uid != os.getuid()
                        or log_metadata.st_nlink != 1
                        or log_metadata.st_mode & 0o777 != 0o600
                        or log_metadata.st_size != size
                    ):
                        raise VerifierRunnerError("VERIFIER_EVIDENCE_CORRUPT")
                    descriptor = os.open(
                        log_path,
                        os.O_RDONLY
                        | getattr(os, "O_NOFOLLOW", 0)
                        | getattr(os, "O_CLOEXEC", 0),
                    )
                    try:
                        observed = b""
                        while len(observed) <= HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES:
                            chunk = os.read(
                                descriptor,
                                min(
                                    1_048_576,
                                    HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES + 1
                                    - len(observed),
                                ),
                            )
                            if not chunk:
                                break
                            observed += chunk
                    finally:
                        os.close(descriptor)
                    if len(observed) != size or _sha(observed) != digest:
                        raise VerifierRunnerError("VERIFIER_EVIDENCE_CORRUPT")
                    logical_output += size
            except (OSError, VerifierRunnerError, TypeError, ValueError):
                failures.append(f"CORRUPT:{label}")
        if logical_output != self._retained_log_bytes.get(life_id, 0):
            failures.append("RETAINED_LOGICAL_OUTPUT_MISMATCH")
        return not failures, sorted(set(failures))

    def summary(self, *, life_ids: tuple[str, ...]) -> dict[str, object]:
        if (
            type(life_ids) is not tuple
            or not life_ids
            or len(set(life_ids)) != len(life_ids)
            or any(_LIFE_ID.fullmatch(life_id) is None for life_id in life_ids)
        ):
            raise VerifierRunnerError("INVALID_SUMMARY_LIFE_SET")
        maximum = self.maximum_calls_per_life * HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES
        with self._lock:
            rows = {}
            for life_id in sorted(life_ids):
                receipts = list(self._execution_receipts.get(life_id, []))
                integrity, integrity_failures = self._validate_execution_evidence(
                    life_id, receipts
                )
                apparatus_pass = not self._apparatus_failures.get(life_id)
                rows[life_id] = {
                    "verifier_call_attempts": self._counts.get(life_id, 0),
                    "retained_logical_output_bytes": self._retained_log_bytes.get(life_id, 0),
                    "maximum_retained_logical_output_bytes": maximum,
                    "apparatus_status": "PASS" if apparatus_pass else "FAILED_CLOSED",
                    "apparatus_failure_codes": sorted(
                        self._apparatus_failures.get(life_id, set())
                    ),
                    "evidence_integrity_status": (
                        "PASS" if integrity else "FAILED_CLOSED"
                    ),
                    "evidence_integrity_failure_codes": integrity_failures,
                    "within_limit": (
                        self._counts.get(life_id, 0) <= self.maximum_calls_per_life
                        and self._retained_log_bytes.get(life_id, 0) <= maximum
                        and apparatus_pass
                        and integrity
                    ),
                }
        return {
            "schema": "PMW_FRONTIER_VERIFIER_RETENTION_SUMMARY_1",
            "maximum_calls_per_life": self.maximum_calls_per_life,
            "maximum_output_bytes_per_call": HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES,
            "maximum_retained_logical_output_bytes_per_life": maximum,
            "life_results": rows,
        }
