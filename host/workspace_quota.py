"""Fail-closed per-life workspace accounting with host-owned evidence.

The macOS research sandbox confines writes to one life workspace.  This module
adds logical storage ceilings inside that root.  It deliberately never follows
workspace symlinks: the only permitted links are the frozen read-only Lean
package links created by :mod:`host.workspaces`.

The scanner uses directory-relative ``open``/``stat`` operations with
``O_NOFOLLOW``.  A mount crossing, special file, or policy-violating symlink
is an audit failure and latches the life closed.  Hard-linked regular files
are ordinary build-tool output; every directory entry is counted once per
name (a conservative over-count for multi-link inodes) and the observation
is recorded in live usage rather than failing.
A live research workspace legitimately churns while compute jobs rewrite
scratch state, so during live audits a bounded number of transient namespace
races (an entry vanishing or being replaced between ``scandir`` and
``stat``/``open``) is retried once, then recorded as churn evidence and
counted conservatively rather than latching the life.  Unbounded per-scan
churn, or the same path staying unresolvable across consecutive audits, still
fails closed: that shape is indistinguishable from an attempt to keep an
entry permanently unscannable.  The settlement rescan runs strict — after
all life processes have stopped there are no legitimate concurrent writers,
so any race there is a real anomaly.
This is host-enforced polling, not a claim of a kernel project quota/cgroup.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import threading
from typing import Mapping


_LIFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_TRIGGER = re.compile(r"^[A-Z0-9][A-Z0-9._:-]{0,255}$")
_LIMIT_FAILURES = frozenset({
    "WORKSPACE_ENTRY_LIMIT_EXCEEDED",
    "WORKSPACE_FILE_SIZE_EXCEEDED",
    "WORKSPACE_TOTAL_BYTES_EXCEEDED",
})
_TRANSIENT_ERRNOS = frozenset({
    errno.ENOENT,
    errno.ENOTDIR,
    errno.ELOOP,
    # Darwin may report EINVAL, rather than ELOOP, when an entry observed as
    # a regular file is replaced by a symlink between lstat(2) and openat(2)
    # with O_NOFOLLOW.  The replacement link is never followed; the next scan
    # observes the stable state and applies the symlink policy to it.
    errno.EINVAL,
    getattr(errno, "ESTALE", errno.ENOENT),
})
_MAX_CHURN_EVENTS_PER_AUDIT = 64
_MAX_UNRESOLVED_PATH_STREAK = 8
# A skipped directory hides its whole subtree from one scan, so consecutive
# scans with ANY unresolved directory — regardless of path, defeating
# rename-rotation — escalate on their own stricter counter.
_MAX_CONSECUTIVE_UNRESOLVED_DIRECTORY_SCANS = 8
_CHURN_DETAIL_CAP = 16
_CHURN_PATH_CAP = 256


def _is_transient(error: OSError) -> bool:
    return error.errno in _TRANSIENT_ERRNOS


class WorkspaceQuotaError(RuntimeError):
    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        audit: Mapping[str, object] | None = None,
    ) -> None:
        self.code = code
        self.detail = detail[:2_000]
        self.audit = dict(audit) if audit is not None else None
        super().__init__(f"{code}: {self.detail}" if self.detail else code)

    @property
    def is_limit_exceeded(self) -> bool:
        return self.code in _LIMIT_FAILURES


@dataclass(frozen=True)
class WorkspaceQuotaLimits:
    """Frozen logical ceilings for one research life."""

    maximum_total_bytes: int = 4_294_967_296  # 4 GiB
    maximum_entries: int = 100_000
    maximum_file_bytes: int = 67_108_864  # 64 MiB
    maximum_depth: int = 256
    audit_interval_seconds: float = 0.5

    def __post_init__(self) -> None:
        if any(
            type(value) is not int or value <= 0
            for value in (
                self.maximum_total_bytes,
                self.maximum_entries,
                self.maximum_file_bytes,
                self.maximum_depth,
            )
        ):
            raise WorkspaceQuotaError(
                "INVALID_CONFIG", "workspace ceilings must be positive integers"
            )
        if self.maximum_file_bytes > self.maximum_total_bytes:
            raise WorkspaceQuotaError(
                "INVALID_CONFIG", "single-file ceiling exceeds total-byte ceiling"
            )
        if not isinstance(self.audit_interval_seconds, (int, float)) or not (
            0.05 <= float(self.audit_interval_seconds) <= 30.0
        ):
            raise WorkspaceQuotaError(
                "INVALID_CONFIG", "workspace audit interval is outside [0.05, 30]"
            )

    def record(self) -> dict[str, object]:
        return {
            "maximum_total_bytes": self.maximum_total_bytes,
            "maximum_entries": self.maximum_entries,
            "maximum_file_bytes": self.maximum_file_bytes,
            "maximum_depth": self.maximum_depth,
            "audit_interval_seconds": float(self.audit_interval_seconds),
            "byte_semantics": "SUM_OF_LOGICAL_REGULAR_FILE_SIZES",
            "entry_semantics": "ALL_NON_ROOT_FILESYSTEM_ENTRIES",
            "symlink_semantics": "FROZEN_EXTERNAL_LEAN_PACKAGE_LINKS_ONLY_NOT_FOLLOWED",
        }


@dataclass(frozen=True)
class _RootIdentity:
    path: Path
    device: int
    inode: int


@dataclass
class _LifeState:
    root: _RootIdentity
    allowed_symlinks: dict[str, str]
    lock: threading.RLock
    audit_count: int = 0
    chain_head: str | None = None
    high_water_total_bytes: int = 0
    high_water_entries: int = 0
    high_water_file_bytes: int = 0
    first_failure: dict[str, object] | None = None
    latest: dict[str, object] | None = None
    settlement: dict[str, object] | None = None
    unresolved_streaks: dict[str, int] = field(default_factory=dict)
    unresolved_directory_scan_streak: int = 0


class _ScanFailure(RuntimeError):
    def __init__(
        self,
        code: str,
        detail: str,
        usage: Mapping[str, object],
    ) -> None:
        self.code = code
        self.detail = detail[:2_000]
        self.usage = dict(usage)
        super().__init__(code)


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


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise WorkspaceQuotaError("WORKSPACE_EVIDENCE_INVALID", path.name)
        while chunk := os.read(descriptor, 1_048_576):
            digest.update(chunk)
    finally:
        os.close(descriptor)
    return digest.hexdigest()


def _atomic_json(path: Path, value: object) -> None:
    body = _canonical(value) + b"\n"
    temporary = path.with_name(
        f".{path.name}.tmp-{os.getpid()}-{threading.get_ident()}-{os.urandom(8).hex()}"
    )
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(
            path.parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
        )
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


def _write_all(descriptor: int, body: bytes) -> None:
    view = memoryview(body)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("short workspace audit write")
        view = view[written:]


class WorkspaceQuotaManager:
    """Own quota state and an append-only audit chain for every life."""

    def __init__(
        self,
        *,
        audit_root: Path,
        workspaces: Mapping[str, Path],
        allowed_symlinks: Mapping[str, Mapping[str, str]] | None = None,
        limits: WorkspaceQuotaLimits = WorkspaceQuotaLimits(),
    ) -> None:
        selected_audit_root = Path(audit_root)
        if (
            not selected_audit_root.is_absolute()
            or selected_audit_root.exists()
            or not workspaces
        ):
            raise WorkspaceQuotaError("INVALID_CONFIG", "invalid quota evidence root")
        supplied_links = allowed_symlinks or {life_id: {} for life_id in workspaces}
        if set(supplied_links) != set(workspaces):
            raise WorkspaceQuotaError("INVALID_CONFIG", "symlink/workspace life sets differ")
        selected_audit_root.mkdir(parents=True, mode=0o700)
        os.chmod(selected_audit_root, 0o700)
        self.audit_root = selected_audit_root.resolve(strict=True)
        self.limits = limits
        self._states: dict[str, _LifeState] = {}
        self._global_lock = threading.RLock()
        self._closed = False

        seen_roots: set[Path] = set()
        for life_id, raw_root in sorted(workspaces.items()):
            if _LIFE_ID.fullmatch(life_id) is None:
                raise WorkspaceQuotaError("INVALID_CONFIG", "invalid life id")
            root = Path(raw_root)
            try:
                metadata = root.lstat()
                resolved = root.resolve(strict=True)
            except OSError as exc:
                raise WorkspaceQuotaError(
                    "INVALID_CONFIG", f"workspace unavailable: {life_id}"
                ) from exc
            if (
                not root.is_absolute()
                or stat.S_ISLNK(metadata.st_mode)
                or not stat.S_ISDIR(metadata.st_mode)
                or any(
                    resolved == existing
                    or resolved.is_relative_to(existing)
                    or existing.is_relative_to(resolved)
                    for existing in seen_roots
                )
                or self.audit_root == resolved
                or self.audit_root.is_relative_to(resolved)
                or resolved.is_relative_to(self.audit_root)
            ):
                raise WorkspaceQuotaError("INVALID_CONFIG", "unsafe or duplicate workspace")
            seen_roots.add(resolved)
            normalized_links: dict[str, str] = {}
            for relative, target in supplied_links[life_id].items():
                if type(relative) is not str or type(target) is not str:
                    raise WorkspaceQuotaError("INVALID_CONFIG", "invalid symlink allowlist")
                selected = PurePosixPath(relative)
                if (
                    selected.is_absolute()
                    or not selected.parts
                    or any(part in {"", ".", ".."} for part in selected.parts)
                    or relative != selected.as_posix()
                    or "\x00" in target
                ):
                    raise WorkspaceQuotaError("INVALID_CONFIG", "unsafe symlink allowlist")
                normalized_links[relative] = target
            self._states[life_id] = _LifeState(
                root=_RootIdentity(resolved, metadata.st_dev, metadata.st_ino),
                allowed_symlinks=dict(sorted(normalized_links.items())),
                lock=threading.RLock(),
            )

    @property
    def audit_interval_seconds(self) -> float:
        return float(self.limits.audit_interval_seconds)

    def owns(self, life_id: str, workspace: Path) -> bool:
        state = self._states.get(life_id)
        if state is None:
            return False
        try:
            return Path(workspace).resolve(strict=True) == state.root.path
        except OSError:
            return False

    def _usage(
        self,
        *,
        total_bytes: int,
        entries: int,
        regular_files: int,
        directories: int,
        symlinks: int,
        largest_file_bytes: int,
        largest_file_path: str | None,
        tree_digest: hashlib._Hash,
    ) -> dict[str, object]:
        return {
            "total_bytes": total_bytes,
            "entry_count": entries,
            "regular_file_count": regular_files,
            "directory_count": directories,
            "allowed_symlink_count": symlinks,
            "largest_file_bytes": largest_file_bytes,
            "largest_file_path": largest_file_path,
            "tree_metadata_sha256": tree_digest.hexdigest(),
        }

    def _scan(
        self, life_id: str, state: _LifeState, *, strict: bool
    ) -> dict[str, object]:
        root_flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            root_fd = os.open(state.root.path, root_flags)
        except OSError as exc:
            raise _ScanFailure(
                "WORKSPACE_ROOT_DRIFT",
                f"cannot open {life_id} root",
                {},
            ) from exc
        totals = {
            "total_bytes": 0,
            "entries": 0,
            "regular_files": 0,
            "directories": 0,
            "symlinks": 0,
            "largest_file_bytes": 0,
            "largest_file_path": None,
            "hardlink_entries": 0,
        }
        seen_frozen_symlinks: set[str] = set()
        churn_events = 0
        churn_details: list[dict[str, str]] = []
        unresolved_paths: set[str] = set()
        unresolved_directories: set[str] = set()
        digest = hashlib.sha256(b"PMW_FRONTIER_WORKSPACE_TREE_1\0")

        def usage() -> dict[str, object]:
            selected = self._usage(
                tree_digest=digest,
                **{
                    key: value
                    for key, value in totals.items()
                    if key != "hardlink_entries"
                },
            )
            if not strict:
                selected["hardlink_entry_count"] = totals["hardlink_entries"]
                selected["churn_event_count"] = churn_events
                selected["churn_unresolved_paths"] = sorted(
                    unresolved_paths
                )[:_CHURN_DETAIL_CAP]
                selected["churn_details"] = list(churn_details)
            return selected

        def fail(code: str, detail: str) -> None:
            raise _ScanFailure(code, detail, usage())

        def transient_churn(relative: str, reason: str) -> None:
            nonlocal churn_events
            if strict:
                fail("WORKSPACE_SCAN_RACE", f"{relative}: {reason}")
            churn_events += 1
            if len(churn_details) < _CHURN_DETAIL_CAP:
                churn_details.append(
                    {"path": relative[-_CHURN_PATH_CAP:], "reason": reason}
                )
            if churn_events > _MAX_CHURN_EVENTS_PER_AUDIT:
                fail("WORKSPACE_SCAN_DEGRADED", relative[-_CHURN_PATH_CAP:])

        def unresolved(relative: str, reason: str) -> None:
            transient_churn(relative, reason)
            unresolved_paths.add(relative)

        def unresolved_directory(relative: str, reason: str) -> None:
            unresolved(relative, reason)
            unresolved_directories.add(relative)

        def digest_entry(kind: bytes, relative: str, metadata: os.stat_result, extra: bytes) -> None:
            try:
                name = relative.encode("utf-8", errors="strict")
            except UnicodeError:
                fail("WORKSPACE_PATH_ENCODING_INVALID", "non-UTF-8 workspace path")
            fields = (
                kind,
                name,
                str(metadata.st_mode & 0o7777).encode("ascii"),
                str(metadata.st_size).encode("ascii"),
                str(metadata.st_mtime_ns).encode("ascii"),
                extra,
            )
            for field in fields:
                digest.update(len(field).to_bytes(8, "big"))
                digest.update(field)

        def walk(directory_fd: int, parts: tuple[str, ...], depth: int) -> None:
            if depth > self.limits.maximum_depth:
                fail("WORKSPACE_DEPTH_LIMIT_EXCEEDED", "/".join(parts))
            try:
                with os.scandir(directory_fd) as iterator:
                    names = sorted(entry.name for entry in iterator)
            except OSError as exc:
                if not _is_transient(exc):
                    fail("WORKSPACE_SCAN_FAILED", repr(exc))
                unresolved_directory(
                    "/".join(parts) or ".", f"SCANDIR_UNRESOLVED:{exc.errno}"
                )
                return
            for name in names:
                if not name or name in {".", ".."} or "/" in name or "\x00" in name:
                    fail("WORKSPACE_PATH_INVALID", repr(name))
                relative_parts = (*parts, name)
                relative = "/".join(relative_parts)
                if len(relative.encode("utf-8", errors="surrogatepass")) > 16_384:
                    fail("WORKSPACE_PATH_LIMIT_EXCEEDED", relative[-512:])
                try:
                    metadata = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                except OSError as exc:
                    if not _is_transient(exc):
                        fail("WORKSPACE_SCAN_FAILED", f"{relative}: {exc!r}")
                    transient_churn(relative, f"LSTAT_RETRY:{exc.errno}")
                    try:
                        metadata = os.stat(
                            name, dir_fd=directory_fd, follow_symlinks=False
                        )
                    except OSError as retry_exc:
                        if not _is_transient(retry_exc):
                            fail(
                                "WORKSPACE_SCAN_FAILED",
                                f"{relative}: {retry_exc!r}",
                            )
                        unresolved(
                            relative, f"LSTAT_UNRESOLVED:{retry_exc.errno}"
                        )
                        # Listed a moment ago: count the entry conservatively.
                        totals["entries"] += 1
                        if totals["entries"] > self.limits.maximum_entries:
                            fail("WORKSPACE_ENTRY_LIMIT_EXCEEDED", relative)
                        continue
                totals["entries"] += 1
                if totals["entries"] > self.limits.maximum_entries:
                    fail("WORKSPACE_ENTRY_LIMIT_EXCEEDED", relative)

                kind = stat.S_IFMT(metadata.st_mode)
                if kind == stat.S_IFDIR:
                    if metadata.st_dev != state.root.device:
                        fail("WORKSPACE_MOUNT_BOUNDARY", relative)
                    totals["directories"] += 1
                    digest_entry(b"D", relative, metadata, b"")
                    child_fd: int | None = None
                    try:
                        child_fd = os.open(name, root_flags, dir_fd=directory_fd)
                        opened = os.fstat(child_fd)
                    except OSError as exc:
                        if child_fd is not None:
                            os.close(child_fd)
                        if not _is_transient(exc):
                            fail("WORKSPACE_SCAN_FAILED", f"{relative}: {exc!r}")
                        unresolved_directory(
                            relative, f"OPEN_DIR_UNRESOLVED:{exc.errno}"
                        )
                        continue
                    if (
                        opened.st_dev != metadata.st_dev
                        or opened.st_ino != metadata.st_ino
                        or not stat.S_ISDIR(opened.st_mode)
                    ):
                        os.close(child_fd)
                        unresolved_directory(relative, "DIR_REPLACED_DURING_SCAN")
                        continue
                    try:
                        walk(child_fd, relative_parts, depth + 1)
                    finally:
                        os.close(child_fd)
                elif kind == stat.S_IFREG:
                    totals["regular_files"] += 1
                    # Ordinary build tooling (autoconf, ar, install) creates
                    # hard links inside honest workspaces — M03 lost a life
                    # to lrcalc's configure.  Mirror the runtime-cache
                    # scanner: count every directory entry's size once per
                    # name (a conservative over-count for multi-link inodes)
                    # and record the observation instead of failing.  An
                    # entry unlinked between scandir(3) and lstat(2) reports
                    # zero links on APFS; it falls through to the open
                    # attempt, whose ENOENT lands in the unresolved-churn
                    # path with conservative accounting.
                    if metadata.st_nlink > 1:
                        totals["hardlink_entries"] += 1
                    file_flags = (
                        os.O_RDONLY
                        | getattr(os, "O_CLOEXEC", 0)
                        | getattr(os, "O_NOFOLLOW", 0)
                    )
                    file_fd: int | None = None
                    try:
                        file_fd = os.open(name, file_flags, dir_fd=directory_fd)
                        opened = os.fstat(file_fd)
                    except OSError as exc:
                        if not _is_transient(exc):
                            fail("WORKSPACE_SCAN_FAILED", f"{relative}: {exc!r}")
                        unresolved(relative, f"OPEN_FILE_UNRESOLVED:{exc.errno}")
                        # Present at lstat(2): account its last observed state.
                        opened = metadata
                    finally:
                        if file_fd is not None:
                            os.close(file_fd)
                    if (
                        opened.st_dev != metadata.st_dev
                        or opened.st_ino != metadata.st_ino
                        or not stat.S_ISREG(opened.st_mode)
                    ):
                        unresolved(relative, "FILE_REPLACED_DURING_SCAN")
                        if metadata.st_size >= opened.st_size:
                            opened = metadata
                    # A size difference between lstat(2) and fstat(2) is
                    # ordinary concurrent write activity, not an integrity
                    # event; the larger observation is accounted.
                    size = max(metadata.st_size, opened.st_size)
                    if size > self.limits.maximum_file_bytes:
                        totals["largest_file_bytes"] = max(
                            totals["largest_file_bytes"], size
                        )
                        totals["largest_file_path"] = relative
                        fail("WORKSPACE_FILE_SIZE_EXCEEDED", relative)
                    totals["total_bytes"] += size
                    if size > totals["largest_file_bytes"]:
                        totals["largest_file_bytes"] = size
                        totals["largest_file_path"] = relative
                    digest_entry(b"F", relative, opened, b"")
                    if totals["total_bytes"] > self.limits.maximum_total_bytes:
                        fail("WORKSPACE_TOTAL_BYTES_EXCEEDED", relative)
                elif kind == stat.S_IFLNK:
                    try:
                        target = os.readlink(name, dir_fd=directory_fd)
                    except OSError as exc:
                        if not _is_transient(exc):
                            fail("WORKSPACE_SCAN_FAILED", f"{relative}: {exc!r}")
                        unresolved(relative, f"READLINK_UNRESOLVED:{exc.errno}")
                        continue
                    # The link is never followed, so a single readlink(2) is
                    # the complete policy observation; the next audit re-reads
                    # the stable state.
                    frozen = relative in state.allowed_symlinks
                    if frozen:
                        if state.allowed_symlinks[relative] != target:
                            fail("WORKSPACE_UNSAFE_SYMLINK", relative)
                    else:
                        fail("WORKSPACE_UNSAFE_SYMLINK", relative)
                    totals["symlinks"] += 1
                    if frozen:
                        seen_frozen_symlinks.add(relative)
                    try:
                        target_bytes = target.encode("utf-8", errors="strict")
                    except UnicodeError:
                        fail("WORKSPACE_PATH_ENCODING_INVALID", relative)
                    digest_entry(
                        b"L",
                        relative,
                        metadata,
                        b"FROZEN\0" + target_bytes,
                    )
                else:
                    fail("WORKSPACE_SPECIAL_FILE_REJECTED", relative)

        try:
            opened_root = os.fstat(root_fd)
            if (
                opened_root.st_dev != state.root.device
                or opened_root.st_ino != state.root.inode
                or not stat.S_ISDIR(opened_root.st_mode)
            ):
                fail("WORKSPACE_ROOT_DRIFT", life_id)
            walk(root_fd, (), 0)
            # A frozen link is excused when it, or any ancestor directory,
            # was unresolved this scan: a skipped directory hides its whole
            # subtree, and the streak counters bound how long that can last.
            missing_frozen = {
                path
                for path in set(state.allowed_symlinks) - seen_frozen_symlinks
                if not any(
                    path == unresolved_path
                    or path.startswith(f"{unresolved_path}/")
                    or unresolved_path == "."
                    for unresolved_path in unresolved_paths
                )
            }
            if missing_frozen:
                fail("WORKSPACE_FROZEN_SYMLINK_MISSING", life_id)
            final_root = os.fstat(root_fd)
            if (
                final_root.st_dev != opened_root.st_dev
                or final_root.st_ino != opened_root.st_ino
            ):
                fail("WORKSPACE_ROOT_DRIFT", life_id)
            # The same path staying unresolvable across consecutive audits is
            # indistinguishable from keeping an entry permanently unscannable.
            streaks = state.unresolved_streaks
            for path in [p for p in streaks if p not in unresolved_paths]:
                del streaks[path]
            for path in sorted(unresolved_paths):
                streaks[path] = streaks.get(path, 0) + 1
                if streaks[path] >= _MAX_UNRESOLVED_PATH_STREAK:
                    fail("WORKSPACE_SCAN_RACE_PERSISTENT", path)
            if strict:
                return usage()
            if unresolved_directories:
                state.unresolved_directory_scan_streak += 1
                if (
                    state.unresolved_directory_scan_streak
                    >= _MAX_CONSECUTIVE_UNRESOLVED_DIRECTORY_SCANS
                ):
                    fail(
                        "WORKSPACE_SCAN_DIRECTORY_EVASION",
                        sorted(unresolved_directories)[0][-_CHURN_PATH_CAP:],
                    )
            else:
                state.unresolved_directory_scan_streak = 0
            return usage()
        finally:
            os.close(root_fd)

    def _append(self, life_id: str, state: _LifeState, row: dict[str, object]) -> dict[str, object]:
        unsigned = dict(row)
        unsigned["previous_audit_sha256"] = state.chain_head
        audit_sha256 = hashlib.sha256(
            b"PMW_FRONTIER_WORKSPACE_AUDIT_1\0" + _canonical(unsigned)
        ).hexdigest()
        selected = {**unsigned, "audit_sha256": audit_sha256}
        path = self.audit_root / f"{life_id}.jsonl"
        descriptor = os.open(
            path,
            os.O_WRONLY
            | os.O_APPEND
            | os.O_CREAT
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise WorkspaceQuotaError("WORKSPACE_EVIDENCE_INVALID", path.name)
            _write_all(descriptor, _canonical(selected) + b"\n")
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        state.audit_count += 1
        state.chain_head = audit_sha256
        state.latest = selected
        return selected

    def audit(
        self,
        *,
        life_id: str,
        trigger: str,
        allow_latched: bool = False,
        strict: bool = False,
    ) -> dict[str, object]:
        state = self._states.get(life_id)
        if state is None:
            raise WorkspaceQuotaError("UNKNOWN_LIFE")
        if type(trigger) is not str or _TRIGGER.fullmatch(trigger) is None:
            raise WorkspaceQuotaError("INVALID_TRIGGER")
        with state.lock:
            if self._closed:
                raise WorkspaceQuotaError("MANAGER_CLOSED")
            if state.first_failure is not None and not allow_latched:
                failure = state.first_failure
                raise WorkspaceQuotaError(
                    "WORKSPACE_QUOTA_LATCHED",
                    f"{failure['code']} at audit {failure['ordinal']}",
                    audit=failure,
                )
            ordinal = state.audit_count + 1
            try:
                usage = self._scan(life_id, state, strict=strict)
                status = "PASS"
                failure_code = None
                failure_detail = None
            except _ScanFailure as exc:
                usage = exc.usage
                status = "LIMIT_EXCEEDED" if exc.code in _LIMIT_FAILURES else "AUDIT_FAILED"
                failure_code = exc.code
                failure_detail = exc.detail
            except Exception as exc:  # scanner defects and OS faults are fatal
                usage = {}
                status = "AUDIT_FAILED"
                failure_code = "WORKSPACE_SCAN_FAILED"
                failure_detail = repr(exc)[:2_000]
            try:
                row = self._append(life_id, state, {
                    "schema": "PMW_FRONTIER_WORKSPACE_AUDIT_1",
                    "life_id": life_id,
                    "ordinal": ordinal,
                    "observed_at": _utc_now(),
                    "trigger": trigger,
                    "status": status,
                    "limits": self.limits.record(),
                    "usage": usage,
                    "failure_code": failure_code,
                    "failure_detail": failure_detail,
                })
            except Exception as exc:
                evidence_code = (
                    exc.code
                    if isinstance(exc, WorkspaceQuotaError)
                    else "WORKSPACE_EVIDENCE_WRITE_FAILED"
                )
                if state.first_failure is None:
                    state.first_failure = {
                        "code": evidence_code,
                        "detail": repr(exc)[:2_000],
                        "ordinal": ordinal,
                        "audit_sha256": None,
                    }
                raise WorkspaceQuotaError(
                    evidence_code, repr(exc)
                ) from exc
            state.high_water_total_bytes = max(
                state.high_water_total_bytes, int(usage.get("total_bytes", 0))
            )
            state.high_water_entries = max(
                state.high_water_entries, int(usage.get("entry_count", 0))
            )
            state.high_water_file_bytes = max(
                state.high_water_file_bytes, int(usage.get("largest_file_bytes", 0))
            )
            if failure_code is not None:
                if state.first_failure is None:
                    state.first_failure = {
                        "code": failure_code,
                        "detail": failure_detail,
                        "ordinal": ordinal,
                        "audit_sha256": row["audit_sha256"],
                    }
                raise WorkspaceQuotaError(
                    failure_code, failure_detail or "", audit=row
                )
            return row

    def audit_all(self, *, trigger: str) -> dict[str, dict[str, object]]:
        return {
            life_id: self.audit(life_id=life_id, trigger=trigger)
            for life_id in sorted(self._states)
        }

    def assert_healthy(self, *, life_id: str) -> None:
        state = self._states.get(life_id)
        if state is None:
            raise WorkspaceQuotaError("UNKNOWN_LIFE")
        with state.lock:
            if state.first_failure is not None:
                failure = state.first_failure
                raise WorkspaceQuotaError(
                    "WORKSPACE_QUOTA_LATCHED",
                    f"{failure['code']} at audit {failure['ordinal']}",
                    audit=failure,
                )

    def summary(self, *, life_id: str) -> dict[str, object]:
        state = self._states.get(life_id)
        if state is None:
            raise WorkspaceQuotaError("UNKNOWN_LIFE")
        with state.lock:
            return {
                "schema": "PMW_FRONTIER_WORKSPACE_QUOTA_SUMMARY_1",
                "life_id": life_id,
                "status": "FAILED_CLOSED" if state.first_failure is not None else "ACTIVE",
                "workspace_root": str(state.root.path),
                "limits": self.limits.record(),
                "allowed_external_symlinks": dict(state.allowed_symlinks),
                "audit_count": state.audit_count,
                "audit_chain_head": state.chain_head,
                "high_water": {
                    "total_bytes": state.high_water_total_bytes,
                    "entry_count": state.high_water_entries,
                    "largest_file_bytes": state.high_water_file_bytes,
                },
                "first_failure": state.first_failure,
                "latest_audit": state.latest,
            }

    def verify_audit_chain(self, *, life_id: str) -> dict[str, object]:
        state = self._states.get(life_id)
        if state is None:
            raise WorkspaceQuotaError("UNKNOWN_LIFE")
        path = self.audit_root / f"{life_id}.jsonl"
        previous: str | None = None
        count = 0
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise WorkspaceQuotaError("WORKSPACE_EVIDENCE_INVALID", path.name)
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                for raw in stream:
                    count += 1
                    if not raw.endswith(b"\n") or len(raw) > 262_144:
                        raise WorkspaceQuotaError("WORKSPACE_EVIDENCE_INVALID", "line framing")
                    try:
                        def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
                            value: dict[str, object] = {}
                            for key, item in items:
                                if key in value:
                                    raise ValueError("duplicate key")
                                value[key] = item
                            return value

                        row = json.loads(raw, object_pairs_hook=pairs)
                    except (
                        UnicodeError,
                        json.JSONDecodeError,
                        RecursionError,
                        ValueError,
                    ) as exc:
                        raise WorkspaceQuotaError("WORKSPACE_EVIDENCE_INVALID", "JSON") from exc
                    if (
                        type(row) is not dict
                        or _canonical(row) + b"\n" != raw
                        or row.get("previous_audit_sha256") != previous
                    ):
                        raise WorkspaceQuotaError("WORKSPACE_EVIDENCE_INVALID", "chain link")
                    claimed = row.pop("audit_sha256", None)
                    actual = hashlib.sha256(
                        b"PMW_FRONTIER_WORKSPACE_AUDIT_1\0" + _canonical(row)
                    ).hexdigest()
                    if claimed != actual:
                        raise WorkspaceQuotaError("WORKSPACE_EVIDENCE_INVALID", "audit hash")
                    previous = actual
        finally:
            os.close(descriptor)
        if count != state.audit_count or previous != state.chain_head:
            raise WorkspaceQuotaError("WORKSPACE_EVIDENCE_INVALID", "live state mismatch")
        return {
            "schema": "PMW_FRONTIER_WORKSPACE_AUDIT_CHAIN_VERIFICATION_1",
            "status": "PASS",
            "life_id": life_id,
            "audit_count": count,
            "audit_chain_head": previous,
            "audit_log_sha256": _sha256_file(path),
        }

    def settle(self, *, life_id: str) -> dict[str, object]:
        state = self._states.get(life_id)
        if state is None:
            raise WorkspaceQuotaError("UNKNOWN_LIFE")
        with state.lock:
            if state.settlement is not None:
                return dict(state.settlement)
            try:
                self.audit(
                    life_id=life_id,
                    trigger="SETTLEMENT_FINAL_RESCAN",
                    allow_latched=True,
                    strict=True,
                )
            except WorkspaceQuotaError:
                pass
            verification = self.verify_audit_chain(life_id=life_id)
            summary = self.summary(life_id=life_id)
            result = {
                **summary,
                "schema": "PMW_FRONTIER_WORKSPACE_QUOTA_SETTLEMENT_1",
                "status": (
                    "FAILED_CLOSED"
                    if state.first_failure is not None
                    else "PASS"
                ),
                "settled_at": _utc_now(),
                "audit_chain_verification": verification,
            }
            path = self.audit_root / f"{life_id}.settlement.json"
            _atomic_json(path, result)
            result["settlement_sha256"] = _sha256_file(path)
            state.settlement = dict(result)
            return result

    def close(self) -> dict[str, object]:
        with self._global_lock:
            if self._closed:
                aggregate = self.audit_root / "settlement.json"
                if aggregate.exists():
                    return json.loads(aggregate.read_text(encoding="utf-8"))
                raise WorkspaceQuotaError("MANAGER_CLOSED")
            rows = {
                life_id: self.settle(life_id=life_id)
                for life_id in sorted(self._states)
            }
            result = {
                "schema": "PMW_FRONTIER_WORKSPACE_QUOTA_WAVE_SETTLEMENT_1",
                "settled_at": _utc_now(),
                "limits": self.limits.record(),
                "life_results": rows,
            }
            path = self.audit_root / "settlement.json"
            _atomic_json(path, result)
            result["settlement_sha256"] = _sha256_file(path)
            self._closed = True
            return result
