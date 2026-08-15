"""Churn-tolerant, fail-closed accounting for ephemeral runtime caches.

Compiler caches are not research workspaces.  Clang and Swift routinely grow,
replace, remove, and briefly symlink lock files while a compile is active.  A
workspace scanner must treat that namespace churn as suspicious; applying the
same rule to a compiler cache makes ordinary compilation fail spuriously.

This manager therefore has a deliberately separate contract:

* the host-created cache root is bound by an ``O_NOFOLLOW`` directory
  descriptor and may not be replaced;
* child symlinks are counted but never followed;
* regular files are opened with ``O_NOFOLLOW`` and charged at the largest size
  observed across the no-follow stat/open/fstat sequence;
* disappearance, replacement, growth, and shrink during a scan are recorded as
  churn and conservatively counted instead of immediately becoming fatal;
* compiler-lock hard-link aliases are recorded and each directory entry is
  charged independently; special files, mount crossings, root drift, and
  resource-limit violations still latch the life failed closed.

The limit is host-enforced polling, not a kernel disk quota.  The audit record
states that limitation explicitly and must not be used as research evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import threading
from typing import Mapping

from host.workspace_quota import WorkspaceQuotaLimits


_LIFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_TRIGGER = re.compile(r"^[A-Z0-9][A-Z0-9._:-]{0,159}$")
_SCAN_ATTEMPTS = 4
_LIMIT_FAILURES = frozenset({
    "RUNTIME_CACHE_DEPTH_LIMIT_EXCEEDED",
    "RUNTIME_CACHE_ENTRY_LIMIT_EXCEEDED",
    "RUNTIME_CACHE_FILE_SIZE_EXCEEDED",
    "RUNTIME_CACHE_TOTAL_BYTES_EXCEEDED",
})
_TRANSIENT_ERRNOS = frozenset({
    errno.ENOENT,
    errno.ENOTDIR,
    errno.ELOOP,
    # Darwin may report EINVAL, rather than ELOOP, when an entry observed as a
    # regular compiler-lock file is replaced by a symlink between lstat(2) and
    # openat(2) with O_NOFOLLOW.  Names and flags are host-controlled here, so
    # treating this child-entry result as bounded-retry churn does not weaken
    # root identity binding or permit following the replacement link.
    errno.EINVAL,
    getattr(errno, "ESTALE", errno.ENOENT),
})
_AUDIT_DOMAIN = b"PMW_FRONTIER_RUNTIME_CACHE_AUDIT_1\0"


class RuntimeCacheQuotaError(RuntimeError):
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
        if self.code in _LIMIT_FAILURES:
            return True
        return (
            self.code == "RUNTIME_CACHE_QUOTA_LATCHED"
            and self.audit is not None
            and self.audit.get("code") in _LIMIT_FAILURES
        )


@dataclass(frozen=True)
class _RootIdentity:
    path: Path
    device: int
    inode: int


@dataclass
class _LifeState:
    root: _RootIdentity
    lock: threading.RLock
    audit_count: int = 0
    chain_head: str | None = None
    high_water_total_bytes: int = 0
    high_water_entries: int = 0
    high_water_file_bytes: int = 0
    observed_churn_events: int = 0
    maximum_churn_events_per_audit: int = 0
    first_failure: dict[str, object] | None = None
    latest: dict[str, object] | None = None
    settlement: dict[str, object] | None = None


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
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise RuntimeCacheQuotaError("RUNTIME_CACHE_CONTROL_DATA_INVALID") from exc


def _write_all(descriptor: int, body: bytes) -> None:
    view = memoryview(body)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("short runtime-cache audit write")
        view = view[written:]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != os.getuid()
        ):
            raise RuntimeCacheQuotaError(
                "RUNTIME_CACHE_EVIDENCE_INVALID", path.name
            )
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


def _is_transient(error: OSError) -> bool:
    return error.errno in _TRANSIENT_ERRNOS


def _empty_usage() -> dict[str, object]:
    return {
        "total_bytes": 0,
        "entry_count": 0,
        "regular_file_count": 0,
        "directory_count": 0,
        "symlink_count": 0,
        "hardlink_entry_count": 0,
        "largest_file_bytes": 0,
        "largest_file_path": None,
        "churn_event_count": 0,
        "tree_metadata_sha256": hashlib.sha256(
            b"PMW_FRONTIER_RUNTIME_CACHE_TREE_1\0"
        ).hexdigest(),
    }


class RuntimeCacheQuotaManager:
    """Per-life quota authority for host-created ephemeral compiler caches."""

    def __init__(
        self,
        *,
        audit_root: Path,
        cache_roots: Mapping[str, Path],
        limits: WorkspaceQuotaLimits,
    ) -> None:
        selected_audit_root = Path(audit_root)
        if (
            not selected_audit_root.is_absolute()
            or selected_audit_root.exists()
            or not cache_roots
            or not isinstance(limits, WorkspaceQuotaLimits)
            or getattr(os, "O_NOFOLLOW", 0) == 0
            or getattr(os, "O_DIRECTORY", 0) == 0
            or getattr(os, "O_NONBLOCK", 0) == 0
        ):
            raise RuntimeCacheQuotaError(
                "RUNTIME_CACHE_INVALID_CONFIG", "invalid cache quota roots or limits"
            )
        selected_audit_root.mkdir(parents=True, mode=0o700)
        os.chmod(selected_audit_root, 0o700)
        self.audit_root = selected_audit_root.resolve(strict=True)
        self.limits = limits
        self._states: dict[str, _LifeState] = {}
        self._global_lock = threading.RLock()
        self._closed = False

        seen_roots: set[Path] = set()
        for life_id, raw_root in sorted(cache_roots.items()):
            if _LIFE_ID.fullmatch(life_id) is None:
                raise RuntimeCacheQuotaError(
                    "RUNTIME_CACHE_INVALID_CONFIG", "invalid life id"
                )
            root = Path(raw_root)
            try:
                metadata = root.lstat()
                resolved = root.resolve(strict=True)
            except OSError as exc:
                raise RuntimeCacheQuotaError(
                    "RUNTIME_CACHE_INVALID_CONFIG", f"cache unavailable: {life_id}"
                ) from exc
            if (
                not root.is_absolute()
                or stat.S_ISLNK(metadata.st_mode)
                or not stat.S_ISDIR(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o700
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
                raise RuntimeCacheQuotaError(
                    "RUNTIME_CACHE_INVALID_CONFIG", "unsafe or duplicate cache root"
                )
            seen_roots.add(resolved)
            self._states[life_id] = _LifeState(
                root=_RootIdentity(resolved, metadata.st_dev, metadata.st_ino),
                lock=threading.RLock(),
            )

    @property
    def audit_interval_seconds(self) -> float:
        return float(self.limits.audit_interval_seconds)

    def limits_record(self) -> dict[str, object]:
        return {
            "maximum_total_bytes": self.limits.maximum_total_bytes,
            "maximum_entries": self.limits.maximum_entries,
            "maximum_file_bytes": self.limits.maximum_file_bytes,
            "maximum_depth": self.limits.maximum_depth,
            "audit_interval_seconds": float(self.limits.audit_interval_seconds),
            "byte_semantics": (
                "CONSERVATIVE_LOGICAL_REGULAR_FILE_SIZE_UPPER_BOUND"
            ),
            "entry_semantics": (
                "STABLE_AND_CHURN_OBSERVED_NON_ROOT_ENTRIES"
            ),
            "symlink_semantics": (
                "UNTRUSTED_EPHEMERAL_CACHE_LINKS_RECORDED_NOT_FOLLOWED"
            ),
            "churn_semantics": (
                "NOFOLLOW_FD_BOUND_BOUNDED_RETRY_CONSERVATIVE_ACCOUNTING"
            ),
        }

    def owns(self, life_id: str, cache_root: Path) -> bool:
        state = self._states.get(life_id)
        if state is None:
            return False
        try:
            raw = Path(cache_root)
            metadata = raw.lstat()
            return (
                not stat.S_ISLNK(metadata.st_mode)
                and raw.resolve(strict=True) == state.root.path
                and metadata.st_dev == state.root.device
                and metadata.st_ino == state.root.inode
            )
        except OSError:
            return False

    def _scan_pass(
        self,
        life_id: str,
        state: _LifeState,
    ) -> tuple[
        dict[str, object],
        dict[tuple[str, int, int, str], tuple[int, int, int, int]],
        bool,
    ]:
        root_flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        file_flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            root_fd = os.open(state.root.path, root_flags)
        except OSError as exc:
            raise _ScanFailure(
                "RUNTIME_CACHE_ROOT_DRIFT",
                f"cannot open {life_id} root",
                _empty_usage(),
            ) from exc

        totals = _empty_usage()
        totals.pop("tree_metadata_sha256")
        digest = hashlib.sha256(b"PMW_FRONTIER_RUNTIME_CACHE_TREE_1\0")
        observations: dict[
            tuple[str, int, int, str], tuple[int, int, int, int]
        ] = {}
        observed_paths: set[str] = set()
        structural_churn_seen = False

        def usage() -> dict[str, object]:
            return {**totals, "tree_metadata_sha256": digest.hexdigest()}

        def fail(code: str, detail: str) -> None:
            raise _ScanFailure(code, detail, usage())

        def integer(key: str) -> int:
            value = totals[key]
            assert type(value) is int
            return value

        def set_integer(key: str, value: int) -> None:
            totals[key] = value

        def churn(relative: str, reason: str) -> None:
            set_integer("churn_event_count", integer("churn_event_count") + 1)
            encoded = f"{relative}\0{reason}".encode("utf-8", errors="strict")
            digest.update(b"C")
            digest.update(len(encoded).to_bytes(8, "big"))
            digest.update(encoded)

        def structural_churn(relative: str, reason: str) -> None:
            nonlocal structural_churn_seen
            structural_churn_seen = True
            churn(relative, reason)

        def observe_path(relative: str) -> None:
            if relative in observed_paths:
                return
            observed_paths.add(relative)
            observe_unresolved(relative)
            set_integer("entry_count", len(observed_paths))
            if len(observed_paths) > self.limits.maximum_entries:
                fail("RUNTIME_CACHE_ENTRY_LIMIT_EXCEEDED", relative)

        def observe_unresolved(relative: str) -> None:
            key = (relative, -1, -1, "U")
            observations.setdefault(key, (0, 0, 0, 0))

        def observe(
            relative: str,
            metadata: os.stat_result,
            kind: str,
            *,
            size: int | None = None,
        ) -> None:
            observations.pop((relative, -1, -1, "U"), None)
            observed_size = metadata.st_size if size is None else size
            if observed_size < 0:
                fail("RUNTIME_CACHE_SCAN_FAILED", relative)
            if kind in {"D", "F"} and metadata.st_dev != state.root.device:
                fail("RUNTIME_CACHE_MOUNT_BOUNDARY", relative)
            if kind == "F" and observed_size > self.limits.maximum_file_bytes:
                if observed_size > integer("largest_file_bytes"):
                    set_integer("largest_file_bytes", observed_size)
                    totals["largest_file_path"] = relative
                fail("RUNTIME_CACHE_FILE_SIZE_EXCEEDED", relative)
            key = (
                relative,
                int(metadata.st_dev),
                int(metadata.st_ino),
                kind,
            )
            previous = observations.get(key)
            selected = (
                observed_size,
                int(metadata.st_nlink),
                int(metadata.st_mode & 0o7777),
                int(metadata.st_mtime_ns),
            )
            if previous is not None:
                selected = (
                    max(previous[0], selected[0]),
                    max(previous[1], selected[1]),
                    selected[2],
                    max(previous[3], selected[3]),
                )
            observations[key] = selected

        def digest_entry(
            kind: bytes,
            relative: str,
            metadata: os.stat_result,
            observed_size: int,
            extra: bytes,
        ) -> None:
            try:
                name = relative.encode("utf-8", errors="strict")
            except UnicodeError:
                fail("RUNTIME_CACHE_PATH_ENCODING_INVALID", relative[-512:])
            fields = (
                kind,
                name,
                str(metadata.st_mode & 0o7777).encode("ascii"),
                str(observed_size).encode("ascii"),
                str(metadata.st_mtime_ns).encode("ascii"),
                extra,
            )
            for field in fields:
                digest.update(len(field).to_bytes(8, "big"))
                digest.update(field)

        def charge_file(relative: str, observed_size: int) -> None:
            if observed_size < 0:
                fail("RUNTIME_CACHE_SCAN_FAILED", relative)
            set_integer("regular_file_count", integer("regular_file_count") + 1)
            if observed_size > self.limits.maximum_file_bytes:
                if observed_size > integer("largest_file_bytes"):
                    set_integer("largest_file_bytes", observed_size)
                    totals["largest_file_path"] = relative
                fail("RUNTIME_CACHE_FILE_SIZE_EXCEEDED", relative)
            total = integer("total_bytes") + observed_size
            set_integer("total_bytes", total)
            if observed_size > integer("largest_file_bytes"):
                set_integer("largest_file_bytes", observed_size)
                totals["largest_file_path"] = relative
            if total > self.limits.maximum_total_bytes:
                fail("RUNTIME_CACHE_TOTAL_BYTES_EXCEEDED", relative)

        def entry_kind(metadata: os.stat_result) -> str:
            mode = metadata.st_mode
            if stat.S_ISDIR(mode):
                return "D"
            if stat.S_ISREG(mode):
                return "F"
            if stat.S_ISLNK(mode):
                return "L"
            return "S"

        def observe_replacement(
            relative: str,
            metadata: os.stat_result,
            *,
            reason: str,
        ) -> str:
            kind = entry_kind(metadata)
            if kind == "S":
                fail("RUNTIME_CACHE_SPECIAL_FILE_REJECTED", relative)
            observe(relative, metadata, kind)
            if kind == "D":
                structural_churn(relative, reason)
            else:
                churn(relative, reason)
            return kind

        def scandir_names(
            directory_fd: int,
            parts: tuple[str, ...],
            *,
            phase: str,
        ) -> list[str] | None:
            names: list[str] = []
            directory_relative = "/".join(parts) or "."
            try:
                with os.scandir(directory_fd) as iterator:
                    for entry in iterator:
                        name = entry.name
                        if (
                            not name
                            or name in {".", ".."}
                            or "/" in name
                            or "\x00" in name
                        ):
                            fail("RUNTIME_CACHE_PATH_INVALID", repr(name))
                        relative = "/".join((*parts, name))
                        try:
                            encoded = relative.encode("utf-8", errors="strict")
                        except UnicodeError:
                            fail(
                                "RUNTIME_CACHE_PATH_ENCODING_INVALID",
                                relative[-512:],
                            )
                        if len(encoded) > 16_384:
                            fail(
                                "RUNTIME_CACHE_PATH_LIMIT_EXCEEDED",
                                relative[-512:],
                            )
                        # Enforce the entry bound while consuming scandir so a
                        # hostile or runaway cache cannot first materialize an
                        # unbounded Python list and only then be rejected.
                        observe_path(relative)
                        names.append(name)
            except _ScanFailure:
                raise
            except OSError as exc:
                if _is_transient(exc):
                    structural_churn(
                        directory_relative,
                        f"SCANDIR_{phase}_RETRY:{exc.errno}",
                    )
                    return None
                fail(
                    "RUNTIME_CACHE_SCAN_FAILED",
                    f"{directory_relative}: {exc!r}",
                )
            return sorted(names)

        def walk(directory_fd: int, parts: tuple[str, ...], depth: int) -> None:
            if depth > self.limits.maximum_depth:
                fail("RUNTIME_CACHE_DEPTH_LIMIT_EXCEEDED", "/".join(parts))
            try:
                directory_before = os.fstat(directory_fd)
            except OSError as exc:
                fail(
                    "RUNTIME_CACHE_SCAN_FAILED",
                    f"{'/'.join(parts) or '.'}: {exc!r}",
                )
            names = scandir_names(directory_fd, parts, phase="PRE")
            if names is None:
                return
            for name in names:
                relative_parts = (*parts, name)
                relative = "/".join(relative_parts)
                try:
                    metadata = os.stat(
                        name, dir_fd=directory_fd, follow_symlinks=False
                    )
                except OSError as exc:
                    if _is_transient(exc):
                        churn(relative, f"LSTAT_RETRY:{exc.errno}")
                        try:
                            metadata = os.stat(
                                name,
                                dir_fd=directory_fd,
                                follow_symlinks=False,
                            )
                        except OSError as retry_exc:
                            if _is_transient(retry_exc):
                                structural_churn(
                                    relative,
                                    f"LSTAT_UNRESOLVED:{retry_exc.errno}",
                                )
                                observe_unresolved(relative)
                                continue
                            fail(
                                "RUNTIME_CACHE_SCAN_FAILED",
                                f"{relative}: {retry_exc!r}",
                            )
                    else:
                        fail("RUNTIME_CACHE_SCAN_FAILED", f"{relative}: {exc!r}")

                kind = stat.S_IFMT(metadata.st_mode)
                if kind == stat.S_IFDIR:
                    observe(relative, metadata, "D")
                    set_integer("directory_count", integer("directory_count") + 1)
                    digest_entry(b"D", relative, metadata, metadata.st_size, b"")
                    child_fd: int | None = None
                    try:
                        child_fd = os.open(
                            name, root_flags, dir_fd=directory_fd
                        )
                        opened = os.fstat(child_fd)
                    except OSError as exc:
                        if child_fd is not None:
                            os.close(child_fd)
                        if _is_transient(exc):
                            churn(relative, f"OPEN_DIR_RETRY:{exc.errno}")
                            child_fd = None
                            try:
                                child_fd = os.open(
                                    name, root_flags, dir_fd=directory_fd
                                )
                                opened = os.fstat(child_fd)
                            except OSError as retry_exc:
                                if child_fd is not None:
                                    os.close(child_fd)
                                if _is_transient(retry_exc):
                                    structural_churn(
                                        relative,
                                        f"OPEN_DIR_DISAPPEARED:{retry_exc.errno}",
                                    )
                                    continue
                                fail(
                                    "RUNTIME_CACHE_SCAN_FAILED",
                                    f"{relative}: {retry_exc!r}",
                                )
                        else:
                            fail(
                                "RUNTIME_CACHE_SCAN_FAILED", f"{relative}: {exc!r}"
                            )
                    assert child_fd is not None
                    try:
                        if (
                            not stat.S_ISDIR(opened.st_mode)
                            or opened.st_dev != metadata.st_dev
                            or opened.st_ino != metadata.st_ino
                        ):
                            if stat.S_ISDIR(opened.st_mode):
                                observe(relative, opened, "D")
                            structural_churn(relative, "DIRECTORY_REPLACED")
                            continue
                        walk(child_fd, relative_parts, depth + 1)
                    finally:
                        os.close(child_fd)
                    try:
                        named_after = os.stat(
                            name,
                            dir_fd=directory_fd,
                            follow_symlinks=False,
                        )
                    except OSError as exc:
                        if _is_transient(exc):
                            churn(relative, f"DIRECTORY_REMOVED:{exc.errno}")
                        else:
                            fail(
                                "RUNTIME_CACHE_SCAN_FAILED",
                                f"{relative}: {exc!r}",
                            )
                    else:
                        if (
                            not stat.S_ISDIR(named_after.st_mode)
                            or named_after.st_dev != opened.st_dev
                            or named_after.st_ino != opened.st_ino
                        ):
                            observe_replacement(
                                relative,
                                named_after,
                                reason="DIRECTORY_NAME_REPLACED",
                            )
                elif kind == stat.S_IFREG:
                    observe(relative, metadata, "F")
                    if metadata.st_nlink > 1:
                        set_integer(
                            "hardlink_entry_count",
                            integer("hardlink_entry_count") + 1,
                        )
                    observed_size = metadata.st_size
                    file_fd: int | None = None
                    try:
                        file_fd = os.open(
                            name,
                            file_flags,
                            dir_fd=directory_fd,
                        )
                        opened = os.fstat(file_fd)
                    except OSError as exc:
                        if file_fd is not None:
                            os.close(file_fd)
                        if _is_transient(exc):
                            churn(relative, f"OPEN_FILE_RETRY:{exc.errno}")
                            file_fd = None
                            try:
                                file_fd = os.open(
                                    name,
                                    file_flags,
                                    dir_fd=directory_fd,
                                )
                                opened = os.fstat(file_fd)
                            except OSError as retry_exc:
                                if file_fd is not None:
                                    os.close(file_fd)
                                if _is_transient(retry_exc):
                                    churn(
                                        relative,
                                        f"OPEN_FILE_DISAPPEARED:{retry_exc.errno}",
                                    )
                                    charge_file(relative, observed_size)
                                    digest_entry(
                                        b"F",
                                        relative,
                                        metadata,
                                        observed_size,
                                        b"TRANSIENT",
                                    )
                                    try:
                                        named_after = os.stat(
                                            name,
                                            dir_fd=directory_fd,
                                            follow_symlinks=False,
                                        )
                                    except OSError as final_exc:
                                        if not _is_transient(final_exc):
                                            fail(
                                                "RUNTIME_CACHE_SCAN_FAILED",
                                                f"{relative}: {final_exc!r}",
                                            )
                                    else:
                                        observe_replacement(
                                            relative,
                                            named_after,
                                            reason="FILE_OPEN_REPLACED",
                                        )
                                    continue
                                fail(
                                    "RUNTIME_CACHE_SCAN_FAILED",
                                    f"{relative}: {retry_exc!r}",
                                )
                        else:
                            fail(
                                "RUNTIME_CACHE_SCAN_FAILED", f"{relative}: {exc!r}"
                            )
                    assert file_fd is not None
                    try:
                        if not stat.S_ISREG(opened.st_mode):
                            replacement_kind = entry_kind(opened)
                            if replacement_kind == "D":
                                observe(relative, opened, "D")
                                structural_churn(
                                    relative,
                                    "FILE_REPLACED_BY_DIRECTORY",
                                )
                            else:
                                fail(
                                    "RUNTIME_CACHE_SPECIAL_FILE_REJECTED",
                                    relative,
                                )
                            charge_file(relative, observed_size)
                            digest_entry(
                                b"F", relative, metadata, observed_size, b"REPLACED"
                            )
                            continue
                        if opened.st_dev != state.root.device:
                            fail("RUNTIME_CACHE_MOUNT_BOUNDARY", relative)
                        observe(relative, opened, "F")
                        try:
                            named_after = os.stat(
                                name,
                                dir_fd=directory_fd,
                                follow_symlinks=False,
                            )
                        except OSError as exc:
                            named_after = None
                            if _is_transient(exc):
                                churn(relative, f"FILE_REMOVED:{exc.errno}")
                            else:
                                fail(
                                    "RUNTIME_CACHE_SCAN_FAILED",
                                    f"{relative}: {exc!r}",
                                )
                        confirmed = os.fstat(file_fd)
                        observe(relative, confirmed, "F")
                        if max(opened.st_nlink, confirmed.st_nlink) > 1:
                            # Count logical directory entries, not unique inodes.
                            # This is conservative for compiler lock hard links:
                            # every observed alias is charged independently.
                            if metadata.st_nlink <= 1:
                                set_integer(
                                    "hardlink_entry_count",
                                    integer("hardlink_entry_count") + 1,
                                )
                        observed_size = max(
                            observed_size, opened.st_size, confirmed.st_size
                        )
                        identity_changed = (
                            opened.st_dev != metadata.st_dev
                            or opened.st_ino != metadata.st_ino
                        )
                        size_changed = (
                            opened.st_size != metadata.st_size
                            or confirmed.st_size != opened.st_size
                        )
                        if named_after is not None:
                            named_kind = entry_kind(named_after)
                            if named_kind == "F":
                                observe(relative, named_after, "F")
                                observed_size = max(
                                    observed_size, named_after.st_size
                                )
                                size_changed = (
                                    size_changed
                                    or named_after.st_size != confirmed.st_size
                                )
                                if (
                                    named_after.st_dev != opened.st_dev
                                    or named_after.st_ino != opened.st_ino
                                ):
                                    identity_changed = True
                            else:
                                observe_replacement(
                                    relative,
                                    named_after,
                                    reason="FILE_NAME_REPLACED",
                                )
                        if identity_changed:
                            churn(relative, "FILE_REPLACED")
                        elif size_changed:
                            churn(relative, "FILE_SIZE_CHANGED")
                        charge_file(relative, observed_size)
                        digest_entry(
                            b"F",
                            relative,
                            opened if stat.S_ISREG(opened.st_mode) else metadata,
                            observed_size,
                            b"CHURN" if identity_changed or size_changed else b"",
                        )
                    finally:
                        os.close(file_fd)
                elif kind == stat.S_IFLNK:
                    observe(relative, metadata, "L")
                    set_integer("symlink_count", integer("symlink_count") + 1)
                    target_bytes = b"TRANSIENT"
                    try:
                        target = os.readlink(name, dir_fd=directory_fd)
                        target_bytes = target.encode("utf-8", errors="strict")
                        confirmed = os.stat(
                            name, dir_fd=directory_fd, follow_symlinks=False
                        )
                        if (
                            not stat.S_ISLNK(confirmed.st_mode)
                            or confirmed.st_dev != metadata.st_dev
                            or confirmed.st_ino != metadata.st_ino
                        ):
                            observe_replacement(
                                relative,
                                confirmed,
                                reason="SYMLINK_REPLACED",
                            )
                    except UnicodeError:
                        fail("RUNTIME_CACHE_PATH_ENCODING_INVALID", relative)
                    except OSError as exc:
                        if _is_transient(exc):
                            try:
                                replacement = os.stat(
                                    name,
                                    dir_fd=directory_fd,
                                    follow_symlinks=False,
                                )
                            except OSError as retry_exc:
                                if _is_transient(retry_exc):
                                    structural_churn(
                                        relative,
                                        f"READLINK_UNRESOLVED:{retry_exc.errno}",
                                    )
                                else:
                                    fail(
                                        "RUNTIME_CACHE_SCAN_FAILED",
                                        f"{relative}: {retry_exc!r}",
                                    )
                            else:
                                observe_replacement(
                                    relative,
                                    replacement,
                                    reason=f"READLINK_REPLACED:{exc.errno}",
                                )
                        else:
                            fail(
                                "RUNTIME_CACHE_SCAN_FAILED",
                                f"{relative}: {exc!r}",
                            )
                    if len(target_bytes) > 16_384:
                        fail("RUNTIME_CACHE_PATH_LIMIT_EXCEEDED", relative)
                    digest_entry(b"L", relative, metadata, metadata.st_size, target_bytes)
                else:
                    fail("RUNTIME_CACHE_SPECIAL_FILE_REJECTED", relative)

            names_after = scandir_names(directory_fd, parts, phase="POST")
            if names_after is None or names_after != names:
                structural_churn(
                    "/".join(parts) or ".",
                    "DIRECTORY_CONTENTS_CHANGED",
                )
            try:
                directory_after = os.fstat(directory_fd)
            except OSError as exc:
                fail(
                    "RUNTIME_CACHE_SCAN_FAILED",
                    f"{'/'.join(parts) or '.'}: {exc!r}",
                )
            if (
                not stat.S_ISDIR(directory_after.st_mode)
                or directory_after.st_dev != directory_before.st_dev
                or directory_after.st_ino != directory_before.st_ino
                or directory_after.st_mtime_ns != directory_before.st_mtime_ns
                or directory_after.st_ctime_ns != directory_before.st_ctime_ns
            ):
                structural_churn(
                    "/".join(parts) or ".",
                    "DIRECTORY_GENERATION_CHANGED",
                )

        try:
            opened_root = os.fstat(root_fd)
            if (
                opened_root.st_dev != state.root.device
                or opened_root.st_ino != state.root.inode
                or not stat.S_ISDIR(opened_root.st_mode)
                or opened_root.st_uid != os.getuid()
                or stat.S_IMODE(opened_root.st_mode) != 0o700
            ):
                fail("RUNTIME_CACHE_ROOT_DRIFT", life_id)
            walk(root_fd, (), 0)
            final_root = os.fstat(root_fd)
            try:
                named_root = os.stat(
                    state.root.path,
                    follow_symlinks=False,
                )
            except OSError as exc:
                fail("RUNTIME_CACHE_ROOT_DRIFT", f"{life_id}: {exc!r}")
            if (
                final_root.st_dev != opened_root.st_dev
                or final_root.st_ino != opened_root.st_ino
                or not stat.S_ISDIR(final_root.st_mode)
                or final_root.st_uid != os.getuid()
                or stat.S_IMODE(final_root.st_mode) != 0o700
                or named_root.st_dev != opened_root.st_dev
                or named_root.st_ino != opened_root.st_ino
                or not stat.S_ISDIR(named_root.st_mode)
                or named_root.st_uid != os.getuid()
                or stat.S_IMODE(named_root.st_mode) != 0o700
            ):
                fail("RUNTIME_CACHE_ROOT_DRIFT", life_id)
            return usage(), observations, structural_churn_seen
        finally:
            os.close(root_fd)

    def _scan(self, life_id: str, state: _LifeState) -> dict[str, object]:
        union: dict[
            tuple[str, int, int, str], tuple[int, int, int, int]
        ] = {}
        pass_hashes: list[str] = []
        churn_events = 0

        def union_usage() -> dict[str, object]:
            regular = [
                (key, value)
                for key, value in union.items()
                if key[3] == "F"
            ]
            total_bytes = sum(value[0] for _key, value in regular)
            largest_file_bytes = max(
                (value[0] for _key, value in regular),
                default=0,
            )
            largest_paths = sorted(
                key[0]
                for key, value in regular
                if value[0] == largest_file_bytes and largest_file_bytes > 0
            )
            tree = hashlib.sha256(
                b"PMW_FRONTIER_RUNTIME_CACHE_TREE_UNION_1\0"
            )
            for pass_hash in pass_hashes:
                tree.update(bytes.fromhex(pass_hash))
            for key, value in sorted(union.items()):
                encoded = _canonical({
                    "path": key[0],
                    "device": key[1],
                    "inode": key[2],
                    "kind": key[3],
                    "size": value[0],
                    "link_count": value[1],
                    "mode": value[2],
                    "mtime_ns": value[3],
                })
                tree.update(len(encoded).to_bytes(8, "big"))
                tree.update(encoded)
            return {
                "total_bytes": total_bytes,
                "entry_count": len(union),
                "regular_file_count": len(regular),
                "directory_count": sum(key[3] == "D" for key in union),
                "symlink_count": sum(key[3] == "L" for key in union),
                "hardlink_entry_count": sum(
                    key[3] == "F" and value[1] > 1
                    for key, value in union.items()
                ),
                "largest_file_bytes": largest_file_bytes,
                "largest_file_path": (
                    largest_paths[0] if largest_paths else None
                ),
                "churn_event_count": churn_events,
                "tree_metadata_sha256": tree.hexdigest(),
            }

        for _attempt in range(_SCAN_ATTEMPTS):
            row, observations, structural_churn = self._scan_pass(life_id, state)
            row_hash = row.get("tree_metadata_sha256")
            if type(row_hash) is not str:
                raise _ScanFailure(
                    "RUNTIME_CACHE_SCAN_FAILED",
                    "missing pass tree hash",
                    _empty_usage(),
                )
            pass_hashes.append(row_hash)
            churn_value = row.get("churn_event_count")
            if type(churn_value) is int and churn_value >= 0:
                churn_events += churn_value
            for key, value in observations.items():
                previous = union.get(key)
                if previous is None:
                    union[key] = value
                else:
                    union[key] = (
                        max(previous[0], value[0]),
                        max(previous[1], value[1]),
                        value[2],
                        max(previous[3], value[3]),
                    )
            combined = union_usage()
            if combined["largest_file_bytes"] > self.limits.maximum_file_bytes:
                raise _ScanFailure(
                    "RUNTIME_CACHE_FILE_SIZE_EXCEEDED",
                    str(combined["largest_file_path"]),
                    combined,
                )
            if combined["total_bytes"] > self.limits.maximum_total_bytes:
                raise _ScanFailure(
                    "RUNTIME_CACHE_TOTAL_BYTES_EXCEEDED",
                    "bounded-rescan union",
                    combined,
                )
            if combined["entry_count"] > self.limits.maximum_entries:
                raise _ScanFailure(
                    "RUNTIME_CACHE_ENTRY_LIMIT_EXCEEDED",
                    "bounded-rescan union",
                    combined,
                )
            if not structural_churn:
                return combined
        raise _ScanFailure(
            "RUNTIME_CACHE_CHURN_UNRESOLVED",
            f"tree did not reconcile after {_SCAN_ATTEMPTS} passes",
            union_usage(),
        )

    def _append(
        self,
        life_id: str,
        state: _LifeState,
        row: dict[str, object],
    ) -> dict[str, object]:
        unsigned = dict(row)
        unsigned["previous_audit_sha256"] = state.chain_head
        audit_sha256 = hashlib.sha256(
            _AUDIT_DOMAIN + _canonical(unsigned)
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
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600
            ):
                raise RuntimeCacheQuotaError(
                    "RUNTIME_CACHE_EVIDENCE_INVALID", path.name
                )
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
    ) -> dict[str, object]:
        state = self._states.get(life_id)
        if state is None:
            raise RuntimeCacheQuotaError("RUNTIME_CACHE_UNKNOWN_LIFE")
        if type(trigger) is not str or _TRIGGER.fullmatch(trigger) is None:
            raise RuntimeCacheQuotaError("RUNTIME_CACHE_INVALID_TRIGGER")
        with state.lock:
            if self._closed:
                raise RuntimeCacheQuotaError("RUNTIME_CACHE_MANAGER_CLOSED")
            if state.settlement is not None:
                raise RuntimeCacheQuotaError("RUNTIME_CACHE_LIFE_SETTLED")
            if state.first_failure is not None and not allow_latched:
                failure = state.first_failure
                raise RuntimeCacheQuotaError(
                    "RUNTIME_CACHE_QUOTA_LATCHED",
                    f"{failure['code']} at audit {failure['ordinal']}",
                    audit=failure,
                )
            ordinal = state.audit_count + 1
            try:
                usage = self._scan(life_id, state)
                status = "PASS"
                failure_code = None
                failure_detail = None
            except _ScanFailure as exc:
                usage = exc.usage
                status = (
                    "LIMIT_EXCEEDED"
                    if exc.code in _LIMIT_FAILURES
                    else "AUDIT_FAILED"
                )
                failure_code = exc.code
                failure_detail = exc.detail
            except Exception as exc:
                usage = _empty_usage()
                status = "AUDIT_FAILED"
                failure_code = "RUNTIME_CACHE_SCAN_FAILED"
                failure_detail = repr(exc)[:2_000]
            try:
                row = self._append(life_id, state, {
                    "schema": "PMW_FRONTIER_RUNTIME_CACHE_AUDIT_1",
                    "life_id": life_id,
                    "ordinal": ordinal,
                    "observed_at": _utc_now(),
                    "trigger": trigger,
                    "status": status,
                    "limits": self.limits_record(),
                    "usage": usage,
                    "failure_code": failure_code,
                    "failure_detail": failure_detail,
                })
            except Exception as exc:
                evidence_code = (
                    exc.code
                    if isinstance(exc, RuntimeCacheQuotaError)
                    else "RUNTIME_CACHE_EVIDENCE_WRITE_FAILED"
                )
                if state.first_failure is None:
                    state.first_failure = {
                        "code": evidence_code,
                        "detail": repr(exc)[:2_000],
                        "ordinal": ordinal,
                        "audit_sha256": None,
                    }
                raise RuntimeCacheQuotaError(evidence_code, repr(exc)) from exc

            total_bytes = usage.get("total_bytes", 0)
            entry_count = usage.get("entry_count", 0)
            largest_file = usage.get("largest_file_bytes", 0)
            churn_events = usage.get("churn_event_count", 0)
            if all(
                type(value) is int and value >= 0
                for value in (
                    total_bytes, entry_count, largest_file, churn_events
                )
            ):
                state.high_water_total_bytes = max(
                    state.high_water_total_bytes, int(total_bytes)
                )
                state.high_water_entries = max(
                    state.high_water_entries, int(entry_count)
                )
                state.high_water_file_bytes = max(
                    state.high_water_file_bytes, int(largest_file)
                )
                state.observed_churn_events += int(churn_events)
                state.maximum_churn_events_per_audit = max(
                    state.maximum_churn_events_per_audit, int(churn_events)
                )
            if failure_code is not None:
                if state.first_failure is None:
                    state.first_failure = {
                        "code": failure_code,
                        "detail": failure_detail,
                        "ordinal": ordinal,
                        "audit_sha256": row["audit_sha256"],
                    }
                raise RuntimeCacheQuotaError(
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
            raise RuntimeCacheQuotaError("RUNTIME_CACHE_UNKNOWN_LIFE")
        with state.lock:
            if state.first_failure is not None:
                failure = state.first_failure
                raise RuntimeCacheQuotaError(
                    "RUNTIME_CACHE_QUOTA_LATCHED",
                    f"{failure['code']} at audit {failure['ordinal']}",
                    audit=failure,
                )

    def summary(self, *, life_id: str) -> dict[str, object]:
        state = self._states.get(life_id)
        if state is None:
            raise RuntimeCacheQuotaError("RUNTIME_CACHE_UNKNOWN_LIFE")
        with state.lock:
            return {
                "schema": "PMW_FRONTIER_RUNTIME_CACHE_QUOTA_SUMMARY_1",
                "life_id": life_id,
                "status": (
                    "FAILED_CLOSED" if state.first_failure is not None else "ACTIVE"
                ),
                "runtime_cache_root": str(state.root.path),
                "limits": self.limits_record(),
                "audit_count": state.audit_count,
                "audit_chain_head": state.chain_head,
                "high_water": {
                    "total_bytes": state.high_water_total_bytes,
                    "entry_count": state.high_water_entries,
                    "largest_file_bytes": state.high_water_file_bytes,
                },
                "observed_churn_events": state.observed_churn_events,
                "maximum_churn_events_per_audit": (
                    state.maximum_churn_events_per_audit
                ),
                "first_failure": state.first_failure,
                "latest_audit": state.latest,
            }

    def verify_audit_chain(self, *, life_id: str) -> dict[str, object]:
        state = self._states.get(life_id)
        if state is None:
            raise RuntimeCacheQuotaError("RUNTIME_CACHE_UNKNOWN_LIFE")
        with state.lock:
            return self._verify_audit_chain_locked(life_id=life_id, state=state)

    def _verify_audit_chain_locked(
        self,
        *,
        life_id: str,
        state: _LifeState,
    ) -> dict[str, object]:
        path = self.audit_root / f"{life_id}.jsonl"
        previous: str | None = None
        count = 0
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600
            ):
                raise RuntimeCacheQuotaError(
                    "RUNTIME_CACHE_EVIDENCE_INVALID", path.name
                )
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                for raw in stream:
                    count += 1
                    if not raw.endswith(b"\n") or len(raw) > 262_144:
                        raise RuntimeCacheQuotaError(
                            "RUNTIME_CACHE_EVIDENCE_INVALID", "line framing"
                        )

                    def pairs(
                        items: list[tuple[str, object]],
                    ) -> dict[str, object]:
                        value: dict[str, object] = {}
                        for key, item in items:
                            if key in value:
                                raise ValueError("duplicate key")
                            value[key] = item
                        return value

                    def finite_float(encoded: str) -> float:
                        selected = float(encoded)
                        if not math.isfinite(selected):
                            raise ValueError("non-finite float")
                        return selected

                    try:
                        row = json.loads(
                            raw,
                            object_pairs_hook=pairs,
                            parse_float=finite_float,
                            parse_constant=lambda _value: (_ for _ in ()).throw(
                                ValueError("constant")
                            ),
                        )
                    except (
                        UnicodeError,
                        json.JSONDecodeError,
                        RecursionError,
                        ValueError,
                    ) as exc:
                        raise RuntimeCacheQuotaError(
                            "RUNTIME_CACHE_EVIDENCE_INVALID", "JSON"
                        ) from exc
                    if (
                        type(row) is not dict
                        or _canonical(row) + b"\n" != raw
                        or row.get("previous_audit_sha256") != previous
                    ):
                        raise RuntimeCacheQuotaError(
                            "RUNTIME_CACHE_EVIDENCE_INVALID", "chain link"
                        )
                    claimed = row.pop("audit_sha256", None)
                    actual = hashlib.sha256(
                        _AUDIT_DOMAIN + _canonical(row)
                    ).hexdigest()
                    if claimed != actual:
                        raise RuntimeCacheQuotaError(
                            "RUNTIME_CACHE_EVIDENCE_INVALID", "audit hash"
                        )
                    previous = actual
        finally:
            os.close(descriptor)
        if count != state.audit_count or previous != state.chain_head:
            raise RuntimeCacheQuotaError(
                "RUNTIME_CACHE_EVIDENCE_INVALID", "live state mismatch"
            )
        return {
            "schema": "PMW_FRONTIER_RUNTIME_CACHE_AUDIT_CHAIN_VERIFICATION_1",
            "status": "PASS",
            "life_id": life_id,
            "audit_count": count,
            "audit_chain_head": previous,
            "audit_log_sha256": _sha256_file(path),
        }

    def settle(self, *, life_id: str) -> dict[str, object]:
        state = self._states.get(life_id)
        if state is None:
            raise RuntimeCacheQuotaError("RUNTIME_CACHE_UNKNOWN_LIFE")
        with state.lock:
            if state.settlement is not None:
                return dict(state.settlement)
            try:
                self.audit(
                    life_id=life_id,
                    trigger="SETTLEMENT_FINAL_RESCAN",
                    allow_latched=True,
                )
            except RuntimeCacheQuotaError:
                pass
            verification = self.verify_audit_chain(life_id=life_id)
            summary = self.summary(life_id=life_id)
            result = {
                **summary,
                "schema": "PMW_FRONTIER_RUNTIME_CACHE_QUOTA_SETTLEMENT_1",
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
                    value = json.loads(aggregate.read_text(encoding="utf-8"))
                    if type(value) is not dict:
                        raise RuntimeCacheQuotaError(
                            "RUNTIME_CACHE_EVIDENCE_INVALID", "aggregate"
                        )
                    return {**value, "settlement_sha256": _sha256_file(aggregate)}
                raise RuntimeCacheQuotaError("RUNTIME_CACHE_MANAGER_CLOSED")
            rows = {
                life_id: self.settle(life_id=life_id)
                for life_id in sorted(self._states)
            }
            result = {
                "schema": "PMW_FRONTIER_RUNTIME_CACHE_QUOTA_WAVE_SETTLEMENT_1",
                "settled_at": _utc_now(),
                "limits": self.limits_record(),
                "life_results": rows,
            }
            path = self.audit_root / "settlement.json"
            _atomic_json(path, result)
            result["settlement_sha256"] = _sha256_file(path)
            self._closed = True
            return result
