"""Host-attested capture of agent workspace artifacts.

The agent names a workspace-relative file.  The host opens every path component
without following symbolic links, copies bounded bytes into a host-owned
content-addressed store, and issues a receipt for those captured bytes.  A
receipt proves provenance and byte identity only; mathematical authority comes
from a separately pinned verifier or reviewer.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import threading
from typing import Mapping


_LIFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_ARTIFACT_REF = re.compile(r"^artifact/sha256/[0-9a-f]{64}$")
_RECEIPT_REF = re.compile(r"^artifact-receipt/sha256/[0-9a-f]{64}$")
_MAXIMUM_RECEIPT_BYTES = 65_536
_RECEIPT_FIELDS = frozenset({
    "schema",
    "life_id",
    "source_relative_path",
    "submission_kind",
    "claim_kind",
    "statement",
    "bytes",
    "sha256",
    "artifact_ref",
    "capture_authority",
    "mathematical_authority",
    "captured_at",
    "receipt_ref",
})
_SUBMISSION_KINDS = frozenset({"TARGET_CANDIDATE", "AUXILIARY"})
_CLAIM_KINDS = frozenset({
    "COMPUTATION",
    "CERTIFICATE",
    "LEAN",
    "NATURAL_ARGUMENT",
    "DATASET",
    "CODE",
})


class ArtifactError(RuntimeError):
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
        raise ArtifactError("INVALID_RECEIPT") from exc


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(
        path,
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0),
    )
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_all(descriptor: int, body: bytes | bytearray | memoryview) -> None:
    """Write every byte or fail; ``os.write`` is allowed to short-write."""

    remaining = memoryview(body)
    while remaining:
        try:
            written = os.write(descriptor, remaining)
        except InterruptedError:
            continue
        if written <= 0 or written > len(remaining):
            raise OSError("short artifact-store write made no valid progress")
        remaining = remaining[written:]


def _write_exclusive(path: Path, body: bytes) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    try:
        _write_all(descriptor, body)
        os.fsync(descriptor)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    finally:
        os.close(descriptor)


class ArtifactStore:
    """One campaign-scoped immutable artifact store."""

    def __init__(
        self,
        *,
        root: Path,
        workspaces: Mapping[str, Path],
        maximum_artifact_bytes: int,
        maximum_retained_bytes_per_life: int | None = None,
    ) -> None:
        self.root = Path(root)
        if not self.root.is_absolute() or self.root.exists():
            raise ArtifactError("INVALID_CONFIG", "artifact root must be new and absolute")
        if (
            type(maximum_artifact_bytes) is not int
            or not 1 <= maximum_artifact_bytes <= 1_073_741_824
        ):
            raise ArtifactError("INVALID_CONFIG", "artifact byte bound is invalid")
        if not workspaces:
            raise ArtifactError("INVALID_CONFIG", "at least one workspace is required")
        self.workspaces: dict[str, Path] = {}
        for life_id, workspace in workspaces.items():
            if type(life_id) is not str or _LIFE_ID.fullmatch(life_id) is None:
                raise ArtifactError("INVALID_CONFIG", "invalid life id")
            selected = Path(workspace)
            if not selected.is_absolute() or not selected.is_dir() or selected.is_symlink():
                raise ArtifactError("INVALID_CONFIG", "workspace must be an absolute directory")
            self.workspaces[life_id] = selected.resolve(strict=True)
        self.maximum_artifact_bytes = maximum_artifact_bytes
        if maximum_retained_bytes_per_life is None:
            maximum_retained_bytes_per_life = maximum_artifact_bytes
        if (
            type(maximum_retained_bytes_per_life) is not int
            or maximum_retained_bytes_per_life < maximum_artifact_bytes
            or maximum_retained_bytes_per_life > 4_294_967_296
        ):
            raise ArtifactError("INVALID_CONFIG", "retained artifact byte bound is invalid")
        self.maximum_retained_bytes_per_life = maximum_retained_bytes_per_life
        self.objects = self.root / "objects" / "sha256"
        self.receipts = self.root / "receipts"
        self.temporary = self.root / "temporary"
        for path in (self.root, self.root / "objects", self.objects, self.receipts, self.temporary):
            path.mkdir(mode=0o700)
        self._lock = threading.RLock()
        self._receipts_by_ref: dict[str, dict[str, object]] = {}
        # Charge logical captured payload bytes, including content-addressed
        # duplicates.  This deliberately conservative accounting prevents an
        # agent from evading the per-life retention bound through repeated
        # capture/delete cycles or cross-life deduplication.
        self._retained_bytes_by_life = {life_id: 0 for life_id in self.workspaces}
        self._capture_count_by_life = {life_id: 0 for life_id in self.workspaces}
        self._integrity_failure_codes: set[str] = set()
        self._integrity_failed_lives: set[str] = set()

    @staticmethod
    def _relative_components(value: object) -> tuple[str, ...]:
        if type(value) is not str or not value or "\x00" in value or "\\" in value:
            raise ArtifactError("MALFORMED_PATH")
        try:
            encoded = value.encode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ArtifactError("MALFORMED_PATH") from exc
        if len(encoded) > 240:
            raise ArtifactError("MALFORMED_PATH")
        selected = PurePosixPath(value)
        if selected.is_absolute() or any(item in {"", ".", ".."} for item in selected.parts):
            raise ArtifactError("PATH_OUTSIDE_WORKSPACE")
        return selected.parts

    def _open_source(self, life_id: str, relative_path: str) -> tuple[int, os.stat_result]:
        workspace = self.workspaces.get(life_id)
        if workspace is None:
            raise ArtifactError("UNKNOWN_LIFE")
        components = self._relative_components(relative_path)
        directory = os.open(
            workspace,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            for component in components[:-1]:
                following = os.open(
                    component,
                    os.O_RDONLY
                    | getattr(os, "O_DIRECTORY", 0)
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=directory,
                )
                os.close(directory)
                directory = following
            try:
                before = os.stat(components[-1], dir_fd=directory, follow_symlinks=False)
            except OSError as exc:
                raise ArtifactError("ARTIFACT_UNAVAILABLE") from exc
            if not stat.S_ISREG(before.st_mode):
                raise ArtifactError("ARTIFACT_NOT_REGULAR")
            if before.st_size <= 0 or before.st_size > self.maximum_artifact_bytes:
                raise ArtifactError("ARTIFACT_SIZE_LIMIT")
            try:
                descriptor = os.open(
                    components[-1],
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=directory,
                )
            except OSError as exc:
                raise ArtifactError("ARTIFACT_UNAVAILABLE") from exc
            opened = os.fstat(descriptor)
            if (
                not stat.S_ISREG(opened.st_mode)
                or (opened.st_dev, opened.st_ino, opened.st_size)
                != (before.st_dev, before.st_ino, before.st_size)
            ):
                os.close(descriptor)
                raise ArtifactError("ARTIFACT_CHANGED_DURING_OPEN")
            return descriptor, opened
        except ArtifactError:
            raise
        except OSError as exc:
            raise ArtifactError("UNSAFE_ARTIFACT_PATH") from exc
        finally:
            os.close(directory)

    @staticmethod
    def _inspect_bounded_host_file(
        path: Path,
        *,
        maximum_bytes: int,
        expected_size: int | None = None,
        code: str,
        retain_bytes: bool,
    ) -> tuple[bytes | None, str]:
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise ArtifactError(code) from exc
        if (
            not stat.S_ISREG(metadata.st_mode)
            or stat.S_ISLNK(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
            or metadata.st_mode & 0o777 != 0o600
            or metadata.st_size < 0
            or metadata.st_size > maximum_bytes
            or (expected_size is not None and metadata.st_size != expected_size)
        ):
            raise ArtifactError(code)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            raise ArtifactError(code) from exc
        try:
            opened = os.fstat(descriptor)
            if (
                not stat.S_ISREG(opened.st_mode)
                or (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
                != (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns)
                or opened.st_uid != os.getuid()
                or opened.st_nlink != 1
                or opened.st_mode & 0o777 != 0o600
            ):
                raise ArtifactError(code)
            chunks: list[bytes] | None = [] if retain_bytes else None
            digest = hashlib.sha256()
            total = 0
            while True:
                chunk = os.read(descriptor, min(1_048_576, maximum_bytes + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > maximum_bytes:
                    raise ArtifactError(code)
                digest.update(chunk)
                if chunks is not None:
                    chunks.append(chunk)
            after = os.fstat(descriptor)
            if (
                total != metadata.st_size
                or (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                != (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
            ):
                raise ArtifactError(code)
            return (
                b"".join(chunks) if chunks is not None else None,
                digest.hexdigest(),
            )
        except OSError as exc:
            raise ArtifactError(code) from exc
        finally:
            os.close(descriptor)

    def _validate_existing_object(self, path: Path, expected_sha256: str, size: int) -> None:
        if (
            _SHA256.fullmatch(expected_sha256) is None
            or not 1 <= size <= self.maximum_artifact_bytes
        ):
            raise ArtifactError("ARTIFACT_STORE_CORRUPT")
        _raw, observed_sha256 = self._inspect_bounded_host_file(
            path,
            maximum_bytes=self.maximum_artifact_bytes,
            expected_size=size,
            code="ARTIFACT_STORE_CORRUPT",
            retain_bytes=False,
        )
        if observed_sha256 != expected_sha256:
            raise ArtifactError("ARTIFACT_STORE_CORRUPT")

    @staticmethod
    def _directory_names(path: Path, *, maximum_expected: int, code: str) -> set[str]:
        """Read at most expected+1 names from an owner-held no-follow directory."""

        flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            raise ArtifactError(code) from exc
        names: set[str] = set()
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISDIR(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or metadata.st_mode & 0o777 != 0o700
            ):
                raise ArtifactError(code)
            with os.scandir(descriptor) as entries:
                for entry in entries:
                    names.add(entry.name)
                    if len(names) > maximum_expected:
                        raise ArtifactError(code)
        except OSError as exc:
            raise ArtifactError(code) from exc
        finally:
            os.close(descriptor)
        return names

    def _validate_receipt_record(
        self,
        receipt_ref: str,
        receipt: Mapping[str, object],
    ) -> tuple[str, int, str]:
        if type(receipt) is not dict or set(receipt) != _RECEIPT_FIELDS:
            raise ArtifactError("ARTIFACT_RECEIPT_STORE_CORRUPT")
        life_id = receipt.get("life_id")
        relative_path = receipt.get("source_relative_path")
        statement = receipt.get("statement")
        size = receipt.get("bytes")
        digest = receipt.get("sha256")
        captured_at = receipt.get("captured_at")
        if (
            receipt.get("schema") != "PMW_HOST_ARTIFACT_RECEIPT_2"
            or type(life_id) is not str
            or life_id not in self.workspaces
            or type(relative_path) is not str
            or receipt.get("submission_kind") not in _SUBMISSION_KINDS
            or receipt.get("claim_kind") not in _CLAIM_KINDS
            or type(statement) is not str
            or not statement
            or "\x00" in statement
            or len(statement.encode("utf-8", errors="strict")) > 8_000
            or type(size) is not int
            or not 1 <= size <= self.maximum_artifact_bytes
            or type(digest) is not str
            or _SHA256.fullmatch(digest) is None
            or receipt.get("artifact_ref") != f"artifact/sha256/{digest}"
            or receipt.get("capture_authority") != "HOST_NOFOLLOW_EXACT_BYTE_COPY"
            or receipt.get("mathematical_authority")
            != "NONE_UNTIL_SEPARATE_VERIFICATION"
            or type(captured_at) is not str
            or not captured_at
            or len(captured_at.encode("utf-8", errors="strict")) > 128
            or receipt.get("receipt_ref") != receipt_ref
            or _RECEIPT_REF.fullmatch(receipt_ref) is None
        ):
            raise ArtifactError("ARTIFACT_RECEIPT_STORE_CORRUPT")
        try:
            self._relative_components(relative_path)
        except ArtifactError as exc:
            raise ArtifactError("ARTIFACT_RECEIPT_STORE_CORRUPT") from exc
        core = dict(receipt)
        core.pop("receipt_ref")
        expected_receipt_sha256 = hashlib.sha256(_canonical(core)).hexdigest()
        if receipt_ref != f"artifact-receipt/sha256/{expected_receipt_sha256}":
            raise ArtifactError("ARTIFACT_RECEIPT_STORE_CORRUPT")
        return life_id, size, digest

    def _validate_receipt_file(
        self,
        *,
        receipt_ref: str,
        expected: Mapping[str, object],
    ) -> tuple[str, int, str]:
        life_id, size, digest = self._validate_receipt_record(receipt_ref, expected)
        receipt_sha256 = receipt_ref.rsplit("/", 1)[-1]
        path = self.receipts / f"{receipt_sha256}.json"
        raw, _observed_sha256 = self._inspect_bounded_host_file(
            path,
            maximum_bytes=_MAXIMUM_RECEIPT_BYTES,
            code="ARTIFACT_RECEIPT_STORE_CORRUPT",
            retain_bytes=True,
        )
        assert raw is not None
        if raw != _canonical(expected) + b"\n":
            raise ArtifactError("ARTIFACT_RECEIPT_STORE_CORRUPT")
        return life_id, size, digest

    def _integrity_audit(self) -> dict[str, object]:
        failure_codes: set[str] = set(self._integrity_failure_codes)
        failed_lives: set[str] = set(self._integrity_failed_lives)
        all_lives = set(self.workspaces)

        def fail(code: str, lives: set[str] | None = None) -> None:
            failure_codes.add(code)
            failed_lives.update(all_lives if lives is None else lives)

        receipts = dict(self._receipts_by_ref)
        receipt_life: dict[str, str] = {}
        object_bindings: dict[str, tuple[int, set[str]]] = {}
        validated_receipts = 0
        validated_objects = 0

        expected_receipt_names: set[str] = set()
        for receipt_ref, receipt in receipts.items():
            life_hint = receipt.get("life_id") if type(receipt) is dict else None
            hinted_lives = {life_hint} if life_hint in all_lives else None
            try:
                life_id, size, digest = self._validate_receipt_record(
                    receipt_ref, receipt
                )
                receipt_life[receipt_ref] = life_id
                expected_receipt_names.add(
                    f"{receipt_ref.rsplit('/', 1)[-1]}.json"
                )
                prior = object_bindings.get(digest)
                if prior is None:
                    object_bindings[digest] = (size, {life_id})
                elif prior[0] != size:
                    fail("ARTIFACT_RECEIPT_OBJECT_BINDING_MISMATCH", prior[1] | {life_id})
                else:
                    prior[1].add(life_id)
            except (ArtifactError, UnicodeError):
                fail("ARTIFACT_RECEIPT_STORE_CORRUPT", hinted_lives)

        try:
            actual_receipt_names = self._directory_names(
                self.receipts,
                maximum_expected=len(expected_receipt_names),
                code="ARTIFACT_RECEIPT_SET_MISMATCH",
            )
            if actual_receipt_names != expected_receipt_names:
                missing = expected_receipt_names - actual_receipt_names
                missing_lives = {
                    receipt_life[ref]
                    for ref in receipt_life
                    if f"{ref.rsplit('/', 1)[-1]}.json" in missing
                }
                fail(
                    "ARTIFACT_RECEIPT_SET_MISMATCH",
                    (
                        missing_lives
                        if missing
                        and not (actual_receipt_names - expected_receipt_names)
                        else None
                    ),
                )
        except ArtifactError as exc:
            fail(exc.code)

        for receipt_ref, receipt in receipts.items():
            life_id = receipt_life.get(receipt_ref)
            if life_id is None:
                continue
            try:
                self._validate_receipt_file(
                    receipt_ref=receipt_ref,
                    expected=receipt,
                )
                validated_receipts += 1
            except ArtifactError as exc:
                fail(exc.code, {life_id})

        expected_object_names = set(object_bindings)
        try:
            actual_object_names = self._directory_names(
                self.objects,
                maximum_expected=len(expected_object_names),
                code="ARTIFACT_OBJECT_SET_MISMATCH",
            )
            if actual_object_names != expected_object_names:
                missing = expected_object_names - actual_object_names
                missing_lives = set().union(
                    *(object_bindings[digest][1] for digest in missing)
                ) if missing else set()
                fail(
                    "ARTIFACT_OBJECT_SET_MISMATCH",
                    (
                        missing_lives
                        if missing
                        and not (actual_object_names - expected_object_names)
                        else None
                    ),
                )
        except ArtifactError as exc:
            fail(exc.code)

        for digest, (size, lives) in object_bindings.items():
            try:
                self._validate_existing_object(self.objects / digest, digest, size)
                validated_objects += 1
            except ArtifactError as exc:
                fail(exc.code, lives)

        counted_receipts = {life_id: 0 for life_id in self.workspaces}
        successful_bytes = {life_id: 0 for life_id in self.workspaces}
        for receipt_ref, life_id in receipt_life.items():
            receipt = receipts[receipt_ref]
            counted_receipts[life_id] += 1
            successful_bytes[life_id] += int(receipt["bytes"])
        for life_id in self.workspaces:
            if (
                counted_receipts[life_id] != self._capture_count_by_life[life_id]
                or successful_bytes[life_id] > self._retained_bytes_by_life[life_id]
            ):
                fail("ARTIFACT_ACCOUNTING_STATE_MISMATCH", {life_id})

        # RuntimeAssembly currently consumes per-life ``within_limit``.  Never
        # allow an aggregate integrity fault without at least one failed life.
        if failure_codes and not failed_lives:
            failed_lives.update(all_lives)
        self._integrity_failure_codes.update(failure_codes)
        self._integrity_failed_lives.update(failed_lives)
        return {
            "schema": "PMW_FRONTIER_ARTIFACT_INTEGRITY_AUDIT_1",
            "status": "FAILED_CLOSED" if failure_codes else "PASS",
            "failure_codes": sorted(failure_codes),
            "failed_life_ids": sorted(failed_lives),
            "expected_receipt_count": len(receipts),
            "validated_receipt_count": validated_receipts,
            "expected_object_count": len(object_bindings),
            "validated_object_count": validated_objects,
            "bounded_no_follow_validation": True,
        }

    def capture(
        self,
        *,
        life_id: str,
        relative_path: str,
        submission_kind: str,
        claim_kind: str,
        statement: str,
    ) -> dict[str, object]:
        if submission_kind not in _SUBMISSION_KINDS:
            raise ArtifactError("MALFORMED_SUBMISSION_KIND")
        if claim_kind not in _CLAIM_KINDS:
            raise ArtifactError("MALFORMED_CLAIM_KIND")
        if type(statement) is not str or not statement or "\x00" in statement:
            raise ArtifactError("MALFORMED_STATEMENT")
        try:
            statement_bytes = statement.encode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ArtifactError("MALFORMED_STATEMENT") from exc
        if len(statement_bytes) > 8_000:
            raise ArtifactError("MALFORMED_STATEMENT")

        source, before = self._open_source(life_id, relative_path)
        temporary = self.temporary / (
            f"capture-{os.getpid()}-{threading.get_ident()}-{os.urandom(12).hex()}"
        )
        digest = hashlib.sha256()
        total = 0
        try:
            target = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
                0o600,
            )
            try:
                while True:
                    chunk = os.read(source, min(1_048_576, self.maximum_artifact_bytes + 1 - total))
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self.maximum_artifact_bytes:
                        raise ArtifactError("ARTIFACT_SIZE_LIMIT")
                    digest.update(chunk)
                    _write_all(target, chunk)
                os.fsync(target)
            finally:
                os.close(target)
            after = os.fstat(source)
            if (
                total != before.st_size
                or (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                != (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            ):
                raise ArtifactError("ARTIFACT_CHANGED_DURING_READ")
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        finally:
            os.close(source)

        sha256 = digest.hexdigest()
        object_path = self.objects / sha256
        with self._lock:
            charged = self._retained_bytes_by_life[life_id]
            if charged + total > self.maximum_retained_bytes_per_life:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
                raise ArtifactError("ARTIFACT_LIFE_BYTE_LIMIT")
            # Reserve before mutating the host-owned store.  A later I/O
            # failure remains charged, which is fail-closed and keeps races
            # between simultaneous captures below the frozen bound.
            self._retained_bytes_by_life[life_id] = charged + total
            try:
                os.link(temporary, object_path, follow_symlinks=False)
                os.unlink(temporary)
                _fsync_directory(self.objects)
                self._validate_existing_object(object_path, sha256, total)
            except FileExistsError:
                os.unlink(temporary)
                self._validate_existing_object(object_path, sha256, total)
            except BaseException:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
                raise

            core = {
                "schema": "PMW_HOST_ARTIFACT_RECEIPT_2",
                "life_id": life_id,
                "source_relative_path": relative_path,
                "submission_kind": submission_kind,
                "claim_kind": claim_kind,
                "statement": statement,
                "bytes": total,
                "sha256": sha256,
                "artifact_ref": f"artifact/sha256/{sha256}",
                "capture_authority": "HOST_NOFOLLOW_EXACT_BYTE_COPY",
                "mathematical_authority": "NONE_UNTIL_SEPARATE_VERIFICATION",
                "captured_at": _utc_now(),
            }
            receipt_sha256 = hashlib.sha256(_canonical(core)).hexdigest()
            receipt_ref = f"artifact-receipt/sha256/{receipt_sha256}"
            receipt = {**core, "receipt_ref": receipt_ref}
            receipt_path = self.receipts / f"{receipt_sha256}.json"
            _write_exclusive(receipt_path, _canonical(receipt) + b"\n")
            _fsync_directory(self.receipts)
            self._receipts_by_ref[receipt_ref] = receipt
            self._capture_count_by_life[life_id] += 1
        return json.loads(_canonical(receipt))

    def summary(self) -> dict[str, object]:
        """Return quota and fail-closed store-integrity accounting."""

        with self._lock:
            integrity = self._integrity_audit()
            failed_lives = set(integrity["failed_life_ids"])
            lives = {
                life_id: {
                    "captured_payload_bytes_charged": self._retained_bytes_by_life[life_id],
                    "successful_capture_count": self._capture_count_by_life[life_id],
                    "maximum_retained_bytes": self.maximum_retained_bytes_per_life,
                    "integrity_status": (
                        "FAILED_CLOSED" if life_id in failed_lives else "PASS"
                    ),
                    "within_limit": (
                        self._retained_bytes_by_life[life_id]
                        <= self.maximum_retained_bytes_per_life
                        and life_id not in failed_lives
                    ),
                }
                for life_id in sorted(self.workspaces)
            }
            return {
                "schema": "PMW_FRONTIER_ARTIFACT_RETENTION_SUMMARY_1",
                "status": integrity["status"],
                "accounting_basis": "LOGICAL_CAPTURED_PAYLOAD_BYTES_INCLUDING_DEDUPLICATES",
                "maximum_artifact_bytes_per_submission": self.maximum_artifact_bytes,
                "maximum_retained_bytes_per_life": self.maximum_retained_bytes_per_life,
                "integrity_audit": integrity,
                "life_results": lives,
            }

    def settle(self) -> dict[str, object]:
        """Run the same terminal integrity audit used by runtime cleanup."""

        return self.summary()

    def receipt(self, *, life_id: str, receipt_ref: str) -> dict[str, object]:
        if type(receipt_ref) is not str or _RECEIPT_REF.fullmatch(receipt_ref) is None:
            raise ArtifactError("MALFORMED_RECEIPT_REF")
        with self._lock:
            receipt = self._receipts_by_ref.get(receipt_ref)
            if receipt is None or receipt["life_id"] != life_id:
                raise ArtifactError("UNKNOWN_RECEIPT")
            self._validate_receipt_file(
                receipt_ref=receipt_ref,
                expected=receipt,
            )
            self._validate_existing_object(
                self.objects / str(receipt["sha256"]),
                str(receipt["sha256"]),
                int(receipt["bytes"]),
            )
            return json.loads(_canonical(receipt))

    def object_path(self, artifact_ref: str) -> Path:
        """Host-only exact object path for a verifier invocation."""

        if type(artifact_ref) is not str or _ARTIFACT_REF.fullmatch(artifact_ref) is None:
            raise ArtifactError("MALFORMED_ARTIFACT_REF")
        digest = artifact_ref.rsplit("/", 1)[-1]
        selected = self.objects / digest
        try:
            size = selected.lstat().st_size
        except OSError as exc:
            raise ArtifactError("ARTIFACT_STORE_CORRUPT") from exc
        self._validate_existing_object(selected, digest, size)
        return selected
