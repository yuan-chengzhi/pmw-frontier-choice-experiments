from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import random
import tempfile
import threading
from typing import Callable
import unittest
from unittest import mock

from host import workspace_quota
from host.workspace_quota import (
    WorkspaceQuotaError,
    WorkspaceQuotaLimits,
    WorkspaceQuotaManager,
)


# The settlement rescan row is exact-checked by ``host.launch``: those eight
# keys, and nothing else, may appear in a strict usage record.
SETTLEMENT_USAGE_KEYS = frozenset({
    "total_bytes",
    "entry_count",
    "regular_file_count",
    "directory_count",
    "allowed_symlink_count",
    "largest_file_bytes",
    "largest_file_path",
    "tree_metadata_sha256",
})
LIVE_CHURN_KEYS = frozenset({
    "churn_event_count",
    "churn_unresolved_paths",
    "churn_details",
})
# Hard-linked regular files are ordinary build-tool output, not a violation:
# every directory entry is counted once per name and the observation is
# reported on live rows only, never in the strict settlement shape.
LIVE_HARDLINK_KEYS = frozenset({"hardlink_entry_count"})
LIVE_ONLY_USAGE_KEYS = LIVE_CHURN_KEYS | LIVE_HARDLINK_KEYS


class StatView:
    """A stat(2) reading the scanner accepts, with chosen fields replaced."""

    __slots__ = (
        "st_mode",
        "st_size",
        "st_mtime_ns",
        "st_dev",
        "st_ino",
        "st_nlink",
    )

    def __init__(
        self,
        metadata: os.stat_result,
        *,
        size: int | None = None,
        inode: int | None = None,
    ) -> None:
        self.st_mode = metadata.st_mode
        self.st_size = metadata.st_size if size is None else size
        self.st_mtime_ns = metadata.st_mtime_ns
        self.st_dev = metadata.st_dev
        self.st_ino = metadata.st_ino if inode is None else inode
        self.st_nlink = metadata.st_nlink


StatHook = Callable[[str, Callable[[], os.stat_result]], object]


def vanishing(names: set[str], *, number: int = errno.ENOENT) -> StatHook:
    """Model an entry that is unlinked between scandir(3) and every lstat(2)."""

    def hook(name: str, real: Callable[[], os.stat_result]) -> os.stat_result:
        if name in names:
            raise FileNotFoundError(number, "vanished during scan", name)
        return real()

    return hook


def denying(names: set[str]) -> StatHook:
    """Model a non-transient fault: the entry is there but unreadable."""

    def hook(name: str, real: Callable[[], os.stat_result]) -> os.stat_result:
        if name in names:
            raise PermissionError(errno.EACCES, "permission denied", name)
        return real()

    return hook


class WorkspaceQuotaTests(unittest.TestCase):
    def scanner_stat(self, hook: StatHook) -> object:
        """Patch only the scanner's directory-relative ``os.stat`` calls."""

        original = os.stat

        def replacement(
            path: object,
            *,
            dir_fd: int | None = None,
            follow_symlinks: bool = True,
        ) -> object:
            def real() -> os.stat_result:
                return original(
                    path, dir_fd=dir_fd, follow_symlinks=follow_symlinks
                )

            if dir_fd is None:
                return real()
            return hook(str(path), real)

        return mock.patch(
            "host.workspace_quota.os.stat", side_effect=replacement
        )

    def scanner_readlink(
        self, hook: Callable[[str, Callable[[], str]], str]
    ) -> object:
        """Patch only the scanner's directory-relative ``os.readlink`` calls."""

        original = os.readlink

        def replacement(
            path: object,
            *,
            dir_fd: int | None = None,
        ) -> object:
            def real() -> str:
                return original(path, dir_fd=dir_fd)

            if dir_fd is None:
                return real()
            return hook(str(path), real)

        return mock.patch(
            "host.workspace_quota.os.readlink", side_effect=replacement
        )

    def make_manager(
        self,
        root: Path,
        workspace: Path,
        *,
        maximum_total_bytes: int = 1_024,
        maximum_entries: int = 20,
        maximum_file_bytes: int = 512,
        allowed_symlinks: dict[str, str] | None = None,
    ) -> WorkspaceQuotaManager:
        return WorkspaceQuotaManager(
            audit_root=root,
            workspaces={"life-a": workspace},
            allowed_symlinks={"life-a": allowed_symlinks or {}},
            limits=WorkspaceQuotaLimits(
                maximum_total_bytes=maximum_total_bytes,
                maximum_entries=maximum_entries,
                maximum_file_bytes=maximum_file_bytes,
                maximum_depth=16,
                audit_interval_seconds=0.05,
            ),
        )

    def test_default_contract_is_exactly_four_gib_100k_and_64_mib(self) -> None:
        limits = WorkspaceQuotaLimits()
        self.assertEqual(limits.maximum_total_bytes, 4 * 1024**3)
        self.assertEqual(limits.maximum_entries, 100_000)
        self.assertEqual(limits.maximum_file_bytes, 64 * 1024**2)

    def test_counts_logical_bytes_without_following_frozen_package_link(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-quota-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            external = temporary / "external-package"
            workspace.mkdir()
            external.mkdir()
            (workspace / ".lake").mkdir()
            (workspace / ".lake" / "packages").mkdir()
            (external / "huge.olean").write_bytes(b"x" * 2_048)
            link = workspace / ".lake" / "packages" / "mathlib"
            link.symlink_to(external, target_is_directory=True)
            (workspace / "proof.lean").write_bytes(b"abc")
            manager = self.make_manager(
                temporary / "audit",
                workspace,
                allowed_symlinks={".lake/packages/mathlib": str(external)},
            )
            row = manager.audit(life_id="life-a", trigger="TEST_INITIAL")
            self.assertEqual(row["status"], "PASS")
            self.assertEqual(row["usage"]["total_bytes"], 3)
            self.assertEqual(row["usage"]["allowed_symlink_count"], 1)
            settlement = manager.close()
            life = settlement["life_results"]["life-a"]
            self.assertEqual(life["status"], "PASS")
            self.assertEqual(
                life["audit_chain_verification"]["status"], "PASS"
            )
            self.assertEqual(len(life["settlement_sha256"]), 64)

    def test_single_total_and_entry_limits_latch_fail_closed(self) -> None:
        cases = (
            ("single", 100, 20, 4, {"large": b"12345"}, "FILE_SIZE"),
            ("total", 5, 20, 5, {"a": b"123", "b": b"456"}, "TOTAL_BYTES"),
            ("entries", 100, 1, 100, {"a": b"", "b": b""}, "ENTRY_LIMIT"),
        )
        for name, total, entries, single, files, code_fragment in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory(
                prefix=f"pmw-workspace-{name}-"
            ) as raw:
                temporary = Path(raw)
                workspace = temporary / "workspace"
                workspace.mkdir()
                for relative, body in files.items():
                    (workspace / relative).write_bytes(body)
                manager = self.make_manager(
                    temporary / "audit",
                    workspace,
                    maximum_total_bytes=total,
                    maximum_entries=entries,
                    maximum_file_bytes=single,
                )
                with self.assertRaisesRegex(WorkspaceQuotaError, code_fragment):
                    manager.audit(life_id="life-a", trigger="TEST_LIMIT")
                with self.assertRaisesRegex(WorkspaceQuotaError, "LATCHED"):
                    manager.audit(life_id="life-a", trigger="TEST_AFTER_LIMIT")
                settlement = manager.close()["life_results"]["life-a"]
                self.assertEqual(settlement["status"], "FAILED_CLOSED")
                self.assertIsNotNone(settlement["first_failure"])

    def test_unexpected_symlink_and_special_file_are_rejected(self) -> None:
        for kind in ("symlink", "fifo"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(
                prefix=f"pmw-workspace-{kind}-"
            ) as raw:
                temporary = Path(raw)
                workspace = temporary / "workspace"
                workspace.mkdir()
                if kind == "symlink":
                    (workspace / "escape").symlink_to(temporary)
                    expected = "UNSAFE_SYMLINK"
                else:
                    os.mkfifo(workspace / "pipe")
                    expected = "SPECIAL_FILE"
                manager = self.make_manager(temporary / "audit", workspace)
                with self.assertRaisesRegex(WorkspaceQuotaError, expected):
                    manager.audit(life_id="life-a", trigger="TEST_UNSAFE")
                manager.close()

    def test_hardlinked_regular_files_are_counted_once_per_name(self) -> None:
        # Ordinary build tooling (autoconf, ar, install) hard-links inside an
        # honest workspace, so a multi-link regular file is recorded, not
        # fatal: each directory entry is charged its full size, which
        # over-counts the shared inode in the quota's favour.
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-hardlink-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            workspace.mkdir()
            (workspace / "a").write_bytes(b"x" * 8)
            os.link(workspace / "a", workspace / "b")
            manager = self.make_manager(temporary / "audit", workspace)

            row = manager.audit(life_id="life-a", trigger="TEST_HARDLINK")
            usage = row["usage"]
            self.assertEqual(row["status"], "PASS")
            self.assertIsNone(row["failure_code"])
            # Both names of the shared inode are observed as hard links.
            self.assertEqual(usage["hardlink_entry_count"], 2)
            self.assertEqual(usage["entry_count"], 2)
            self.assertEqual(usage["regular_file_count"], 2)
            # Conservative over-count: the 8 shared bytes are charged twice.
            self.assertEqual(usage["total_bytes"], 16)
            self.assertEqual(usage["largest_file_bytes"], 8)
            self.assertEqual(usage["churn_event_count"], 0)
            manager.assert_healthy(life_id="life-a")

            # The strict settlement rescan sees the same still-hardlinked
            # tree and passes, with the exact eight-key usage shape and no
            # hardlink observation of its own.
            settlement = manager.settle(life_id="life-a")
            self.assertEqual(settlement["status"], "PASS")
            final = settlement["latest_audit"]
            self.assertEqual(final["trigger"], "SETTLEMENT_FINAL_RESCAN")
            self.assertEqual(final["status"], "PASS")
            self.assertEqual(set(final["usage"]), SETTLEMENT_USAGE_KEYS)
            self.assertEqual(final["usage"]["total_bytes"], 16)
            self.assertEqual(
                settlement["audit_chain_verification"]["status"], "PASS"
            )
            self.assertEqual(
                manager.close()["life_results"]["life-a"]["status"], "PASS"
            )

    def test_workspace_internal_compiler_lock_symlinks_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-internal-link-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            cache = workspace / ".cache" / "clang"
            cache.mkdir(parents=True)
            absolute_target = cache.resolve() / "module.pcm.lock-owner"
            (cache / "module.pcm.lock").symlink_to(absolute_target)
            (cache / "relative.lock").symlink_to("relative.lock-owner")
            manager = self.make_manager(temporary / "audit", workspace)
            with self.assertRaisesRegex(WorkspaceQuotaError, "UNSAFE_SYMLINK"):
                manager.audit(life_id="life-a", trigger="TEST_INTERNAL_LINKS")
            self.assertEqual(
                manager.close()["life_results"]["life-a"]["status"],
                "FAILED_CLOSED",
            )

    def test_relative_and_absolute_workspace_escape_symlinks_are_rejected(self) -> None:
        for target in ("../../outside", None):
            with self.subTest(target=target), tempfile.TemporaryDirectory(
                prefix="pmw-workspace-escape-link-"
            ) as raw:
                temporary = Path(raw)
                workspace = temporary / "workspace"
                nested = workspace / "nested"
                nested.mkdir(parents=True)
                selected = target if target is not None else str(temporary / "outside")
                (nested / "escape").symlink_to(selected)
                manager = self.make_manager(temporary / "audit", workspace)
                with self.assertRaisesRegex(WorkspaceQuotaError, "UNSAFE_SYMLINK"):
                    manager.audit(life_id="life-a", trigger="TEST_ESCAPE_LINK")
                manager.close()

    def test_internal_link_cannot_traverse_frozen_external_package_link(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-link-chain-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            packages = workspace / ".lake" / "packages"
            external = temporary / "external"
            packages.mkdir(parents=True)
            external.mkdir()
            (external / "file").write_bytes(b"outside")
            frozen = packages / "mathlib"
            frozen.symlink_to(external)
            (workspace / "alias").symlink_to(".lake/packages/mathlib/file")
            manager = self.make_manager(
                temporary / "audit",
                workspace,
                allowed_symlinks={".lake/packages/mathlib": str(external)},
            )
            with self.assertRaisesRegex(WorkspaceQuotaError, "UNSAFE_SYMLINK"):
                manager.audit(life_id="life-a", trigger="TEST_LINK_CHAIN")
            manager.close()

    def test_frozen_external_link_must_remain_present_and_exact(self) -> None:
        for mutation in ("missing", "retargeted"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-workspace-frozen-link-"
            ) as raw:
                temporary = Path(raw)
                workspace = temporary / "workspace"
                packages = workspace / ".lake" / "packages"
                external = temporary / "external"
                other = temporary / "other"
                packages.mkdir(parents=True)
                external.mkdir()
                other.mkdir()
                link = packages / "mathlib"
                link.symlink_to(external)
                manager = self.make_manager(
                    temporary / "audit",
                    workspace,
                    allowed_symlinks={".lake/packages/mathlib": str(external)},
                )
                link.unlink()
                if mutation == "retargeted":
                    link.symlink_to(other)
                with self.assertRaisesRegex(
                    WorkspaceQuotaError,
                    "FROZEN_SYMLINK_MISSING|UNSAFE_SYMLINK",
                ):
                    manager.audit(life_id="life-a", trigger="TEST_FROZEN_DRIFT")
                manager.close()

    def test_frozen_external_link_exchange_is_rejected_by_the_next_audit(self) -> None:
        # A single readlink(2) is the complete policy observation: the link is
        # never followed, so an exchange racing that read cannot smuggle a
        # target past the allowlist.  The stable post-exchange state is what
        # the following audit reads, and that latches the life closed.
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-frozen-race-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            packages = workspace / ".lake" / "packages"
            external = temporary / "external"
            other = temporary / "other"
            packages.mkdir(parents=True)
            external.mkdir()
            other.mkdir()
            link = packages / "mathlib"
            link.symlink_to(external)
            manager = self.make_manager(
                temporary / "audit",
                workspace,
                allowed_symlinks={".lake/packages/mathlib": str(external)},
            )
            original_readlink = os.readlink
            exchanged = False

            def racing_readlink(path: object, *args: object, **kwargs: object):
                nonlocal exchanged
                observed = original_readlink(path, *args, **kwargs)
                if not exchanged and path == "mathlib":
                    link.unlink()
                    link.symlink_to(other)
                    exchanged = True
                return observed

            with mock.patch(
                "host.workspace_quota.os.readlink", side_effect=racing_readlink
            ):
                row = manager.audit(life_id="life-a", trigger="TEST_FROZEN_RACE")
            self.assertTrue(exchanged)
            self.assertEqual(row["status"], "PASS")
            self.assertEqual(row["usage"]["allowed_symlink_count"], 1)
            self.assertEqual(row["usage"]["churn_event_count"], 0)
            with self.assertRaisesRegex(WorkspaceQuotaError, "UNSAFE_SYMLINK"):
                manager.audit(life_id="life-a", trigger="TEST_FROZEN_AFTER_RACE")
            self.assertEqual(
                manager.close()["life_results"]["life-a"]["status"],
                "FAILED_CLOSED",
            )

    def test_tampered_audit_chain_is_not_accepted_at_settlement(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-evidence-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            workspace.mkdir()
            manager = self.make_manager(temporary / "audit", workspace)
            manager.audit(life_id="life-a", trigger="TEST_INITIAL")
            log = temporary / "audit" / "life-a.jsonl"
            row = json.loads(log.read_text(encoding="utf-8"))
            row["status"] = "FORGED"
            log.write_text(
                json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                WorkspaceQuotaError, "WORKSPACE_EVIDENCE_INVALID"
            ):
                manager.close()

    def test_live_usage_reports_churn_keys_and_settlement_usage_omits_them(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-churn-keys-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            workspace.mkdir()
            (workspace / "proof.lean").write_bytes(b"abc")
            manager = self.make_manager(temporary / "audit", workspace)

            row = manager.audit(life_id="life-a", trigger="TEST_LIVE_KEYS")
            usage = row["usage"]
            self.assertEqual(row["status"], "PASS")
            self.assertEqual(
                set(usage), SETTLEMENT_USAGE_KEYS | LIVE_ONLY_USAGE_KEYS
            )
            self.assertEqual(usage["hardlink_entry_count"], 0)
            self.assertEqual(usage["churn_event_count"], 0)
            self.assertEqual(usage["churn_unresolved_paths"], [])
            self.assertEqual(usage["churn_details"], [])

            settlement = manager.settle(life_id="life-a")
            self.assertEqual(settlement["status"], "PASS")
            final = settlement["latest_audit"]
            self.assertEqual(final["trigger"], "SETTLEMENT_FINAL_RESCAN")
            self.assertEqual(final["status"], "PASS")
            # host.launch exact-checks this key set on the settlement row.
            self.assertEqual(set(final["usage"]), SETTLEMENT_USAGE_KEYS)
            self.assertEqual(
                settlement["audit_chain_verification"]["status"], "PASS"
            )
            manager.close()

    def test_transient_vanishing_entry_is_churn_evidence_not_a_latch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-vanish-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            workspace.mkdir()
            (workspace / "keep.lean").write_bytes(b"abc")
            (workspace / "ghost.tmp").write_bytes(b"12345")
            manager = self.make_manager(temporary / "audit", workspace)

            with self.scanner_stat(vanishing({"ghost.tmp"})):
                row = manager.audit(life_id="life-a", trigger="TEST_VANISHED")

            usage = row["usage"]
            self.assertEqual(row["status"], "PASS")
            self.assertIsNone(row["failure_code"])
            self.assertGreaterEqual(usage["churn_event_count"], 1)
            self.assertEqual(usage["churn_unresolved_paths"], ["ghost.tmp"])
            self.assertEqual(
                [detail["path"] for detail in usage["churn_details"]],
                ["ghost.tmp", "ghost.tmp"],
            )
            self.assertEqual(
                [
                    detail["reason"].split(":")[0]
                    for detail in usage["churn_details"]
                ],
                ["LSTAT_RETRY", "LSTAT_UNRESOLVED"],
            )
            # The entry was listed a moment ago, so it is still counted; only
            # its unreadable byte size is dropped from this scan.
            self.assertEqual(usage["entry_count"], 2)
            self.assertEqual(usage["regular_file_count"], 1)
            self.assertEqual(usage["total_bytes"], 3)
            manager.assert_healthy(life_id="life-a")
            self.assertEqual(
                manager.close()["life_results"]["life-a"]["status"], "PASS"
            )

    def test_unresolved_open_of_a_listed_file_keeps_its_last_observed_size(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-open-race-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            workspace.mkdir()
            target = workspace / "scratch.bin"
            target.write_bytes(b"x" * 64)
            manager = self.make_manager(temporary / "audit", workspace)
            original_open = os.open

            def racing_open(path: object, *args: object, **kwargs: object):
                if path == "scratch.bin" and "dir_fd" in kwargs:
                    raise FileNotFoundError(errno.ENOENT, "unlinked", path)
                return original_open(path, *args, **kwargs)

            with mock.patch(
                "host.workspace_quota.os.open", side_effect=racing_open
            ):
                row = manager.audit(life_id="life-a", trigger="TEST_OPEN_RACE")

            usage = row["usage"]
            self.assertEqual(row["status"], "PASS")
            self.assertEqual(usage["total_bytes"], 64)
            self.assertEqual(usage["churn_unresolved_paths"], ["scratch.bin"])
            self.assertEqual(
                usage["churn_details"][0]["reason"].split(":")[0],
                "OPEN_FILE_UNRESOLVED",
            )
            manager.close()

    def test_file_replaced_between_lstat_and_open_is_churn_not_fatal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-swap-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            workspace.mkdir()
            (workspace / "swapped.bin").write_bytes(b"y" * 32)
            manager = self.make_manager(temporary / "audit", workspace)

            def hook(name: str, real: Callable[[], os.stat_result]) -> object:
                metadata = real()
                if name == "swapped.bin":
                    return StatView(metadata, inode=metadata.st_ino + 1)
                return metadata

            with self.scanner_stat(hook):
                row = manager.audit(life_id="life-a", trigger="TEST_SWAPPED")

            usage = row["usage"]
            self.assertEqual(row["status"], "PASS")
            self.assertEqual(usage["churn_unresolved_paths"], ["swapped.bin"])
            self.assertEqual(
                usage["churn_details"][0]["reason"], "FILE_REPLACED_DURING_SCAN"
            )
            # Conservative accounting keeps the larger of the two observations.
            self.assertEqual(usage["total_bytes"], 32)
            manager.close()

    def test_size_growth_between_lstat_and_fstat_is_not_a_race(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-growth-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            workspace.mkdir()
            (workspace / "growing.log").write_bytes(b"z" * 40)
            manager = self.make_manager(temporary / "audit", workspace)

            def hook(name: str, real: Callable[[], os.stat_result]) -> object:
                metadata = real()
                if name == "growing.log":
                    # lstat(2) observed the file before a concurrent append.
                    return StatView(metadata, size=10)
                return metadata

            with self.scanner_stat(hook):
                row = manager.audit(life_id="life-a", trigger="TEST_GROWING")

            usage = row["usage"]
            self.assertEqual(row["status"], "PASS")
            self.assertEqual(usage["churn_event_count"], 0)
            self.assertEqual(usage["churn_unresolved_paths"], [])
            # The freshest observation — the fstat(2) of the held descriptor —
            # is what the ceiling is enforced against.
            self.assertEqual(usage["total_bytes"], 40)
            self.assertEqual(usage["largest_file_bytes"], 40)
            self.assertEqual(usage["largest_file_path"], "growing.log")
            manager.close()

    def test_unresolved_frozen_link_is_excused_only_for_that_scan(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-link-race-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            packages = workspace / ".lake" / "packages"
            external = temporary / "external"
            packages.mkdir(parents=True)
            external.mkdir()
            (packages / "mathlib").symlink_to(external, target_is_directory=True)
            manager = self.make_manager(
                temporary / "audit",
                workspace,
                allowed_symlinks={".lake/packages/mathlib": str(external)},
            )

            def hook(name: str, real: Callable[[], str]) -> str:
                if name == "mathlib":
                    raise FileNotFoundError(errno.ENOENT, "unlinked", name)
                return real()

            with self.scanner_readlink(hook):
                row = manager.audit(life_id="life-a", trigger="TEST_LINK_RACE")

            usage = row["usage"]
            self.assertEqual(row["status"], "PASS")
            self.assertEqual(usage["allowed_symlink_count"], 0)
            self.assertEqual(
                usage["churn_unresolved_paths"], [".lake/packages/mathlib"]
            )
            # The completeness check resumes as soon as the path scans again.
            clean = manager.audit(life_id="life-a", trigger="TEST_LINK_STABLE")
            self.assertEqual(clean["usage"]["allowed_symlink_count"], 1)
            self.assertEqual(clean["usage"]["churn_event_count"], 0)
            manager.close()

    def test_same_path_unresolved_across_audits_latches_persistent_race(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-streak-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            workspace.mkdir()
            (workspace / "ghost.tmp").write_bytes(b"")
            manager = self.make_manager(temporary / "audit", workspace)
            limit = workspace_quota._MAX_UNRESOLVED_PATH_STREAK

            with self.scanner_stat(vanishing({"ghost.tmp"})):
                for ordinal in range(limit - 1):
                    row = manager.audit(
                        life_id="life-a", trigger=f"TEST_STREAK_{ordinal}"
                    )
                    self.assertEqual(row["status"], "PASS")
                with self.assertRaises(WorkspaceQuotaError) as raised:
                    manager.audit(life_id="life-a", trigger="TEST_STREAK_LIMIT")

            self.assertEqual(
                raised.exception.code, "WORKSPACE_SCAN_RACE_PERSISTENT"
            )
            with self.assertRaisesRegex(WorkspaceQuotaError, "LATCHED"):
                manager.audit(life_id="life-a", trigger="TEST_AFTER_STREAK")
            with self.assertRaisesRegex(WorkspaceQuotaError, "LATCHED"):
                manager.assert_healthy(life_id="life-a")
            settlement = manager.close()["life_results"]["life-a"]
            self.assertEqual(settlement["status"], "FAILED_CLOSED")
            self.assertEqual(
                settlement["first_failure"]["code"],
                "WORKSPACE_SCAN_RACE_PERSISTENT",
            )

    def test_unresolved_streak_resets_after_one_clean_scan(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-reset-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            workspace.mkdir()
            (workspace / "ghost.tmp").write_bytes(b"")
            manager = self.make_manager(temporary / "audit", workspace)
            limit = workspace_quota._MAX_UNRESOLVED_PATH_STREAK
            racing = {"ghost.tmp"}

            with self.scanner_stat(vanishing(racing)):
                for ordinal in range(limit - 1):
                    row = manager.audit(
                        life_id="life-a", trigger=f"TEST_FIRST_RUN_{ordinal}"
                    )
                    self.assertEqual(row["status"], "PASS")
                racing.clear()
                clean = manager.audit(life_id="life-a", trigger="TEST_CLEAN")
                self.assertEqual(clean["usage"]["churn_event_count"], 0)
                self.assertEqual(clean["usage"]["churn_unresolved_paths"], [])
                racing.add("ghost.tmp")
                for ordinal in range(limit - 1):
                    row = manager.audit(
                        life_id="life-a", trigger=f"TEST_SECOND_RUN_{ordinal}"
                    )
                    self.assertEqual(row["status"], "PASS")

            manager.assert_healthy(life_id="life-a")
            self.assertEqual(
                manager.close()["life_results"]["life-a"]["status"], "PASS"
            )

    def test_per_scan_churn_budget_exhaustion_latches_degraded(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-degraded-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            workspace.mkdir()
            budget = workspace_quota._MAX_CHURN_EVENTS_PER_AUDIT
            ghosts = {f"ghost-{index:03d}.tmp" for index in range(budget)}
            for name in sorted(ghosts):
                (workspace / name).write_bytes(b"")
            manager = self.make_manager(
                temporary / "audit", workspace, maximum_entries=1_000
            )

            with self.scanner_stat(vanishing(ghosts)):
                with self.assertRaises(WorkspaceQuotaError) as raised:
                    manager.audit(life_id="life-a", trigger="TEST_DEGRADED")

            self.assertEqual(raised.exception.code, "WORKSPACE_SCAN_DEGRADED")
            usage = raised.exception.audit["usage"]
            self.assertEqual(usage["churn_event_count"], budget + 1)
            self.assertEqual(
                len(usage["churn_details"]),
                workspace_quota._CHURN_DETAIL_CAP,
            )
            self.assertEqual(
                len(usage["churn_unresolved_paths"]),
                workspace_quota._CHURN_DETAIL_CAP,
            )
            with self.assertRaisesRegex(WorkspaceQuotaError, "LATCHED"):
                manager.audit(life_id="life-a", trigger="TEST_AFTER_DEGRADED")
            settlement = manager.close()["life_results"]["life-a"]
            self.assertEqual(settlement["status"], "FAILED_CLOSED")
            self.assertEqual(
                settlement["first_failure"]["code"], "WORKSPACE_SCAN_DEGRADED"
            )

    def test_non_transient_scan_error_latches_scan_failed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-denied-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            workspace.mkdir()
            (workspace / "blocked.bin").write_bytes(b"abc")
            manager = self.make_manager(temporary / "audit", workspace)

            with self.scanner_stat(denying({"blocked.bin"})):
                with self.assertRaises(WorkspaceQuotaError) as raised:
                    manager.audit(life_id="life-a", trigger="TEST_DENIED")

            self.assertEqual(raised.exception.code, "WORKSPACE_SCAN_FAILED")
            self.assertEqual(raised.exception.audit["usage"]["churn_event_count"], 0)
            with self.assertRaisesRegex(WorkspaceQuotaError, "LATCHED"):
                manager.assert_healthy(life_id="life-a")
            self.assertEqual(
                manager.close()["life_results"]["life-a"]["status"],
                "FAILED_CLOSED",
            )

    def test_settlement_rescan_is_strict_about_every_race(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-strict-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            workspace.mkdir()
            (workspace / "ghost.tmp").write_bytes(b"")
            manager = self.make_manager(temporary / "audit", workspace)

            with self.scanner_stat(vanishing({"ghost.tmp"})):
                live = manager.audit(life_id="life-a", trigger="TEST_LIVE_RACE")
                self.assertEqual(live["status"], "PASS")
                with self.assertRaises(WorkspaceQuotaError) as raised:
                    manager.audit(
                        life_id="life-a",
                        trigger="TEST_STRICT_RACE",
                        strict=True,
                    )

            self.assertEqual(raised.exception.code, "WORKSPACE_SCAN_RACE")
            # No live-only churn evidence may reach a strict usage record.
            self.assertEqual(
                set(raised.exception.audit["usage"]), SETTLEMENT_USAGE_KEYS
            )
            with self.assertRaisesRegex(WorkspaceQuotaError, "LATCHED"):
                manager.assert_healthy(life_id="life-a")
            settlement = manager.close()["life_results"]["life-a"]
            self.assertEqual(settlement["status"], "FAILED_CLOSED")
            self.assertEqual(
                settlement["first_failure"]["code"], "WORKSPACE_SCAN_RACE"
            )

    def test_concurrent_scratch_churn_does_not_latch_live_audits(self) -> None:
        # This is the shape the race-tolerant live scan exists for: a compute
        # job rewriting scratch state while the host polls the workspace.  The
        # audits must all pass and no escalation may trigger; the per-audit
        # churn observed here is a couple of events, orders of magnitude below
        # the degradation budget.  (This was red on APFS while the scanner
        # still rejected every st_nlink != 1: an entry unlinked after
        # scandir(3) listed it lstats successfully with st_nlink == 0.  Only
        # st_nlink > 1 is now noticed, and it is recorded rather than fatal.)
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-live-churn-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            scratch = workspace / "scratch"
            scratch.mkdir(parents=True)
            manager = self.make_manager(
                temporary / "audit",
                workspace,
                maximum_total_bytes=8_000_000,
                maximum_entries=4_096,
                maximum_file_bytes=1_000_000,
            )
            stop = threading.Event()
            churn_faults: list[BaseException] = []

            def churn() -> None:
                choice = random.Random(20260815)
                names = [f"scratch-{index:02d}.tmp" for index in range(12)]
                try:
                    while not stop.is_set():
                        choice.shuffle(names)
                        for name in names:
                            path = scratch / name
                            path.write_bytes(b"x" * 64)
                            moved = path.with_suffix(".moved")
                            os.replace(path, moved)
                            os.unlink(moved)
                except BaseException as exc:  # reported on the test thread
                    churn_faults.append(exc)

            worker = threading.Thread(target=churn, daemon=True)
            worker.start()
            try:
                for ordinal in range(200):
                    row = manager.audit(
                        life_id="life-a", trigger=f"TEST_LIVE_CHURN_{ordinal:03d}"
                    )
                    self.assertEqual(row["status"], "PASS", ordinal)
                    usage = row["usage"]
                    self.assertLessEqual(
                        usage["churn_event_count"],
                        workspace_quota._MAX_CHURN_EVENTS_PER_AUDIT,
                    )
                    self.assertLessEqual(
                        len(usage["churn_details"]),
                        workspace_quota._CHURN_DETAIL_CAP,
                    )
            finally:
                stop.set()
                worker.join(timeout=30)

            self.assertEqual(churn_faults, [])
            self.assertFalse(worker.is_alive())
            self.assertEqual(
                manager.summary(life_id="life-a")["status"], "ACTIVE"
            )
            # The quiet settlement rescan is strict and must still pass.
            self.assertEqual(
                manager.close()["life_results"]["life-a"]["status"], "PASS"
            )

    def test_unexpected_scanner_fault_is_evidenced_and_latched(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-workspace-scan-fault-") as raw:
            temporary = Path(raw)
            workspace = temporary / "workspace"
            workspace.mkdir()
            manager = self.make_manager(temporary / "audit", workspace)
            with mock.patch.object(manager, "_scan", side_effect=OSError("fault")):
                with self.assertRaisesRegex(
                    WorkspaceQuotaError, "WORKSPACE_SCAN_FAILED"
                ):
                    manager.audit(life_id="life-a", trigger="TEST_FAULT")
            with self.assertRaisesRegex(WorkspaceQuotaError, "LATCHED"):
                manager.assert_healthy(life_id="life-a")
            self.assertEqual(
                manager.close()["life_results"]["life-a"]["status"],
                "FAILED_CLOSED",
            )


if __name__ == "__main__":
    unittest.main()
