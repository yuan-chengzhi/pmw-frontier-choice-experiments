from __future__ import annotations

import errno
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from host.runtime_cache_quota import (
    RuntimeCacheQuotaError,
    RuntimeCacheQuotaManager,
)
from host.workspace_quota import WorkspaceQuotaLimits


class RuntimeCacheQuotaTests(unittest.TestCase):
    def make_manager(
        self,
        root: Path,
        cache: Path,
        *,
        maximum_total_bytes: int = 16 * 1024 * 1024,
        maximum_entries: int = 10_000,
        maximum_file_bytes: int = 8 * 1024 * 1024,
        maximum_depth: int = 64,
    ) -> RuntimeCacheQuotaManager:
        return RuntimeCacheQuotaManager(
            audit_root=root,
            cache_roots={"life-a": cache},
            limits=WorkspaceQuotaLimits(
                maximum_total_bytes=maximum_total_bytes,
                maximum_entries=maximum_entries,
                maximum_file_bytes=maximum_file_bytes,
                maximum_depth=maximum_depth,
                audit_interval_seconds=0.05,
            ),
        )

    @staticmethod
    def cache_root(root: Path) -> Path:
        cache = root / "cache"
        cache.mkdir(mode=0o700)
        os.chmod(cache, 0o700)
        return cache

    def test_symlinks_are_counted_but_never_followed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-cache-links-") as raw:
            root = Path(raw)
            cache = self.cache_root(root)
            outside = root / "outside"
            outside.write_bytes(b"x" * 1_000_000)
            (cache / "small").write_bytes(b"abc")
            (cache / "compiler.lock").symlink_to(outside)
            manager = self.make_manager(root / "audit", cache)
            row = manager.audit(life_id="life-a", trigger="TEST_LINK")
            self.assertEqual(row["status"], "PASS")
            self.assertEqual(row["usage"]["total_bytes"], 3)
            self.assertEqual(row["usage"]["symlink_count"], 1)
            self.assertEqual(manager.close()["life_results"]["life-a"]["status"], "PASS")

    def test_root_symlink_is_rejected_and_identity_replacement_latches(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-cache-root-") as raw:
            root = Path(raw)
            cache = self.cache_root(root)
            alias = root / "cache-alias"
            alias.symlink_to(cache)
            with self.assertRaisesRegex(
                RuntimeCacheQuotaError, "RUNTIME_CACHE_INVALID_CONFIG"
            ):
                self.make_manager(root / "audit-symlink", alias)

            manager = self.make_manager(root / "audit-identity", cache)
            manager.audit(life_id="life-a", trigger="ROOT_INITIAL")
            cache.rename(root / "cache-original")
            cache.mkdir(mode=0o700)
            os.chmod(cache, 0o700)
            with self.assertRaisesRegex(
                RuntimeCacheQuotaError, "RUNTIME_CACHE_ROOT_DRIFT"
            ) as raised:
                manager.audit(life_id="life-a", trigger="ROOT_REPLACED")
            self.assertEqual(
                set(raised.exception.audit["usage"]),
                {
                    "total_bytes", "entry_count", "regular_file_count",
                    "directory_count", "symlink_count",
                    "hardlink_entry_count", "largest_file_bytes",
                    "largest_file_path", "churn_event_count",
                    "tree_metadata_sha256",
                },
            )
            settlement = manager.close()["life_results"]["life-a"]
            self.assertEqual(settlement["status"], "FAILED_CLOSED")
            self.assertEqual(
                settlement["first_failure"]["code"],
                "RUNTIME_CACHE_ROOT_DRIFT",
            )

    def test_directory_replacement_is_rescanned_and_latches_hidden_large_file(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-cache-dir-race-") as raw:
            root = Path(raw)
            cache = self.cache_root(root)
            selected = cache / "modules"
            selected.mkdir()
            manager = self.make_manager(
                root / "audit",
                cache,
                maximum_total_bytes=100,
                maximum_entries=20,
                maximum_file_bytes=4,
                maximum_depth=8,
            )
            original_open = os.open
            replaced = False

            def racing_open(path: object, *args: object, **kwargs: object) -> int:
                nonlocal replaced
                if path == "modules" and not replaced:
                    selected.rename(cache / "modules-old")
                    selected.mkdir()
                    (selected / "large.pcm").write_bytes(b"12345")
                    replaced = True
                return original_open(path, *args, **kwargs)

            with mock.patch(
                "host.runtime_cache_quota.os.open", side_effect=racing_open
            ), self.assertRaisesRegex(
                RuntimeCacheQuotaError, "RUNTIME_CACHE_FILE_SIZE_EXCEEDED"
            ):
                manager.audit(life_id="life-a", trigger="DIR_REPLACEMENT")
            self.assertTrue(replaced)
            self.assertEqual(
                manager.close()["life_results"]["life-a"]["status"],
                "FAILED_CLOSED",
            )

    def test_regular_to_fifo_race_is_nonblocking_and_latches_audit_failure(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-cache-fifo-") as raw:
            root = Path(raw)
            cache = self.cache_root(root)
            selected = cache / "module.lock"
            selected.write_bytes(b"lock")
            manager = self.make_manager(root / "audit", cache)
            original_open = os.open
            replaced = False

            def racing_open(path: object, flags: int, *args: object, **kwargs: object) -> int:
                nonlocal replaced
                if path == "module.lock" and not replaced:
                    self.assertNotEqual(flags & os.O_NONBLOCK, 0)
                    selected.unlink()
                    os.mkfifo(selected, mode=0o600)
                    replaced = True
                return original_open(path, flags, *args, **kwargs)

            with mock.patch(
                "host.runtime_cache_quota.os.open", side_effect=racing_open
            ), self.assertRaisesRegex(
                RuntimeCacheQuotaError, "RUNTIME_CACHE_SPECIAL_FILE_REJECTED"
            ) as first:
                manager.audit(life_id="life-a", trigger="FIFO_RACE")
            self.assertTrue(replaced)
            self.assertFalse(first.exception.is_limit_exceeded)
            with self.assertRaisesRegex(
                RuntimeCacheQuotaError, "RUNTIME_CACHE_QUOTA_LATCHED"
            ) as latched:
                manager.audit(life_id="life-a", trigger="FIFO_LATCHED")
            self.assertFalse(latched.exception.is_limit_exceeded)
            manager.close()

    def test_symlink_to_oversize_regular_race_is_restat_and_latched(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-cache-link-race-") as raw:
            root = Path(raw)
            cache = self.cache_root(root)
            selected = cache / "module.lock"
            selected.symlink_to("module.owner")
            manager = self.make_manager(
                root / "audit",
                cache,
                maximum_total_bytes=100,
                maximum_entries=20,
                maximum_file_bytes=4,
                maximum_depth=8,
            )
            original_readlink = os.readlink
            replaced = False

            def racing_readlink(path: object, *args: object, **kwargs: object) -> str:
                nonlocal replaced
                if path == "module.lock" and not replaced:
                    selected.unlink()
                    selected.write_bytes(b"12345")
                    replaced = True
                    raise OSError(errno.EINVAL, "entry replaced")
                return original_readlink(path, *args, **kwargs)

            with mock.patch(
                "host.runtime_cache_quota.os.readlink",
                side_effect=racing_readlink,
            ), self.assertRaisesRegex(
                RuntimeCacheQuotaError, "RUNTIME_CACHE_FILE_SIZE_EXCEEDED"
            ):
                manager.audit(life_id="life-a", trigger="LINK_FILE_RACE")
            self.assertTrue(replaced)
            manager.close()

    def test_transient_scandir_error_gets_bounded_whole_tree_retry(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-cache-scandir-") as raw:
            root = Path(raw)
            cache = self.cache_root(root)
            (cache / "stable.pcm").write_bytes(b"123")
            manager = self.make_manager(root / "audit", cache)
            original_scandir = os.scandir
            attempts = 0

            def racing_scandir(path: object):
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    raise OSError(errno.ENOENT, "transient directory churn")
                return original_scandir(path)

            with mock.patch(
                "host.runtime_cache_quota.os.scandir",
                side_effect=racing_scandir,
            ):
                row = manager.audit(life_id="life-a", trigger="SCANDIR_RETRY")
            self.assertEqual(row["status"], "PASS")
            self.assertGreaterEqual(row["usage"]["churn_event_count"], 1)
            self.assertEqual(row["usage"]["total_bytes"], 3)
            manager.close()

    def test_settlement_linearizes_against_later_audits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-cache-settle-") as raw:
            root = Path(raw)
            cache = self.cache_root(root)
            manager = self.make_manager(root / "audit", cache)
            manager.audit(life_id="life-a", trigger="BEFORE_SETTLE")
            settlement = manager.settle(life_id="life-a")
            with self.assertRaisesRegex(
                RuntimeCacheQuotaError, "RUNTIME_CACHE_LIFE_SETTLED"
            ):
                manager.audit(life_id="life-a", trigger="AFTER_SETTLE")
            verification = manager.verify_audit_chain(life_id="life-a")
            self.assertEqual(
                verification["audit_count"], settlement["audit_count"]
            )
            aggregate = manager.close()
            self.assertEqual(
                aggregate["life_results"]["life-a"]["audit_chain_head"],
                settlement["audit_chain_head"],
            )

    def test_concurrent_create_grow_delete_and_symlink_churn_is_not_fatal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-cache-churn-") as raw:
            root = Path(raw)
            cache = self.cache_root(root)
            active = cache / "modules"
            active.mkdir()
            manager = self.make_manager(root / "audit", cache)
            stop = threading.Event()
            started = threading.Event()

            def churn() -> None:
                started.set()
                generation = 0
                while not stop.is_set():
                    temporary = active / f"module-{generation % 4}.tmp"
                    lock = active / f"module-{generation % 4}.lock"
                    try:
                        with temporary.open("wb") as stream:
                            for _ in range(8):
                                stream.write(os.urandom(16_384))
                                stream.flush()
                        temporary.unlink(missing_ok=True)
                        lock.unlink(missing_ok=True)
                        lock.symlink_to(f"module-{generation % 4}.owner")
                        lock.unlink(missing_ok=True)
                    except OSError:
                        pass
                    generation += 1

            worker = threading.Thread(target=churn, daemon=False)
            worker.start()
            self.assertTrue(started.wait(1))
            try:
                for ordinal in range(300):
                    row = manager.audit(
                        life_id="life-a", trigger=f"CHURN_POLL:{ordinal}"
                    )
                    self.assertEqual(row["status"], "PASS")
            finally:
                stop.set()
                worker.join(timeout=5)
            self.assertFalse(worker.is_alive())
            final = manager.audit(life_id="life-a", trigger="CHURN_FINAL")
            self.assertEqual(final["status"], "PASS")
            settlement = manager.close()["life_results"]["life-a"]
            self.assertEqual(settlement["status"], "PASS")
            self.assertIsNone(settlement["first_failure"])
            self.assertGreater(settlement["audit_count"], 300)

    def test_file_growth_between_stat_and_open_is_conservatively_counted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-cache-growth-") as raw:
            root = Path(raw)
            cache = self.cache_root(root)
            selected = cache / "module.pcm"
            selected.write_bytes(b"a")
            manager = self.make_manager(root / "audit", cache)
            original_open = os.open
            grew = False

            def racing_open(path: object, *args: object, **kwargs: object) -> int:
                nonlocal grew
                if path == "module.pcm" and not grew:
                    with selected.open("ab") as stream:
                        stream.write(b"b" * 4_095)
                    grew = True
                return original_open(path, *args, **kwargs)

            with mock.patch(
                "host.runtime_cache_quota.os.open", side_effect=racing_open
            ):
                row = manager.audit(life_id="life-a", trigger="TEST_GROWTH")
            self.assertTrue(grew)
            self.assertEqual(row["status"], "PASS")
            self.assertGreaterEqual(row["usage"]["total_bytes"], 4_096)
            self.assertGreaterEqual(row["usage"]["churn_event_count"], 1)
            manager.close()

    def test_total_entry_file_and_depth_violations_latch(self) -> None:
        cases = ("file", "total", "entries", "depth")
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory(
                prefix=f"pmw-runtime-cache-limit-{case}-"
            ) as raw:
                root = Path(raw)
                cache = self.cache_root(root)
                if case == "file":
                    (cache / "large").write_bytes(b"x" * 5)
                    arguments = dict(
                        maximum_total_bytes=100,
                        maximum_entries=10,
                        maximum_file_bytes=4,
                        maximum_depth=8,
                    )
                    fragment = "FILE_SIZE"
                elif case == "total":
                    (cache / "a").write_bytes(b"123")
                    (cache / "b").write_bytes(b"456")
                    arguments = dict(
                        maximum_total_bytes=5,
                        maximum_entries=10,
                        maximum_file_bytes=5,
                        maximum_depth=8,
                    )
                    fragment = "TOTAL_BYTES"
                elif case == "entries":
                    (cache / "a").touch()
                    (cache / "b").touch()
                    arguments = dict(
                        maximum_total_bytes=100,
                        maximum_entries=1,
                        maximum_file_bytes=100,
                        maximum_depth=8,
                    )
                    fragment = "ENTRY_LIMIT"
                else:
                    (cache / "a" / "b").mkdir(parents=True)
                    arguments = dict(
                        maximum_total_bytes=100,
                        maximum_entries=10,
                        maximum_file_bytes=100,
                        maximum_depth=1,
                    )
                    fragment = "DEPTH_LIMIT"
                manager = self.make_manager(root / "audit", cache, **arguments)
                with self.assertRaisesRegex(RuntimeCacheQuotaError, fragment):
                    manager.audit(life_id="life-a", trigger="TEST_LIMIT")
                with self.assertRaisesRegex(RuntimeCacheQuotaError, "LATCHED"):
                    manager.assert_healthy(life_id="life-a")
                settlement = manager.close()["life_results"]["life-a"]
                self.assertEqual(settlement["status"], "FAILED_CLOSED")
                self.assertIsNotNone(settlement["first_failure"])

    def test_hardlink_aliases_are_independently_charged(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-cache-hardlink-") as raw:
            root = Path(raw)
            cache = self.cache_root(root)
            first = cache / "lock-owner"
            first.write_bytes(b"1234")
            os.link(first, cache / "lock")
            manager = self.make_manager(root / "audit", cache)
            row = manager.audit(life_id="life-a", trigger="TEST_HARDLINK")
            self.assertEqual(row["status"], "PASS")
            self.assertEqual(row["usage"]["total_bytes"], 8)
            self.assertEqual(row["usage"]["hardlink_entry_count"], 2)
            manager.close()

    @unittest.skipUnless(
        shutil.which("clang") is not None,
        "clang is unavailable",
    )
    def test_real_clang_module_cache_survives_concurrent_audits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-cache-clang-") as raw:
            root = Path(raw)
            cache = self.cache_root(root)
            source = root / "smoke.m"
            source.write_text(
                "@import Foundation;\nint pmw_cache_smoke(void) { return 42; }\n",
                encoding="utf-8",
            )
            manager = self.make_manager(
                root / "audit",
                cache,
                maximum_total_bytes=1_073_741_824,
                maximum_entries=100_000,
                maximum_file_bytes=67_108_864,
                maximum_depth=256,
            )
            command = (
                str(shutil.which("clang")),
                "-fmodules",
                "-fimplicit-module-maps",
                f"-fmodules-cache-path={cache / 'clang-module-cache'}",
                "-fsyntax-only",
                str(source),
            )
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            audit_count = 0
            try:
                while process.poll() is None:
                    manager.audit(life_id="life-a", trigger="CLANG_ACTIVE_POLL")
                    audit_count += 1
                    time.sleep(0.01)
                stdout, stderr = process.communicate(timeout=5)
            except BaseException:
                process.kill()
                process.communicate(timeout=5)
                raise
            if process.returncode != 0 and (
                b"Foundation" in stderr or b"module" in stderr.lower()
            ):
                self.skipTest(
                    "local Apple SDK/Foundation module is unavailable: "
                    + stderr[:300].decode("utf-8", errors="replace")
                )
            self.assertEqual(
                process.returncode,
                0,
                (stdout + stderr).decode("utf-8", errors="replace"),
            )
            self.assertGreater(audit_count, 0)
            final = manager.audit(life_id="life-a", trigger="CLANG_FINAL")
            self.assertEqual(final["status"], "PASS")
            self.assertGreater(final["usage"]["regular_file_count"], 0)
            self.assertEqual(manager.close()["life_results"]["life-a"]["status"], "PASS")

    @unittest.skipUnless(
        shutil.which("swiftc") is not None,
        "swiftc is unavailable",
    )
    def test_real_swift_module_cache_survives_concurrent_audits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-cache-swift-") as raw:
            root = Path(raw)
            cache = self.cache_root(root)
            source = root / "smoke.swift"
            source.write_text(
                "import Foundation\n"
                "let pmwCacheSmoke = Date(timeIntervalSince1970: 0)\n",
                encoding="utf-8",
            )
            manager = self.make_manager(
                root / "audit",
                cache,
                maximum_total_bytes=1_073_741_824,
                maximum_entries=100_000,
                maximum_file_bytes=67_108_864,
                maximum_depth=256,
            )
            command = (
                str(shutil.which("swiftc")),
                "-typecheck",
                "-module-cache-path",
                str(cache / "swift-module-cache"),
                str(source),
            )
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            audit_count = 0
            try:
                while process.poll() is None:
                    manager.audit(life_id="life-a", trigger="SWIFT_ACTIVE_POLL")
                    audit_count += 1
                    time.sleep(0.01)
                stdout, stderr = process.communicate(timeout=5)
            except BaseException:
                process.kill()
                process.communicate(timeout=5)
                raise
            if process.returncode != 0 and (
                b"Foundation" in stderr or b"module" in stderr.lower()
            ):
                self.skipTest(
                    "local Swift SDK/Foundation module is unavailable: "
                    + stderr[:300].decode("utf-8", errors="replace")
                )
            self.assertEqual(
                process.returncode,
                0,
                (stdout + stderr).decode("utf-8", errors="replace"),
            )
            self.assertGreater(audit_count, 0)
            final = manager.audit(life_id="life-a", trigger="SWIFT_FINAL")
            self.assertEqual(final["status"], "PASS")
            self.assertGreater(final["usage"]["regular_file_count"], 0)
            self.assertEqual(
                manager.close()["life_results"]["life-a"]["status"], "PASS"
            )


if __name__ == "__main__":
    unittest.main()
