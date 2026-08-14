from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from host.workspace_quota import (
    WorkspaceQuotaError,
    WorkspaceQuotaLimits,
    WorkspaceQuotaManager,
)


class WorkspaceQuotaTests(unittest.TestCase):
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

    def test_unexpected_symlink_fifo_and_hardlink_are_rejected(self) -> None:
        for kind in ("symlink", "fifo", "hardlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(
                prefix=f"pmw-workspace-{kind}-"
            ) as raw:
                temporary = Path(raw)
                workspace = temporary / "workspace"
                workspace.mkdir()
                if kind == "symlink":
                    (workspace / "escape").symlink_to(temporary)
                    expected = "UNSAFE_SYMLINK"
                elif kind == "fifo":
                    os.mkfifo(workspace / "pipe")
                    expected = "SPECIAL_FILE"
                else:
                    (workspace / "a").write_bytes(b"x")
                    os.link(workspace / "a", workspace / "b")
                    expected = "HARDLINK"
                manager = self.make_manager(temporary / "audit", workspace)
                with self.assertRaisesRegex(WorkspaceQuotaError, expected):
                    manager.audit(life_id="life-a", trigger="TEST_UNSAFE")
                manager.close()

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
