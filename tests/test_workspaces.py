from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from host.workspaces import WorkspaceError, prepare_workspaces


ROOT = Path(__file__).resolve().parents[1]
PACKAGE_SOURCE = Path("/Users/ycz/Documents/loogle/.lake/packages")
MATHLIB_COMMIT = "3218e4a7b146eea135d23dbeccdf73f7a1921a32"
COMPUTE_KIT_IDENTITY = {
    "schema": "PMW_FRONTIER_COMPUTE_KIT_PIN_1",
    "manifest_sha256": "1" * 64,
    "runtime_tree_sha256": "2" * 64,
}


class WorkspacePreparationTests(unittest.TestCase):
    def test_prepares_two_isolated_offline_lean_projects(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-frontier-workspaces-") as raw:
            workspaces, receipt = prepare_workspaces(
                root=Path(raw) / "lives",
                life_ids=("life-a", "life-b"),
                template=ROOT / "workspace-template",
                package_source=PACKAGE_SOURCE,
                mathlib_commit=MATHLIB_COMMIT,
                compute_kit_identity=COMPUTE_KIT_IDENTITY,
            )
            self.assertEqual(set(workspaces), {"life-a", "life-b"})
            self.assertNotEqual(workspaces["life-a"], workspaces["life-b"])
            self.assertEqual(receipt["schema"], "PMW_FRONTIER_WORKSPACE_PREPARATION_2")
            self.assertEqual(receipt["compute_kit"], COMPUTE_KIT_IDENTITY)
            self.assertEqual(len(receipt["receipt_sha256"]), 64)

            for workspace in workspaces.values():
                package_links = workspace / ".lake" / "packages"
                self.assertEqual(
                    {item.name for item in package_links.iterdir()},
                    set(receipt["package_names"]),
                )
                self.assertTrue(all(item.is_symlink() for item in package_links.iterdir()))
            workspace = workspaces["life-a"]
            probe = workspace / "Research" / "OfflineProbe.lean"
            probe.write_text(
                "import Mathlib.Tactic\nexample : (1 : Nat) + 1 = 2 := by norm_num\n",
                encoding="utf-8",
            )
            completed = subprocess.run(
                ["/Users/ycz/.elan/bin/lake", "env", "lean", "Research/OfflineProbe.lean"],
                cwd=workspace,
                env={
                    "HOME": str(workspace / ".home"),
                    "TMPDIR": str(workspace / ".tmp"),
                    "PATH": "/Users/ycz/.elan/bin:/usr/bin:/bin",
                    "ELAN_HOME": "/Users/ycz/.elan",
                    "LANG": "C.UTF-8",
                    "LC_ALL": "C.UTF-8",
                },
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=120,
                check=False,
            )
            self.assertEqual(
                completed.returncode,
                0,
                completed.stderr.decode("utf-8", errors="replace"),
            )

    def test_rejects_template_symlink_and_mathlib_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-frontier-workspaces-") as raw:
            temporary = Path(raw)
            template = temporary / "template"
            template.mkdir()
            (template / "escape").symlink_to(ROOT / "README.md")
            with self.assertRaisesRegex(WorkspaceError, "UNSAFE_WORKSPACE_TEMPLATE"):
                prepare_workspaces(
                    root=temporary / "lives-a",
                    life_ids=("life-a",),
                    template=template,
                    package_source=PACKAGE_SOURCE,
                    mathlib_commit=MATHLIB_COMMIT,
                    compute_kit_identity=COMPUTE_KIT_IDENTITY,
                )
            with self.assertRaisesRegex(WorkspaceError, "MATHLIB_COMMIT_DRIFT"):
                prepare_workspaces(
                    root=temporary / "lives-b",
                    life_ids=("life-a",),
                    template=ROOT / "workspace-template",
                    package_source=PACKAGE_SOURCE,
                    mathlib_commit="0" * 40,
                    compute_kit_identity=COMPUTE_KIT_IDENTITY,
                )


if __name__ == "__main__":
    unittest.main()
