from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "frontier_choice_verifier_preflight", ROOT / "scripts" / "verifier_preflight.py"
)
assert SPEC is not None and SPEC.loader is not None
preflight = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = preflight
SPEC.loader.exec_module(preflight)


class VerifierPreflightTests(unittest.TestCase):
    def test_all_active_verifiers_and_red_team_suites_pass_without_writing(self) -> None:
        manifest = json.loads((ROOT / "campaign.json").read_text(encoding="utf-8"))
        receipt_root = ROOT / manifest["authority"]["verifier_receipt_directory"]
        before = sorted(receipt_root.glob("*.json")) if receipt_root.exists() else []
        receipts = preflight.run(write=False)
        after = sorted(receipt_root.glob("*.json")) if receipt_root.exists() else []

        projection = json.loads(
            (ROOT / manifest["portfolio"]["projection_path"]).read_text(encoding="utf-8")
        )
        self.assertEqual(
            [row["target_id"] for row in receipts],
            [row["target_id"] for row in projection["targets"]],
        )
        self.assertEqual(before, after)
        for receipt, target in zip(receipts, projection["targets"], strict=True):
            self.assertEqual(receipt["status"], "PASS")
            self.assertEqual(receipt["target_card_sha256"], target["target_card_sha256"])
            self.assertEqual(
                receipt["evaluator"]["artifact_sha256"],
                target["verification_contract"]["manifest_sha256"],
            )
            self.assertEqual(receipt["red_team"]["status"], "PASS")

        source = Path(manifest["source_pins"]["agent_math_frontier"]["path"])
        status = subprocess.run(
            ["/usr/bin/git", "-C", str(source), "status", "--porcelain=v1", "--untracked-files=all"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(status.stdout, b"")


if __name__ == "__main__":
    unittest.main()
