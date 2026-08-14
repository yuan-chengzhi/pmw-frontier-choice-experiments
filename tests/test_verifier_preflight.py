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
    def test_all_fourteen_manifests_pass_apparatus_preflight_without_writing(self) -> None:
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
        self.assertEqual(len(receipts), 14)
        self.assertEqual(before, after)
        for receipt, target in zip(receipts, projection["targets"], strict=True):
            self.assertEqual(receipt["status"], "PASS")
            self.assertEqual(
                receipt["schema"], "PMW_FRONTIER_VERIFIER_READINESS_RECEIPT_2"
            )
            self.assertEqual(receipt["target_card_sha256"], target["target_card_sha256"])
            self.assertEqual(
                receipt["evaluator"]["artifact_sha256"],
                target["verification_contract"]["manifest_sha256"],
            )
            self.assertEqual(
                receipt["evaluator"]["assurance_scope"],
                "MANIFEST_INTEGRITY_AND_OFFLINE_EXECUTION",
            )
            self.assertEqual(
                receipt["portfolio_assurance"],
                {
                    field: target[field]
                    for field in (
                        "portfolio_role",
                        "strict_stage",
                        "formalization_level",
                        "hard_gates",
                        "claim_scope",
                        "verification_mode",
                    )
                },
            )

        source = Path(manifest["source_pins"]["agent_math_frontier"]["path"])
        status = subprocess.run(
            ["/usr/bin/git", "-C", str(source), "status", "--porcelain=v1", "--untracked-files=all"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(status.stdout, b"")

    def test_only_the_frozen_three_carry_independent_red_team_pass(self) -> None:
        receipts = preflight.run(write=False)
        passed = {
            row["target_id"]
            for row in receipts
            if row["independent_red_team"]["status"] == "PASS"
        }
        self.assertEqual(passed, set(preflight.AUDITED_RED_TEAM))
        self.assertEqual(len(passed), 3)
        for row in receipts:
            red_team = row["independent_red_team"]
            if row["target_id"] in passed:
                self.assertEqual(row["portfolio_assurance"]["portfolio_role"], "audited_active")
                self.assertIsInstance(red_team["independent_reviewer"], str)
                self.assertRegex(red_team["test_vector_sha256"], r"^[0-9a-f]{64}$")
                self.assertEqual(
                    row["passing_candidate_claim_ceiling"],
                    preflight.AUDITED_PASS_CEILING,
                )
            else:
                self.assertEqual(
                    row["portfolio_assurance"]["portfolio_role"],
                    "experimental_active",
                )
                self.assertEqual(red_team, {
                    "status": "NOT_PERFORMED",
                    "independent_reviewer": None,
                    "test_vector_sha256": None,
                    "source_receipt_path": None,
                    "source_receipt_sha256": None,
                })
                self.assertEqual(
                    row["passing_candidate_claim_ceiling"],
                    "EXACT_FROZEN_PREDICATE_ACCEPTED_NOT_STRICT_RESEARCH_CONCLUSION",
                )


if __name__ == "__main__":
    unittest.main()
