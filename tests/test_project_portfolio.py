from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CAMPAIGN = json.loads((ROOT / "campaign.json").read_bytes())
AMF_ROOT = Path(CAMPAIGN["source_pins"]["agent_math_frontier"]["path"])
SPEC = importlib.util.spec_from_file_location(
    "project_portfolio", ROOT / "scripts" / "project_portfolio.py"
)
assert SPEC is not None and SPEC.loader is not None
project_portfolio = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = project_portfolio
SPEC.loader.exec_module(project_portfolio)


def git(root: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["/usr/bin/git", "-C", str(root), *arguments],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        env={
            "PATH": "/usr/bin:/bin",
            "LANG": "C",
            "LC_ALL": "C",
            "GIT_AUTHOR_NAME": "projection fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "projection fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        },
    )
    return completed.stdout.decode("utf-8", errors="strict").strip()


def json_bytes(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()


class ExperimentalSourceFixture:
    problem_id = "fixture-target"
    verifier_id = "amf.fixture.exact.v1"
    verification_mode = "fixture_exact"

    def __init__(
        self,
        root: Path,
        *,
        candidate_v2: bool = False,
        wrong_target_binding: bool = False,
        wrong_registry_hash: bool = False,
        wrong_source_artifact: bool = False,
        mismatched_role_stage: bool = False,
        wrong_problem_hash: bool = False,
    ) -> None:
        self.root = root
        root.mkdir()
        git(root, "init", "-q")

        check_path = f"verifiers/{self.verifier_id}/check.py"
        self.write_raw(check_path, b"#!/usr/bin/env python3\nprint('fixture')\n")
        artifact_binding = self.binding(check_path)
        if wrong_source_artifact:
            artifact_binding["sha256"] = "0" * 64
        manifest_path = f"verifiers/{self.verifier_id}/manifest.json"
        manifest = {
            "schema": "AMF_VERIFIER_MANIFEST_1",
            "verifier_id": self.verifier_id,
            "binds_verification_mode": self.verification_mode,
            "version": "v1",
            "command": [check_path, "{candidate_path}"],
            "working_directory": ".",
            "timeout_seconds": 60,
            "maximum_output_bytes": 4096,
            "network": False,
            "source_artifacts": [artifact_binding],
        }
        self.write_json(manifest_path, manifest)
        registry = {
            "schema": "AMF_VERIFIER_REGISTRY_1",
            "verifiers": [{
                "verifier_id": self.verifier_id,
                "protocol": "AMF_VERIFIER_PROTOCOL_1",
                "manifest": self.binding(manifest_path),
            }],
        }
        self.write_json("data/verifiers.json", registry)

        target_dir = f"targets/{self.problem_id}"
        candidate_name = "candidate.v2.schema.json" if candidate_v2 else "candidate.schema.json"
        candidate_path = f"{target_dir}/{candidate_name}"
        self.write_json(candidate_path, {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": False,
        })
        gates = {
            "open_status": "conditional",
            "exact_target": "pass",
            "verification_path": "pass",
            "valuable_partial_progress": "pass",
            "reproducibility": "pass",
        }
        problem = {
            "id": self.problem_id,
            "stage": "curated",
            "formalization": {
                "level": "executable_spec",
                "revision": "fixture-primary-v1",
            },
            "verification": {"mode": self.verification_mode},
            "hard_gates": gates,
            "fit": {"verifiability": 3},
            "recommendation": "fixture-only",
            "selection_note_zh": "不得进入中性投影",
        }
        problem_hash = project_portfolio.canonical_sha256(problem)
        card_problem_hash = "f" * 64 if wrong_problem_hash else problem_hash
        target_card_path = f"{target_dir}/target-card.json"
        target_card = {
            "schema": "AMF_TARGET_CARD_1",
            "problem_id": self.problem_id,
            "problem_card_sha256": card_problem_hash,
            "canonical_statement": "Produce an exact finite witness satisfying the frozen fixture predicate.",
            "source_revision": "fixture-primary-v1",
            "claim_scope": "FINITE_INSTANCE",
            "success_criterion": "The registered exact verifier accepts the complete witness.",
            "partial_progress_criterion": "A reproducible strict improvement is retained but is not closure.",
            "stop_conditions": ["Stop if the frozen statement changes."],
            "candidate_schema": self.binding(candidate_path),
            "verifier_id": self.verifier_id,
        }
        self.write_json(target_card_path, target_card)
        target_binding = self.binding(target_card_path)
        if wrong_target_binding:
            target_binding["sha256"] = "0" * 64

        catalog = {
            "schema_version": 1,
            "as_of": "2026-08-14",
            "scale": {"fixture": 1},
            "formalization_levels": ["executable_spec"],
            "problems": [problem],
        }
        self.write_json("data/problems.json", catalog)
        registry_hash = project_portfolio.canonical_sha256(registry)
        if wrong_registry_hash:
            registry_hash = "0" * 64
        role = "experimental_active"
        strict_stage = "active" if mismatched_role_stage else "curated"
        core = {
            "as_of": "2026-08-14",
            "problem_card_schema": "AMF_PROBLEM_CARD_1",
            "problem_catalog_sha256": project_portfolio.canonical_sha256(catalog),
            "schema": "AMF_EXPERIMENTAL_PORTFOLIO_1",
            "source_schema_version": 1,
            "summary": {
                "audited_active": 0,
                "experimental_active": 1,
                "verifier_regression_only": 0,
                "total": 1,
            },
            "targets": [{
                "claim_scope": "FINITE_INSTANCE",
                "formalization_level": "executable_spec",
                "hard_gates": gates,
                "problem_card_sha256": card_problem_hash,
                "problem_id": self.problem_id,
                "role": role,
                "strict_stage": strict_stage,
                "target_card": target_binding,
                "verification_mode": self.verification_mode,
                "verifier_id": self.verifier_id,
            }],
            "verifier_registry_sha256": registry_hash,
        }
        experimental = {
            **core,
            "portfolio_ref": "experimental-portfolio/sha256/"
            + project_portfolio.canonical_sha256({
                "domain": "AMF_EXPERIMENTAL_PORTFOLIO_1",
                "value": core,
            }),
        }
        self.write_json("data/experimental-portfolio.json", experimental)

        active_core = {
            "schema": "AMF_ACTIVE_PORTFOLIO_1",
            "source_schema_version": 1,
            "problem_card_schema": "AMF_PROBLEM_CARD_1",
            "as_of": "2026-08-14",
            "problem_catalog_sha256": project_portfolio.canonical_sha256(catalog),
            "verifier_registry_sha256": project_portfolio.canonical_sha256(registry),
            "targets": [],
        }
        active = {
            **active_core,
            "portfolio_ref": "active-portfolio/sha256/"
            + project_portfolio.canonical_sha256({
                "domain": "AMF_ACTIVE_PORTFOLIO_1",
                "value": active_core,
            }),
        }
        self.write_json("data/active-portfolio.json", active)
        git(root, "add", ".")
        git(root, "commit", "-q", "-m", "experimental projection source fixture")
        self.commit = git(root, "rev-parse", "HEAD")
        self.candidate_path = candidate_path

    def write_raw(self, relative: str, raw: bytes) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)

    def write_json(self, relative: str, value: object) -> None:
        self.write_raw(relative, json_bytes(value))

    def binding(self, relative: str) -> dict[str, object]:
        raw = (self.root / relative).read_bytes()
        return {
            "path": relative,
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }


class ProjectionTests(unittest.TestCase):
    def test_pinned_fourteen_target_projection_preserves_dual_status(self) -> None:
        projection = project_portfolio.build_projection(
            source_root=AMF_ROOT,
            source_commit=project_portfolio.DEFAULT_SOURCE_COMMIT,
            campaign_id="fixture-fourteen-target-campaign",
        )
        self.assertEqual(projection["schema"], "PMW_NEUTRAL_EXPERIMENTAL_TARGET_PROJECTION_4")
        self.assertEqual(projection["selection_stage"], "experimental_eligible")
        self.assertEqual(
            projection["projection_policy"],
            "EXPERIMENTAL_ELIGIBLE_AGENT_NEUTRAL_V4_OFFICIAL_CONTEXT",
        )
        self.assertEqual(projection["source"]["git_commit"], project_portfolio.DEFAULT_SOURCE_COMMIT)
        self.assertEqual(projection["source"]["path"], "data/experimental-portfolio.json")
        self.assertEqual(projection["eligible_target_count"], 14)
        self.assertEqual(projection["audited_active_count"], 3)
        self.assertEqual(projection["experimental_active_count"], 11)
        targets = projection["targets"]
        self.assertEqual([target["target_id"] for target in targets], sorted(target["target_id"] for target in targets))
        audited = [target for target in targets if target["portfolio_role"] == "audited_active"]
        experimental = [target for target in targets if target["portfolio_role"] == "experimental_active"]
        self.assertEqual({target["target_id"] for target in audited}, {
            "degree-diameter-3-9-record", "erdos-64", "frontier-stretched-lr",
        })
        self.assertTrue(all(target["strict_stage"] == "active" for target in audited))
        self.assertTrue(all(target["strict_stage"] == "curated" for target in experimental))
        self.assertTrue(all(
            target["research_context"]["evidence_tier"] == "AUDITED_ACTIVE_RECEIPTS_VALIDATED"
            for target in audited
        ))
        self.assertTrue(all(
            target["research_context"]["evidence_tier"] == "EXPERIMENTAL_TARGET_CARD_ONLY_UNAUDITED"
            for target in experimental
        ))
        self.assertTrue(all(
            target["budget_contract"]["provenance"]
            == "CAMPAIGN_HOST_CONTRACT_NOT_AMF_RECEIPT"
            for target in targets
        ))
        self.assertFalse(project_portfolio._contains_forbidden_key(targets))

    def test_every_target_has_exact_content_bound_contract_and_no_fake_receipt_fields(self) -> None:
        projection = project_portfolio.build_projection(
            source_root=AMF_ROOT,
            source_commit=project_portfolio.DEFAULT_SOURCE_COMMIT,
        )
        expected_fields = {
            "target_id", "portfolio_role", "strict_stage", "hard_gates",
            "formalization_level", "claim_scope", "verification_mode",
            "problem_card_sha256", "target_card_ref", "target_card_sha256",
            "canonical_statement", "source_revision", "research_context",
            "success_condition", "partial_success_conditions", "verification_contract",
            "candidate_contract", "budget_contract", "stop_conditions", "risks",
        }
        for target in projection["targets"]:
            self.assertEqual(set(target), expected_fields)
            verifier = target["verification_contract"]
            self.assertEqual(verifier["registry_path"], "data/verifiers.json")
            self.assertGreaterEqual(len(verifier["source_artifacts"]), 1)
            self.assertTrue(all(set(binding) == {"path", "bytes", "sha256"} for binding in verifier["source_artifacts"]))
            context = target["research_context"]
            self.assertTrue({"review_receipts", "red_team_receipt", "budget_receipt"}.isdisjoint(context))
        aim = next(target for target in projection["targets"] if target["target_id"] == "aim-60-first-prime")
        self.assertEqual(aim["hard_gates"]["open_status"], "fail")
        self.assertEqual(aim["candidate_contract"]["source_path"], "targets/aim-60-first-prime/candidate.v2.schema.json")

    def test_synthetic_experimental_projection_is_deterministic_and_accepts_candidate_v2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-project-portfolio-") as raw:
            fixture = ExperimentalSourceFixture(Path(raw) / "source", candidate_v2=True)
            first = project_portfolio.build_projection(
                source_root=fixture.root,
                source_commit=fixture.commit,
                campaign_id="fixture-campaign",
            )
            second = project_portfolio.build_projection(
                source_root=fixture.root,
                source_commit=fixture.commit,
                campaign_id="fixture-campaign",
            )
            self.assertEqual(first, second)
            self.assertEqual(first["eligible_target_count"], 1)
            target = first["targets"][0]
            self.assertEqual(target["candidate_contract"]["source_path"], fixture.candidate_path)
            self.assertEqual(target["research_context"]["evidence_tier"], "EXPERIMENTAL_TARGET_CARD_ONLY_UNAUDITED")
            self.assertIn("No independent statement", " ".join(target["research_context"]["baseline_facts"]))

    def test_dry_run_cli_does_not_write_selected_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-project-portfolio-") as raw:
            fixture = ExperimentalSourceFixture(Path(raw) / "source")
            output = ROOT / "portfolio" / ".projection-dry-run-test.json"
            output.unlink(missing_ok=True)
            completed = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "project_portfolio.py"),
                    "--source-root", str(fixture.root),
                    "--source-commit", fixture.commit,
                    "--campaign-id", "fixture-campaign",
                    "--output", str(output),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            self.assertFalse(output.exists())
            self.assertEqual(json.loads(completed.stdout)["eligible_target_count"], 1)

    def test_atomic_write_rejects_escape_and_writes_inside_campaign(self) -> None:
        body = b'{"fixture":true}\n'
        with tempfile.TemporaryDirectory(prefix="projection-write-", dir=ROOT / "portfolio") as raw:
            path = Path(raw) / "projection.json"
            project_portfolio._atomic_write(path, body)
            self.assertEqual(path.read_bytes(), body)
        with tempfile.TemporaryDirectory(prefix="projection-escape-") as raw:
            with self.assertRaises(project_portfolio.ProjectionError):
                project_portfolio._atomic_write(Path(raw) / "projection.json", body)

    def test_dirty_source_and_wrong_pin_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-project-portfolio-") as raw:
            fixture = ExperimentalSourceFixture(Path(raw) / "source")
            (fixture.root / "untracked.txt").write_text("drift\n", encoding="utf-8")
            with self.assertRaisesRegex(project_portfolio.ProjectionError, "must be clean"):
                project_portfolio.build_projection(source_root=fixture.root, source_commit=fixture.commit)
            (fixture.root / "untracked.txt").unlink()
            with self.assertRaisesRegex(project_portfolio.ProjectionError, "expected"):
                project_portfolio.build_projection(source_root=fixture.root, source_commit="0" * 40)

    def test_target_registry_artifact_role_and_problem_mismatches_fail_closed(self) -> None:
        cases = (
            ({"wrong_target_binding": True}, "file binding"),
            ({"wrong_registry_hash": True}, "verifier registry"),
            ({"wrong_source_artifact": True}, "file binding"),
            ({"mismatched_role_stage": True}, "role and strict stage"),
            ({"wrong_problem_hash": True}, "problem-card content"),
        )
        for options, message in cases:
            with self.subTest(options=options):
                with tempfile.TemporaryDirectory(prefix="pmw-project-portfolio-") as raw:
                    fixture = ExperimentalSourceFixture(Path(raw) / "source", **options)
                    with self.assertRaisesRegex(project_portfolio.ProjectionError, message):
                        project_portfolio.build_projection(
                            source_root=fixture.root,
                            source_commit=fixture.commit,
                        )

    def test_schema_freezes_dual_status_content_bindings_and_campaign_budget(self) -> None:
        schema = json.loads((ROOT / "schemas" / "eligible-targets.schema.json").read_text())
        self.assertEqual(schema["properties"]["schema"]["const"], project_portfolio.PROJECTION_SCHEMA)
        self.assertEqual(schema["properties"]["eligible_target_count"]["const"], 14)
        self.assertEqual(schema["properties"]["audited_active_count"]["const"], 3)
        self.assertEqual(schema["properties"]["experimental_active_count"]["const"], 11)
        target = schema["$defs"]["target"]
        self.assertFalse(target["additionalProperties"])
        self.assertIn("portfolio_role", target["required"])
        self.assertIn("hard_gates", target["required"])
        self.assertEqual(
            schema["$defs"]["researchContext"]["properties"]["evidence_tier"]["enum"],
            ["AUDITED_ACTIVE_RECEIPTS_VALIDATED", "EXPERIMENTAL_TARGET_CARD_ONLY_UNAUDITED"],
        )
        verification = schema["$defs"]["verificationContract"]
        self.assertIn("source_artifacts", verification["required"])
        candidate_pattern = schema["$defs"]["candidateContract"]["properties"]["source_path"]["pattern"]
        self.assertIn("candidate(?:\\.v", candidate_pattern)
        budget = schema["$defs"]["budgetContract"]
        self.assertEqual(
            budget["properties"]["provenance"]["const"],
            project_portfolio.BUDGET_PROVENANCE,
        )
        self.assertEqual(budget["properties"]["limits"]["properties"]["tool_calls"]["const"], 512)


if __name__ == "__main__":
    unittest.main()
