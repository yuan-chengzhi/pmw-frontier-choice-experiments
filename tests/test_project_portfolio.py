from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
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
    return (
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


class SourceFixture:
    problem_id = "fixture-target"
    verifier_id = "amf.fixture.exact.v1"
    verification_mode = "fixture_exact"
    problem_hash = "a" * 64

    def __init__(
        self,
        root: Path,
        *,
        budget_limits: dict[str, int] | None = None,
        include_agent_brief: bool = True,
        wrong_bundle_binding: bool = False,
        wrong_manifest_hash: bool = False,
    ) -> None:
        self.root = root
        root.mkdir()
        git(root, "init", "-q")

        check_path = f"verifiers/{self.verifier_id}/check.py"
        self.write_raw(check_path, b"#!/usr/bin/env python3\nprint('fixture')\n")
        manifest_path = f"verifiers/{self.verifier_id}/manifest.json"
        manifest = {
            "schema": "AMF_VERIFIER_MANIFEST_1",
            "verifier_id": self.verifier_id,
            "binds_verification_mode": self.verification_mode,
            "version": "v1",
            "command": [check_path],
            "working_directory": ".",
            "timeout_seconds": 60,
            "maximum_output_bytes": 4096,
            "network": False,
            "source_artifacts": [self.binding(check_path)],
        }
        self.write_json(manifest_path, manifest)

        target_dir = f"targets/{self.problem_id}"
        candidate_path = f"{target_dir}/candidate.schema.json"
        self.write_json(candidate_path, {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": False,
        })
        brief_path = f"{target_dir}/evidence/baseline/agent-brief.json"
        brief = {
            "schema": "AMF_AGENT_BASELINE_BRIEF_1",
            "problem_id": self.problem_id,
            "as_of": "2026-08-14",
            "status_statement": "The exact research target remains open at the frozen status date.",
            "baseline_facts": ["A checked baseline fact supplied without route ranking."],
            "known_route_baselines": [{
                "id": "known-route-v1",
                "scope": "A precisely stated prior parameter range.",
                "result": "The prior range is already resolved.",
                "source": "https://example.invalid/primary-source",
                "research_consequence": "Work wholly inside this range is not novel progress.",
            }],
            "verification_caveats": ["A verifier resource ceiling is inconclusive."],
            "provenance_caveats": ["Novelty must be refreshed before a public claim."],
        }
        if include_agent_brief:
            self.write_json(brief_path, brief)
        else:
            other_path = f"{target_dir}/evidence/baseline/other.json"
            self.write_json(other_path, {"fixture": True})

        target_card_path = f"{target_dir}/target-card.json"
        target_card = {
            "schema": "AMF_TARGET_CARD_1",
            "problem_id": self.problem_id,
            "problem_card_sha256": self.problem_hash,
            "canonical_statement": "Produce an exact finite witness satisfying the frozen fixture predicate.",
            "source_revision": "fixture-primary-v1",
            "claim_scope": "FINITE_INSTANCE",
            "success_criterion": "The pinned exact verifier accepts the complete witness.",
            "partial_progress_criterion": "A reproducible strict improvement is retained but is not closure.",
            "stop_conditions": ["Stop if the frozen statement or open status changes."],
            "candidate_schema": self.binding(candidate_path),
            "verifier_id": self.verifier_id,
        }
        self.write_json(target_card_path, target_card)
        target_sha = self.binding(target_card_path)["sha256"]

        baseline_receipt_path = f"{target_dir}/evidence/receipts/baseline.json"
        artifact_path = brief_path if include_agent_brief else f"{target_dir}/evidence/baseline/other.json"
        self.write_json(baseline_receipt_path, {
            "schema": "AMF_BASELINE_RECEIPT_1",
            "problem_id": self.problem_id,
            "target_card_sha256": target_sha,
            "baseline_id": "fixture-baseline-2026-08-14",
            "description": "Frozen neutral baseline for the agent.",
            "source_revision": "fixture-primary-v1",
            "checked_at": "2026-08-14",
            "artifacts": [self.binding(artifact_path)],
        })

        review_bindings = []
        for suffix, axis, reviewer in (
            ("statement", "STATEMENT_FIDELITY", "reviewer-statement"),
            ("status", "OPEN_STATUS_AND_NOVELTY", "reviewer-status"),
        ):
            report = f"{target_dir}/evidence/reviews/{suffix}.md"
            authority = f"{target_dir}/evidence/reviews/process/{suffix}-authority.json"
            session = f"{target_dir}/evidence/reviews/process/{suffix}-session.json"
            self.write_raw(report, f"{suffix} review PASS\n".encode())
            self.write_json(authority, {"fixture": suffix, "authority": True})
            self.write_json(session, {"fixture": suffix, "complete": True})
            receipt_path = f"{target_dir}/evidence/receipts/review-{suffix}.json"
            self.write_json(receipt_path, {
                "schema": "AMF_REVIEW_RECEIPT_1",
                "problem_id": self.problem_id,
                "target_card_sha256": target_sha,
                "review_id": f"fixture-{suffix}-2026-08-14",
                "reviewer_id": reviewer,
                "axis": axis,
                "verdict": "PASS",
                "independent_from_solver": True,
                "source_revision": "fixture-primary-v1",
                "report": self.binding(report),
                "reviewer_authority": self.binding(authority),
                "review_session_evidence": self.binding(session),
                "attestation_scope": "IDENTITY_AND_PROCESS_BINDING_ONLY_NOT_MATHEMATICAL_TRUTH_OR_CRYPTOGRAPHIC_SIGNATURE",
                "checked_at": "2026-08-14",
            })
            review_bindings.append(self.binding(receipt_path))

        corpus = f"{target_dir}/evidence/red-team/corpus.json"
        red_report = f"{target_dir}/evidence/red-team/report.md"
        self.write_json(corpus, {"schema": "FIXTURE_RED_TEAM", "cases": ["reject"]})
        self.write_raw(red_report, b"14/14 adversarial cases pass\n")
        red_receipt_path = f"{target_dir}/evidence/receipts/red-team.json"
        manifest_sha = self.binding(manifest_path)["sha256"]
        if wrong_manifest_hash:
            manifest_sha = "f" * 64
        self.write_json(red_receipt_path, {
            "schema": "AMF_RED_TEAM_RECEIPT_1",
            "problem_id": self.problem_id,
            "target_card_sha256": target_sha,
            "verifier_id": self.verifier_id,
            "verifier_manifest_sha256": manifest_sha,
            "reviewer_id": "reviewer-red-team",
            "corpus": self.binding(corpus),
            "report": self.binding(red_report),
            "case_count": 14,
            "passed": True,
            "checked_at": "2026-08-14",
        })

        budget_receipt_path = f"{target_dir}/evidence/receipts/budget.json"
        self.write_json(budget_receipt_path, {
            "schema": "AMF_BUDGET_RECEIPT_2",
            "problem_id": self.problem_id,
            "target_card_sha256": target_sha,
            "limits": dict(budget_limits or project_portfolio.FROZEN_LIMITS),
            "maximum_artifact_bytes": project_portfolio.FROZEN_MAXIMUM_ARTIFACT_BYTES,
            "retain_failures": True,
            "stop_conditions": list(project_portfolio.FROZEN_BUDGET_STOP_CONDITIONS),
            "checked_at": "2026-08-14",
        })

        bundle_path = f"{target_dir}/target-bundle.json"
        self.write_json(bundle_path, {
            "schema": "AMF_TARGET_BUNDLE_1",
            "problem_id": self.problem_id,
            "problem_card_sha256": self.problem_hash,
            "target_card": self.binding(target_card_path),
            "baseline_receipts": [self.binding(baseline_receipt_path)],
            "review_receipts": review_bindings,
            "red_team_receipt": self.binding(red_receipt_path),
            "budget_receipt": self.binding(budget_receipt_path),
        })
        bundle_binding = self.binding(bundle_path)
        if wrong_bundle_binding:
            bundle_binding["sha256"] = "0" * 64
        core = {
            "schema": "AMF_ACTIVE_PORTFOLIO_1",
            "source_schema_version": 1,
            "problem_card_schema": "AMF_PROBLEM_CARD_1",
            "as_of": "2026-08-14",
            "problem_catalog_sha256": "b" * 64,
            "verifier_registry_sha256": "c" * 64,
            "targets": [{
                "problem_id": self.problem_id,
                "problem_card_sha256": self.problem_hash,
                "target_bundle": bundle_binding,
                "target_card_sha256": target_sha,
                "verification_mode": self.verification_mode,
                "verifier_id": self.verifier_id,
                "claim_scope": "FINITE_INSTANCE",
            }],
        }
        portfolio = {
            **core,
            "portfolio_ref": "active-portfolio/sha256/" + project_portfolio.canonical_sha256({
                "domain": "AMF_ACTIVE_PORTFOLIO_1",
                "value": core,
            }),
        }
        self.write_json("data/active-portfolio.json", portfolio)
        git(root, "add", ".")
        git(root, "commit", "-q", "-m", "projection source fixture")
        self.commit = git(root, "rev-parse", "HEAD")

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
    def test_valid_projection_is_exact_neutral_embedded_and_deterministic(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-project-portfolio-") as raw:
            fixture = SourceFixture(Path(raw) / "source")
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
            self.assertEqual(first["source"]["path"], "data/active-portfolio.json")
            self.assertEqual(first["active_target_count"], 1)
            target = first["targets"][0]
            self.assertEqual(set(target), {
                "target_id", "target_card_ref", "target_card_sha256",
                "canonical_statement", "source_revision", "baseline",
                "success_condition", "partial_success_conditions",
                "verification_contract", "candidate_contract",
                "budget_contract", "stop_conditions",
                "risks",
            })
            self.assertEqual(target["baseline"]["schema"], "AMF_AGENT_BASELINE_BRIEF_1")
            self.assertIn("status_statement", target["baseline"])
            self.assertEqual(target["verification_contract"]["kind"], "EXACT_EXECUTABLE")
            candidate = target["candidate_contract"]
            self.assertEqual(candidate["media_type"], "application/schema+json")
            self.assertEqual(candidate["schema"]["$schema"], "https://json-schema.org/draft/2020-12/schema")
            self.assertEqual(candidate["schema"]["type"], "object")
            self.assertEqual(
                candidate["source_sha256"],
                fixture.binding(f"targets/{fixture.problem_id}/candidate.schema.json")["sha256"],
            )
            self.assertEqual(target["budget_contract"]["limits"], project_portfolio.FROZEN_LIMITS)
            self.assertFalse(project_portfolio._contains_forbidden_key(first["targets"]))
            raw_projection = project_portfolio.pretty_json_bytes(first)
            self.assertEqual(raw_projection, project_portfolio.pretty_json_bytes(second))

    def test_dry_run_cli_does_not_write_selected_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-project-portfolio-") as raw:
            root = Path(raw)
            fixture = SourceFixture(root / "source")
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
            self.assertEqual(json.loads(completed.stdout)["active_target_count"], 1)

    def test_atomic_write_rejects_escape_and_writes_inside_campaign(self) -> None:
        body = b'{"fixture":true}\n'
        with tempfile.TemporaryDirectory(
            prefix="projection-write-", dir=ROOT / "portfolio"
        ) as raw:
            path = Path(raw) / "projection.json"
            project_portfolio._atomic_write(path, body)
            self.assertEqual(path.read_bytes(), body)
        with tempfile.TemporaryDirectory(prefix="projection-escape-") as raw:
            with self.assertRaises(project_portfolio.ProjectionError):
                project_portfolio._atomic_write(Path(raw) / "projection.json", body)

    def test_dirty_source_and_wrong_pin_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-project-portfolio-") as raw:
            fixture = SourceFixture(Path(raw) / "source")
            (fixture.root / "untracked.txt").write_text("drift\n", encoding="utf-8")
            with self.assertRaisesRegex(project_portfolio.ProjectionError, "must be clean"):
                project_portfolio.build_projection(
                    source_root=fixture.root, source_commit=fixture.commit
                )
            (fixture.root / "untracked.txt").unlink()
            with self.assertRaisesRegex(project_portfolio.ProjectionError, "expected"):
                project_portfolio.build_projection(
                    source_root=fixture.root, source_commit="0" * 40
                )

    def test_wrong_bundle_binding_fails_before_projection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-project-portfolio-") as raw:
            fixture = SourceFixture(Path(raw) / "source", wrong_bundle_binding=True)
            with self.assertRaisesRegex(project_portfolio.ProjectionError, "file binding"):
                project_portfolio.build_projection(
                    source_root=fixture.root, source_commit=fixture.commit
                )

    def test_budget_cap_drift_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-project-portfolio-") as raw:
            limits = copy.deepcopy(project_portfolio.FROZEN_LIMITS)
            limits["tool_calls"] = 513
            fixture = SourceFixture(Path(raw) / "source", budget_limits=limits)
            with self.assertRaisesRegex(project_portfolio.ProjectionError, "frozen limits"):
                project_portfolio.build_projection(
                    source_root=fixture.root, source_commit=fixture.commit
                )

    def test_missing_neutral_agent_brief_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-project-portfolio-") as raw:
            fixture = SourceFixture(Path(raw) / "source", include_agent_brief=False)
            with self.assertRaisesRegex(project_portfolio.ProjectionError, "agent-brief"):
                project_portfolio.build_projection(
                    source_root=fixture.root, source_commit=fixture.commit
                )

    def test_verifier_manifest_hash_mismatch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-project-portfolio-") as raw:
            fixture = SourceFixture(Path(raw) / "source", wrong_manifest_hash=True)
            with self.assertRaisesRegex(project_portfolio.ProjectionError, "red-team receipt"):
                project_portfolio.build_projection(
                    source_root=fixture.root, source_commit=fixture.commit
                )

    def test_schema_freezes_neutral_baseline_verifier_and_budget_shapes(self) -> None:
        schema = json.loads((ROOT / "schemas" / "active-targets.schema.json").read_text())
        target = schema["$defs"]["target"]
        self.assertFalse(target["additionalProperties"])
        self.assertEqual(target["properties"]["baseline"]["$ref"], "#/$defs/agentBrief")
        verification = schema["$defs"]["verificationContract"]
        self.assertEqual(verification["properties"]["kind"]["const"], "EXACT_EXECUTABLE")
        candidate = schema["$defs"]["candidateContract"]
        self.assertEqual(candidate["properties"]["media_type"]["const"], "application/schema+json")
        budget = schema["$defs"]["budgetContract"]
        self.assertEqual(budget["properties"]["limits"]["properties"]["tool_calls"]["const"], 512)
        excluded = schema["properties"]["excluded_fields"]["prefixItems"]
        self.assertEqual([item["const"] for item in excluded], list(project_portfolio.EXCLUDED_FIELDS))


if __name__ == "__main__":
    unittest.main()
