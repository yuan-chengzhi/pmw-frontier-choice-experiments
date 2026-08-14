from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import types
import unittest
from unittest import mock

from host.verifier_runner import (
    TargetVerifierBinding,
    VerifierRunner,
    VerifierRunnerError,
)


def canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")


class VerifierRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.source = root / "source"
        self.source.mkdir()
        verifier = self.source / "verifier.py"
        verifier.write_text(
            """#!/usr/bin/python3
import json, os, sys, time
value = json.load(open(sys.argv[2], encoding='utf-8'))
if value.get('spawn_detached') is True:
    child = os.fork()
    if child == 0:
        os.setsid()
        time.sleep(5)
        os._exit(0)
    time.sleep(.4)
accepted = value == {'accept': True}
print(json.dumps({'schema':'AMF_VERIFIER_RESULT_1','verifier_id':'amf.test.v1','accepted':accepted,'reason_code':'ACCEPTED' if accepted else 'REJECTED'}, separators=(',', ':'), sort_keys=True))
raise SystemExit(0 if accepted else 1)
""",
            encoding="utf-8",
        )
        verifier.chmod(0o755)
        verifier_raw = verifier.read_bytes()
        manifest = {
            "schema": "AMF_VERIFIER_MANIFEST_1",
            "verifier_id": "amf.test.v1",
            "binds_verification_mode": "exact_test",
            "version": "v1",
            "command": ["verifier.py", "--candidate", "{candidate_path}"],
            "working_directory": ".",
            "timeout_seconds": 5,
            "maximum_output_bytes": 65536,
            "network": False,
            "source_artifacts": [{
                "path": "verifier.py",
                "bytes": len(verifier_raw),
                "sha256": hashlib.sha256(verifier_raw).hexdigest(),
            }],
        }
        self.manifest_path = self.source / "manifest.json"
        self.manifest_path.write_bytes(canonical(manifest) + b"\n")

        subprocess.run(["git", "init", "-q"], cwd=self.source, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=self.source, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=self.source, check=True)
        subprocess.run(["git", "add", "."], cwd=self.source, check=True)
        subprocess.run(["git", "commit", "-qm", "fixture"], cwd=self.source, check=True)
        self.commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.source, text=True
        ).strip()

        self.sandbox = root / "sandbox-exec"
        self.sandbox.write_text(
            "#!/bin/sh\n[ \"$1\" = \"-f\" ] || exit 90\nshift 2\nexec \"$@\"\n",
            encoding="utf-8",
        )
        self.sandbox.chmod(0o755)
        self.profile = root / "verifier.sb"
        self.profile.write_text("(version 1)\n", encoding="utf-8")
        self.receipts = root / "receipts"
        self.binding = TargetVerifierBinding(
            target_id="test-target",
            target_card_sha256="1" * 64,
            verifier_id="amf.test.v1",
            manifest_path="manifest.json",
            manifest_sha256=hashlib.sha256(self.manifest_path.read_bytes()).hexdigest(),
            timeout_seconds=5,
            portfolio_role="experimental_active",
            strict_stage="curated",
            claim_scope="FINITE_INSTANCE",
            formalization_level="executable_spec",
            verification_mode="fixture_exact",
            hard_gates_sha256="2" * 64,
        )
        self.runner = VerifierRunner(
            receipt_root=self.receipts,
            source_root=self.source,
            source_commit=self.commit,
            bindings=[self.binding],
            sandbox_exec=self.sandbox,
            sandbox_profile=self.profile,
            environment={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
            maximum_calls_per_life=3,
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def artifact(self, value: object) -> tuple[dict[str, object], Path]:
        raw = canonical(value)
        digest = hashlib.sha256(raw).hexdigest()
        path = Path(self.temporary.name) / f"artifact-{digest}.json"
        path.write_bytes(raw)
        return ({
            "life_id": "life-a",
            "artifact_ref": f"artifact/sha256/{digest}",
            "sha256": digest,
            "bytes": len(raw),
        }, path)

    def test_pass_and_rejection_emit_exact_scoped_receipts(self) -> None:
        passing, path = self.artifact({"accept": True})
        result = self.runner.run(
            life_id="life-a",
            target_id="test-target",
            artifact_receipt=passing,
            artifact_path=path,
        )
        self.assertEqual(result["status"], "PASS")
        self.assertIn("EXACT_FROZEN_PREDICATE_ACCEPTED", result["claim_ceiling"])
        self.assertIn("not a strict research conclusion", result["claim_ceiling"])
        self.assertIn("not a no-sorry Lean root closure", result["claim_ceiling"])
        receipt_hash = str(result["receipt_ref"]).rsplit("/", 1)[-1]
        receipt = json.loads((self.receipts / f"{receipt_hash}.json").read_text())
        self.assertEqual(receipt["artifact_ref"], passing["artifact_ref"])
        self.assertEqual(receipt["target_id"], "test-target")
        self.assertEqual(receipt["status"], "PASS")
        self.assertFalse(receipt["network"])
        self.assertTrue(receipt["cleanup_complete"])
        self.assertIsNone(receipt["cleanup_failure"])

        rejected, rejected_path = self.artifact({"accept": False})
        result = self.runner.run(
            life_id="life-a",
            target_id="test-target",
            artifact_receipt=rejected,
            artifact_path=rejected_path,
        )
        self.assertEqual(result["status"], "REJECTED")

    def test_absolute_host_deadline_covers_preflight_before_process_start(self) -> None:
        artifact, path = self.artifact({"accept": True})

        def slow_preflight(*, deadline=None) -> None:
            del deadline
            time.sleep(0.03)

        with mock.patch.object(
            self.runner, "_verify_source", side_effect=slow_preflight
        ), self.assertRaisesRegex(VerifierRunnerError, "HOST_TOTAL_TIMEOUT"):
            self.runner.run(
                life_id="life-a",
                target_id="test-target",
                artifact_receipt=artifact,
                artifact_path=path,
                deadline_monotonic=time.monotonic() + 0.01,
            )

    def test_artifact_or_source_drift_fails_closed(self) -> None:
        receipt, path = self.artifact({"accept": True})
        path.write_text("tampered", encoding="utf-8")
        with self.assertRaisesRegex(VerifierRunnerError, "ARTIFACT_STORE_CORRUPT"):
            self.runner.run(
                life_id="life-a",
                target_id="test-target",
                artifact_receipt=receipt,
                artifact_path=path,
            )

        (self.source / "untracked").write_text("drift", encoding="utf-8")
        clean_receipt, clean_path = self.artifact({"accept": True})
        with self.assertRaisesRegex(VerifierRunnerError, "VERIFIER_SOURCE_DIRTY"):
            self.runner.run(
                life_id="life-b",
                target_id="test-target",
                artifact_receipt=clean_receipt,
                artifact_path=clean_path,
            )
        summary = self.runner.summary(life_ids=("life-a", "life-b"))
        self.assertEqual(
            summary["life_results"]["life-b"]["apparatus_status"],
            "FAILED_CLOSED",
        )
        self.assertFalse(summary["life_results"]["life-b"]["within_limit"])

    def test_detached_verifier_descendant_is_killed_and_latched(self) -> None:
        receipt, path = self.artifact({"spawn_detached": True})
        result = self.runner.run(
            life_id="life-a",
            target_id="test-target",
            artifact_receipt=receipt,
            artifact_path=path,
        )
        self.assertEqual(result["status"], "ERROR")
        execution_hash = str(result["receipt_ref"]).rsplit("/", 1)[-1]
        execution = json.loads(
            (self.receipts / f"{execution_hash}.json").read_text()
        )
        self.assertEqual(execution["process_state"], "PROCESS_TREE_LEAK")
        self.assertTrue(execution["cleanup_complete"])
        self.assertGreaterEqual(execution["known_process_group_count"], 2)
        summary = self.runner.summary(life_ids=("life-a",))
        self.assertEqual(
            summary["life_results"]["life-a"]["apparatus_status"],
            "FAILED_CLOSED",
        )

    def test_stubborn_verifier_group_cleanup_fails_closed(self) -> None:
        fake_process = types.SimpleNamespace(poll=lambda: None)
        with (
            mock.patch.object(self.runner, "_group_exists", return_value=True),
            mock.patch.object(
                self.runner,
                "_wait_groups_absent",
                return_value=(987654,),
            ),
            mock.patch("host.verifier_runner.os.killpg"),
        ):
            attempted, complete, failure = self.runner._terminate_groups(
                fake_process, (987654,)
            )
        self.assertTrue(attempted)
        self.assertFalse(complete)
        self.assertEqual(failure, "PROCESS_GROUP_SURVIVED_SIGKILL")

    def test_verifier_log_tampering_fails_evidence_integrity(self) -> None:
        receipt, path = self.artifact({"accept": True})
        result = self.runner.run(
            life_id="life-a",
            target_id="test-target",
            artifact_receipt=receipt,
            artifact_path=path,
        )
        execution_hash = str(result["receipt_ref"]).rsplit("/", 1)[-1]
        execution = json.loads(
            (self.receipts / f"{execution_hash}.json").read_text()
        )
        digest = execution["stdout_log"]["sha256"]
        log_path = self.receipts / "logs" / "sha256" / digest
        raw = log_path.read_bytes()
        log_path.write_bytes(b"x" * len(raw))
        os.chmod(log_path, 0o600)
        summary = self.runner.summary(life_ids=("life-a",))
        row = summary["life_results"]["life-a"]
        self.assertEqual(row["evidence_integrity_status"], "FAILED_CLOSED")
        self.assertFalse(row["within_limit"])

    def test_environment_cannot_carry_provider_credentials(self) -> None:
        with self.assertRaises(ValueError):
            VerifierRunner(
                receipt_root=Path(self.temporary.name) / "other-receipts",
                source_root=self.source,
                source_commit=self.commit,
                bindings=[self.binding],
                sandbox_exec=self.sandbox,
                sandbox_profile=self.profile,
                environment={"API_KEY": "secret"},
                maximum_calls_per_life=1,
            )


if __name__ == "__main__":
    unittest.main()
