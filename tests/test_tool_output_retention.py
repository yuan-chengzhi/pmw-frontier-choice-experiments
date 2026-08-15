from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from host.runtime_setup import (
    TOOL_OUTPUT_AUDIT_DOMAIN,
    _canonical,
    _tool_output_retention_summary,
)


CAMPAIGN_ID = "retention-test-campaign"
LIFE_ID = "life-a"


def write_capture_audit(path: Path, receipts: list[dict[str, object]]) -> None:
    previous = "0" * 64
    rows: list[bytes] = []
    sources = [
        {
            "bytes": None,
            "event": "AUDIT_OPEN",
            "kind": None,
            "output_ref": None,
            "path": None,
            "sha256": None,
        },
        *receipts,
    ]
    for sequence, source in enumerate(sources):
        core = {
            **source,
            "campaign_id": CAMPAIGN_ID,
            "life_id": LIFE_ID,
            "previous_record_sha256": previous,
            "recorded_at_unix_ms": sequence,
            "schema": "PMW_FRONTIER_TOOL_OUTPUT_CAPTURE_AUDIT_1",
            "sequence": sequence,
        }
        record_sha256 = hashlib.sha256(
            TOOL_OUTPUT_AUDIT_DOMAIN + _canonical(core)
        ).hexdigest()
        rows.append(_canonical({**core, "record_sha256": record_sha256}))
        previous = record_sha256
    path.write_bytes(b"\n".join(rows) + b"\n")
    os.chmod(path, 0o600)


class ToolOutputRetentionTests(unittest.TestCase):
    def fixture(self, raw: str, body: bytes = b"captured output") -> tuple[Path, Path, dict[str, object]]:
        root = Path(raw)
        workspace = root / "workspace"
        output = workspace / ".pmw-tool-output"
        output.mkdir(parents=True)
        os.chmod(output, 0o700)
        output_id = "a" * 32
        selected = output / f"result-{output_id}.bin"
        selected.write_bytes(body)
        os.chmod(selected, 0o600)
        digest = hashlib.sha256(body).hexdigest()
        receipt = {
            "bytes": len(body),
            "event": "CAPTURE_COMMITTED",
            "kind": "result",
            "output_ref": f"tool-output/{output_id}/result/sha256/{digest}",
            "path": f".pmw-tool-output/result-{output_id}.bin",
            "sha256": digest,
        }
        audit = root / "capture.jsonl"
        write_capture_audit(audit, [receipt])
        return workspace, audit, receipt

    def summarize(self, workspace: Path, audit: Path, maximum: int = 1_024) -> dict[str, object]:
        return _tool_output_retention_summary(
            workspaces={LIFE_ID: workspace},
            audit_paths={LIFE_ID: audit},
            campaign_id=CAMPAIGN_ID,
            maximum_retained_bytes_per_life=maximum,
        )

    def test_nonempty_capture_chain_matches_exact_terminal_census(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-retention-happy-") as raw:
            workspace, audit, _receipt = self.fixture(raw)
            summary = self.summarize(workspace, audit)
            self.assertEqual(summary["status"], "PASS")
            row = summary["life_results"][LIFE_ID]
            self.assertEqual(row["status"], "PASS")
            self.assertTrue(row["capture_audit_present"])
            self.assertTrue(row["census_matches_capture_audit"])
            self.assertEqual(row["capture_receipt_count"], 1)
            self.assertEqual(row["capture_receipt_bytes"], len(b"captured output"))
            self.assertRegex(row["capture_audit_chain_head"], r"^[0-9a-f]{64}$")

    def test_missing_tampered_and_extra_output_fail_closed(self) -> None:
        for mutation in ("missing", "tampered", "extra"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-retention-census-"
            ) as raw:
                workspace, audit, receipt = self.fixture(raw)
                selected = workspace / str(receipt["path"])
                if mutation == "missing":
                    selected.unlink()
                elif mutation == "tampered":
                    selected.write_bytes(b"different")
                else:
                    (workspace / ".pmw-tool-output" / f"result-{'b' * 32}.bin").write_bytes(b"extra")
                summary = self.summarize(workspace, audit)
                row = summary["life_results"][LIFE_ID]
                self.assertEqual(summary["status"], "FAILED_CLOSED")
                self.assertEqual(row["status"], "FAILED_CLOSED")
                self.assertFalse(row["census_matches_capture_audit"])

    def test_missing_or_corrupt_capture_audit_cannot_authorize_files(self) -> None:
        for mutation in ("missing", "truncated", "hash"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-retention-audit-"
            ) as raw:
                workspace, audit, _receipt = self.fixture(raw)
                if mutation == "missing":
                    audit.unlink()
                elif mutation == "truncated":
                    audit.write_bytes(audit.read_bytes()[:-1])
                else:
                    rows = audit.read_text(encoding="utf-8").splitlines()
                    value = json.loads(rows[-1])
                    value["record_sha256"] = "0" * 64
                    rows[-1] = json.dumps(value, separators=(",", ":"), sort_keys=True)
                    audit.write_text("\n".join(rows) + "\n", encoding="utf-8")
                summary = self.summarize(workspace, audit)
                self.assertEqual(summary["status"], "FAILED_CLOSED")

    def test_dormant_empty_workspace_may_have_no_extension_audit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-retention-dormant-") as raw:
            root = Path(raw)
            workspace = root / "workspace"
            (workspace / ".pmw-tool-output").mkdir(parents=True)
            os.chmod(workspace / ".pmw-tool-output", 0o700)
            summary = self.summarize(workspace, root / "absent.jsonl")
            self.assertEqual(summary["status"], "PASS")
            row = summary["life_results"][LIFE_ID]
            self.assertFalse(row["capture_audit_present"])
            self.assertEqual(row["capture_receipt_count"], 0)

    def test_symlink_hardlink_and_retention_limit_fail_closed(self) -> None:
        for mutation in ("symlink", "hardlink", "limit"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="pmw-retention-file-safety-"
            ) as raw:
                workspace, audit, receipt = self.fixture(raw)
                selected = workspace / str(receipt["path"])
                if mutation == "symlink":
                    body = selected.read_bytes()
                    selected.unlink()
                    outside = Path(raw) / "outside"
                    outside.write_bytes(body)
                    selected.symlink_to(outside)
                    maximum = 1_024
                elif mutation == "hardlink":
                    os.link(selected, Path(raw) / "alias")
                    maximum = 1_024
                else:
                    maximum = 1
                summary = self.summarize(workspace, audit, maximum=maximum)
                self.assertEqual(summary["status"], "FAILED_CLOSED")


if __name__ == "__main__":
    unittest.main()
