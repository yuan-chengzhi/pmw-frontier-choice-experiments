from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from host.artifacts import ArtifactError, ArtifactStore


class ArtifactStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="pmw-artifacts-")
        self.root = Path(self.temporary.name)
        self.workspace_a = self.root / "workspace-a"
        self.workspace_b = self.root / "workspace-b"
        self.workspace_a.mkdir()
        self.workspace_b.mkdir()
        self.store = ArtifactStore(
            root=self.root / "host-artifacts",
            workspaces={"life-a": self.workspace_a, "life-b": self.workspace_b},
            maximum_artifact_bytes=1_024,
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def new_store(self, name: str) -> ArtifactStore:
        return ArtifactStore(
            root=self.root / name,
            workspaces={"life-a": self.workspace_a, "life-b": self.workspace_b},
            maximum_artifact_bytes=1_024,
        )

    def capture_small(self, store: ArtifactStore, name: str = "small.bin") -> dict[str, object]:
        (self.workspace_a / name).write_bytes(b"good")
        return store.capture(
            life_id="life-a",
            relative_path=name,
            submission_kind="AUXILIARY",
            claim_kind="DATASET",
            statement="captured",
        )

    def test_capture_binds_exact_bytes_and_owner(self) -> None:
        (self.workspace_a / "proof.txt").write_bytes("数学证明\n".encode())
        receipt = self.store.capture(
            life_id="life-a",
            relative_path="proof.txt",
            submission_kind="AUXILIARY",
            claim_kind="NATURAL_ARGUMENT",
            statement="A candidate argument, not yet independently reviewed.",
        )
        self.assertEqual(receipt["capture_authority"], "HOST_NOFOLLOW_EXACT_BYTE_COPY")
        self.assertEqual(receipt["mathematical_authority"], "NONE_UNTIL_SEPARATE_VERIFICATION")
        object_path = self.store.object_path(str(receipt["artifact_ref"]))
        self.assertEqual(object_path.read_bytes(), "数学证明\n".encode())
        self.assertEqual(object_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(
            self.store.receipt(life_id="life-a", receipt_ref=str(receipt["receipt_ref"])),
            receipt,
        )
        with self.assertRaisesRegex(ArtifactError, "UNKNOWN_RECEIPT"):
            self.store.receipt(life_id="life-b", receipt_ref=str(receipt["receipt_ref"]))

    def test_same_bytes_deduplicate_without_losing_provenance(self) -> None:
        (self.workspace_a / "a.txt").write_text("same", encoding="utf-8")
        (self.workspace_b / "b.txt").write_text("same", encoding="utf-8")
        left = self.store.capture(
            life_id="life-a", relative_path="a.txt", submission_kind="AUXILIARY",
            claim_kind="CODE", statement="left"
        )
        right = self.store.capture(
            life_id="life-b", relative_path="b.txt", submission_kind="AUXILIARY",
            claim_kind="CODE", statement="right"
        )
        self.assertEqual(left["artifact_ref"], right["artifact_ref"])
        self.assertNotEqual(left["receipt_ref"], right["receipt_ref"])
        self.assertEqual(len(list(self.store.objects.iterdir())), 1)

    def test_per_life_cumulative_capture_budget_cannot_be_evaded(self) -> None:
        (self.workspace_a / "first.bin").write_bytes(b"a" * 600)
        (self.workspace_a / "second.bin").write_bytes(b"b" * 500)
        (self.workspace_b / "independent.bin").write_bytes(b"c" * 500)
        self.store.capture(
            life_id="life-a", relative_path="first.bin", submission_kind="AUXILIARY",
            claim_kind="DATASET", statement="first charge",
        )
        with self.assertRaisesRegex(ArtifactError, "ARTIFACT_LIFE_BYTE_LIMIT"):
            self.store.capture(
                life_id="life-a", relative_path="second.bin", submission_kind="AUXILIARY",
                claim_kind="DATASET", statement="must exceed aggregate",
            )
        # Budgets are per life, not a global race between researchers.
        self.store.capture(
            life_id="life-b", relative_path="independent.bin", submission_kind="AUXILIARY",
            claim_kind="DATASET", statement="independent budget",
        )
        summary = self.store.summary()
        self.assertEqual(summary["status"], "PASS")
        self.assertEqual(summary["integrity_audit"]["status"], "PASS")
        self.assertEqual(
            summary["life_results"]["life-a"]["captured_payload_bytes_charged"],
            600,
        )

    def test_escape_symlink_directory_and_special_file_fail_closed(self) -> None:
        outside = self.root / "outside.txt"
        outside.write_text("outside", encoding="utf-8")
        (self.workspace_a / "link").symlink_to(outside)
        (self.workspace_a / "directory").mkdir()
        fifo = self.workspace_a / "fifo"
        os.mkfifo(fifo)
        for selected in ("../outside.txt", "link", "directory", "fifo"):
            with self.subTest(selected=selected), self.assertRaises(ArtifactError):
                self.store.capture(
                    life_id="life-a",
                    relative_path=selected,
                    submission_kind="AUXILIARY",
                    claim_kind="DATASET",
                    statement="must reject",
                )

    def test_size_limit_and_host_object_tamper_are_detected(self) -> None:
        (self.workspace_a / "large.bin").write_bytes(b"x" * 1_025)
        with self.assertRaisesRegex(ArtifactError, "ARTIFACT_SIZE_LIMIT"):
            self.store.capture(
                life_id="life-a",
                relative_path="large.bin",
                submission_kind="AUXILIARY",
                claim_kind="DATASET",
                statement="too large",
            )
        (self.workspace_a / "small.bin").write_bytes(b"good")
        receipt = self.store.capture(
            life_id="life-a",
            relative_path="small.bin",
            submission_kind="AUXILIARY",
            claim_kind="DATASET",
            statement="captured",
        )
        object_path = self.store.objects / str(receipt["sha256"])
        object_path.chmod(0o644)
        with self.assertRaisesRegex(ArtifactError, "ARTIFACT_STORE_CORRUPT"):
            self.store.receipt(
                life_id="life-a", receipt_ref=str(receipt["receipt_ref"])
            )

    def test_copy_and_receipt_writes_tolerate_os_short_writes(self) -> None:
        payload = bytes(range(256)) * 3
        (self.workspace_a / "short-write.bin").write_bytes(payload)
        real_write = os.write
        write_calls = 0

        def short_write(descriptor: int, body: object) -> int:
            nonlocal write_calls
            write_calls += 1
            raw = bytes(body)
            amount = max(1, len(raw) // 3)
            return real_write(descriptor, raw[:amount])

        with mock.patch("host.artifacts.os.write", side_effect=short_write):
            receipt = self.store.capture(
                life_id="life-a",
                relative_path="short-write.bin",
                submission_kind="AUXILIARY",
                claim_kind="DATASET",
                statement="short writes must not truncate retained evidence",
            )

        self.assertGreater(write_calls, 2)
        self.assertEqual(
            self.store.object_path(str(receipt["artifact_ref"])).read_bytes(),
            payload,
        )
        summary = self.store.settle()
        self.assertEqual(summary["status"], "PASS")
        self.assertTrue(summary["life_results"]["life-a"]["within_limit"])

    def test_summary_fails_closed_after_same_size_object_tamper(self) -> None:
        receipt = self.capture_small(self.store)
        object_path = self.store.objects / str(receipt["sha256"])
        object_path.write_bytes(b"evil")

        summary = self.store.summary()

        self.assertEqual(summary["status"], "FAILED_CLOSED")
        self.assertIn(
            "ARTIFACT_STORE_CORRUPT",
            summary["integrity_audit"]["failure_codes"],
        )
        self.assertFalse(summary["life_results"]["life-a"]["within_limit"])
        self.assertTrue(summary["life_results"]["life-b"]["within_limit"])

    def test_summary_fails_closed_when_object_is_missing(self) -> None:
        store = self.new_store("missing-object-store")
        receipt = self.capture_small(store, "missing-object.bin")
        (store.objects / str(receipt["sha256"])).unlink()

        summary = store.summary()

        self.assertEqual(summary["status"], "FAILED_CLOSED")
        self.assertIn(
            "ARTIFACT_OBJECT_SET_MISMATCH",
            summary["integrity_audit"]["failure_codes"],
        )
        self.assertFalse(summary["life_results"]["life-a"]["within_limit"])

    def test_summary_fails_closed_when_receipt_is_missing_or_tampered(self) -> None:
        missing = self.new_store("missing-receipt-store")
        missing_receipt = self.capture_small(missing, "missing-receipt.bin")
        missing_digest = str(missing_receipt["receipt_ref"]).rsplit("/", 1)[-1]
        (missing.receipts / f"{missing_digest}.json").unlink()
        missing_summary = missing.summary()
        self.assertEqual(missing_summary["status"], "FAILED_CLOSED")
        self.assertIn(
            "ARTIFACT_RECEIPT_SET_MISMATCH",
            missing_summary["integrity_audit"]["failure_codes"],
        )
        self.assertFalse(
            missing_summary["life_results"]["life-a"]["within_limit"]
        )

        tampered = self.new_store("tampered-receipt-store")
        tampered_receipt = self.capture_small(tampered, "tampered-receipt.bin")
        tampered_digest = str(tampered_receipt["receipt_ref"]).rsplit("/", 1)[-1]
        (tampered.receipts / f"{tampered_digest}.json").write_bytes(b"{}\n")
        tampered_summary = tampered.summary()
        self.assertEqual(tampered_summary["status"], "FAILED_CLOSED")
        self.assertIn(
            "ARTIFACT_RECEIPT_STORE_CORRUPT",
            tampered_summary["integrity_audit"]["failure_codes"],
        )
        self.assertFalse(
            tampered_summary["life_results"]["life-a"]["within_limit"]
        )

    def test_summary_rejects_unexpected_host_store_entries(self) -> None:
        self.capture_small(self.store)
        unexpected = self.store.objects / ("f" * 64)
        unexpected.write_bytes(b"orphan")
        unexpected.chmod(0o600)

        summary = self.store.summary()

        self.assertEqual(summary["status"], "FAILED_CLOSED")
        self.assertIn(
            "ARTIFACT_OBJECT_SET_MISMATCH",
            summary["integrity_audit"]["failure_codes"],
        )
        self.assertTrue(all(
            not row["within_limit"] for row in summary["life_results"].values()
        ))


if __name__ == "__main__":
    unittest.main()
