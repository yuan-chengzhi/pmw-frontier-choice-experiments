"""Predecessor-evidence import: loader determinism and world seeding."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from host.predecessor_import import (
    ARTIFACT_SCHEMA,
    INDEX_SCHEMA,
    MAXIMUM_WRAPPED_CONTENT_BYTES,
    RECORD_SCHEMA,
    PredecessorImportError,
    load_predecessor_import,
)
from host.portfolio_world import PortfolioWorld, PortfolioWorldError

from test_portfolio_world import ballot, target_cards

ROOT = Path(__file__).resolve().parents[1]
HAS_M02_ARCHIVE = (ROOT / ".launch/settlements/M02.json").exists() and (
    ROOT / "runs/M02/world/world.git"
).exists()


def predecessor_fixture_records() -> list[dict[str, object]]:
    return [
        {
            "schema": RECORD_SCHEMA,
            "predecessor_campaign_id": "fixture-predecessor",
            "predecessor_admission_ref": "admission/sha256/" + "1" * 64,
            "predecessor_parent_refs": [],
            "predecessor_target_id": "target-1",
            "evidence_ceiling": "PREDECESSOR_WAVE_EVIDENCE",
            "original": {"schema": "PMW_FRONTIER_RESEARCH_UPDATE_1", "x": 1},
        },
        {
            "schema": ARTIFACT_SCHEMA,
            "predecessor_campaign_id": "fixture-predecessor",
            "predecessor_life_id": "p-a",
            "predecessor_artifact_ref": "artifact/sha256/" + "2" * 64,
            "predecessor_receipt_ref": "artifact-receipt/sha256/" + "3" * 64,
            "submission_kind": "AUXILIARY",
            "claim_kind": "CODE",
            "statement": "fixture",
            "sha256": "4" * 64,
            "byte_count": 5,
            "content_utf8": "print",
            "content_b64": None,
            "predecessor_target_id": None,
            "evidence_ceiling": "PREDECESSOR_WAVE_EVIDENCE",
        },
        {
            "schema": INDEX_SCHEMA,
            "predecessor_campaign_id": "fixture-predecessor",
            "imported_admission_count": 1,
            "imported_artifact_count": 1,
            "skipped": [],
        },
    ]


class PredecessorSeedingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="frontier-predecessor-test-"
        )
        self.records = predecessor_fixture_records()
        self.world = PortfolioWorld(
            root=Path(self.temporary.name) / "slice",
            campaign_id="frontier-choice-test",
            projection_sha256="a" * 64,
            life_ids=("life-a", "life-b"),
            active_target_cards=target_cards(),
            predecessor_records=self.records,
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_genesis_contains_cards_and_predecessor_records(self) -> None:
        rows = self.world.host_records()
        schemas = sorted(
            str(row["content"].get("schema"))
            for row in rows
            if type(row.get("content")) is dict
        )
        self.assertEqual(
            schemas.count("PMW_FRONTIER_TARGET_CARD_1"), len(target_cards())
        )
        self.assertEqual(schemas.count(RECORD_SCHEMA), 1)
        self.assertEqual(schemas.count(ARTIFACT_SCHEMA), 1)
        self.assertEqual(schemas.count(INDEX_SCHEMA), 1)
        self.assertEqual(len(rows), len(target_cards()) + len(self.records))

    def test_predecessor_record_roots_to_declared_target(self) -> None:
        rows = self.world.host_records()
        wrapped = [
            row
            for row in rows
            if type(row.get("content")) is dict
            and row["content"].get("schema") == RECORD_SCHEMA
        ]
        self.assertEqual(len(wrapped), 1)
        self.assertEqual(
            wrapped[0]["content"]["predecessor_target_id"], "target-1"
        )

    def test_s0_life_cannot_read_predecessor_content(self) -> None:
        # The S0 phase gate hides all shared world state, so sealed
        # selection stays uncontaminated by the imported evidence.
        with self.assertRaises(PortfolioWorldError):
            self.world.pmw_records("life-a")

    def test_after_release_predecessor_records_are_readable(self) -> None:
        self.world.seal_selection("life-a", ballot("target-1"))
        self.world.seal_selection("life-b", ballot("target-2"))
        self.world.commit_route(
            "life-a",
            {
                "decision": "KEEP_PRIMARY",
                "target_id": "target-1",
                "peer_trigger_refs": [],
                "route": "fixture",
                "decisive_unknown": "fixture",
                "stop_or_pivot_condition": "fixture",
                "replication_intent": "INDEPENDENT",
            },
        )
        rows = self.world.pmw_records("life-a")
        schemas = {
            row["content"].get("schema")
            for row in rows
            if type(row.get("content")) is dict
        }
        self.assertIn(RECORD_SCHEMA, schemas)
        self.assertIn(ARTIFACT_SCHEMA, schemas)
        self.assertIn(INDEX_SCHEMA, schemas)


class PredecessorLoaderArchiveTests(unittest.TestCase):
    @unittest.skipUnless(HAS_M02_ARCHIVE, "archived M02 evidence not present")
    def test_loader_is_deterministic_and_bounded(self) -> None:
        first = load_predecessor_import(ROOT)
        second = load_predecessor_import(ROOT)
        self.assertEqual(first["records"], second["records"])
        index = first["index"]
        self.assertEqual(index["schema"], INDEX_SCHEMA)
        self.assertGreater(index["imported_admission_count"], 0)
        self.assertGreater(index["imported_artifact_count"], 0)
        for record in first["records"]:
            self.assertLessEqual(
                len(
                    json.dumps(
                        record,
                        ensure_ascii=False,
                        separators=(",", ":"),
                        sort_keys=True,
                    ).encode("utf-8")
                ),
                MAXIMUM_WRAPPED_CONTENT_BYTES,
            )
        # No predecessor target card may be re-imported.
        for record in first["records"]:
            if record.get("schema") == RECORD_SCHEMA:
                original = record.get("original")
                if type(original) is dict:
                    self.assertNotEqual(
                        original.get("schema"), "PMW_FRONTIER_TARGET_CARD_1"
                    )

    @unittest.skipUnless(HAS_M02_ARCHIVE, "archived M02 evidence not present")
    def test_loader_fails_closed_on_settlement_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fake_root = Path(temporary)
            (fake_root / ".launch/settlements").mkdir(parents=True)
            (fake_root / ".launch/settlements/M02.json").write_text("{}")
            with self.assertRaises(PredecessorImportError) as raised:
                load_predecessor_import(fake_root)
            self.assertEqual(
                raised.exception.code, "PREDECESSOR_SETTLEMENT_DRIFT"
            )


if __name__ == "__main__":
    unittest.main()
