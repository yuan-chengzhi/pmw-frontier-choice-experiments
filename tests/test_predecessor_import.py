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
    PREDECESSORS,
    RECORD_SCHEMA,
    PredecessorImportError,
    load_predecessor_import,
)
from host.portfolio_world import PortfolioWorld

from tests.test_portfolio_world import ballot, target_cards

ROOT = Path(__file__).resolve().parents[1]
# M03 imports the settled M02 wave; M04 imports the settled M03 wave, whose
# own imported evidence is relayed rather than re-wrapped.
HAS_M02_ARCHIVE = (ROOT / ".launch/settlements/M02.json").exists() and (
    ROOT / "runs/M02/world/world.git"
).exists()
HAS_M03_ARCHIVE = (ROOT / ".launch/settlements/M03.json").exists() and (
    ROOT / "runs/M03/world/world.git"
).exists()
M03_CAMPAIGN_ID = PREDECESSORS["M04"]["campaign_id"]


def canonical_length(value: object) -> int:
    return len(
        json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    )


def selection_visible(row: object) -> bool:
    """The S0 read predicate, restated independently of the host."""

    if type(row) is not dict or type(row.get("content")) is not dict:
        return False
    schema = row["content"].get("schema")
    return schema == "PMW_FRONTIER_TARGET_CARD_1" or (
        type(schema) is str and schema.startswith("PMW_FRONTIER_PREDECESSOR_")
    )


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

    def test_s0_life_reads_exactly_the_selection_surface(self) -> None:
        # Sealed selection is informed, not blind: the frozen cards and the
        # inherited-wave evidence are the mathematical situation a route is
        # chosen within, and nothing else is readable.
        rows = self.world.pmw_records("life-a")
        self.assertTrue(rows)
        self.assertTrue(all(selection_visible(row) for row in rows))
        schemas = sorted(str(row["content"]["schema"]) for row in rows)
        self.assertEqual(
            schemas,
            sorted(
                ["PMW_FRONTIER_TARGET_CARD_1"] * len(target_cards())
                + [str(record["schema"]) for record in self.records]
            ),
        )
        # At genesis the selection surface is the whole world.
        self.assertEqual(len(rows), len(self.world.host_records()))

    def test_s0_selection_surface_hides_same_wave_state(self) -> None:
        # A record that is neither a frozen card nor inherited-wave evidence
        # is same-wave state and stays invisible during sealed selection,
        # whatever its schema claims.
        intruder = {
            "schema": "PMW_FRONTIER_RESEARCH_UPDATE_1",
            "life_id": "life-b",
            "note": "same-wave state",
        }
        world = PortfolioWorld(
            root=Path(self.temporary.name) / "intruder-slice",
            campaign_id="frontier-choice-test",
            projection_sha256="b" * 64,
            life_ids=("life-a", "life-b"),
            active_target_cards=target_cards(),
            predecessor_records=[*self.records, intruder],
        )
        host_schemas = [
            row["content"].get("schema")
            for row in world.host_records()
            if type(row.get("content")) is dict
        ]
        self.assertIn("PMW_FRONTIER_RESEARCH_UPDATE_1", host_schemas)
        rows = world.pmw_records("life-a")
        self.assertTrue(all(selection_visible(row) for row in rows))
        self.assertNotIn(
            "PMW_FRONTIER_RESEARCH_UPDATE_1",
            [row["content"]["schema"] for row in rows],
        )
        self.assertEqual(len(rows), len(world.host_records()) - 1)

    def test_seeded_s0_world_reopens_with_the_same_informed_surface(self) -> None:
        host_before = self.world.host_records()
        selection_before = self.world.pmw_records("life-a")

        reopened = PortfolioWorld.open_existing(root=self.world.root)

        self.assertEqual(reopened.phase, "S0_SEALED_SELECTION")
        self.assertEqual(reopened.host_records(), host_before)
        self.assertEqual(reopened.pmw_records("life-a"), selection_before)
        self.assertTrue(
            all(selection_visible(row) for row in reopened.pmw_records("life-b"))
        )
        predecessor_targets = {
            row["content"].get("predecessor_target_id")
            for row in reopened.host_records()
            if str(row["content"].get("schema", "")).startswith(
                "PMW_FRONTIER_PREDECESSOR_"
            )
            and row["content"].get("predecessor_target_id") is not None
        }
        recovered_targets = {
            reopened._target_by_ref[row["admission"]["admission_ref"]]
            for row in reopened.host_records()
            if str(row["content"].get("schema", "")).startswith(
                "PMW_FRONTIER_PREDECESSOR_"
            )
            and row["content"].get("predecessor_target_id") is not None
        }
        self.assertEqual(recovered_targets, predecessor_targets)

    def test_a_sealed_ballot_is_invisible_to_a_still_choosing_peer(self) -> None:
        # Ballots are host state until the barrier releases, and the S0 read
        # surface would filter them even if they were admitted early.
        before = self.world.pmw_records("life-b")
        self.world.seal_selection("life-a", ballot("target-1"))
        after = self.world.pmw_records("life-b")
        self.assertEqual(after, before)
        self.assertNotIn(
            "PMW_FRONTIER_SELECTION_BALLOT_1",
            [
                row["content"].get("schema")
                for row in after
                if type(row.get("content")) is dict
            ],
        )
        self.assertNotIn(
            "PMW_FRONTIER_SELECTION_BALLOT_1",
            [
                row["content"].get("schema")
                for row in self.world.host_records()
                if type(row.get("content")) is dict
            ],
        )

    def test_after_release_predecessor_records_are_readable(self) -> None:
        self.world.seal_selection("life-a", ballot("target-1"))
        self.world.seal_selection("life-b", ballot("target-2"))
        pending = self.world.pmw_records("life-a")
        self.assertTrue(all(selection_visible(row) for row in pending))
        self.assertNotIn(
            "PMW_FRONTIER_SELECTION_BALLOT_1",
            [row["content"]["schema"] for row in pending],
        )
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
        self.assertIn("PMW_FRONTIER_SELECTION_BALLOT_1", schemas)


class PredecessorLoaderArchiveTests(unittest.TestCase):
    @unittest.skipUnless(HAS_M02_ARCHIVE, "archived M02 evidence not present")
    def test_m03_loader_is_deterministic_and_bounded(self) -> None:
        first = load_predecessor_import(ROOT, "M03")
        second = load_predecessor_import(ROOT, "M03")
        self.assertEqual(first["records"], second["records"])
        index = first["index"]
        self.assertEqual(index["schema"], INDEX_SCHEMA)
        self.assertEqual(
            index["predecessor_campaign_id"], PREDECESSORS["M03"]["campaign_id"]
        )
        self.assertGreater(index["imported_admission_count"], 0)
        self.assertGreater(index["imported_artifact_count"], 0)
        for record in first["records"]:
            self.assertLessEqual(
                canonical_length(record), MAXIMUM_WRAPPED_CONTENT_BYTES
            )
        # No predecessor target card may be re-imported.
        for record in first["records"]:
            if record.get("schema") == RECORD_SCHEMA:
                original = record.get("original")
                if type(original) is dict:
                    self.assertNotEqual(
                        original.get("schema"), "PMW_FRONTIER_TARGET_CARD_1"
                    )

    @unittest.skipUnless(HAS_M03_ARCHIVE, "archived M03 evidence not present")
    def test_m04_loader_relays_the_chained_lineage_flat(self) -> None:
        first = load_predecessor_import(ROOT, "M04")
        second = load_predecessor_import(ROOT, "M04")
        self.assertEqual(first["records"], second["records"])
        index = first["index"]
        self.assertEqual(index["schema"], INDEX_SCHEMA)
        self.assertEqual(index["predecessor_campaign_id"], M03_CAMPAIGN_ID)
        # M03 itself imported M02 evidence: those wrappers are relayed, and
        # M03's own native admissions and preserved artifacts are wrapped.
        self.assertEqual(len(first["records"]), 174)
        self.assertEqual(index["relayed_record_count"], 120)
        self.assertEqual(index["imported_admission_count"], 40)
        self.assertEqual(index["imported_artifact_count"], 13)
        reason_counts: dict[str, int] = {}
        for skipped in index["skipped"]:
            reason = str(skipped["reason"])
            reason_counts[reason] = reason_counts.get(reason, 0) + 1
        self.assertEqual(
            reason_counts,
            {"TARGET_CARD_RESEEDED": 14, "ARTIFACT_OVER_WRAP_BUDGET": 2},
        )
        self.assertEqual(
            {
                row["ref"]
                for row in index["skipped"]
                if row["reason"] == "ARTIFACT_OVER_WRAP_BUDGET"
            },
            {
                "71fa99c8c6c0b0520effbcbb50c15cd024e30a9556448e30eca1277cf5f05e5b",
                "ce9a3300ece82cd0368613083d7fd5b7fae24b83c8e8ffe65fb8107d81c1cae1",
            },
        )

        relayed = 0
        for record in first["records"]:
            schema = record.get("schema")
            self.assertIsInstance(schema, str)
            # Every seeded record is inherited-wave evidence, never a card:
            # the successor world seeds its own identical frozen cards.
            self.assertNotEqual(schema, "PMW_FRONTIER_TARGET_CARD_1")
            self.assertTrue(str(schema).startswith("PMW_FRONTIER_PREDECESSOR_"))
            self.assertLessEqual(
                canonical_length(record), MAXIMUM_WRAPPED_CONTENT_BYTES
            )
            chain = record.get("relay_campaign_ids")
            if chain is not None:
                # A relayed wrapper keeps its original provenance and gains
                # this wave's predecessor id at the end of the relay chain.
                self.assertIsInstance(chain, list)
                self.assertEqual(chain[-1], M03_CAMPAIGN_ID)
                self.assertNotEqual(
                    record.get("predecessor_campaign_id"), M03_CAMPAIGN_ID
                )
                relayed += 1
            if record.get("schema") == RECORD_SCHEMA and chain is None:
                original = record.get("original")
                if type(original) is dict:
                    self.assertNotEqual(
                        original.get("schema"), "PMW_FRONTIER_TARGET_CARD_1"
                    )
        self.assertEqual(relayed, index["relayed_record_count"])

    @unittest.skipUnless(HAS_M02_ARCHIVE, "archived M02 evidence not present")
    def test_loader_fails_closed_on_settlement_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fake_root = Path(temporary)
            (fake_root / ".launch/settlements").mkdir(parents=True)
            (fake_root / ".launch/settlements/M02.json").write_text("{}")
            with self.assertRaises(PredecessorImportError) as raised:
                load_predecessor_import(fake_root, "M03")
            self.assertEqual(
                raised.exception.code, "PREDECESSOR_SETTLEMENT_DRIFT"
            )

    def test_unknown_treatment_has_no_predecessor(self) -> None:
        with self.assertRaises(PredecessorImportError) as raised:
            load_predecessor_import(ROOT, "M99")
        self.assertEqual(
            raised.exception.code, "NO_PREDECESSOR_FOR_TREATMENT"
        )
        self.assertEqual(raised.exception.detail, "M99")


if __name__ == "__main__":
    unittest.main()
