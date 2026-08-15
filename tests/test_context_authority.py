from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import tempfile
import unittest
from unittest import mock
import urllib.request

from host.context_authority import (
    AUTHORITY_RELATIVE_PATH,
    CLAIM_SCOPE,
    ContextAuthorityError,
    ContextLimits,
    SAFETY_RELATIVE_PATH,
    SNAPSHOT_RELATIVE_PATH,
    SUPPORTED_REASONING_EFFORTS,
    derive_thresholds,
    load_context_authority,
)


ROOT = Path(__file__).resolve().parents[1]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ContextAuthorityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "campaign"
        self.root.mkdir()
        shutil.copytree(ROOT / "evidence", self.root / "evidence")
        shutil.copytree(ROOT / "policy", self.root / "policy")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _path(self, relative: str) -> Path:
        return self.root / relative

    def _read_json(self, relative: str) -> dict[str, object]:
        value = json.loads(self._path(relative).read_text(encoding="utf-8"))
        self.assertIs(type(value), dict)
        return value

    def _write_json(self, relative: str, value: object) -> None:
        self._path(relative).write_text(
            json.dumps(
                value,
                ensure_ascii=False,
                allow_nan=False,
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )

    def _refresh_authority_binding(self) -> None:
        safety = self._read_json(SAFETY_RELATIVE_PATH)
        binding = safety["context_authority"]
        self.assertIs(type(binding), dict)
        binding["sha256"] = _sha256(self._path(AUTHORITY_RELATIVE_PATH))
        self._write_json(SAFETY_RELATIVE_PATH, safety)

    def _refresh_snapshot_and_authority_bindings(self) -> None:
        authority = self._read_json(AUTHORITY_RELATIVE_PATH)
        binding = authority["catalog_snapshot"]
        self.assertIs(type(binding), dict)
        binding["sha256"] = _sha256(self._path(SNAPSHOT_RELATIVE_PATH))
        self._write_json(AUTHORITY_RELATIVE_PATH, authority)
        self._refresh_authority_binding()

    def test_frozen_authority_loads_offline_with_exact_claim_boundary(self) -> None:
        with (
            mock.patch.object(
                socket, "create_connection", side_effect=AssertionError("network")
            ),
            mock.patch.object(
                urllib.request, "urlopen", side_effect=AssertionError("network")
            ),
        ):
            authority = load_context_authority(ROOT)

        self.assertEqual(authority.model_id, "gpt-5.6-sol")
        self.assertEqual(authority.required_reasoning_effort, "max")
        snapshot = self._read_json(SNAPSHOT_RELATIVE_PATH)
        self.assertEqual(
            snapshot["supported_reasoning_efforts"],
            list(SUPPORTED_REASONING_EFFORTS),
        )
        self.assertEqual(authority.claim_scope, CLAIM_SCOPE)
        self.assertEqual(
            authority.limits,
            ContextLimits(
                context_window_tokens=1_050_000,
                maximum_input_tokens=922_000,
                maximum_output_tokens=128_000,
            ),
        )
        self.assertEqual(
            (
                authority.thresholds.checkpoint_tokens,
                authority.thresholds.finalize_tokens,
                authority.thresholds.hard_stop_tokens,
            ),
            (300_000, 330_000, 360_000),
        )
        self.assertFalse(authority.route_capacity_canary_required)
        self.assertFalse(authority.route_capacity_canary_observed)
        self.assertFalse(authority.route_acceptance_claimed)
        self.assertEqual(
            authority.risk_disposition, "EXPLICIT_LAUNCH_CONSENT_REQUIRED"
        )
        self.assertEqual(
            authority.snapshot_sha256,
            "a41ec6bc09d82a810017d3ae7a64307d96f21c15c3556d741ccf6a39a869ce85",
        )
        self.assertEqual(
            authority.authority_sha256,
            "3fe756720ba2101f7b877aef9217a8e47d21351f55af75a587793454fcf0ff06",
        )
        self.assertEqual(
            authority.safety_sha256,
            "9df83c9b1a99a86afc316aaa35844a626365c665bf4d799d9e213fd820466903",
        )

    def test_thresholds_are_recomputed_not_merely_trusted(self) -> None:
        safety = self._read_json(SAFETY_RELATIVE_PATH)
        thresholds = safety["thresholds"]
        self.assertIs(type(thresholds), dict)
        thresholds["checkpoint_tokens"] = 300_001
        self._write_json(SAFETY_RELATIVE_PATH, safety)
        with self.assertRaises(ContextAuthorityError):
            load_context_authority(self.root)

        self.assertEqual(
            derive_thresholds(ContextLimits(1_050_000, 922_000, 128_000))
            .hard_stop_tokens,
            360_000,
        )
        with self.assertRaises(ContextAuthorityError):
            derive_thresholds(ContextLimits(100, 90, 11))

    def test_snapshot_hash_drift_fails(self) -> None:
        snapshot = self._path(SNAPSHOT_RELATIVE_PATH)
        snapshot.write_bytes(snapshot.read_bytes() + b" \n")
        with self.assertRaises(ContextAuthorityError):
            load_context_authority(self.root)

    def test_authority_hash_drift_fails_safety_binding(self) -> None:
        authority = self._path(AUTHORITY_RELATIVE_PATH)
        authority.write_bytes(authority.read_bytes() + b" \n")
        with self.assertRaises(ContextAuthorityError):
            load_context_authority(self.root)

    def test_duplicate_keys_are_rejected_at_every_authority_layer(self) -> None:
        snapshot = self._path(SNAPSHOT_RELATIVE_PATH)
        snapshot.write_bytes(
            snapshot.read_bytes().replace(
                b"{\n",
                b'{\n  "schema": "PMW_OPENAI_OFFICIAL_MODEL_SPEC_SNAPSHOT_1",\n',
                1,
            )
        )
        self._refresh_snapshot_and_authority_bindings()
        with self.assertRaises(ContextAuthorityError):
            load_context_authority(self.root)

        self.setUp_clean_copy()
        authority = self._path(AUTHORITY_RELATIVE_PATH)
        authority.write_bytes(
            authority.read_bytes().replace(
                b"{\n",
                b'{\n  "schema": "PMW_CONTEXT_AUTHORITY_1",\n',
                1,
            )
        )
        self._refresh_authority_binding()
        with self.assertRaises(ContextAuthorityError):
            load_context_authority(self.root)

    def setUp_clean_copy(self) -> None:
        shutil.rmtree(self.root / "evidence")
        shutil.rmtree(self.root / "policy")
        shutil.copytree(ROOT / "evidence", self.root / "evidence")
        shutil.copytree(ROOT / "policy", self.root / "policy")

    def test_float_and_extra_fields_are_rejected(self) -> None:
        authority = self._read_json(AUTHORITY_RELATIVE_PATH)
        model = authority["model"]
        self.assertIs(type(model), dict)
        limits = model["limits"]
        self.assertIs(type(limits), dict)
        limits["maximum_input_tokens"] = 922_000.0
        self._write_json(AUTHORITY_RELATIVE_PATH, authority)
        self._refresh_authority_binding()
        with self.assertRaises(ContextAuthorityError):
            load_context_authority(self.root)

        self.setUp_clean_copy()
        safety = self._read_json(SAFETY_RELATIVE_PATH)
        safety["unreviewed"] = False
        self._write_json(SAFETY_RELATIVE_PATH, safety)
        with self.assertRaises(ContextAuthorityError):
            load_context_authority(self.root)

    def test_snapshot_path_traversal_and_absolute_paths_are_rejected(self) -> None:
        for invalid in ("../outside.json", "/tmp/outside.json"):
            with self.subTest(path=invalid):
                self.setUp_clean_copy()
                authority = self._read_json(AUTHORITY_RELATIVE_PATH)
                binding = authority["catalog_snapshot"]
                self.assertIs(type(binding), dict)
                binding["path"] = invalid
                self._write_json(AUTHORITY_RELATIVE_PATH, authority)
                self._refresh_authority_binding()
                with self.assertRaises(ContextAuthorityError):
                    load_context_authority(self.root)

    def test_safety_authority_path_traversal_is_rejected(self) -> None:
        safety = self._read_json(SAFETY_RELATIVE_PATH)
        binding = safety["context_authority"]
        self.assertIs(type(binding), dict)
        binding["path"] = "../policy/context-authority.json"
        self._write_json(SAFETY_RELATIVE_PATH, safety)
        with self.assertRaises(ContextAuthorityError):
            load_context_authority(self.root)

    def test_snapshot_symbolic_link_and_hard_link_are_rejected(self) -> None:
        snapshot = self._path(SNAPSHOT_RELATIVE_PATH)
        outside = self.root / "outside-snapshot.json"
        shutil.copy2(snapshot, outside)
        snapshot.unlink()
        snapshot.symlink_to(outside)
        with self.assertRaises(ContextAuthorityError):
            load_context_authority(self.root)

        self.setUp_clean_copy()
        snapshot = self._path(SNAPSHOT_RELATIVE_PATH)
        outside = self.root / "outside-hard-link.json"
        os.link(snapshot, outside)
        with self.assertRaises(ContextAuthorityError):
            load_context_authority(self.root)

    def test_public_catalog_cannot_be_reclassified_as_route_acceptance(self) -> None:
        for field in (
            "acceptance_claimed",
            "capacity_canary_required",
            "capacity_canary_observed",
        ):
            with self.subTest(field=field):
                self.setUp_clean_copy()
                authority = self._read_json(AUTHORITY_RELATIVE_PATH)
                route = authority["route_capacity"]
                self.assertIs(type(route), dict)
                route[field] = True
                self._write_json(AUTHORITY_RELATIVE_PATH, authority)
                self._refresh_authority_binding()
                with self.assertRaises(ContextAuthorityError):
                    load_context_authority(self.root)

    def test_source_model_effort_and_claim_scope_are_exact(self) -> None:
        mutations = (
            ("source_url", "https://example.invalid/model"),
            ("retrieved_on", "2026-08-16"),
            ("model_id", "gpt-5.6-sol-alias"),
            ("claim_scope", "ROUTE_ACCEPTED"),
            ("supported_reasoning_efforts", ["max"]),
        )
        for field, replacement in mutations:
            with self.subTest(field=field):
                self.setUp_clean_copy()
                snapshot = self._read_json(SNAPSHOT_RELATIVE_PATH)
                snapshot[field] = replacement
                self._write_json(SNAPSHOT_RELATIVE_PATH, snapshot)
                self._refresh_snapshot_and_authority_bindings()
                with self.assertRaises(ContextAuthorityError):
                    load_context_authority(self.root)

        self.setUp_clean_copy()
        authority = self._read_json(AUTHORITY_RELATIVE_PATH)
        model = authority["model"]
        self.assertIs(type(model), dict)
        model["required_reasoning_effort"] = "xhigh"
        self._write_json(AUTHORITY_RELATIVE_PATH, authority)
        self._refresh_authority_binding()
        with self.assertRaises(ContextAuthorityError):
            load_context_authority(self.root)

    def test_limits_must_be_exact_integers_and_sum_to_context(self) -> None:
        snapshot = self._read_json(SNAPSHOT_RELATIVE_PATH)
        limits = snapshot["limits"]
        self.assertIs(type(limits), dict)
        limits["context_window_tokens"] = 1_050_001
        self._write_json(SNAPSHOT_RELATIVE_PATH, snapshot)
        self._refresh_snapshot_and_authority_bindings()
        with self.assertRaises(ContextAuthorityError):
            load_context_authority(self.root)


if __name__ == "__main__":
    unittest.main()
