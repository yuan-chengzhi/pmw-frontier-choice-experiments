from __future__ import annotations

import json
import hashlib
import tempfile
import unittest
from pathlib import Path

from host.context_authority import (
    CONTEXT_WINDOW_TOKENS as CATALOG_CONTEXT_WINDOW_TOKENS,
    MAXIMUM_INPUT_TOKENS as CATALOG_MAXIMUM_INPUT_TOKENS,
    MAXIMUM_OUTPUT_TOKENS as CATALOG_MAXIMUM_OUTPUT_TOKENS,
)
from host.context_status import (
    ContextObservation,
    ContextSafetyMachine,
    ContextStatus,
    ContextThresholds,
    HostAction,
    OAUTH_API,
    OAUTH_BASE_URL,
    OAUTH_CONTEXT_AUTHORITY,
    OAUTH_CONTEXT_WINDOW_TOKENS,
    OAUTH_MAXIMUM_INPUT_TOKENS,
    OAUTH_MAXIMUM_OUTPUT_TOKENS,
    OAUTH_PROVIDER,
    STATUS_SCHEMA,
    classify_context,
    load_thresholds,
    pinned_oauth_thresholds,
)


def observation(
    status: ContextStatus,
    used: int | None,
    thresholds: ContextThresholds,
    *,
    trusted: bool = True,
    window: int | None = 1_000,
) -> ContextObservation:
    return ContextObservation(status, used, window, trusted, thresholds)


class ThresholdTests(unittest.TestCase):
    def test_frozen_oauth_context_contract(self) -> None:
        self.assertEqual(
            OAUTH_CONTEXT_AUTHORITY,
            "OPENAI_PUBLIC_MODEL_CATALOG_SNAPSHOT_GPT_5_6_SOL_2026_08_15",
        )
        self.assertEqual(
            (OAUTH_PROVIDER, OAUTH_API, OAUTH_BASE_URL),
            (
                "openai-codex",
                "openai-codex-responses",
                "https://chatgpt.com/backend-api",
            ),
        )
        # The public catalog identity is unchanged and still sums to the
        # declared context window.
        self.assertEqual(
            (
                CATALOG_CONTEXT_WINDOW_TOKENS,
                CATALOG_MAXIMUM_INPUT_TOKENS,
                CATALOG_MAXIMUM_OUTPUT_TOKENS,
            ),
            (1_050_000, 922_000, 128_000),
        )
        self.assertEqual(
            CATALOG_MAXIMUM_INPUT_TOKENS + CATALOG_MAXIMUM_OUTPUT_TOKENS,
            CATALOG_CONTEXT_WINDOW_TOKENS,
        )
        self.assertEqual(OAUTH_CONTEXT_WINDOW_TOKENS, CATALOG_CONTEXT_WINDOW_TOKENS)
        self.assertEqual(OAUTH_MAXIMUM_OUTPUT_TOKENS, CATALOG_MAXIMUM_OUTPUT_TOKENS)
        # The dispatch gate is no longer the catalog maximum input: it is the
        # operational ceiling measured on the account-OAuth route, which must
        # stay strictly below the catalog maximum input.
        self.assertEqual(OAUTH_MAXIMUM_INPUT_TOKENS, 360_000)
        self.assertLess(OAUTH_MAXIMUM_INPUT_TOKENS, CATALOG_MAXIMUM_INPUT_TOKENS)
        self.assertEqual(
            pinned_oauth_thresholds(),
            ContextThresholds(300_000, 330_000, 360_000),
        )

    def test_threshold_order_is_strict(self) -> None:
        with self.assertRaises(ValueError):
            ContextThresholds(100, 100, 300)
        with self.assertRaises(ValueError):
            ContextThresholds(100, 300, 200)

    def test_loads_arbitrary_thresholds_from_environment_without_defaults(self) -> None:
        thresholds = load_thresholds(
            environ={
                "PMW_CONTEXT_CHECKPOINT_TOKENS": "123",
                "PMW_CONTEXT_FINALIZE_TOKENS": "456",
                "PMW_CONTEXT_HARD_STOP_TOKENS": "789",
            }
        )
        self.assertEqual(thresholds, ContextThresholds(123, 456, 789))
        with self.assertRaises(ValueError):
            load_thresholds(environ={})

    def test_loads_thresholds_from_campaign_manifest(self) -> None:
        payload = {
            "schema": "PMW_FRONTIER_CHOICE_CAMPAIGN_5",
            "runtime": {
                "context_safety": {
                    "thresholds": {
                        "checkpoint_tokens": 71,
                        "finalize_tokens": 83,
                        "hard_stop_tokens": 97,
                    }
                }
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "campaign.json"
            raw = json.dumps(payload).encode("utf-8")
            path.write_bytes(raw)
            self.assertEqual(
                load_thresholds(
                    manifest_path=path,
                    manifest_sha256=hashlib.sha256(raw).hexdigest(),
                ),
                ContextThresholds(71, 83, 97),
            )

    def test_manifest_requires_exact_external_hash_pin(self) -> None:
        payload = {
            "schema": "PMW_CONTEXT_SAFETY_MANIFEST_2",
            "thresholds": {
                "checkpoint_tokens": 10,
                "finalize_tokens": 20,
                "hard_stop_tokens": 30,
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "context.json"
            raw = json.dumps(payload).encode("utf-8")
            path.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "SHA-256 pin is required"):
                load_thresholds(manifest_path=path, environ={})
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                load_thresholds(manifest_path=path, manifest_sha256="0" * 64)


class ClassificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.thresholds = ContextThresholds(100, 200, 300)

    def classify(self, used: int | None, *, trusted: bool = True, window: int | None = 500):
        return classify_context(
            used_tokens=used,
            context_window_tokens=window,
            context_authority_trusted=trusted,
            thresholds=self.thresholds,
        )

    def test_all_absolute_boundaries(self) -> None:
        cases = [
            (99, ContextStatus.NORMAL),
            (100, ContextStatus.CHECKPOINT_NOW),
            (199, ContextStatus.CHECKPOINT_NOW),
            (200, ContextStatus.FINALIZE_NOW),
            (299, ContextStatus.FINALIZE_NOW),
            (300, ContextStatus.HARD_STOP),
            (450, ContextStatus.HARD_STOP),
        ]
        for used, expected in cases:
            with self.subTest(used=used):
                self.assertIs(self.classify(used), expected)

    def test_missing_authority_is_untrusted(self) -> None:
        self.assertIs(self.classify(50, trusted=False), ContextStatus.UNTRUSTED)

    def test_official_hard_stop_boundary_is_closed(self) -> None:
        thresholds = pinned_oauth_thresholds()
        for used, expected in (
            (359_999, ContextStatus.FINALIZE_NOW),
            (360_000, ContextStatus.HARD_STOP),
            (360_001, ContextStatus.HARD_STOP),
        ):
            with self.subTest(used=used):
                self.assertIs(
                    classify_context(
                        used_tokens=used,
                        context_window_tokens=OAUTH_CONTEXT_WINDOW_TOKENS,
                        context_authority_trusted=True,
                        thresholds=thresholds,
                    ),
                    expected,
                )

    def test_missing_usage_or_unusable_window_is_untrusted(self) -> None:
        self.assertIs(self.classify(None), ContextStatus.UNTRUSTED)
        self.assertIs(self.classify(50, window=None), ContextStatus.UNTRUSTED)
        self.assertIs(self.classify(50, window=250), ContextStatus.UNTRUSTED)


class StateMachineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.thresholds = ContextThresholds(100, 200, 300)
        self.machine = ContextSafetyMachine(self.thresholds)

    def test_is_monotone_and_emits_each_steer_once(self) -> None:
        normal = self.machine.observe(
            observation(ContextStatus.NORMAL, 10, self.thresholds)
        )
        checkpoint = self.machine.observe(
            observation(ContextStatus.CHECKPOINT_NOW, 100, self.thresholds)
        )
        duplicate = self.machine.observe(
            observation(ContextStatus.CHECKPOINT_NOW, 150, self.thresholds)
        )
        regression = self.machine.observe(
            observation(ContextStatus.NORMAL, 90, self.thresholds)
        )
        finalize = self.machine.observe(
            observation(ContextStatus.FINALIZE_NOW, 200, self.thresholds)
        )
        finalize_duplicate = self.machine.observe(
            observation(ContextStatus.FINALIZE_NOW, 250, self.thresholds)
        )

        self.assertIs(normal.action, HostAction.NONE)
        self.assertIs(checkpoint.action, HostAction.STEER_CHECKPOINT)
        self.assertTrue(checkpoint.should_steer)
        self.assertIs(duplicate.action, HostAction.NONE)
        self.assertIs(regression.effective_status, ContextStatus.CHECKPOINT_NOW)
        self.assertIs(regression.action, HostAction.NONE)
        self.assertIs(finalize.action, HostAction.STEER_FINALIZE)
        self.assertTrue(finalize.should_steer)
        self.assertIs(finalize_duplicate.action, HostAction.NONE)

    def test_jump_uses_only_highest_immediate_decision(self) -> None:
        decision = self.machine.observe(
            observation(ContextStatus.FINALIZE_NOW, 210, self.thresholds)
        )
        self.assertIs(decision.action, HostAction.STEER_FINALIZE)
        self.assertTrue(decision.should_steer)

    def test_hard_stop_is_terminal_and_one_shot(self) -> None:
        first = self.machine.observe(
            observation(ContextStatus.HARD_STOP, 300, self.thresholds)
        )
        repeated = self.machine.observe(
            observation(ContextStatus.HARD_STOP, 350, self.thresholds)
        )
        self.assertIs(first.action, HostAction.STOP_HARD)
        self.assertTrue(first.should_stop)
        self.assertIs(repeated.action, HostAction.NONE)

    def test_untrusted_is_fail_closed_and_absorbing(self) -> None:
        first = self.machine.observe(
            observation(
                ContextStatus.UNTRUSTED,
                10,
                self.thresholds,
                trusted=False,
            )
        )
        later = self.machine.observe(
            observation(ContextStatus.NORMAL, 20, self.thresholds)
        )
        self.assertIs(first.effective_status, ContextStatus.UNTRUSTED)
        self.assertIs(first.action, HostAction.STOP_UNTRUSTED)
        self.assertTrue(first.should_stop)
        self.assertIs(later.effective_status, ContextStatus.UNTRUSTED)
        self.assertIs(later.action, HostAction.NONE)

    def test_threshold_or_reported_status_mismatch_is_untrusted(self) -> None:
        wrong_thresholds = ContextThresholds(101, 201, 301)
        mismatch = self.machine.observe(
            observation(ContextStatus.NORMAL, 10, wrong_thresholds)
        )
        self.assertIs(mismatch.action, HostAction.STOP_UNTRUSTED)

        second_machine = ContextSafetyMachine(self.thresholds)
        false_report = second_machine.observe(
            observation(ContextStatus.NORMAL, 220, self.thresholds)
        )
        self.assertIs(false_report.action, HostAction.STOP_UNTRUSTED)

    def test_malformed_mapping_fails_closed(self) -> None:
        decision = self.machine.observe({"schema": "wrong"})
        self.assertIs(decision.effective_status, ContextStatus.UNTRUSTED)
        self.assertIs(decision.action, HostAction.STOP_UNTRUSTED)

    def test_mapping_requires_tracked_context_authority_trust(self) -> None:
        valid = {
            "schema": STATUS_SCHEMA,
            "status": ContextStatus.NORMAL.value,
            "used_tokens": 10,
            "context_window_tokens": 1_000,
            "context_authority_trusted": True,
            "thresholds": self.thresholds.as_dict(),
        }
        accepted = self.machine.observe(valid)
        self.assertIs(accepted.effective_status, ContextStatus.NORMAL)

        legacy_machine = ContextSafetyMachine(self.thresholds)
        legacy = dict(valid)
        legacy.pop("context_authority_trusted")
        legacy["capability_receipt_trusted"] = True
        rejected = legacy_machine.observe(legacy)
        self.assertIs(rejected.effective_status, ContextStatus.UNTRUSTED)
        self.assertIs(rejected.action, HostAction.STOP_UNTRUSTED)


if __name__ == "__main__":
    unittest.main()
