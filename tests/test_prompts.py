from __future__ import annotations

from pathlib import Path
import unittest

from host.prompts import render_c0_s0, render_c0_s1, render_s0, render_s1


ROOT = Path(__file__).resolve().parents[1]


class PromptTests(unittest.TestCase):
    def test_agent_visible_tool_copy_preserves_portfolio_evidence_ceiling(self) -> None:
        source = (ROOT / "extension" / "frontier-tools.ts").read_text()
        self.assertIn("List Eligible Experimental Portfolio", source)
        self.assertIn("host-recorded deterministic per-life rotation", source)
        self.assertIn("same IDs and exact card bytes", source)
        self.assertIn("Each row is only an ID/ref/hash index", source)
        self.assertIn("call target_get for every card", source)
        self.assertIn("host-bound singleton", source)
        self.assertIn("does not establish strict activation", source)
        self.assertIn("current status or Lean closure", source)

    def test_s0_is_sealed_neutral_and_persistent(self) -> None:
        value = render_s0(
            campaign_id="campaign-x",
            life_id="m01-a",
            life_count=4,
            projection_sha256="a" * 64,
        )
        self.assertIn("same session", value)
        self.assertIn("no life may see a peer's ballot", value)
        self.assertIn("Natural-language mathematics", value)
        self.assertIn("seal_selection", value)
        self.assertIn("short route\nmemo", value)
        self.assertIn("inherited PMW\nagenda anchoring", value)
        self.assertIn("need not establish the\ntarget's full literature frontier", value)
        self.assertIn("NetworkX, SymPy and python-sat", value)
        self.assertIn("exactly 14 eligible experimental targets", value)
        self.assertIn("3 are `audited_active` and 11 are `experimental_active`", value)
        self.assertIn("`portfolio_list` with `limit=64`", value)
        self.assertIn("host will reject a ballot until both coverages", value)
        self.assertIn("`conditional`, or `unknown` hard gate", value)
        self.assertIn("Read every card", value)
        self.assertIn("does not by itself\nestablish strict activation", value)
        self.assertIn("unselected target is neither rejected nor covered", value)
        self.assertIn("deterministic per-life rotation", value)
        self.assertIn("never interpret presentation\norder as a recommendation", value)
        self.assertIn("claim scopes were\ninterchangeable", value)
        self.assertIn("does not create a Lean-root admission path", value)
        self.assertNotIn("aim-60-first-prime", value)
        self.assertNotIn("Frankl", value)

    def test_s1_names_concurrency_intermediate_writes_and_modality_neutrality(self) -> None:
        value = render_s1(
            campaign_id="campaign-x",
            life_id="m01-a",
            life_count=4,
            barrier_release_ref="admission/sha256/" + "b" * 64,
            ballot_set_sha256="c" * 64,
        )
        self.assertIn("4 concurrent lives", value)
        self.assertIn("write for both current peers and long-term successors", value)
        self.assertIn("one global orientation snapshot", value)
        self.assertIn("reading its whole current public state", value)
        self.assertIn("not an end-of-session idea queue", value)
        self.assertIn("Natural-language mathematics is first-class", value)
        self.assertIn("Do not perform Lean work merely", value)
        self.assertIn("serious primary-source/status audit now", value)
        self.assertIn("expected\ninformation value", value)
        self.assertIn("FINAL_HANDOFF", value)
        self.assertIn("pinned read-only Python kit", value)
        self.assertIn("submission_kind=AUXILIARY", value)
        self.assertIn("submission_kind=TARGET_CANDIDATE", value)
        self.assertIn("artifact_submission_ref", value)
        self.assertIn("artifact_submission_refs", value)
        self.assertIn("last_fully_read_snapshot_ref", value)
        self.assertIn("never use a mutation snapshot", value)
        self.assertIn("unfiltered\ndelta", value)
        self.assertIn("same 14-target experimental pool", value)
        self.assertIn("Four lives are a\nsample", value)
        self.assertIn("failed, conditional, or unknown hard gate", value)
        self.assertIn("new construction, a\nreproduction", value)
        self.assertIn("not\nstrict activation", value)
        self.assertIn("Preserve the card's exact claim scope", value)
        self.assertIn("not a host Lean-root admission path", value)
        self.assertNotIn("aim-60-first-prime", value)
        self.assertNotIn("Frankl", value)

    def test_c0_prompts_disclose_assignment_and_require_real_research(self) -> None:
        s0 = render_c0_s0(
            campaign_id="campaign-x",
            life_id="c0-a",
            life_count=1,
            projection_sha256="a" * 64,
            fixed_target_id="degree-diameter-3-9-record",
        )
        self.assertIn("not the autonomous target-selection", s0)
        self.assertIn("ranked list containing only", s0)
        self.assertIn("empty serious-alternatives", s0)
        self.assertIn("degree--diameter `(3,9)`", s0)
        self.assertIn("does not expose or sample M01's 14-target", s0)
        s1 = render_c0_s1(
            campaign_id="campaign-x",
            life_id="c0-a",
            life_count=1,
            barrier_release_ref="admission/sha256/" + "b" * 64,
            ballot_set_sha256="c" * 64,
            fixed_target_id="degree-diameter-3-9-record",
        )
        self.assertIn("perform genuine\nfrontier research", s1)
        self.assertIn("page the whole small C0 world", s1)
        self.assertIn("cannot seed M01", s1)
        self.assertIn("FINAL_HANDOFF", s1)
        self.assertIn("submission_kind=AUXILIARY", s1)
        self.assertIn("artifact_submission_ref", s1)
        self.assertIn("artifact_submission_refs", s1)
        self.assertIn("mutation snapshots are write heads", s1)
        self.assertIn("unfiltered completed delta", s1)
        self.assertIn("current-record status, Lean closure", s1)


if __name__ == "__main__":
    unittest.main()
