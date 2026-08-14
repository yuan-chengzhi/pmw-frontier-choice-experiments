# Frontier-choice protocol v1

Status: implemented and under offline apparatus validation; charged launch is
separately gated.

## 1. Boundary

This is a new mathematical campaign. Its canonical PMW must start from a
fresh genesis and may be seeded only with exact target cards promoted to
`active` in the pinned frontier source. No Frankl snapshot, admission, route,
Lean auxiliary, predecessor summary, run state, or authorization is inherited.
The Frankl commit is cited only for reusable runtime engineering evidence.

The current pinned source contains exactly three independently activated
targets. C0 exposes only its structurally fixed target; M01 exposes all three.
Neither S0 nor S1 may start merely because cards are active: verifier,
context-capability, credential, consent and authorization gates remain
independent.

## 2. Neutral portfolio projection

Agents do not read the project README, shortlist prose, recommendation,
selection note, curator fit vector, or catalog order during S0. A deterministic
projection contains only independently activated target cards in canonical
target-id order. Each projected card binds the canonical statement,
source revision, baseline, success and partial-success conditions, verifier,
budget, stop conditions, risks, and exact hashes.

This hides curator preference, not mathematical evidence. It does not randomly
remove risks or make cards look equally promising. There is no scalar score.

## 3. S0: sealed independent selection

Each admitted life receives the same projection bytes and cannot read any peer
ballot. It seals exactly one `SELECTION_BALLOT` or an explicit
`ABSTAIN_NEEDS_AUDIT`. An attack ballot records a primary target, ordered
alternatives, reasons, expected mathematical delta, decisive uncertainty,
verification path, expected resource profile, and pivot condition.

The host does not assign one life per problem and does not optimize selection
diversity. S0 measures independent judgments, including genuine convergence.

The `seal_selection` tool accepts only the agent's judgment fields. It does not
ask the agent to reproduce campaign identity, life identity, the frozen
projection hash, phase, barrier identity, or PMW coordinates. The host wrapper
reads those from the admitted session state and constructs the canonical ballot.

## 4. Barrier

No S0 ballot becomes peer-readable until every admitted life has sealed one
ballot or a separately frozen barrier timeout is settled. The release record
binds the complete ballot-set hash. Missing, duplicate, mutable, or prematurely
visible ballots fail the phase; they are not silently repaired.

## 5. S1: live research

After release, every life reads the full ballot set and publishes one
`ROUTE_COMMIT`. It may keep its selection, join a peer, pivot to another active
target, or abstain. The record must distinguish its independent S0 judgment
from the peer evidence that affected its S1 decision.

The host then freezes a per-life global-orientation snapshot. That life must
page `pmw_list` to completion at the same snapshot before shared-PMW research
reads or durable research writes are enabled. Only a completed unfiltered read
advances `last_fully_read_snapshot_ref`; snapshots returned by mutations never
do. This prevents both pre-route peer influence and silently skipping peer
records that arrived before one's own checkpoint write.

Terminal settlement records these host-owned coordination states. A clean wave
requires every life to have completed orientation and no delta page sequence to
remain open; the returned barrier, phase-gate state, PMW snapshot and world
audit are also re-read from the live host authorities and must match exactly.

Research then uses immediate PMW reads and typed writes. Every attempt, Need,
checkpoint, pivot, candidate result, and final handoff is bound to one exact
target-card reference. Cross-target synthesis uses explicit relations; it does
not erase per-target verifier or claim ceilings.

These records are successor-ready, but protocol v1 contains no automatic
successor enrollment or post-M01 wave launcher. A later life may inherit them
only through a separately versioned and authorized treatment whose predecessor
snapshot is explicit; “long-term successor” is a writing obligation here, not
an implemented scheduler.

Canonical records and agent tool arguments are deliberately different
schemas. `commit_route`, `pivot`, and `publish_update` carry mathematical intent;
the host supplies current target/card, ballot and route refs, attempt ref,
snapshot, campaign/life identity, and schema version. An agent cannot mistype or
invent those coordinates. Raw PMW proposals remain available for exploratory
content but never satisfy a typed ballot, barrier, route, checkpoint, result, or
settlement requirement. The implemented surface is frozen in
`docs/TOOL-SURFACE.md` and `schemas/agent-tool-args.schema.json`.

Natural-language mathematics is typed research state, not machine closure.
Exact files are explicitly separated into `AUXILIARY` research material and
`TARGET_CANDIDATE` bytes that obey a frozen target format. Only the latter
invokes a target verifier. The descriptive `claim_kind` cannot bypass or
manufacture that authority boundary. Within this campaign, closure can be
recognized only by a target-specific exact verifier receipt, or by a no-sorry
Lean theorem when the target card itself freezes the exact theorem statement,
environment, and independent clean-build authority. A proof sketch, authored
review, auxiliary Lean lemma, local compile claim, or generic “proof checker”
is valuable progress but is not a substitute verifier. Exact closure remains
limited to the frozen target condition; novelty and broader public-resolution
claims still require their separately stated review.

## 6. World shape and authority

Each treatment uses one fresh physical PMW world with:

- a global portfolio subgraph for target cards, ballots, barrier release, and
  route commitments; and
- one target-rooted research subgraph per active card.

Admission must enforce the target root on S1 records. Graph ancestry is a
discovery relation, not truth. Each target has its own verifier contract and
closure state; one Lean closure or executable certificate cannot close a
different target or stop the whole portfolio by accident.

## 7. Context and terminal behavior

Before a charged treatment, a separately authorized direct-provider canary
must establish the intended 1M route. Runtime exposes `context_status` for
agent awareness and a host soft landing for checkpoint/finalize steering. A
synchronous awaited Pi extension gate independently sends the count-affecting
projection of the same immutable generation request to
`/v1/responses/input_tokens` before every generation. It dispatches generation
only for an exact provider count strictly below 922,000 tokens: 921,999 is
accepted and 922,000 is blocked. The count and generation payload hashes are
bound before dispatch, and the returned generation usage must match the count;
any ambiguity or mismatch fails closed. A model-invoked gauge alone is not
sufficient. Compaction and retry remain disabled unless a new treatment
versions them explicitly.

Exact-count calls and generation calls are independent provider operations with
separate owner-only audit chains and separate 516-per-life caps. Each ledger is
authorized for 516 operations in C0 and 2,064 in M01. Its attempt record is
durably written before the corresponding HTTP dispatch; neither operation is
retried. Clean settlement requires complete, aligned count/generation evidence
and zero usage mismatches.

One 15,600,000-ms monotonic wall budget covers the complete research life. It
starts immediately before S0 execution, continues through idle barrier wait,
and leaves S1 only the smaller of its own phase allowance and the remaining
total budget. The zero-model profile probe and post-terminal cleanup are
outside this research interval. An armed host watchdog can terminate a process
that expires while waiting at the barrier, and clean settlement requires the
bound final timing receipt.

Host-retained evidence is bounded independently of the writable workspace.
Per life, charged artifact payloads and retained long-job logs are each capped
at 64 MiB; verifier output is capped at 4 MiB per invocation and 32 MiB across
the eight-call allowance. Duplicate artifact submissions remain charged.
Clean treatment settlement requires exact, within-limit and integrity-valid
ledgers for artifact objects/receipts, long-job logs/state, verifier
receipts/logs/apparatus, and the workspace audit. Detached Pi, bash, long-job,
and verifier process groups are explicitly cleaned; a surviving or incompletely
audited group fails closed. The per-life workspace quota—4 GiB logical bytes,
100,000 entries, 64 MiB per file, depth 256, and a 500-ms audit interval—is
bound into treatment consent and authorization rather than left as an
unreviewed runtime default.

## 8. Readiness and claim ceiling

Readiness is fail-closed. It requires at least three active cards, one valid and
red-teamed verifier-readiness receipt per active card, a valid direct-OpenAI 1M
capability receipt, a capability-bound context manifest, valid runtime identity,
and an unconsumed treatment authorization. A runner exists but is never itself
authorization.

Without a controlled files/Git comparison arm, the pilot may describe choices,
convergence, pivots, duplication, PMW reuse, verified target-specific results,
and failures. It may not attribute superiority or causality to PMW.
