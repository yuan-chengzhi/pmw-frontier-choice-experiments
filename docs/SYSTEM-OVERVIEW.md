# PMW frontier-choice system overview

This campaign is not a single graph and it is not a conventional database.
It is a layered research system: a frozen problem ledger supplies eligible
targets, a fresh PMW supplies shared typed and graph-structured research state,
and separate host authorities run tools, preserve exact artifacts, verify
target candidates, and settle runtime evidence.

## 1. The four state layers

### Frozen problem ledger

`agent-math-frontier` is the source authority for problem status, canonical
statements, baselines, partial-progress criteria, candidate schemas and verifier
manifests. Strict audited bundles may also carry target-specific budget
receipts; the campaign supplies the same host resource envelope to the other
eligible cards without inventing such receipts. The campaign pins one exact
source commit and projects its exact fourteen-card experimental portfolio. Curator
recommendation, fit vectors, selection notes and README prose are excluded from
the agent-facing projection.

The pool has two evidence tiers:

- 3 `audited_active` targets have the complete strict activation package:
  degree--diameter `(3,9)`, Erdős--Gyárfás, and bounded stretched
  Littlewood--Richardson;
- 11 `experimental_active` targets have frozen cards, candidate schemas and
  offline verifiers but not the complete independent statement/status review,
  verifier red-team, baseline and budget receipts.

Together they comprise 6 cards whose upstream statement is fixed in Lean and
8 cards with executable specifications. Experimental eligibility is not strict
activation. Roles, hard gates, claim scopes and caveats remain visible; notably
AIM #60 retains `open_status=fail` and defines only a provisional finite
instance. These are target cards, not PMW conclusions. Their human-literature
baselines remain subject to a fresh status audit during research.
`portfolio_list` reduces a simple position confound with a host-recorded
deterministic per-life rotation. All four lives see the same fourteen IDs,
projection identity and exact card bytes; only the listing start differs, and
neither source order nor presentation order is a ranking.

### Fresh PMW world

PMW is a content-addressed, append-only, Git-backed research graph with bounded
query/index surfaces and host-sealed protocol state. It is database-like in
that agents can list, search, exact-load, and read snapshot deltas. It is
graph-like in two distinct ways:

- structural parentage records where an item came from and what it extends;
- explicit authored relations such as `USES`, `CHALLENGES`, `DUPLICATES`,
  `SYNTHESIZES`, and `BLOCKED_BY`.

Neither graph is a truth graph, novelty ranking, or automatic fact graph.
Typed records distinguish ballots, route commits, checkpoints, Needs,
candidate results, pivots, and final handoffs. Raw notes remain available for
exploration but cannot masquerade as typed protocol state.

Each treatment starts from a fresh genesis containing only its frozen target
cards: C0 has the single audited degree--diameter card, while M01 has all
fourteen eligible cards. No Frankl record, route, proof artifact, snapshot, or
agenda is imported.

### Exact artifact and verifier stores

Files live first in a private per-life workspace. `submit_artifact` asks the
host to copy a regular file without following links, hash the exact bytes, and
store a content-addressed receipt. The agent chooses one explicit submission
kind:

- `AUXILIARY` preserves a natural-language proof draft, Lean lemma, program,
  dataset, certificate-search log, or other intermediate research object. It
  never invokes a target verifier and cannot establish target closure.
- `TARGET_CANDIDATE` asserts that the bytes obey the current target card's
  frozen candidate format. It always invokes exactly that target's verifier,
  regardless of the descriptive `claim_kind`.

One submission may contain at most 64 MiB. The host also charges every
successful captured payload against a separate 64-MiB cumulative budget for
that life, including content-addressed duplicates. Rewriting, deleting, or
resubmitting a file therefore cannot turn a per-file bound into unbounded
host-owned retention.

There is no natural-language proof verifier. Natural mathematics is first-class
research state, but its evidence ceiling remains authored/argued until a valid
stronger authority is supplied. Campaign closure can come only from the frozen
target-specific exact verifier, or from a no-sorry Lean theorem when a target
card explicitly freezes the exact statement, environment, and independent
clean-build authority. A proof sketch, auxiliary Lean lemma, agent-local build,
or generic “proof checker” cannot impersonate either route. Verifier PASS closes
only the frozen executable target condition; it does not by itself establish
current novelty or a broader theorem. On an `experimental_active` card it also
does not establish strict activation, independent checker review,
current-record status, or Lean closure.

For this campaign version, all fourteen actual `TARGET_CANDIDATE` routes use
their exact executable JSON verifier. Six cards retain `proof_assistant`
metadata because the upstream full statement exists in pinned Lean, but this
treatment implements no Lean-root admission or independent clean-build
authority. A no-sorry Lean file can be preserved as `AUXILIARY`; it is not a
closure receipt.

### Host runtime and evidence

The host owns identities, capabilities, the S0 information barrier, target
routing, tool-call idempotency, verifier invocation, safe network mediation,
workspace quotas, context safety, provider-request accounting, process-group
cleanup, and immutable settlement. Agent processes never receive campaign or
provider credentials.

Each life has one persistent Pi RPC process and one session. The host sends an
S0 prompt and, after the barrier, an S1 prompt into that same session. Tool
results can cause many provider requests, so two host prompts never mean two
model calls.

The provider route is bound exactly to the existing account-based
`openai-codex` OAuth adapter, `gpt-5.6-sol`, `openai-codex-responses`,
`https://chatgpt.com/backend-api`, and SSE, with Pi `thinking=max` mapped to
provider `reasoning.effort=max`. No API key is requested or exposed to a life.
Before every generation, the awaited context hooks bind the exact
context-message projection and provider-payload hashes. The first complete
payload is bounded by UTF-8 bytes plus structural margins; later requests use
the provider-reported full-input baseline, a prior-output replay reserve, and
bytes and margins for an exact monotone appended suffix. Dispatch is permitted
only while this conservative bound is strictly below 360,000 tokens: 359,999
may pass and 360,000 is blocked. Soft landing
begins at 300,000 with a checkpoint steer and 330,000 with a finalize steer.
The account route has no independent exact preflight token-count endpoint, so
this is a conservative operational estimate gate rather than a provider
hard-limit measurement.

After each response, the extension binds `openai-codex` provider-reported
input/cache/output usage to the same request. There is one provider-operation
ledger: generation attempts, capped at 516 per life (516 for C0 and 2,064 total
for either four-life M01 or M02). Each attempt is durably written before HTTP dispatch; transport
responses, logical assistant errors, provider-usage observations and unmatched
attempts remain distinguishable. Retry, compaction and replacement are disabled.
OAuth refresh is made unnecessary in the expected run by the required validity
window, but is not claimed to be physically disabled. The owner-held OAuth file
path and digest are checked at every context, pre-provider and assistant-end
hook, so credential drift fails closed; unchanged bytes are not an absolute
wire-level proof that no refresh request occurred.

M02 v7 has no capacity canary. Instead it tracks and hash-binds the official
OpenAI `gpt-5.6-sol` model-spec snapshot, `context-authority.json`, and
`context-safety.json` v2. The public catalog declares a 1,050,000-token context
window, 922,000 maximum input, and 128,000 maximum output. Those declarations
are catalog identity; they do not establish that the ChatGPT account-OAuth
route will accept a request near 922,000, and they no longer set the
operational gate. The thresholds derive from measured account-route evidence
instead: the v6 canary accepted 345,000 input tokens, and in the M02 run the
last accepted request carried a provider-counted input of 367,188 while the
following request was rejected by the provider as exceeding the model context
window. The operational ceiling is therefore set to 360,000 with a
60,000-token steer reserve — checkpoint at ceiling − reserve, finalize at
ceiling − reserve/2, hard stop at the ceiling. These are point observations of
one backend at two moments, not a guaranteed stable backend ceiling: acceptance
at the ceiling is unobserved before launch and `route_acceptance_claimed=false`.
The owner must explicitly acknowledge that risk in the same account/billing
consent that binds the lives and request budget. Context authority alone never
grants account use. A route rejection below the local gate is preserved as a
provider/runtime outcome and does not rewrite the catalog authority.

A separate `PMW_PI_RUNTIME_BINDING_1` binds the actual Node and complete Pi
installation identities, isolated profile settings and model catalogs, the
1.05M/922k/128k catalog-identity values, the exact `max` identity map, and
disabled retry and compaction. The catalog's 128,000 maximum output is not
represented as an OAuth-adapter-enforced request cap; actual output usage is
recorded after each response. Historical v3--v6 canaries, including the v4 PASS
receipt used around M01, remain historical observations and incident evidence;
the v6 canary's accepted-input figure is additionally recorded in
`context-authority.json` as one of the two route-evidence points behind the
operational ceiling. None of them belongs to the authority chain as launch
authority, authorizes M02, or supports a 922k route-capacity claim.

The 15,600,000-ms research wall limit is likewise one cumulative limit, not a
fresh timer for each phase. Its monotonic watchdog starts immediately before
S0, remains live across the barrier, and reduces S1 to the total time still
available. Clean settlement validates the per-life timing evidence.

Host-owned evidence has independent cumulative accounting outside the writable
workspace: artifact payloads are capped at 64 MiB per life, long-job logs at
64 MiB per job and 64 MiB total per life, and verifier output at 4 MiB per call
with at most eight calls (32 MiB per life). Final cleanup revalidates exact
artifact objects/receipts, long-job logs/terminal state, verifier
receipts/logs/apparatus, and process cleanup—not only byte totals. It records all
three ledgers plus the workspace-quota settlement; any missing, tampered,
malformed, over-limit, or cleanup-incomplete evidence makes the treatment fail
closed rather than complete.

The workspace budget is also an authorization boundary: per life it freezes
4 GiB of logical regular-file bytes, 100,000 entries, 64 MiB per regular file,
depth 256, and a 500-ms active audit interval. The consent, immutable launch
authorization, assembled runtime, audit chain, and terminal receipt must agree.
Pi, foreground bash, long jobs, and verifiers use detached process groups; the
host discovers observable descendant groups, applies bounded TERM/KILL cleanup,
and verifies extinction. A surviving group, detected escape, or incomplete
cleanup prevents clean settlement.

## 2. The 34-agent-tool M02 surface

All sibling tool calls execute sequentially. A long job may continue in its
host-owned process group after `long_job_start` returns, but its creation and
control calls still pass through the same sequential authority.

| Family | Count | Mathematical use |
|---|---:|---|
| Portfolio and phase protocol | 7 | inspect every target; seal an independent S0 choice; read ballots only after release; commit or pivot a route; publish typed research updates |
| PMW reads, raw notes, graph and relation queries | 9 | find prior work, preserve exploratory ideas, inspect exact records, follow provenance, and notice same-wave changes from a retained snapshot |
| Artifact capture and verifier feedback | 2 | preserve exact auxiliary work or submit an exact target candidate, then inspect its target-scoped machine result and claim ceiling |
| Safe web search/fetch/download | 3 | audit current literature and retrieve public evidence without exposing credentials or giving the shell direct network access |
| Long-job start/status/cancel | 3 | run bounded SAT, graph search, CAS, compilation, or certificate generation beyond one model tool turn |
| `bash` | 1 | use Git, Lean, compilers, scripts, and the pinned offline Python kit; exact captured streams stay in protected life-local files while only bounded tails enter context |
| `output_read` | 1 | deliberately page one verified same-life byte slice from captured/externalized output instead of replaying the whole transcript into context |
| `context_status` | 1 | inspect Pi-estimated occupancy, the tracked catalog authority claim scope, and the 300k/330k/360k operational thresholds; it explicitly reports that account-route capacity is not claimed, while a separate awaited hook permits generation only when the combined conservative bound is strictly below 360k and records provider usage afterward |
| `pi-lean-tools` scouts | 7 | search Mathlib declarations/premises, check names and snippets, try tactics, query Loogle, and explain Lean errors |
| **Total** | **34** | |

The offline Python kit pins NetworkX, SymPy, python-sat, mpmath, and six. Lean
uses a pinned toolchain, Mathlib checkout, package set, Loogle binary, and the
seven route-neutral scouting tools. Direct shell network, package installation,
nested model clients, automatic compaction, automatic retry, replacement
lives, and host-authored summaries are disabled.

This 34-tool count describes the prepared M02 apparatus; M01 historically had
33 tools and no `output_read`. M02 projects every tool-result message before
session persistence to at most 32 KiB (possibly less near the context gate).
The normal result hook covers executed tools and a final message hook catches
unknown-tool, invalid-argument, blocked and truncated-call paths that Pi does
not send through the first hook. Bash keeps
at most 1 MiB of combined stdout/stderr per call in hashed protected files and
returns 4 KiB per-stream tails; `output_read` returns at most a 16 KiB slice.
The retention budget is 64 MiB per life. Each finalized capture enters an
append-only hash chain outside the workspace; terminal settlement requires its
expected path/size/hash manifest to equal an independent no-follow census.
Overflow is explicit partial capture, not a claim
that bytes beyond the cap were saved. Output refs are runtime evidence, not PMW
admissions or verifier receipts.

M02 also separates transient compiler state from research evidence. Every life
gets a private runtime-cache root outside its audited workspace and the run
evidence tree. Its home/tmp, Clang and Swift module caches, and pi-lean-tools
cache live there. The sandbox grants write access only to the owning life, and
a separate no-follow scanner conservatively accounts for ordinary cache churn,
including hard links, under a 1 GiB/100,000-entry bound. The strict workspace
scanner still rejects every non-frozen link; it is not weakened to accommodate
compiler lock links.

Because M02 changes the frozen apparatus, no M01 context receipt or treatment
authorization carries forward. Pi remains configured as `thinking=max`, while
the isolated M02 model override pins an explicit provider-`max` identity map.
M02 v7 requires a new clean commit, the tracked official catalog snapshot,
context authority, safety manifest v2, and exact Pi runtime identity, followed
by new account-use consent and launch authorization. It runs no capacity
canary and makes no pre-launch account-route acceptance claim at either the
catalog maximum or the 360k operational ceiling; the owner's explicit
acknowledgment of that unobserved capacity is part of launch authority.

## 3. Coordination lifecycle

```text
frozen eligible experimental cards
        |
        v
S0: every life reads all cards and seals one private ballot
        |
        v
host barrier: release the complete ballot set atomically
        |
        v
S1: same sessions commit routes
        |
        v
host-enforced whole-world orientation at one fixed snapshot
        |
        v
live research proceeds concurrently
        |
        +-- early typed checkpoint / Need
        +-- read snapshot deltas and exact peer records
        +-- compute, audit, prove, criticize, formalize, or pivot
        +-- preserve auxiliary artifacts or submit target candidates
        `-- one terminal FINAL_HANDOFF for a successor
```

Intermediate writes are essential. PMW is not an end-of-session idea queue:
an early checkpoint lets a peer avoid duplication, challenge an assumption,
replicate a candidate, or rationally change route while work is still live.
Agents are told the exact number of concurrent lives and that same-wave writes
are immediately visible after the S0 barrier. Four lives sample a fourteen-card
pool; an unselected target is neither rejected nor covered.
The ordering is structural: shared PMW is unreadable before one's own route is
committed, and durable research is gated until the whole orientation snapshot
has been paged. Later deltas start only from the host's last fully read
snapshot; write-response snapshots cannot advance that watermark.
Clean settlement includes this coordination ledger and requires every life to
have completed orientation with no partially read delta. It independently
re-reads the final phase states, released ballot set, PMW snapshot, and world
audit rather than trusting only the coordinator's returned object.

M01 handoffs were formatted for future successors, but its outer terminal
settlement did not bind the runtime snapshot as a predecessor. M02 therefore
starts a fresh world and imports neither C0 nor M01. A genuine continuation
still needs its own versioned treatment, explicit settled predecessor snapshot,
and authorization.

## 4. Experimental treatments

`C0` is a one-life, fixed-target end-to-end canary on the audited
degree--diameter target. It tests the actual
prompt/session/barrier/tool/verifier/evidence path, not autonomous target
selection. Its fresh world cannot seed the main run.

`M01` is the four-life experiment. Every life receives the same neutral
fourteen-card experimental projection, pages every card, chooses independently
behind the S0 barrier, and then sees all ballots before committing its live
route. S0 is comparative orientation, not fourteen deep literature audits; S1
requires a serious status audit for the chosen route. The host neither assigns
one problem per agent nor rewards diversity; genuine convergence and genuine
dispersion are both observable outcomes.

`M02` repeats that four-life neutral-choice design under a new authorization,
but revises the apparatus: all tool-result messages are context-bounded,
compiler caches are isolated from audited workspaces, settlement accepts finite
runtime measurements, and the isolated model profile pins Pi/provider `max`
as an explicit identity mapping. It is a fresh-world rerun, not a claim that
the failed M01 settlement yielded an importable predecessor.

The S0 read requirement is enforced. `portfolio_list` provides a rotated
ID/ref/hash index whose cursor is bound to the life-specific order hash;
`target_get` supplies the detailed card. The host tracks the two coverage sets
separately and rejects `seal_selection` until both cover all fourteen IDs.

The pilot is descriptive. Without a separately authorized files/Git-only
control arm, it may report choices, pivots, duplication, PMW reuse,
target-specific machine results, failures, and context/tool behavior, but it
may not claim that PMW caused superior mathematics. Reports retain evidence
tier, claim scope, closure mechanism and artifact provenance; they do not sum
heterogeneous PASS outcomes into a “problems solved” total.

## 5. Launch gates

A real run is permitted only after all of the following bind the same clean
campaign commit and frozen projection:

1. source, tool, runtime, sandbox, and compute-kit identity checks pass;
2. every eligible target's frozen verifier path passes offline preflight, the
   three audited targets' independent red-team evidence also passes, and the
   resulting tier-preserving apparatus attestations are committed in the clean
   campaign tree;
3. the tracked official OpenAI model-spec snapshot, context authority, and
   safety manifest v2 pass exact-field, hash, claim-scope, and independent
   300k/330k/360k derivation checks;
4. the exact Pi runtime binding pins
   `openai-codex`/`gpt-5.6-sol`/`openai-codex-responses`, the ChatGPT base URL,
   1.05M/922k/128k, literal provider `reasoning.effort=max`, and disabled
   retry/compaction;
5. the isolated Pi profile's account OAuth identity, SSE policy, remaining
   validity window and owner-held credential digest pass;
6. treatment-specific account-use consent explicitly acknowledges that route
   capacity was not observed before launch, and consent plus launch
   authorization bind the 516-per-life generation-attempt cap, strict `<360k`
   operational estimate gate, retained-evidence budgets, workspace quota, and
   independent runtime-cache quota;
7. the operator supplies the exact one-shot consumption confirmation.

There is no v7 capacity canary. Historical canary receipts are not part of this
launch-authority chain.

C0, M01 and M02 require separate authorization and settlement. Earlier
treatments do not automatically authorize or seed M02.
