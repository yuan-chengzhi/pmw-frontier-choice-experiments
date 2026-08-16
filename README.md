# PMW Frontier Choice M04 v9 (official-context account OAuth)

This is the launch-gated campaign for a real multi-problem mathematical
research experiment. Four persistent Pi research lives will make peer-isolated
informed selections from a frozen 14-target experimental `agent-math-frontier`
portfolio behind a sealed S0 barrier, then coordinate through a fresh live PMW
during S1. The pool contains 3 independently audited active targets and 11 explicitly
unaudited experimental-active targets; those two evidence tiers are never
collapsed in settlement or reporting.

It is a new campaign, not Frankl wave `c08`. It imports no Frankl mathematics,
world state, artifact, route, summary, authorization, or evidence. The Frankl
repository is pinned only as a runtime-engineering reference.

## Current status

M03 v8 ran on 2026-08-15 and settled `SETTLED / TERMINAL_FAILURE` at the
wave level while producing the campaign's first two clean two-phase life
completions and first two `FINAL_HANDOFF` records; its exact side-six and
side-seven stretched-LR census results are archived in the M03 world and
settlement. The two life failures (an agent-written 74 MiB batch file
against the 64 MiB per-file ceiling, and a hard-link rejection triggered by
an honest autoconf build) drive the v9 apparatus revision: workspace hard
links are now counted conservatively like the runtime-cache scanner, and
the prompts carry the two workspace practicalities. v9 also replaces sealed
selection with owner-ruled **informed selection** from M04 onward: the
problem cards and inherited-wave records form the mathematical situation,
S0 exposes them through the standard PMW read tools over a genesis
whitelist (same-wave state stays sealed until route commitment), the
enforced fourteen-card reading is unchanged, and the S0 budget is
rebalanced to 2,400,000 ms / 64 tool calls (S1 13,200,000 ms). M04
continues the M02 → M03 evidence chain by wrapped seeding with relay
annotations. See
[docs/DECISION-2026-08-15-V8-OVERNIGHT-WAVES.md](docs/DECISION-2026-08-15-V8-OVERNIGHT-WAVES.md)
for the owner rulings and
[docs/M02-POSTMORTEM-AND-V8-FIXES.md](docs/M02-POSTMORTEM-AND-V8-FIXES.md)
for the prior wave analysis.


M02 v7 was launched once on 2026-08-15 and ended `SETTLED / TERMINAL_FAILURE`:
three lives were latched by transient workspace scan races on their own
scratch churn (the settlement rescan of every workspace passed), and one life
failed closed when the account route rejected an input far below the catalog
window. The full analysis and the resulting v8 repairs — race-tolerant live
workspace audits with recorded churn evidence, immediate emergency stop on
every terminal phase failure plus a latch watchdog, and
enforcement-time stamps in failed phase timings — are in
[docs/M02-POSTMORTEM-AND-V8-FIXES.md](docs/M02-POSTMORTEM-AND-V8-FIXES.md).
The subsequent `M03` v8 continuation is now archived alongside M02; neither
settled run is rewritten or reused as a world repository. The prepared
treatment is `M04` on v9, with only the explicitly wrapped evidence import
described above. By owner decision v8 recalibrated the operational context gate
against the M02 rejection, and v9 retains that gate. The
tracked catalog declaration (1.05M window / 922k input / 128k output) remains
catalog identity, while the enforced ceiling becomes 360,000 input tokens with
soft landing at 300,000/330,000. That ceiling comes from measured account-route
evidence rather than the catalog: the v6 canary accepted 345,000 input tokens,
and M02's last accepted request carried a provider-counted input of 367,188
while the following request was rejected by the provider as exceeding the model
context window. These are point observations, not a guaranteed stable backend
ceiling; there is still no capacity canary, and billing consent must still
acknowledge the unverified route capacity.

The original M01 runner used a 33-tool surface. From M02 through the current
M04 apparatus the surface has 34 tools: it adds `output_read` and bounds every tool result before
Pi persists it in the session. This is an apparatus revision, not a retroactive
description of M01 and not launch authority. The eligible pool remains the
complete 14-target experimental portfolio: 6 targets bind fixed Lean
statements and 8 bind executable specifications. Its three `audited_active`
targets are:

- degree--diameter `(3,9)`: construct at least 601 vertices;
- Erdős--Gyárfás: find a counterexample on at most 64 vertices; and
- bounded stretched Littlewood--Richardson: find a negative ordinary
  monomial coefficient.

The other eleven are `experimental_active`: AIM #60 first-prime, cubic
girth-13 cage, order-32 Costas array, Erdős #23, #307, #7 and #835, the
finite Ramsey-book range, the selected small Diophantine instance,
`R(5,5) >= 44`, and `SRG(69,20,7,5)`. They have frozen candidate schemas and
offline verifiers but not the complete independent statement/status review,
checker red-team, baseline and budget receipts required for strict activation.
AIM #60 intentionally remains visible with `open_status=fail`; its provisional
1,455,090 public baseline defines a finite experiment, not a certified record.
The cards also span `FULL_PROBLEM`, `RECORD_IMPROVEMENT`,
`BOUNDED_COUNTEREXAMPLE`, `PARAMETER_RANGE`, and `FINITE_INSTANCE` claim
scopes. A PASS in one scope is not silently upgraded to another.

Repository preparation and offline checks do not themselves call a research
model, provider canary, or treatment life. Every eligible target has a frozen
offline verifier path. The three audited targets additionally retain their
independent verifier/red-team apparatus receipts; passing the other eleven
paths does not upgrade them to that tier.
Launch remains fail-closed until the tracked official model-spec authority,
derived context-safety policy, exact isolated Pi runtime, long-valid owner-held
OAuth identity, and explicit treatment account-use consent/authorization all
agree. No API key is used or requested. The public OpenAI model catalog fixes
the treatment's model identity at a 1,050,000-token context window, at most
922,000 input tokens, and at most 128,000 output tokens. This is deliberately
recorded as a catalog declaration, not as a pre-launch observation that the
ChatGPT account route accepts the full capacity; the ceiling the apparatus
enforces is the separate, smaller operational gate described below. The user
has chosen to skip a new capacity canary; billing consent must acknowledge that
unverified-route risk explicitly. Historical canary incidents remain archived in
[`docs/CANARY-INCIDENT-2026-08-15.md`](docs/CANARY-INCIDENT-2026-08-15.md) and
[`docs/M02-V5-ULTRA-CANARY-FAILURE-2026-08-15.md`](docs/M02-V5-ULTRA-CANARY-FAILURE-2026-08-15.md),
but their receipts are not launch authority for this version.

The account route does not expose an exact request-token preflight endpoint.
Before each generation, the Pi extension freezes the projected messages and
blocks when its conservative input upper bound reaches 360,000. The first
request is bounded by the complete final provider-payload UTF-8 length plus
fixed/per-item framing margins. After a valid response, later requests use the
provider-reported full-input count and prior output count as a baseline/reserve,
then add the UTF-8 bytes and margins of the exact monotonically appended input
suffix. Rewritten history or a provider count above the pre-dispatch bound
fails closed. Generation attempts have a durable 516-per-life pre-dispatch ledger
and no retries: C0 authorizes at most 516 attempts, while every four-life
M01--M04 treatment authorizes at most 2,064 total. Soft landing occurs at 300,000 and
330,000; these are checkpoint/finalization points, not smaller context caps.
The configured 128k maximum-output value is runtime/catalog identity: the OAuth
adapter does not guarantee it as a provider request cap, and output usage is
checked post-response. Workspace
limits are authorization-bound, and
clean settlement also requires intact artifact, long-job, verifier, workspace,
OAuth-usage, and detached-process cleanup evidence.

From M02 onward, foreground `bash` retains stdout and stderr as separate, hashed files
inside the life-local protected workspace, while returning only bounded tail
projections and opaque references. `output_read` loads a deliberate byte slice
from one such reference. The frozen limits are 1 MiB of combined captured bash
output per call, 64 MiB of retained tool output per life, 4 KiB of tail per bash
stream, a 16 KiB `output_read` slice, and at most 32 KiB in any persisted tool
result message (possibly less near the context gate). Both the ordinary
post-tool hook and a final pre-persistence message hook enforce the boundary, so
Pi-generated argument/unknown-tool failure paths cannot bypass it. “Retained
output” means every byte
successfully captured within those limits. If a bash command exceeds its 1 MiB
capture budget, its process group is terminated, the retained prefix is marked
incomplete, and bytes emitted beyond the cap are not claimed as retained. The
protected files remain workspace/audit evidence; an output reference is not a
PMW admission, target-verifier receipt, or cross-life publication.

From M02 onward, each life's `HOME`, `TMPDIR`, Clang and Swift module caches, and
pi-lean-tools cache in a private sibling runtime-cache root outside both the
strict research workspace and immutable run-evidence tree. The sandbox permits
only that life to write it. A separate no-follow, churn-tolerant quota scanner
accounts for cache bytes and entries, while the ordinary workspace scanner
continues to reject every non-frozen symlink. Thus compiler lock-link churn is
not reclassified as research evidence and cannot weaken workspace policy.

Because these revisions change the extension tree, tool surface, runtime
manifest and authorization schema, no earlier treatment or historical canary
receipt can authorize M04. M04 keeps Pi's public thinking setting at `max`
and pins an explicit `max`-to-`max` identity map in the isolated profile; that
configuration is not treated as a backend capability claim. A launch requires
a clean committed M04 apparatus, the tracked official-context authority and
safety policy, an exact Pi runtime binding, and new treatment-specific billing
consent and authorization. None is generated automatically by implementation
or offline tests.

The concrete M01 failure modes and the non-retroactive M02 repairs are recorded
in [docs/M01-TO-M02-APPARATUS-FIXES.md](docs/M01-TO-M02-APPARATUS-FIXES.md).

OAuth refresh is not expected within the authorized wall interval because
preflight requires a longer remaining validity window, but the adapter's refresh
mechanism is not claimed to be physically disabled. The owner-held `auth.json`
path and digest are rechecked at every context, pre-provider, and assistant-end
hook; drift fails closed. The unchanged-file checks do not constitute an
absolute packet-level proof that no refresh network attempt occurred.

Natural-language proofs and conjectures are first-class PMW progress, not
pseudo-verifier output. Machine closure is target-scoped: only the frozen exact
target verifier, or an explicitly specified and independently clean-built
no-sorry Lean root, can establish it; neither by itself establishes novelty or
a broader theorem. In particular, a verifier PASS for an
`experimental_active` card is reported as acceptance of its frozen machine
condition—not strict activation, independent verifier review, current-record
status, novelty, or Lean closure. Results are kept separate by evidence tier,
closure mechanism, and claim scope rather than summed into a “problems solved”
number.

In this v4 portfolio, all fourteen current `TARGET_CANDIDATE` closure paths are
the frozen executable verifiers. The six `proof_assistant` labels mean that a
pinned upstream Lean statement exists; they do not create a Lean-root
admission path here. Agent-written Lean remains valuable auxiliary research,
but cannot be reported as target closure in this treatment.

Read [the English system overview](docs/SYSTEM-OVERVIEW.md) or its
[Chinese translation](docs/SYSTEM-OVERVIEW.zh-CN.md) for the graph/database
boundary, tools, and evidence levels. Those base documents originated with
v7; the M04 informed-selection and continuation overrides are authoritative in
the decision record linked above.

## Offline checks

These commands make no model call:

```bash
make check
python3 scripts/verifier_preflight.py
python3 scripts/readiness.py --apparatus-only
python3 scripts/experiment.py consent-template M04
```

The consent template defaults its account-use acknowledgement to `false` and
binds the currently committed runtime pins; printing it neither persists
authority nor contacts the provider.

For this v9 treatment, `scripts/experiment.py run M04` is the only active
charged entrypoint. It requires owner-held consent, launch authorization, and
the exact one-shot confirmation
`CONSUME-M04-ONCE-UP-TO-2064-PRE-HTTP-GENERATION-REQUEST-ATTEMPTS`. The
historical `context_canary.py` entrypoint is not v9 launch authority and is not
part of the current procedure. There is no retry or replacement command.

## Treatments

- `C0`: one persistent life, structurally restricted to the
  audited degree--diameter target. It is an end-to-end apparatus canary and is
  excluded from autonomous selection analysis.
- `M01`: four persistent lives, the neutral 14-target experimental projection,
  sealed independent choice, barrier release, and immediate same-wave PMW
  research. Four choices sample the portfolio; unselected targets are neither
  rejected nor covered by this wave. `portfolio_list` uses a host-recorded
  deterministic rotation per life: the set and card bytes are identical, only
  the listing start changes, and order is never a ranking.
- `M02`: a separately authorized four-life rerun on the same neutral 14-card
  design, with bounded tool-result projection, external private compiler
  caches, strict finite-number settlement parsing, and an explicit Pi/provider
  `max` identity mapping. It starts a new world and imports neither C0 nor the
  settlement-unbound M01 runtime snapshot.
- `M03`: the settled v8 four-life continuation. It used wrapped M02 evidence
  after route commitment and produced two clean final handoffs, but its wave
  outcome is terminal failure because two other lives hit identified apparatus
  constraints. Its evidence and settlement are immutable predecessor inputs.
- `M04`: the prepared v9 four-life continuation. It creates a fresh world,
  seeds host-wrapped/relayed evidence from the exact settled M03 snapshot, and
  uses informed S0 selection: all 14 cards remain mandatory, while
  `pmw_list/get/search` expose only cards and predecessor records. Peer ballots
  remain sealed until the complete barrier release; peer routes and research
  remain hidden until each reader commits its own route.

C0 and M01--M04 have distinct fresh worlds, account-use consent,
authorizations, consumption markers, and settlements. M03/M04 predecessor
evidence seeding is explicit, hash-bound, and never authorizes the successor.

M01 records were written for later successors, but its outer settlement bound
no predecessor snapshot. M02 was therefore an apparatus-repaired fresh
treatment rather than a silent M01 import. M03 and M04 implement the later
continuation path only through explicit settled predecessors and separate
authorization.

## Frozen inputs

| Input | Commit | Role |
|---|---|---|
| `agent-math-frontier` | `cd7ec71fd76541f3ee2a5134753aedd1b6ddbf8d` | 14-target experimental problem/evidence/verifier ledger |
| PMW apparatus | `4880f184c60bd34181302c5343ec0db95f154851` | typed Git-world implementation |
| world-kernel | `c1ae08aa8f4bf4e2cdcbedd8e968d5c677ee82fe` | pinned safe-search/runtime reference |
| Frankl campaign | `d3cbba06533afa82e2a3f394bdc5baf8cdbb2d3d` | runtime evidence reference only |
| `pi-lean-tools` | `1136b26f2c71cdf59664c7646013d8f492f81b43` | seven route-neutral sequential Lean tools |

Further contracts are in [PROTOCOL.md](PROTOCOL.md),
[docs/RUNTIME-LIFECYCLE.md](docs/RUNTIME-LIFECYCLE.md),
[docs/TOOL-SURFACE.md](docs/TOOL-SURFACE.md),
[docs/CONTEXT-SAFETY.md](docs/CONTEXT-SAFETY.md), and
[docs/COMPUTE-KIT.md](docs/COMPUTE-KIT.md).
