# PMW Frontier Choice v3 (account OAuth)

This is the launch-gated campaign for a real multi-problem mathematical
research experiment. Four persistent Pi research lives will independently
choose from a frozen 14-target experimental `agent-math-frontier` portfolio
behind a sealed S0 barrier, then coordinate through a fresh live PMW during
S1. The pool contains 3 independently audited active targets and 11 explicitly
unaudited experimental-active targets; those two evidence tiers are never
collapsed in settlement or reporting.

It is a new campaign, not Frankl wave `c08`. It imports no Frankl mathematics,
world state, artifact, route, summary, authorization, or evidence. The Frankl
repository is pinned only as a runtime-engineering reference.

## Current status

The original M01 runner used a 33-tool surface. The prepared M02 apparatus
revision has 34 tools: it adds `output_read` and bounds every tool result before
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
model, provider canary, C0/M01 life, or M02 life. Every eligible target has a frozen
offline verifier path. The three audited targets additionally retain their
independent verifier/red-team apparatus receipts; passing the other eleven
paths does not upgrade them to that tier.
Launch remains fail-closed until a separately consented real Pi canary succeeds
through the existing `openai-codex` account-OAuth route, a derived
context-safety manifest is bound to that receipt, the isolated SSE profile and
long-valid owner-held OAuth identity remain digest-stable, and explicit
treatment account-use consent/authorization pass. No API key is used or requested.
The canary itself uses a fresh owner-only empty cwd, rejects campaign-local
`.pi`, and pins the actual Node binary, Pi installation tree, `models.json`,
and `models-store.json`. A dedicated no-tool audit extension records exactly
one logical provider request/response and every raw Undici dispatch; its
query-redacted 0600 JSONL is retained and revalidated before launch. For M02,
the v6 audit additionally requires literal `reasoning.effort=max` on the
actual final pre-dispatch payload. Admission
requires exactly one target POST create/send/2xx lifecycle. One to eight exact
`127.0.0.1:7890 -> chatgpt.com:443` CONNECT requests are counted separately as
proxy plumbing; any other application request, including OAuth refresh, fails.
The consumed v2 failure, valid v3 PASS evidence, readiness false-negative, and
non-destructive v4 apparatus revision are recorded in
[`docs/CANARY-INCIDENT-2026-08-15.md`](docs/CANARY-INCIDENT-2026-08-15.md).
The separately authorized v5 attempt proved that literal provider `ultra`
reached the request but received HTTP 400; it was not retried and did not
authorize M02. Its evidence boundary is recorded in
[`docs/M02-V5-ULTRA-CANARY-FAILURE-2026-08-15.md`](docs/M02-V5-ULTRA-CANARY-FAILURE-2026-08-15.md).

The OAuth backend does not expose the direct API's `/responses/input_tokens`
preflight endpoint. Before each generation, the Pi extension freezes the
projected messages and blocks at 325,000 using Pi's heuristic current-context
estimate plus a first-request UTF-8-byte upper bound for the outgoing system
prompt/tool surface. After each response it
records the `openai-codex` provider-reported usage and binds it to the same
request. Generation attempts have a durable 516-per-life pre-dispatch ledger
and no retries: C0 authorizes at most 516 attempts, while either four-life M01
or M02 authorizes at most 2,064 total. A successful 345k--355k canary establishes only an observed lower
bound; neither that result nor the 372k configured catalog value is represented
as a stable backend hard limit. The configured 128k maximum-output value is
runtime/catalog identity only: the OAuth adapter does not guarantee it as a
provider request cap, and output usage is checked post-response. Workspace
limits are authorization-bound, and
clean settlement also requires intact artifact, long-job, verifier, workspace,
OAuth-usage, and detached-process cleanup evidence.

For M02, foreground `bash` retains stdout and stderr as separate, hashed files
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

M02 also places each life's `HOME`, `TMPDIR`, Clang and Swift module caches, and
pi-lean-tools cache in a private sibling runtime-cache root outside both the
strict research workspace and immutable run-evidence tree. The sandbox permits
only that life to write it. A separate no-follow, churn-tolerant quota scanner
accounts for cache bytes and entries, while the ordinary workspace scanner
continues to reject every non-frozen symlink. Thus compiler lock-link churn is
not reclassified as research evidence and cannot weaken workspace policy.

Because this changes the extension tree, tool surface, runtime manifest and
authorization schema, the receipt used for M01—including its v4 OAuth canary
receipt—cannot authorize M02. M02 keeps Pi's public thinking setting at `max`
and pins an explicit `max`-to-`max` identity map in the isolated profile; that
configuration is not treated as a backend capability claim. A launch requires
a clean committed M02 apparatus, a separately consented fresh v6 OAuth canary whose actual
pre-dispatch payload is observed with literal `reasoning.effort=max`, a new
PASS receipt, and newly derived safety and treatment authorization. None is
generated automatically by the implementation or its offline tests.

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

In this v3 portfolio, all fourteen current `TARGET_CANDIDATE` closure paths are
the frozen executable verifiers. The six `proof_assistant` labels mean that a
pinned upstream Lean statement exists; they do not create a Lean-root
admission path here. Agent-written Lean remains valuable auxiliary research,
but cannot be reported as target closure in this treatment.

Read [the English system overview](docs/SYSTEM-OVERVIEW.md) or its
[Chinese translation](docs/SYSTEM-OVERVIEW.zh-CN.md) for the graph/database
boundary, all tools, evidence levels, and the C0/M01/M02 lifecycle.

## Offline checks

These commands make no model call:

```bash
make check
python3 scripts/verifier_preflight.py
python3 scripts/readiness.py --apparatus-only
python3 scripts/context_canary.py consent-template
```

The consent template defaults its account-use acknowledgement to `false` and
binds the currently committed runtime pins; printing it neither persists
authority nor contacts the provider.

`scripts/context_canary.py execute` and `scripts/experiment.py run` are the
only charged entrypoints. Both require owner-held consent plus an exact
one-shot confirmation. There is no retry or replacement command.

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

C0, M01 and M02 have different fresh worlds, account-use consent,
authorizations, consumption markers, and settlements. Neither earlier
treatment can seed or automatically authorize M02.

M01 records were written for later successors, but its outer settlement bound
no predecessor snapshot. M02 is therefore an apparatus-repaired fresh
treatment, not a continuation that silently imports M01. Any future world
continuation still needs an explicit settled predecessor and separate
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
