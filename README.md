# PMW Frontier Choice Pilot

This is the launch-gated campaign for a real multi-problem mathematical
research experiment. Four persistent Pi research lives will independently
choose among three active `agent-math-frontier` targets behind a sealed S0
barrier, then coordinate through a fresh live PMW during S1.

It is a new campaign, not Frankl wave `c08`. It imports no Frankl mathematics,
world state, artifact, route, summary, authorization, or evidence. The Frankl
repository is pinned only as a runtime-engineering reference.

## Current status

The runner and full 33-tool surface are implemented. The active portfolio is:

- degree--diameter `(3,9)`: construct at least 601 vertices;
- Erdős--Gyárfás: find a counterexample on at most 64 vertices; and
- bounded stretched Littlewood--Richardson: find a negative ordinary
  monomial coefficient.

No research model, provider canary, C0 life, or M01 life has been called from
this campaign preparation. All three exact verifier/red-team preflights have
passed and their apparatus attestations are committed with the campaign.
Launch remains fail-closed until the separately consented direct-provider 1M
canary, a derived context-safety manifest, valid isolated-profile credentials,
and explicit treatment billing consent/authorization all pass.

Every eventual generation is preceded by an independently audited exact call
to OpenAI's `/v1/responses/input_tokens` endpoint over the same immutable
projected request. Dispatch requires `input_tokens < 922000` (921,999 passes;
922,000 does not), and the generation's reported usage must match. Count calls
and generation calls have separate 516-per-life caps, separate durable
pre-dispatch audit chains, and no retries: C0 authorizes 516 of each, while M01
authorizes 2,064 of each. Workspace limits are authorization-bound, and clean
settlement also requires intact artifact, long-job, verifier, workspace, and
detached-process cleanup evidence.

Natural-language proofs and conjectures are first-class PMW progress, not
pseudo-verifier output. Machine closure is target-scoped: only the frozen exact
target verifier, or an explicitly specified and independently clean-built
no-sorry Lean root, can establish it; neither by itself establishes novelty or
a broader theorem.

Read [the English system overview](docs/SYSTEM-OVERVIEW.md) or its
[Chinese translation](docs/SYSTEM-OVERVIEW.zh-CN.md) for the graph/database
boundary, all tools, evidence levels, and the C0/M01 lifecycle.

## Offline checks

These commands make no model call:

```bash
make check
python3 scripts/verifier_preflight.py
python3 scripts/readiness.py --apparatus-only
```

`scripts/context_canary.py execute` and `scripts/experiment.py run` are the
only charged entrypoints. Both require owner-held consent plus an exact
one-shot confirmation. There is no retry or replacement command.

## Treatments

- `C0`: one persistent life, structurally restricted to the
  degree--diameter target. It is an end-to-end apparatus canary and is excluded
  from autonomous selection analysis.
- `M01`: four persistent lives, the neutral three-target projection, sealed
  independent choice, barrier release, and immediate same-wave PMW research.

C0 and M01 have different fresh worlds, authorizations, consumption markers,
and settlements. C0 cannot seed or automatically authorize M01.

M01 records are deliberately written for later successors, but v1 launches
only C0 and M01. It does not yet implement automatic successor enrollment or a
versioned post-M01 wave launcher; any continuation must be designed and
authorized as a separate treatment that explicitly imports the settled world.

## Frozen inputs

| Input | Commit | Role |
|---|---|---|
| `agent-math-frontier` | `f0bb28e5f1e2176fd9a42c356834eed1db9ccd0a` | active problem/evidence/verifier ledger |
| PMW apparatus | `4880f184c60bd34181302c5343ec0db95f154851` | typed Git-world implementation |
| world-kernel | `c1ae08aa8f4bf4e2cdcbedd8e968d5c677ee82fe` | pinned safe-search/runtime reference |
| Frankl campaign | `d3cbba06533afa82e2a3f394bdc5baf8cdbb2d3d` | runtime evidence reference only |
| `pi-lean-tools` | `1136b26f2c71cdf59664c7646013d8f492f81b43` | seven route-neutral sequential Lean tools |

Further contracts are in [PROTOCOL.md](PROTOCOL.md),
[docs/RUNTIME-LIFECYCLE.md](docs/RUNTIME-LIFECYCLE.md),
[docs/TOOL-SURFACE.md](docs/TOOL-SURFACE.md),
[docs/CONTEXT-SAFETY.md](docs/CONTEXT-SAFETY.md), and
[docs/COMPUTE-KIT.md](docs/COMPUTE-KIT.md).
