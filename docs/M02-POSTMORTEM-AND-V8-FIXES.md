# M02 v7 postmortem and v8 apparatus fixes

Status: implemented on the isolated apparatus branch; offline verification
only. This record does not amend the archived M02 settlement, does not
authorize M03, and creates no consent, receipt, or launch authority.

## What M02 v7 established

M02 was launched once on 2026-08-15 under the v7 official-context authority
chain and ended as `SETTLED / TERMINAL_FAILURE` after 2 h 27 min of the
4 h 20 min wall budget. Unlike M01, the outer settlement completed: the wave
receipt and post-settlement world snapshot are hash-bound in
`.launch/settlements/M02.json`. `mathematical_claim_authority` is `NONE`: no
life called a target verifier and no life produced a `FINAL_HANDOFF`.

The research layer was healthy until the apparatus terminated it. All four
lives passed S0, the barrier, and route commitment; the wave produced 48
preserved auxiliary artifacts, typed checkpoints with cross-life Needs and
peer-artifact reuse, and observation-driven route differentiation on both
selected targets. Every terminal failure below is an apparatus failure, not a
research failure.

The four terminal classifications were:

- `m02-a`: `WORKSPACE_AUDIT_FAILED` — `WORKSPACE_SCAN_RACE` at audit 9392
  (14:27:40Z, `scratch/side6_p1.batch`);
- `m02-b`: `CONTEXT_UNTRUSTED` — `PROVIDER_STOP_REASON_INVALID` (14:14Z
  wave end);
- `m02-c`: `WORKSPACE_AUDIT_FAILED` — `WORKSPACE_SCAN_RACE` at audit 604
  (13:09:59Z, `scratch/side5-21-30/size21/batch.in`);
- `m02-d`: `WORKSPACE_AUDIT_FAILED` — `WORKSPACE_SCAN_RACE` at audit 18662
  (14:34:21Z, `Research/dd39/q28_02.edges`).

The aggregate controller failure `RESOURCE_ACCOUNTING_FAILED` had exactly one
cause: `workspace-quota:FAILED_CLOSED` — the same latches that killed the
three lives.

## Failure 1: transient scan races latched healthy lives

The v7 workspace scanner treated every `OSError` raised between `scandir`
and `stat`/`open` as `WORKSPACE_SCAN_RACE` and latched the life permanently.
A live research workspace legitimately churns: all three fatal races hit
scratch files that the lives' own compute jobs were rewriting at that moment.
The settlement final rescan of every affected workspace returned `PASS`; the
latches recorded scan artifacts, not violations.

This is the same organ that failed in M01 with a different lesion. The M02
Fix 3 gave bounded-retry, conservative-accounting churn tolerance to the
runtime-cache scanner only; the workspace scanner — where research compute
actually churns — kept zero tolerance.

## Failure 2: a latched life kept consuming charged requests

`m02-c` latched at 13:09:59Z, and its S1 phase was recorded `FAILED` at that
moment — but its Pi process was not stopped. The session emergency stop was
wired only to the tool-active watchdog path and to `PHASE_TIMEOUT`; every
other phase failure returned to the coordinator without terminating the
process group. Because Pi's agentic loop runs autonomously, `m02-c` continued
researching for 109 more minutes and consumed roughly 56 further charged
generation attempts after its outcome was already sealed. `m02-a` and
`m02-d` were spared only by coincidence: they latched while a foreground
tool was active, so the tool watchdog stopped them within its 500 ms poll.

The settlement timing rows inherited this gap: `m02-c`'s S1 row shows a
16-minute phase against a transport ledger that runs 126 minutes.

## Failure 3: the acknowledged unobserved route capacity was real

`m02-b`'s final provider response carried the error “your input exceeds the
context window of this model” and a `stopReason` outside the trusted set, so
the context-trust hook correctly failed the life closed. Its highest
observed usage was 367,247 total tokens — far below the 922,000 operational
gate and the catalog's 1,050,000-token window. Combined with the v6 canary's
`OAUTH_CODEX_345K_INPUT_ACCEPTED` receipt, the account-OAuth route's real
acceptance ceiling is now bracketed in (345k, ≈367k].

This confirms exactly the risk the v7 consent explicitly acknowledged. By
owner decision, v8 makes **no configuration change** here: the tracked
catalog declaration (1.05M window / 922k input / 128k output) remains the
treatment configuration authority, no capacity canary is added, and the
unobserved-route-capacity acknowledgment remains part of billing consent.
The M02 observation is recorded as route evidence, not as a new gate.

## Fix 1: race-tolerant live workspace audits

The workspace scanner keeps every policy check unchanged and fatal:
non-frozen symlinks, hard links, special files, mount crossings, depth,
entry, per-file and total-byte ceilings, and root drift. What changes is the
treatment of transient namespace races during **live** audits:

- a transient error (`ENOENT`, `ENOTDIR`, `ELOOP`, `EINVAL`, `ESTALE`) at
  `lstat`/`open`/`readlink` is retried, then recorded as a churn observation
  and counted conservatively (a file that vanished after `lstat` still
  charges its last observed size; a vanished entry still charges the entry
  limit) while the walk continues;
- an entry replaced between `lstat` and `open` is recorded
  (`DIR_REPLACED_DURING_SCAN` / `FILE_REPLACED_DURING_SCAN`) and the larger
  observation is charged;
- a size difference between `lstat` and `fstat` of a regular file is
  ordinary concurrent write activity and is no longer an event of any kind;
- every audit row records `churn_event_count`, capped `churn_details`, and
  `churn_unresolved_paths`, so tolerance is visible evidence, never silence.

Tolerance is bounded in three directions, each still failing closed:
more than 64 churn events in one scan is `WORKSPACE_SCAN_DEGRADED`; the same
path unresolved in 8 consecutive audits is `WORKSPACE_SCAN_RACE_PERSISTENT`
(a workload cannot keep an entry permanently unscannable); a non-transient
error is `WORKSPACE_SCAN_FAILED`. The settlement final rescan runs **strict**
— after all life processes have stopped there are no legitimate concurrent
writers, so any race there is a real anomaly and its usage record keeps the
exact v7 shape.

Two v7 checks were removed as redundancy with no policy power: the second
`fstat` size confirmation on regular files (it punished ordinary appends)
and the symlink re-stat/re-readlink confirmation (the link is never
followed; the next 500 ms audit re-applies the policy to the stable state).

## Fix 2: every terminal phase failure stops the life immediately

`_run_phase` now performs the session emergency stop on **every** phase
failure path, not only `PHASE_TIMEOUT`, so a failed life cannot keep
consuming charged provider requests while awaiting wave teardown. In
addition, a phase-scoped latch watchdog polls the in-memory
`assert_healthy` state of both quota managers at the audit interval and
performs the emergency stop itself, bounding latch-to-termination to one
interval even when no foreground tool is active and no session frames are
flowing — the exact geometry that left `m02-c` running.

## Fix 3: settlement records enforcement, not only detection

Failed phase timing rows now carry `session_terminated_life_elapsed_ms`,
stamped after the emergency stop completes. Settlement can therefore prove
the detection-to-enforcement gap is bounded instead of leaving a
109-minute contradiction between the timing row and the transport ledger.
Clean rows keep the exact v7 shape.

## V8 treatment identity

The campaign identity is
`pmw-live-pi-frontier-choice-14-m03-v8-official-context-2026-08-15` with a
new four-life treatment `M03` (`m03-a` … `m03-d`, fresh world,
`runs/M03`). M03 imports neither C0 nor M01 nor M02 state; the archived M02
run tree, wave receipt, and settlement remain immutable evidence. Because
the apparatus tree, treatment table, authorization schema, and settlement
schema changed, no M02 consent, authorization, readiness receipt, or
attestation carries forward. A real M03 launch requires the complete v8
gate chain: clean committed apparatus, regenerated offline attestations,
tracked catalog/context/safety authorities, exact Pi runtime binding, fresh
treatment-specific billing consent acknowledging the still-unobserved route
capacity, launch authorization, and the one-shot consumption confirmation.
None of that is created by this implementation or by offline tests.
