# Agent tool surface

Status: prepared M04 v9 launch-gated runtime contract. M01 historically used
33 tools; M02--M04 use 34 after adding `output_read`. The active context authority is the
tracked official OpenAI model catalog plus context safety manifest v2, not a
capacity canary. This document does not assert launch authorization.

Agent tool arguments express research intent. They are not canonical PMW
records. For typed actions the host resolves immutable session state, validates
phase and target eligibility, fills the canonical envelope, and returns the
admission/receipt. The agent never supplies `campaign_id`, `life_id`, phase,
projection hash, current snapshot, barrier coordinates, its ballot/route refs,
current target-card ref, or verifier contract ref.

| Tool family | Agent supplies | Host fills / enforces | Mathematical use |
|---|---|---|---|
| `portfolio_list` | cursor, bounded page size | M01--M04: pinned neutral 14-target ID/ref/hash index, same set/card bytes for every life, plus a host-recorded deterministic rotation of only the listing start; C0: only the fixed audited degree--diameter index row | enumerate the whole eligible pool without treating source/rotated order as ranking; detailed semantics require `target_get` |
| `target_get` | target id | exact eligible target-card bytes/ref/hash, role, hard gates, claim scope and evidence tier | study statement, status caveats, success/partial criteria, risks and verifier contract; every card must be read before S0 can seal |
| `seal_selection` | attack/abstain decision, ranked choices, alternatives, judgment, evidence refs | S0 phase, campaign/life, projection hash, barrier id; exactly one immutable ballot | make a peer-isolated informed choice after all cards and any selected predecessor evidence |
| `read_released_ballots` | cursor, bounded page size | only the complete barrier-released ballot set and its hash | learn peer choices after—not during—S0 |
| `commit_route` | decision, selected target id, route, uncertainty, stop condition, replication intent, peer triggers | ballot/ref, release/ref, resolved eligible target/card, initial attempt ref | keep, join or change route after peer reveal |
| `pivot` | new target id or same-target route, reason, trigger refs, new stop condition | current/previous route and target refs, phase, snapshot; atomically changes session route state | react to overlap, negative evidence or a better opportunity |
| `publish_update` | update kind, title, summary/body, modality, agent-local evidence label, relations, previously returned `artifact_submission_refs`, next Needs | campaign/life, current target/card, route/attempt refs, snapshot, exact artifact refs resolved from same-target artifact-submission records | checkpoint, post Need, challenge, synthesize, report a target-candidate result, auxiliary result or handoff |
| PMW raw read/write | bounded lexical query, exact admission ref, raw content and parents | in M04 S0, reads are limited to cards plus predecessor wrappers and writes are blocked; after route/orientation, capability, snapshot authorization, limits and provenance apply and every write returns genuine before/after snapshot refs | inspect the inherited mathematical situation during selection, then preserve exploratory material without pretending it satisfies typed protocol state |
| `pmw_updates_since` | genuine prior snapshot, optional frozen upper snapshot/target filter, page bounds | genuine upper snapshot and admission-set difference | notice same-wave work during research without inventing chronology or importance |
| PMW graph/relation | subject/ref, direction, bounds | authorized snapshot and structural Graph A view | locate ancestry, descendants, overlap and declared relations; never truth/rank |
| `submit_artifact` | workspace-relative regular-file path, `submission_kind` (`TARGET_CANDIDATE` or `AUXILIARY`), descriptive claim kind and statement | no-follow exact-byte capture; target/verifier binding; mandatory verifier call only for target candidates; auxiliary no-verifier ceiling | submit an exact machine candidate, or preserve a proof draft, Lean lemma, program, dataset or log without confusing it with closure |
| `verifier_feedback` | one `artifact_submission_ref` | exact verifier observation and claim ceiling | inspect whether a target candidate passed or failed, or confirm that an auxiliary was capture-only |
| `context_status` | no arguments | live Pi-estimated occupancy; tracked official catalog limits of 1,050,000 context / 922,000 maximum input / 128,000 maximum output as catalog identity; the 360,000-token measured operational input ceiling with manifest-v2 soft thresholds at 300,000/330,000; and the explicit unobserved account-route-capacity status; a separate awaited gate uses a complete-payload bound first and a provider-baseline-plus-monotone-suffix bound later, permitting dispatch only below 360,000 | decide when to checkpoint or finish without treating public catalog authority as ChatGPT account-OAuth route acceptance; dispatch safety does not depend on the agent calling the tool |
| `bash` | command and bounded timeout | sandbox, process-group cleanup, workspace audits, a 1 MiB combined capture cap, exact captured stdout/stderr in protected life-local files, and bounded tail projections plus hashes/refs; pinned read-only NetworkX/SymPy/python-sat kit on `PATH`/`PYTHONPATH` | graph computation, symbolic algebra, SAT, Git and local proof work without flooding the research context |
| `output_read` | same-life opaque output ref, byte offset, bounded length, UTF-8 or base64 | ref grammar, owner/no-follow/stability/hash checks, 16 KiB slice cap and 32 KiB result cap; arbitrary paths and peer-life output are rejected | inspect another exact portion of captured shell or externalized tool output only when it matters |
| `web_search` / `web_fetch` | query/URL and bounds | broker credentials, provenance, pagination/output cap | current literature and status audit |
| `lean_scout_*` | Lean query/snippet/tactics | pinned project/cache, route-neutral descriptions; no proof authority | discover APIs and test small formal fragments when useful |
| `long_job_start/status/cancel` | command/job spec, resource/time bounds | durable job id, sandbox, logs, lifecycle/output budgets, workspace audit at start/monitor/status/terminal and process-group kill on violation | run SAT/search/CAS jobs without blocking the research turn or losing provenance |

## Tool-output retention and context projection

From M02 onward, the apparatus separates exact retained bytes from the small projection placed in model
context. Projection normally happens in the `tool_result` hook, then a
`message_end` catch-all checks the exact message immediately before session
persistence. That second boundary covers unknown tools, invalid arguments,
blocked calls and truncated tool calls that Pi intentionally does not route
through the ordinary hook. The hard maximum for each serialized persisted
tool-result message is 32 KiB; near the 360,000-token gate the effective maximum
can be smaller to preserve the frozen 8,192-token reserve. An otherwise
oversized non-bash tool result is stored in full, within the retention limits,
as a `result` object and replaced by a small record containing its media type,
byte counts, SHA-256, tail preview and opaque `output_ref`. Externalization
failure aborts the operation fail closed.

`bash` applies the boundary while the command is running. It captures stdout
and stderr separately and stores each owner-only, no-follow file under
`.pmw-tool-output`; the returned result contains at most the last 4 KiB of each
stream plus exact captured/observed byte counts, SHA-256 values, paths and refs.
The combined raw capture limit is 1 MiB per call. At or below that boundary the
captured files contain the complete observed streams. On overflow the detached
process group is terminated, `capture_complete=false`, and only the captured
prefix is retained. The apparatus deliberately makes no claim about bytes
emitted after the cap.

`output_read` is explicit bounded context loading, not transparent replay. One
call reads at most 16 KiB by byte offset and returns at most 32 KiB after
metadata/encoding. It revalidates the opaque ref, owning life, regular-file
identity, SHA-256 and stable metadata. UTF-8 is convenient for text; base64
preserves exact binary bytes. Paging can recover any retained region, but every
page consumes context and no page constitutes artifact admission or
mathematical verification.

The physical retained-output budget is 64 MiB per life. Protected output is
agent-readable but agent-write-protected and remains charged to the ordinary
workspace quota. Each finalized capture first enters a workspace-external,
append-only hash-chain receipt log. Terminal settlement validates that chain,
independently performs a no-follow census, and requires exact path/size/hash
equality between receipts and files. Clean settlement requires that per-life
reconciliation to pass. These files are
life-local runtime evidence: durable cross-life use still requires an explicit
artifact/PMW publication path, with its independent claim ceiling.

Compiler caches are not stored in that protected output directory or elsewhere
in the audited research workspace. Every life gets a private sibling
runtime-cache root containing its home/tmp, Clang and Swift module caches and
pi-lean-tools cache. The sandbox grants only that life write access. A separate
no-follow quota scanner treats symlinks as untrusted non-traversed cache entries,
accounts hard links per directory entry, and conservatively tolerates bounded
create/rename/unlink races. Its 1 GiB, 100,000-entry, 64 MiB-per-file limits and
final audit chain settle independently from the strict workspace ledger.

## Action timing contract

The host freezes a complete per-action deadline map and passes it to the tool
extension as canonical configuration. Agents cannot request a larger remote
deadline. Ordinary broker actions use 30 seconds; `web_search` uses 45 seconds,
`long_job_status` 75 seconds, Web fetch/download 195 seconds, and
`submit_artifact` 540 seconds at the bridge. Search has a 30-second worker
budget and at most 35 seconds including cleanup; the other corresponding host
totals are 60, 180 and 510 seconds. These margins leave bounded
transport/unwind headroom. These are absolute elapsed-time budgets, not
inactivity timers.

Search is a killable process-group worker, and Web applies one total across
DNS, connect, the TLS handshake, redirects, streaming and post-processing; its
transport watchdog is armed before TLS begins. Artifact submission reserves a
30-second tail before starting its irreversible world admission and never
turns an already-admitted record into a timeout response. Local filesystem
and `fsync` calls are not represented as magically preemptible. Instead, a
timed-out request remains counted until its handler has really returned. At
the terminal boundary the broker seals all lives and drains queued plus active
work before any authoritative world snapshot or wave settlement. Failure to
quiesce inside the frozen 555-second terminal budget is an apparatus failure,
not a successful research result.

## Canonical-envelope rules

- `seal_selection` is accepted only in S0 and only once per life.
- In M04 S0, `pmw_list`, `pmw_get`, and `pmw_search` expose only cards and
  predecessor wrappers; these reads earn no global-orientation credit. All PMW
  writes and all same-wave state remain blocked.
- Ballot reads fail closed until a complete `BARRIER_RELEASE` exists.
- Released-ballot pagination and every mutating response use genuine PMW
  snapshot refs; a ballot-set digest is never relabeled as a snapshot.
- `commit_route` is accepted once after release; `pivot` creates a new immutable
  route state rather than mutating the old record.
- `publish_update` resolves the session's current route and target server-side.
  Agent-supplied internal refs are neither needed nor accepted.
- Raw PMW content is searchable and reusable but cannot masquerade as a ballot,
  route, checkpoint, verifier receipt or final authority.
- `submit_artifact` always records exact bytes before any further action.
  `TARGET_CANDIDATE` means the bytes claim to obey the current target card's
  frozen candidate schema, so the host always invokes that target's verifier,
  irrespective of the descriptive `claim_kind`. `AUXILIARY` means capture-only:
  its result is necessarily `NOT_RUN/AUXILIARY_CAPTURE_ONLY`, consumes no
  verifier call, and cannot establish target closure. Self-reported hashes are
  not evidence. Natural-language reasoning is first-class progress, never a
  pseudo-verifier. Closure requires the frozen target-specific exact verifier,
  or a no-sorry Lean root only when the target card explicitly freezes its
  statement, environment, and independent clean-build authority. Such closure
  remains scoped to that exact target condition and does not certify novelty.
  In particular, `experimental_active` is an experiment-eligibility tier, not
  strict activation. A PASS there is a machine-accepted frozen condition and
  does not imply independent verifier review, current-record status, novelty,
  or Lean closure. AIM #60 additionally retains `open_status=fail`, so its PASS
  can establish only the stated finite instance.
  In this campaign version every current target-candidate closure path is an
  exact executable verifier. `proof_assistant` denotes pinned upstream
  statement metadata, not a live Lean-root admission path; submitted Lean is
  auxiliary unless a future target version adds and audits that separate
  authority.
- Artifact publication is an explicit two-step chain: `submit_artifact` returns
  an `artifact_submission_ref`, then `publish_update` cites it in
  `artifact_submission_refs`. `verifier_feedback` accepts the same singular
  reference. This neutral name covers both target candidates and auxiliary
  research material; only `submission_kind=TARGET_CANDIDATE` denotes a
  mathematical target candidate. The host resolves immutable artifact hashes;
  filesystem paths never enter a typed research update.
- Artifact capture is bounded twice: 64 MiB for one submission and 64 MiB of
  cumulative charged payload per life, with duplicates charged. Long jobs
  retain at most 64 MiB per job and in total per life. Verifier logs retain at
  most 4 MiB per call and 32 MiB per life. Terminal settlement also revalidates
  artifact objects/receipts, long-job terminal state and logs, verifier
  execution receipts/logs/apparatus, and all related cleanup evidence; byte
  totals alone are insufficient.
- `context_status` is advisory awareness plus host telemetry. The host soft
  landing can issue at most one checkpoint steer at 300,000 and one finalize
  steer at 330,000. These are operational thresholds from the hash-bound
  `PMW_CONTEXT_SAFETY_MANIFEST_2` — the 360,000-token measured operational
  ceiling minus a 60,000-token steer reserve and half of it — not smaller
  context caps. The tracked official OpenAI model-catalog authority fixes the
  treatment's model identity at a 1,050,000-token context window, 922,000
  maximum input, and 128,000 maximum output. Its public-catalog claim does not
  establish ChatGPT account-OAuth route acceptance and does not set the gate.
  No capacity canary is required or claimed, route capacity near 922,000 has
  never been observed, and launch requires explicit owner-consent
  acknowledgement of that risk. Historical M01 and v3--v6 canary evidence is
  archival observation, not current launch authority.
  The exact Pi `(provider, model, API, base URL, reasoning)` binding is
  `(openai-codex, gpt-5.6-sol, openai-codex-responses,`
  `https://chatgpt.com/backend-api, max)`, with Pi `max` mapped identically to
  provider `max`. Independently, the awaited pre-provider hook freezes the
  generation-message projection and final payload. The first payload is bounded
  by all UTF-8 bytes plus structural margins; later payloads require an exact
  monotone input prefix and add the suffix's bytes, margins, and prior-output
  replay reserve to the authoritative provider full-input baseline. Dispatch
  is permitted only when that conservative bound is strictly below 360,000
  tokens; a bound of exactly 360,000 is blocked. The account-OAuth route
  has no independent exact preflight count endpoint. Its response hook instead
  binds `openai-codex` provider-reported usage to that request; this is post-hoc
  observation, not a pre-dispatch oracle. Generation attempts are capped at
  516 per life (C0 516; any four-life M01--M04 wave 2,064 total), recorded before dispatch, and
  never automatically retried.
- `pmw_updates_since` is set-difference only. PF4's public view deliberately
  omits transaction ordinals, so its rows must not be narrated as a time or
  importance ranking. Retain each returned `snapshot_ref` as the frozen upper
  snapshot and as the next poll's `since_snapshot_ref`. For a multi-page
  result, pass both the returned `next_cursor` and that same `snapshot_ref` on
  every continuation page; later concurrent admissions then cannot perturb
  the page.
- S1 ordering is host-enforced, not merely suggested in prose. A life must
  fully page the released ballot set, commit its own route, and then fully page
  one global `pmw_list` snapshot before shared-PMW research reads or durable
  research writes are enabled. The resulting
  `last_fully_read_snapshot_ref` is the only valid global delta watermark.
  Mutation responses expose write heads, never read watermarks. A complete
  unfiltered delta advances the watermark; a target-filtered delta does not,
  because it may omit cross-target admissions.
- The workspace budget is per life, never pooled across the four-life wave:
  4 GiB logical regular-file bytes, 100,000 total entries, and 64 MiB per
  regular file, with depth 256 and a 500-ms active audit interval. The limits
  and their accounting semantics are bound into billing consent and launch
  authorization, not merely runtime defaults. An exceeded or untrustworthy
  audit latches the life closed. Frozen external `.lake/packages` links are
  checked but never traversed; local Git/Lean/cache output is counted normally.
- Foreground bash, long jobs, verifiers, and the Pi life run in detached process
  groups under host cleanup. Known descendant groups are TERM/KILLed and checked
  at terminal boundaries. A surviving group, detected escape, or incomplete
  cleanup is fail-closed settlement evidence, not a successful tool result.

The coordination-tool argument shapes are frozen in
`schemas/agent-tool-args.schema.json`. Bash, web, PMW transport,
pi-lean-tools and long-job implementation contracts remain separately pinned
runtime components inside the implemented, launch-gated runner boundary.
