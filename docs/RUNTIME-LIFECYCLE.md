# Persistent two-phase runtime contract

Status: implemented contract; each charged entrypoint remains separately
consent- and authorization-gated.

One mathematical life is one Pi RPC process and one persistent Pi session. S0
and S1 are two host-issued phase prompts in that same session. They are not two
provider requests: every continuation after tool results can create another
potentially billable provider request. A fresh S1 process would discard the
life's independent judgment and would therefore be a different treatment.
The v9 frozen defaults give informed, peer-sealed S0 at most 40 minutes and 64
tool calls, and live S1 research at most 3 hours 40 minutes; the limits are
separate so extending mathematical life does not turn route selection into an
unbounded research phase. They are
not additive resets: one 15,600-second monotonic per-life deadline starts
immediately before S0 execution, remains armed while a settled process waits
idle at the barrier, and bounds S1 by the smaller of its 13,200-second phase
cap and the total budget still remaining.

## Lifecycle

```text
PREPARED
  -> PROFILE_VERIFIED             (zero-model state/tool probe)
  -> S0_PROMPT_ACCEPTED           (first host phase prompt)
  -> S0_SETTLED_WITH_BALLOT       (process remains alive)
  -> BARRIER_RELEASED             (host, after every admitted S0 life)
  -> S1_PROMPT_ACCEPTED           (second host phase prompt in same session)
  -> S1_RUNNING
  -> S1_SETTLED | TERMINATED
  -> EVIDENCE_SEALED
```

The zero-model profile and extension-load probes occur before the total-life
clock starts. Post-terminal process-group and evidence cleanup occur after its
end boundary. Every phase receipt records its authorized phase cap, elapsed
life time on entry, and effective remaining budget. The final receipt records
the shared budget, monotonic clock basis, elapsed time, deadline trigger, and
both phase timings. A watchdog stays active across the barrier and terminates
an expired idle process; missing, malformed, expired, or over-budget wall-clock
evidence prevents a clean wave settlement.

Every transition is append-only evidence. The supervisor never retries a
provider request, replaces a failed life, compacts context, inserts a summary,
or silently opens a new session. This M04 v9 treatment freezes an all-or-nothing
pre-S1 barrier: if any life fails during profile setup or S0, does not seal a
valid ballot, or misses its frozen deadline, the host aborts the entire wave
before S1 and records `WAVE_ABORTED_BEFORE_S1` for every otherwise-admitted
life. It never releases a partial ballot set or manufactures a missing-life
substitute. A later treatment may preregister a different policy, but this one
has no timeout repair or degraded release mode.

## Barrier orchestration

Each process receives the S0 prompt concurrently. `seal_selection` stores the
ballot in host-sealed state, not public PMW. The life then settles but the RPC
process remains open. Only after all expected ballots exist does the host
publish the complete ballot set and one barrier-release record. The host then
sends the S1 prompt to every still-live settled process. A life cannot begin S1
from polling or a self-authored release; only the host transition can expose
the released ballots.

During S0, `pmw_list`, `pmw_get`, and `pmw_search` expose only the target cards
and host-wrapped predecessor-wave records. They grant no global-orientation
credit and cannot expose same-wave state. After the complete barrier releases,
the dedicated ballot tool becomes readable; generic PMW reads remain on the
selection whitelist until that life commits its route.

## Tool deadlines and terminal quiescence

Remote-tool timing is a frozen host contract, not an agent option. The
extension receives one canonical exact-key action map from the host and starts
an absolute elapsed-time bridge deadline for each call; receiving bytes does
not reset it, and tool arguments cannot enlarge it. Ordinary coordination and
PMW actions have a 30-second bridge budget. The longer paths deliberately nest
their host-owned total budget inside a larger bridge budget:

| Action | Host/worker budget | Bridge deadline |
|---|---:|---:|
| `web_search` | 30 s killable worker; at most 35 s including TERM/KILL cleanup | 45 s |
| `web_fetch`, `web_download` | 180 s across DNS, connect, TLS, redirects, body and post-processing | 195 s |
| `long_job_status` | 60 s | 75 s |
| `submit_artifact` | 510 s, including a verifier manifest cap of at most 420 s | 540 s |

Search runs in its own process group and is killed and reaped on expiry. Safe
Web uses one monotonic deadline across every redirect and address attempt; its
absolute transport watchdog starts before the TLS handshake and remains armed
through header/body work. Long-job start and status also check their host
deadline around potentially slow host work. `submit_artifact` shares one
action deadline across exact-byte capture, verifier work and admission; the
verifier receives the remaining budget rather than a fresh timer. The host
reserves the final 30 seconds before beginning the irreversible PMW admission.
After that commit starts, it returns the admitted result rather than converting
an already-written world record into a timeout error; broker drain owns that
terminal tail.

A bridge timeout can occur while its host handler is still unwinding. The
broker therefore counts queued and active work separately from client
connections. After all lives finish, it first seals every life against new
dispatch, then drains all queued and active handlers before the coordinator may
take a world snapshot or write `wave.json`. The launch controller repeats this
host-owned barrier so a custom coordinator cannot bypass it. The frozen drain
budget is 555 seconds, longer than the largest bridge deadline; an overrun is
an apparatus failure and cannot produce successful treatment settlement.
Broker shutdown also waits for non-daemon request threads, so closing a socket
does not silently abandon a mutating handler.

These are hard absolute bounds at the bridge and killable-worker layers. The
host does not claim that an arbitrary local filesystem, `fsync`, or audit
system call is preemptible. Such work is guarded by before/after deadline
checks and, critically, remains inside the broker drain: the host may fail or
wait rather than certify a snapshot while a local mutation is still in flight.

## Context safety

The agent-facing `context_status` tool reads live Pi session usage. The host
must also sample trusted usage during S1 and independently feed it to the
monotone state machine. A threshold transition may cause at most one operational
message:

- checkpoint: preserve the current route and decisive evidence now;
- finalize: stop opening branches and prepare the final handoff now;
- hard stop or untrusted measurement: abort the stream and terminate the life.

These messages are runtime safety instructions, not mathematical route advice.
The first two are sent only while the agent is streaming; after settlement they
are recorded without reopening a turn. From M02 onward, every persisted tool-result
message passes a 32 KiB pre-persistence boundary first (the ordinary result
hook plus a catch-all message hook); even a bounded result can cross a
threshold, in which case only the highest immediate action is enacted.

M04 v9 retains its positive context authority from a tracked OpenAI public
model-catalog snapshot, a hash-bound `context-authority.json`, and
`context-safety.json` under `PMW_CONTEXT_SAFETY_MANIFEST_2`. The catalog
declares a 1,050,000-token window, 922,000 maximum input, and 128,000 maximum
output; those values are catalog identity and stay in the runtime binding. The
operational ceiling is a separate quantity and no longer derives from them. It
derives from measured account-route evidence: the v6 canary accepted 345,000
input tokens, and in the M02 run the last accepted request carried a
provider-counted input of 367,188 while the following request was rejected by
the provider as exceeding the model context window. Against those observations
the ceiling is set to 360,000 with a 60,000-token steer reserve, so the safety
manifest independently derives 300,000 for checkpoint (ceiling − reserve) and
330,000 for finalization (ceiling − reserve/2). Both numbers are point
observations of one backend at two moments, not a guaranteed stable backend
ceiling. Before every generation, an awaited extension binds
the exact context-message projection and provider-payload hashes. It bounds the
first complete payload by UTF-8 bytes plus structural margins. After a valid
provider response, it requires an exact monotone input prefix and adds the new
suffix's UTF-8 bytes, structural margins, and a prior-output replay reserve to
the provider-reported full-input baseline. Dispatch is permitted only when that
conservative bound is strictly below the 360,000-token operational cap. Thus
359,999 may pass and 360,000 is blocked.
This is a deliberately conservative pre-dispatch gate, not an exact
provider-side count: the account-OAuth backend does not supply the direct API's
preflight count endpoint.

After each assistant response, the extension binds `openai-codex`
provider-reported input, cache and output usage to the same request ordinal and
hashes. This is the authoritative post-response observation. Missing or invalid
usage, a broken chain, or reported input at or above the operational cap
latches the life closed; none is retried. The public catalog values are
model-identity configuration, not evidence that the ChatGPT account-OAuth route
accepts requests near 922,000; the enforced cap comes from the route evidence
instead. No capacity canary is required or run; acceptance at the operational
ceiling remains unobserved before launch and is explicitly not claimed. The
owner must acknowledge that risk in the account-use consent. The
configured 128,000 maximum-output value is likewise not claimed as an
OAuth-adapter-enforced request cap; output usage is observed afterward instead.
A route rejection below the local gate is retained as a provider/runtime
outcome and does not retroactively alter the catalog authority.

## Evidence and accounting

The supervisor retains every RPC frame, stderr up to a frozen cap, final session
entries, before/after runtime state, tool start/end counts, provider errors,
context high-water observations, phase transition receipts, process-group
termination facts, and hashes of final text. Usage is cumulative over both
phases of the one life. Tool counts distinguish starts from successful ends.

Account-use accounting deliberately uses different names for different events.
`host_phase_prompt_count` counts the two host RPC `prompt` commands.
`provider_request_attempt_count` records a generation call after the full-
payload/provider-baseline monotone-suffix gate has passed. Its frozen
measurement point is
`AWAITED_PRE_HTTP_DISPATCH_AFTER_CONTEXT_GATE_BEFORE_CLIENT_REQUEST`: it is a
pre-HTTP generation attempt, not a claim that a socket write occurred or that
the provider billed it. A local client, network, or service failure can
therefore leave an unmatched attempt.
`provider_response_count` is written by `after_provider_response` when an HTTP
response is received. `logical_provider_turn_start_count` separately counts Pi
`turn_start` events, while `logical_assistant_response_count` counts finalized
assistant `message_end` events. HTTP error responses, assistant errors, unmatched
transport attempts, and unmatched logical turns remain distinct. Thus a life
that receives two phase prompts and performs fifteen tool-result continuations
reports more than two provider requests; it is never settled as “two model
calls.”

Generation attempts append canonical owner-only JSONL records through an
extension-held descriptor. Before each generation-client dispatch, its attempt
record is written and `fsync`ed. Records bind campaign, life, phase, cap,
monotone sequence, request/response ordinals, HTTP status, and a SHA-256 hash
chain; they contain neither OAuth credentials nor model text. The custom
session proofs separately bind the complete-payload or exact-baseline-plus-
suffix upper bound and post-response provider usage to the exact context-message
and payload hashes. Provider input exceeding the recorded upper bound invalidates
the life instead of silently blessing the estimator.
The host independently validates file type, owner, mode, link count, canonical
encoding, ordering, and the complete chains. Missing, malformed, partial, or
unbound evidence fails accounting closed.

The separately consented cap is 516 generation attempts per life: 516 in C0
and 2,064 total in any four-life M01--M04 treatment. It covers 2
phase-prompt initial requests, at most 512 tool-result continuations, and at
most 2 one-shot context-steer continuations. Retry, compaction, follow-up
queues, replacement sessions, and host summaries are disabled. OAuth validity
is required to outlast the run, so refresh is not expected, but the adapter
refresh path is not claimed to be physically disabled. Credential path/digest
drift is checked at every context, pre-provider and assistant-end hook and
fails closed; this is not an absolute raw-network no-refresh proof.
Before an over-cap generation can reach its provider client, its awaited hook
appends a `BUDGET_BLOCKED` record, aborts the active run, and returns the frozen
blocked payload. A context-gate blocked payload is never counted as a generation
attempt.
The host also checks the logical event cap and settlement validates transport,
logical, per-life, and treatment totals. A clean no-retry run must have equal
generation attempts, generation responses, logical turn starts, completed
assistant responses, and valid provider-usage observations, with zero request
errors or unmatched usage chains. Consent binds the actual generation-request
cap, not merely the 2/8 host prompt counts. Consent, authorization, consumption,
and settlement records carry the measurement point and cap-enforcement
constants rather than leaving them to be inferred from code.

The runtime receipt must bind one exact `PMW_PI_RUNTIME_BINDING_1`: the Pi
installation tree, Node executable, isolated `openai-codex` OAuth/SSE profile,
settings and model catalogs, policy settings, credential-file and account
identities (hashes only), OAuth validity/digest-stability boundary, extension
sources, tool allowlist, sandbox policy, compute-kit
manifest/tree/interpreter identities, campaign commit, experimental-portfolio
ref, fresh-world genesis, tracked context authority, safety manifest v2, and
authorization. The provider tuple is exactly
`openai-codex`/`gpt-5.6-sol`/`openai-codex-responses` at
`https://chatgpt.com/backend-api` over SSE; the isolated profile binds the
1.05M/922k/128k catalog identity, Pi `thinking=max` to provider
`reasoning.effort=max`, and
disabled retry/compaction. Any drift before either host phase prompt fails
closed.

No historical context canary is part of that authority or runtime chain.
Archived v3--v6 canaries, including M01's v4 PASS receipt, remain observations
of their own exact apparatus. They neither authorize v7 nor establish current
account-route capacity. The M01 incident remains an apparatus result: its
unbounded tool-result context insertion, compiler-cache/workspace interaction,
and float-bearing settlement control path motivated M02's bounded projection,
external cache, and strict control-JSON fixes; its historical canary did not
make those failures—or a 922k route claim—disappear.

Immediately before one-shot authorization consumption, the launch controller
detaches a private canonical settlement seed and captures the exact world,
phase-gate, authority, session, and cleanup identities. The coordinator receives
separate views, so it cannot redirect the controller's consumption, run, or
settlement paths or mutate the budget later serialized as authorized. A wave is
used for accounting only after strict validation and an immediate canonical
clone; cleanup then triggers an independent byte-and-live-state re-audit.

Once the exclusive consumption path has been created, every terminating
in-memory fault is obligated to attempt settlement. This includes a partial
consumption flush/fsync failure, controller exception, bounded emergency-finish
timeout, cleanup exception, malformed runtime evidence, or failure inside the
normal settlement builder. Such faults fall back to a schema-safe
`TERMINAL_FAILURE` record built only from the private seed. The production
cleanup components retain their own bounded process waits; the controller does
not claim to preempt arbitrary blocking Python supplied by a custom runtime
factory. Failure to create or durably write the exclusive settlement file
itself is the remaining external persistence limit; the host never deletes a
partial control marker to permit a second charged run.

## Output and process containment

Agent-visible tool responses are paginated or tightly capped. Full raw output
belongs in workspace artifacts and host logs, not the model context. Pi,
foreground bash, durable long jobs, and verifier processes are placed in
detached process groups under host supervision. The host snapshots observable
descendant groups while their ancestry is available, sends bounded TERM/KILL
cleanup to every known group, checks that the groups are gone, and records the
result. A surviving group, an unreaped leader, an escaped descendant detected
by those scans, or incomplete cleanup is a fail-closed process-tree failure and
cannot produce clean treatment settlement. Long jobs have explicit IDs,
limits, bounded log reads and cancel/status operations; background shell tricks
do not create an authorized unmetered job.

The initial implementation may use cooperative macOS process-group containment
plus `sandbox-exec`, but its receipt must state that ceiling. It must not claim
container/cgroup isolation.

### Per-life workspace quota and audit

Each life has a frozen logical workspace budget of 4 GiB total regular-file
bytes, 100,000 filesystem entries, 64 MiB for any one regular file, maximum
depth 256, and a 500-ms active audit interval. These values and their byte,
entry, and symlink semantics are part of the treatment's account-use consent and
immutable launch authorization, then rechecked against the assembled runtime
and final quota receipt. The entry limit deliberately counts directories and
allowed symlinks as well as files, so a directory bomb cannot evade the nominal
file-count ceiling. Sparse files are charged at logical `st_size`, not allocated
blocks.

The host auditor walks from an already-opened workspace directory descriptor.
Every descendant directory and file is opened relative to its parent with
`O_NOFOLLOW`; mount crossings, special files, hard-linked regular files,
unexpected symlinks, encoding/path-depth failures, and observable namespace
races fail closed. The only symlink exception is the exact frozen set under
`.lake/packages`. Those links point to pinned read-only Lean dependencies,
are never traversed or charged to a life, and are rechecked against their exact
targets. Git state, local Lean build output, caches, downloads, scratch files
and artifacts that remain in the workspace receive no exemption.

The runtime audits at assembly and identity checks, before and after every
foreground tool, throughout an active foreground tool, before/throughout/after
each long job, on `long_job_status`, at phase settlement, and before/after
session close. A foreground violation first sends Pi `abort`, allowing the
bash extension to terminate its detached shell process group, then terminates
the Pi group. A long-job violation directly terminates that job's process
group. The first failure is latched; deletion after detection cannot restore
the life.

Every observation is chained into an owner-held JSONL log outside all life
workspaces. Final cleanup stops broker admission, terminates long jobs, rescans
each workspace, verifies each audit hash chain, and writes per-life plus wave
settlement receipts. The receipts expose limits, high-water marks, the first
failure, final metadata-tree digest, chain head, and exact log hash.

This is a hard fail-closed campaign policy enforced by frequent host scans; it
is not an atomic APFS project quota. Between two scans a command can briefly
overshoot a total-byte or entry ceiling. The host detects and terminates it at
the next bounded poll and preserves the violation. The 64 MiB artifact and web
download caps reduce common single-write overshoot, but the apparatus does not
claim cgroup, container, filesystem-quota, or adversarial kernel isolation.

### Host-owned retained-evidence budgets

Files copied out of a life workspace and process logs written directly by the
host are not hidden behind the workspace quota. They have separate per-life
ledgers: 64 MiB cumulative captured artifact payloads (duplicates are charged),
64 MiB cumulative retained long-job output with the same 64-MiB per-job cap,
and at most 32 MiB logical verifier output (eight calls times the 4-MiB host
cap). From M02 onward the apparatus additionally retains at most 64 MiB of protected tool output per life;
unlike copied-out artifacts, these files remain inside and charged to the life
workspace. Compiler/runtime caches are different: each life receives a private
sibling cache root outside both its strict workspace and run-evidence tree.
`HOME`, `TMPDIR`, Clang/Swift module caches and pi-lean-tools cache all resolve
there, the sandbox denies peer-cache access, and a separate no-follow,
churn-tolerant 1 GiB/100,000-entry quota ledger accounts for it. The ordinary
workspace scanner is not relaxed to admit transient compiler links.

Final runtime cleanup does more than total bytes: it revalidates
artifact objects and receipts by exact size/hash and bounded no-follow reads,
long-job terminal state/log hashes plus cleanup state, verifier execution
receipts, stdout/stderr blobs, apparatus status, process cleanup, and the
protected tool-output capture chain plus exact terminal file reconciliation.
It then emits one aggregate resource settlement containing those
evidence-integrity ledgers plus independent final workspace- and runtime-cache-
quota receipts. Any missing, tampered,
over-limit, apparatus-failed, or cleanup-incomplete sub-settlement propagates
through cleanup and makes observational treatment settlement terminal.

## Experimental sequence

1. offline unit, adversarial, extension-load and profile probes;
2. validate the tracked official model-spec snapshot, context authority,
   safety-manifest-v2 derivation, and exact Pi runtime binding; then obtain an
   account-use consent that explicitly acknowledges unobserved account-route
   capacity—without a capacity canary;
3. optional C0, only under its separate authorization: one-life fixed-target
   integration run, excluded from choice analysis and not a prerequisite for
   M01;
4. M01 under its own authorization: four concurrent lives sampling the neutral
   14-target experimental pool, followed by live S1 coordination;
5. M02 under a new authorization: four new lives and a fresh world using the
   bounded-output/external-cache apparatus; it imports neither C0 nor M01;
6. M03 under its own authorization: a fresh world seeded with hash-bound,
   host-wrapped evidence from the settled M02 snapshot;
7. M04 under its own authorization: a fresh world seeded from settled M03,
   with informed S0 selection and flat relay of earlier M02 wrappers;
8. independent target-specific verification and descriptive settlement.

C0 and M01--M04 use distinct authorization records. An earlier result is never
silently seeded into a later fresh world; M03/M04 continuation is explicit,
settlement-bound, and provenance-wrapped. M01's outer terminal settlement did
not bind its runtime snapshot, so M02 is not represented as its world
continuation.
The four lives in a portfolio wave do not provide portfolio coverage: an unselected one of the
fourteen eligible cards is neither rejected nor tested. Terminal reporting
retains each result's audited/experimental role, claim scope and machine/Lean
closure mechanism; a target-verifier PASS is not automatically a novelty or
strict-activation claim.
