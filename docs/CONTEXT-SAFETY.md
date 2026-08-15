# Context safety slice

This slice exposes context occupancy without claiming that Pi's catalog window
is a reliable provider limit. It is deliberately separate from the model runner
and creates no capability receipt, steering message, authorization, or launch
evidence.

## Agent-visible tool

`extension/context-status.ts` registers a read-only `context_status` tool. Its
`execute` method obtains Pi's `ExtensionContext` from the fifth execute argument
and calls `ctx.getContextUsage()` at call time. The result reports:

- absolute `used_tokens` and `context_window_tokens` (never a percentage-derived
  estimate);
- whether the separately produced, hash-pinned capability receipt is trusted;
- the three absolute configured thresholds; and
- one status: `UNTRUSTED`, `NORMAL`, `CHECKPOINT_NOW`, `FINALIZE_NOW`, or
  `HARD_STOP`.

The tool is neutral and side-effect free. It does not compact, steer, submit,
finalize, terminate, persist a status, or write a receipt. Pi documents
`getContextUsage().tokens` as current usage with estimation for trailing
messages, and it may be `null` immediately after compaction; an unavailable
measurement therefore yields `UNTRUSTED`.

The absolute boundary semantics are:

```text
used < checkpoint                      NORMAL
checkpoint <= used < finalize          CHECKPOINT_NOW
finalize <= used < hard_stop           FINALIZE_NOW
hard_stop <= used                      HARD_STOP
```

Classification is permitted only when the receipt is trusted, both absolute
measurements are usable, and `hard_stop_tokens <= context_window_tokens`.
Otherwise the status is `UNTRUSTED`. In particular, a catalog window without a
capability receipt is never promoted to trusted capacity.

## OAuth soft landing and operational boundary; no fallback

The agent-visible occupancy thresholds come only from one of the following
configuration modes. For this treatment they are frozen at 280,000 tokens for
checkpointing, 300,000 for finalization, and 325,000 for the pre-dispatch hard
operational stop. The first two are soft-landing actions. The last is a
fail-closed request boundary. It uses Pi's heuristic current-context estimate
plus a conservative first-request static-prefix upper bound rather than an
exact provider-side token count.

Manifest mode sets `PMW_CONTEXT_SAFETY_MANIFEST` to either a dedicated manifest
and sets `PMW_CONTEXT_SAFETY_MANIFEST_SHA256` to the exact lowercase SHA-256 of
that file:

```json
{
  "schema": "PMW_CONTEXT_SAFETY_MANIFEST_1",
  "thresholds": {
    "checkpoint_tokens": 0,
    "finalize_tokens": 0,
    "hard_stop_tokens": 0
  },
  "capability_receipt": {
    "path": "context-capability-probe-v6.json",
    "sha256": "<frozen lowercase sha256>",
    "expected_capability": "<frozen capability name>"
  }
}
```

or the campaign manifest with the same object nested at
`runtime.context_safety`. The zeros above are placeholders and are invalid;
launch preparation replaces them with the frozen `280000`, `300000`, and
`325000` values after binding the accepted canary. Relative receipt paths
resolve from the manifest directory. A manifest without the external hash pin
is untrusted; a receipt cannot establish trust by editing the manifest that
pins it. A dedicated
frozen safety manifest is preferred when the provider probe itself binds the
campaign manifest, avoiding a circular campaign-hash/receipt-hash dependency.

Environment mode leaves `PMW_CONTEXT_SAFETY_MANIFEST` unset and supplies all of:

```text
PMW_CONTEXT_CHECKPOINT_TOKENS
PMW_CONTEXT_FINALIZE_TOKENS
PMW_CONTEXT_HARD_STOP_TOKENS
PMW_CONTEXT_CAPABILITY_RECEIPT_PATH
PMW_CONTEXT_CAPABILITY_RECEIPT_SHA256
PMW_CONTEXT_EXPECTED_CAPABILITY
```

Omitting all three receipt variables is allowed only to expose an explicitly
`UNTRUSTED` status. Supplying a partial receipt tuple is also untrusted. Missing
or malformed threshold configuration is untrusted; there is no inherited 258k
or any other default.

The separately produced receipt uses the same probe schema as campaign
readiness, with at least these bound fields (additional authority metadata is
required by readiness and may be present):

```json
{
  "schema": "PMW_PI_CONTEXT_CAPABILITY_PROBE_6",
  "status": "PASS",
  "provider": "<active Pi provider>",
  "model": "<active Pi model id>",
  "api": "<active Pi API adapter>",
  "base_url": "<active Pi base URL>",
  "auth_type": "oauth",
  "capability": "OAUTH_CODEX_345K_INPUT_ACCEPTED_WITH_LITERAL_MAX_EFFORT",
  "probe_thinking_level": "max",
  "provider_reasoning_effort": "max",
  "provider_reasoning_effort_validated": true,
  "thinking_level_mapping": "PI_MAX_TO_PROVIDER_MAX_IDENTITY",
  "observed_input_tokens": "<integer from 345000 through 355000>",
  "configured_context_window_tokens": 372000,
  "operational_input_cap_tokens": 325000,
  "generation_transport": "PI_RPC_OPENAI_CODEX_OAUTH_SSE",
  "measurement_authority": "OPENAI_CODEX_PROVIDER_REPORTED_USAGE"
}
```

Trust requires a non-symlink bounded regular file, exact SHA-256 equality,
`PASS`, the frozen OAuth capability name, exact `openai-codex` provider,
`openai-codex-responses` API, model and ChatGPT backend URL, exact configured
window equality with `getContextUsage().contextWindow`, and the probe's
single-call/no-retry/no-tool/no-compaction/no-session-reuse sentinel semantics.
The canary runs in a newly created owner-only empty directory rather than the
campaign checkout and rejects any campaign-local `.pi` override. Consent,
attempt, and PASS receipt all bind the actual Node file, complete Pi
installation tree, `models.json`, `models-store.json`, and the dedicated audit
extension. That no-tool extension records both the logical
`before_provider_request`/`after_provider_response` hooks and every Node Undici
request creation without reading headers or bodies. PASS requires exactly one
logical request and one successful response. EVENT_4 also inspects the actual
last pre-dispatch provider payload and requires its scalar
`reasoning.effort` to equal literal `max`; mismatch is recorded and blocked
before HTTP dispatch. Pi's CLI-facing level remains `max`, and the isolated
`models.json` override pins the explicit `max`-to-`max` identity. EVENT_4 binds
request identity to create, `sendHeaders`, 2xx response headers, and redacted error events. The
target `POST` to `https://chatgpt.com/backend-api/codex/responses` must be
created and sent exactly once. One to eight exact
`http://127.0.0.1:7890 -> chatgpt.com:443` CONNECT requests are admitted and
counted separately as proxy plumbing; every other application request fails.
Query presence is recorded but query content is discarded. The sanitized
owner-only JSONL remains at `.launch/context-canary-transport-audit-v6.jsonl`;
the receipt binds its hash and launch/readiness/runtime setup reparse it
independently.
The receipt binds an account-ID hash, not an API key. It attests only that one
fresh OAuth/SSE Pi session returned all three sentinels with provider-reported
input usage in the 345,000--355,000 range. It neither locates a degradation
point nor establishes a 372,000-token backend limit. This code verifies a
frozen receipt; it does not establish the external authority that created it.
That authority, the receipt hash, and the externally pinned safety-manifest
hash belong to prelaunch review.

## Host-side decision boundary

`host/context_status.py` independently recomputes the classification from the
tool payload and the host's own configured thresholds. A threshold mismatch, a
false reported classification, malformed data, missing receipt trust, or
missing usage fails closed to `UNTRUSTED`.

`ContextSafetyMachine` is monotone across trusted states:

```text
NORMAL -> CHECKPOINT_NOW -> FINALIZE_NOW -> HARD_STOP
```

It never moves backward when a later estimate is smaller. `UNTRUSTED` is a
fail-closed absorbing state, and `HARD_STOP` is terminal. The state machine
returns a pure `SteerDecision` only on first entry into a state:

- `CHECKPOINT_NOW` -> `STEER_CHECKPOINT` once;
- `FINALIZE_NOW` -> `STEER_FINALIZE` once;
- `HARD_STOP` -> `STOP_HARD` once;
- `UNTRUSTED` -> `STOP_UNTRUSTED` once; and
- repeated or regressive observations -> `NONE`.

A direct jump emits only the action for the highest observed state. The module
does not contain steering prose and does not enact any action. Runner wiring,
poll cadence, message wording, process termination, and receipt persistence are
separate treatment and runtime decisions.

## OAuth pre-dispatch operational gate

The account-OAuth backend does not expose the direct API's
`/responses/input_tokens` preflight endpoint. This treatment therefore makes no
exact pre-dispatch provider-count claim and performs zero count requests.
Pi's heuristic `getContextUsage()` may estimate trailing messages, but it is the only
available synchronous input signal on this route. A local audit of the pinned
Pi 0.84.1 implementation found an important first-request distinction:
`AgentSession.getContextUsage()` calls `estimateContextTokens(this.messages)`,
and the no-assistant-usage branch sums messages only. The system prompt and
active tool schemas are added later by the pinned `openai-codex-responses`
adapter as the provider payload's `instructions` and `tools`. Therefore raw Pi
usage alone is not a sound first-request upper bound.

The awaited provider hook closes that gap without a network count request. It
validates the outgoing `instructions` against Pi's effective system prompt,
requires a nonempty outgoing tool surface, serializes exactly
`{instructions, tools}`, and uses its UTF-8 byte length as a conservative token
upper bound. Since every encoded token consumes at least one byte, this may
over-count but does not under-count that serialized static surface. After one
assistant response has supplied valid provider usage, Pi's next estimate is
rooted in that usage and already contains the prefix, so the static upper bound
is no longer added. The campaign also requires the pinned receipt, the 372,000
configured catalog window, and all context inputs to remain trusted.

Before every generation, the awaited request hooks reject unsupported
modalities, hash the exact context-message projection and provider payload,
and sample Pi's current context usage. The dispatch predicate is:

```text
pi_context_estimate
  + (provider_static_surface_utf8_bytes if no authoritative provider prefix
     has yet been observed, else 0)
  < 325,000
```

The combined conservative upper bound may be 324,999 and pass; 325,000 is
blocked. On the first request, raw Pi usage below 325,000 can therefore still be
blocked once the static surface is included. Missing trust, an unusable
estimate, missing or drifted provider instructions/tools, a
message/payload-chain ambiguity, static-context drift, or a pending request
without its prior usage proof also blocks before generation. A passing check
appends a `pmw-context-input-proof` custom session entry binding the raw Pi
usage, exact provider-static-surface hash and UTF-8 byte count, whether that
upper bound was applied, combined conservative upper bound, request ordinal,
message/payload hashes, configured window, operational cap and
capability-receipt hash. A stop appends the reserved hard-gate evidence and
latches the life closed. Failure to persist an estimate, usage proof, or hard-
gate entry terminates the Pi process with apparatus-reserved exit code 86, so
it cannot later settle clean. Pi custom entries do not participate in model context.

After the assistant message, the extension validates the `openai-codex`
provider-reported input, cache-read, cache-write, output and total usage and
appends a `pmw-context-provider-usage-proof` entry bound to the same request
ordinal and hashes. It also records the pre-dispatch conservative upper bound
and the provider-input difference from it; the difference may be negative
because UTF-8 bytes deliberately over-bound static tokens. This is
authoritative post-response observation, not an exact pre-dispatch oracle.
Invalid or missing usage, a broken request/response chain, or
provider-reported input at or above 325,000 latches the gate and prevents
another generation. None of these failures is repaired by a retry.

## Tool-result projection before session persistence

M02 adds a second, complementary context boundary. Before Pi persists a tool
result, the frozen `tool_result` hook projects normally executed tools and a
final `message_end` hook checks the exact serialized message. The latter covers
Pi paths that deliberately bypass the first hook, such as unknown tools,
argument-validation failures, blocked calls and truncated assistant tool calls.
Every persisted tool-result message is limited to 32 KiB and that ceiling may
be lower near the operational gate to preserve an 8,192-token reserve.
Oversized ordinary tool results are retained, within the 64 MiB per-life
budget, as hashed life-local files and replaced by bounded metadata, a tail
preview and an opaque ref. Foreground `bash` is stricter: it captures at most
1 MiB of combined stdout/stderr while the process runs, returns at most a 4 KiB
tail per stream, and terminates the process group on overflow.

The new `output_read` tool can load one exact same-life slice of at most 16 KiB
by offset, with the whole serialized response still capped at 32 KiB. It checks
the ref, owner, no-follow file identity, stable metadata and SHA-256 before
returning UTF-8 or base64 bytes. This keeps inspection under agent control
instead of automatically placing a megabyte-scale transcript into every later
request. It does not increase the 325,000-token generation threshold.

“Exact retention” is bounded: all successfully captured bytes are retained and
audited, but bash bytes emitted after the 1 MiB cap are not. The protected files
remain included in workspace accounting and receive a terminal size/hash
manifest audit. A workspace-external append-only capture chain is reconciled
exactly against that terminal census, so silently missing or extra files do not
pass merely because the observed total is smaller. Their refs are neither PMW
admissions nor target-verifier receipts.

This mechanism changes provider-visible tools, extension/runtime identities,
budget fields and authorization data. Consequently, an M01 receipt—including
the v4 PASS receipt—cannot be reused for M02. After the M02 apparatus is cleanly
committed, M02 needs a separately consented fresh v6 OAuth canary proving both
the observed input lower bound and literal provider effort `max`, a new PASS
receipt bound to that exact apparatus, and newly derived safety and treatment
authorization. Offline tests alone cannot create any of them or establish that
the backend accepts the exact 345k/max request.

The Pi model catalog is configured with a 372,000-token context window and a
128,000-token maximum-output value. The former is catalog metadata, not a
backend hard-limit claim. The `openai-codex` adapter does not guarantee that
the latter is sent as a provider request cap, so the campaign records it as
runtime configuration and observes output usage after the response; it does
not claim provider-side 128,000-token enforcement. The canary separately
requires its deliberately short response to be at most 512 tokens as a
post-hoc check, not as a request-cap guarantee.

Extension load order is frozen as:

```text
context-status.ts -> frontier-tools.ts -> lean-tools.ts
```

The context handler completes the estimate proof before the transport-attempt
handler records a generation attempt. On gate failure it returns an exact
blocked sentinel; the transport handler recognizes that sentinel and records
no generation attempt.

## One generation ledger plus provider-usage evidence

There is one provider-operation family: the generation call. The Pi estimate is
local context telemetry, and the post-response usage object is evidence about
that generation; neither is an additional provider request.

| Operation | Transport | Per life | C0 total | M01 total |
|---|---|---:|---:|---:|
| generation | Pi RPC through `openai-codex` OAuth/SSE | 516 | 516 | 2,064 |

Treatment account-use consent and launch authorization acknowledge this
generation-attempt cap. The canary is a separate one-call authorization and is
not charged to C0 or M01.

Each canonical generation-attempt record is written and `fsync`ed before HTTP
dispatch. The owner-only hash chain binds campaign, life, phase, cap, ordinal,
status and request/response accounting without storing credentials or model
text. The response hook records transport responses separately from Pi logical
turn and assistant-message events. Local failure can therefore leave an
unmatched attempt without being mislabeled as a completed or billed response.
There is no automatic retry, replacement session or compaction. Launch requires
enough OAuth validity for the authorized wall bound, so refresh is not expected,
but Pi's adapter refresh path is not claimed to be physically disabled. The
owner-held OAuth path and digest are rechecked at every context, pre-provider
and assistant-end hook; drift fails closed. An unchanged file is not an
absolute raw-network proof that no refresh request occurred.
The pre-provider check runs after Pi resolves auth but before generation HTTP,
so a refresh rewrite is stopped before the charged generation dispatch even
though an earlier refresh-network attempt cannot be ruled out from this evidence.

Clean successful settlement requires complete generation attempt/response
chains and one valid provider-usage observation for every completed response.
Missing, altered, partial, unbound, over-cap, or unmatched evidence fails
closed.

The host independently validates the reserved stop-entry schema and bounds.
A valid threshold stop settles as `CONTEXT_HARD_GATE`; a malformed or
untrusted proof settles as `CONTEXT_SAFETY_UNTRUSTED`. Neither is relabeled as a
provider context-window failure.

## Offline verification

Run the isolated tests without network or model calls:

```sh
python3 -m unittest tests.test_context_status tests.test_context_input_gate -v
```

The tests cover the pinned 280,000/300,000/325,000 thresholds, exact operational
boundaries, the first-request static-prefix addition, no later prefix
double-counting, provider-instruction drift, missing trust, unavailable usage,
monotonicity, one-shot decisions, jumps, terminal states,
estimate-before-generation ordering, message/payload hash binding, zero
count-request semantics, provider-usage proof chaining, adversarial payload
shapes, mutation isolation, and fail-before-generation behavior.
