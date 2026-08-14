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

## Soft-landing configuration; no fallback

The agent-visible occupancy thresholds come only from one of the following
configuration modes. They are distinct from the independently frozen
922,000-token provider-input hard gate described below.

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
    "path": ".launch/context-capability-probe.json",
    "sha256": "<frozen lowercase sha256>",
    "expected_capability": "<frozen capability name>"
  }
}
```

or the campaign manifest with the same object nested at
`runtime.context_safety`. The zeros above are placeholders and are invalid;
launch preparation must replace them with strictly increasing positive values
derived from the accepted canary. Relative receipt paths resolve from the
manifest directory. A manifest without the external hash pin is untrusted; a
receipt cannot establish trust by editing the manifest that pins it. A dedicated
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
  "schema": "PMW_PI_CONTEXT_CAPABILITY_PROBE_1",
  "status": "PASS",
  "provider": "<active Pi provider>",
  "model": "<active Pi model id>",
  "api": "<active Pi API adapter>",
  "base_url": "<active Pi base URL>",
  "context_window_tokens": "<attested exact integer>",
  "generation_transport": "DIRECT_OPENAI_RESPONSES_HOST_V1",
  "measurement_authority": "OPENAI_RESPONSES_PROVIDER_REPORTED_USAGE"
}
```

Trust requires a non-symlink bounded regular file, exact SHA-256 equality,
`PASS`, the frozen direct-OpenAI capability name, exact provider/model/API/base
URL equality with Pi's active model, exact window equality with
`getContextUsage().contextWindow`, and the probe's no-retry/no-tool/no-compaction
sentinel semantics. This code verifies a frozen receipt; it does not establish
the external authority that created it. That authority, the receipt hash, and
the externally pinned safety-manifest hash belong to prelaunch review.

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

## Provider-input hard gate

Pi's `getContextUsage()` may use a `chars / 4` estimate for trailing messages,
so it is useful for early checkpoint/finalize notices but is not the authority
for sending the next provider request. Before every generation, the first
pinned awaited `before_provider_request` handler therefore derives one plain,
immutable generation payload and the provider-defined count projection of that
same payload. It sends the projection to the exact OpenAI endpoint:

```text
POST https://api.openai.com/v1/responses/input_tokens
```

The count request retains exactly the fields that can affect input tokenization.
The generation request retains those fields plus frozen generation-only fields,
including `stream=true`, `store=false`, `max_output_tokens=128000`, and explicit
`truncation=disabled`. Unknown fields, accessors, mutable/non-JSON data,
unsupported modalities, credential or TLS-pin drift, a malformed count
response, and any payload-construction ambiguity all fail closed. The count and
generation SHA-256 values are recorded together, and the handler returns the
exact immutable generation clone that it hashed; it does not re-read the
original mutable object after the count.

The dispatch predicate is strictly:

```text
provider_exact_input_tokens < 922,000
```

Thus 921,999 is accepted and 922,000 is blocked. Equality is not a passing
boundary, and there is no UTF-8 byte estimate or structural-margin substitute
for this decision. The extension calls Pi's official abort and returns the
frozen blocked payload before any generation attempt when the exact count is at
or over the boundary, unavailable, malformed, or otherwise untrusted.

Every successful count appends a `pmw-context-input-proof` custom session entry
before generation is authorized. Every stop appends one
`pmw-context-input-hard-gate` entry. Pi custom entries do not participate in
model context. After the assistant response, provider-reported generation input
usage (uncached plus cache-read plus cache-write tokens) must equal the count
endpoint's result. A mismatch appends `GENERATION_USAGE_MISMATCH`, latches the
gate `UNTRUSTED`, and prevents another generation; it is never repaired by a
retry.

Extension load order is frozen as:

```text
context-status.ts -> frontier-tools.ts -> lean-tools.ts
```

The context handler completes the exact count and durable input proof before the
transport-attempt handler records a generation attempt. On gate failure it
returns an exact blocked sentinel; the transport handler recognizes that
sentinel and records no generation attempt.

## Two independent provider-operation ledgers

The count call and the generation call are independent provider requests with
independent caps and independent owner-only, hash-chained audit files. They are
not collapsed into a single request count:

| Operation | Frozen endpoint | Per life | C0 total | M01 total |
|---|---|---:|---:|---:|
| exact input count | `/v1/responses/input_tokens` | 516 | 516 | 2,064 |
| generation | `/v1/responses` | 516 | 516 | 2,064 |

Consequently the saturated combined outbound-operation ceilings are 1,032 for
C0 and 4,128 for M01, although a normal run should use far fewer. Billing
consent and launch authorization acknowledge both ledgers separately.

For each operation, its canonical attempt record is written and `fsync`ed
before that operation's HTTP dispatch. Neither operation has an automatic
retry. The input-count audit binds campaign, life, phase, endpoint, cap,
credential-file hash, TLS-CA hash, proxy policy, both payload hashes, ordinals,
status, and its record chain. The generation audit separately binds the
pre-HTTP generation attempt and response. A count failure can therefore consume
one count attempt while producing no generation attempt, without being hidden
as an unmatched generation call.

Clean successful settlement requires one successful exact count for every
generation attempt, complete response chains for both ledgers, no malformed or
invalid count response, no request error, and no count/generation usage
mismatch. Missing, altered, partial, unbound, or over-cap audit evidence fails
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

The tests cover arbitrary injected thresholds, exact boundaries, missing trust,
unavailable usage, monotonicity, one-shot decisions, jumps, terminal states,
the 921,999/922,000 strict boundary, count-before-generation ordering,
count/generation payload binding, independent count-budget exhaustion,
count/generation usage mismatch, adversarial payload shapes, mutation
isolation, and fail-before-generation behavior.
