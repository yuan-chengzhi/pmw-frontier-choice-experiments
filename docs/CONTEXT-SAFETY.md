# Context authority and bounded loading

Status: implemented for the M02 v7 treatment. Everything described here is
offline until an independently consented launch consumes its authorization.

## What is authoritative

Three different facts are kept separate:

1. OpenAI's public model catalog declares `gpt-5.6-sol` with a 1,050,000-token
   context window, up to 922,000 input tokens, and up to 128,000 output tokens.
2. The local Pi profile is configured with those catalog values and an exact
   `max` to provider-`max` reasoning map.
3. The ChatGPT account-OAuth route has not been capacity-tested near 922,000
   for this treatment.

The first two are positive authority. The third is an explicit absence of
evidence, not a reason to invent a 325k limit. A launch therefore requires the
owner to acknowledge the unobserved account-route capacity in the same exact
billing-consent record that binds the four lives and request budget.

The tracked chain is:

```text
evidence/openai-model-spec/gpt-5.6-sol-2026-08-15.json
  -> policy/context-authority.json
       -> policy/context-safety.json
```

`host.context_authority.load_context_authority` validates all three objects
with duplicate-key and floating-point rejection, exact fields, regular
single-link files, no symlink traversal, SHA-256 bindings, and independent
threshold derivation. The catalog claim scope is literally:

```text
PUBLIC_OPENAI_MODEL_CATALOG_DECLARATION_NOT_CHATGPT_ACCOUNT_OAUTH_ROUTE_ACCEPTANCE
```

No historical canary receipt is part of this chain. Historical v3-v6 canary
evidence remains useful observation, but it cannot authorize v7 or be promoted
into a 922k route-capacity claim.

## Thresholds

The safety manifest derives:

| Meaning | Tokens | Derivation |
|---|---:|---|
| checkpoint | 794,000 | 922,000 − 128,000 |
| finalize | 858,000 | 922,000 − 64,000 |
| hard stop | 922,000 | official maximum input |

Checkpoint and finalize are one-shot operational steers. They help a life
preserve work and finish coherently; they are not smaller physical windows.
The hard rule is strict: a conservative bound of 921,999 may dispatch, while
922,000 may not.

The full 128k output allowance is not subtracted a second time from 922k. The
catalog already states 922k as the maximum input alongside a 128k maximum
output within the 1.05M total window.

## Pre-dispatch gate

Before every generation request, the awaited Pi extension freezes the outgoing
message projection and computes:

```text
first request upper bound
  = full final provider-payload UTF-8 bytes
  + 8,192 fixed framing tokens
  + 1,024 tokens per input item

later request upper bound
  = previous provider-reported full-input tokens
  + previous provider-reported output tokens as an opaque-replay reserve
  + UTF-8 bytes of the exactly appended input-item suffix
  + 4,096 fixed framing tokens
  + 1,024 tokens per appended input item
```

The non-input payload surface must remain byte-equivalent, at least one input
item must be appended, and every prior input item must remain an exact prefix;
compaction, rewriting, deletion, or duplicate replay fails closed. This avoids
Pi's non-conservative `chars/4` heuristic. The byte and margin formula is a
pinned-adapter operational upper bound, not a claim to reproduce an unpublished
provider tokenizer or encrypted-reasoning format. The extension records the
projection hash, payload hash, bound components, authority hash, and decision
before the request hook may continue.

Dispatch is allowed only if the resulting bound is strictly less than 922,000.
This is intentionally conservative because the account route exposes no exact
pre-request token-count oracle to this apparatus. It is not represented as an
exact tokenizer result.

After the response, the extension records provider-reported uncached input,
cache read/write, total input, output, total tokens, request ordinal, and bound
message hash. Missing, zero, nonfinal, or malformed accounting; a broken
request/response sequence; provider input above its recorded pre-dispatch upper
bound or below the preceding full-input baseline; or provider-reported input at
or above 922,000 latches the life closed. There is no retry, compaction,
replacement life, or host summary.

If the account route rejects a request below the local 922k gate, that is
retained as a provider/runtime outcome. It neither proves a mathematical
failure nor retroactively changes the catalog authority.

## Agent-visible status

`context_status` reads Pi's current session estimate and returns schema
`PMW_CONTEXT_STATUS_2` with:

- current estimated tokens and configured 1,050,000 window;
- `context_authority_trusted`;
- the catalog claim scope and `route_capacity_acceptance_claimed=false`;
- the 794k/858k/922k thresholds; and
- one of `NORMAL`, `CHECKPOINT_NOW`, `FINALIZE_NOW`, `HARD_STOP`, or
  `UNTRUSTED`.

The host samples the same status independently. Agent use of the tool is
helpful but is not the safety boundary.

## Large tool output

Context capacity is not a reason to inline arbitrary command output. M02
separates complete execution evidence from the model-facing projection:

- foreground bash retains at most 1 MiB combined stdout/stderr per call as
  separate hashed files in the life-local protected workspace;
- the immediate model result contains bounded head/tail metadata, hashes,
  truncation state, and opaque references, with at most 32 KiB persisted;
- `output_read` loads an explicit slice of at most 16 KiB and itself returns at
  most 32 KiB; and
- retained tool output is capped at 64 MiB per life and reconciled at
  settlement against an append-only capture audit.

The result is global addressability with local bounded loading: evidence stays
available without silently consuming the research context. A reference is not
a PMW admission or mathematical verifier receipt.

## Runtime binding

Treatment authorization binds one `PMW_PI_RUNTIME_BINDING_1` object containing
the actual Node hash, Pi installation-tree hash, isolated `settings.json`,
`models.json`, and `models-store.json` hashes, profile paths, 1.05M/922k/128k
values, `max` identity map, and disabled retry/compaction policy. The OAuth
credential is separately owner-held mode 0600 and bound by file and account-ID
hashes; secret material is never copied into authority records.

The extension receives the tracked authority and safety paths plus hashes via
environment variables. It fails closed on missing, owner-only-substituted,
misbound, or semantically altered files.

## Reproduction

All of these commands are offline:

```bash
python3 scripts/build_context_safety.py
python3 scripts/build_context_safety.py --write
python3 -m unittest tests.test_context_authority tests.test_context_status \
  tests.test_context_input_gate tests.test_extension_contract
python3 scripts/readiness.py --treatment M02
```

`--write` only accepts bytes identical to the independently derived tracked
policy. Readiness remains `BLOCKED` until an exact, unconsumed owner launch
authorization exists; context authority by itself never grants account use.
