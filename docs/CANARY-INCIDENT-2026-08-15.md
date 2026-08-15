# OAuth context-canary incidents and supersessions

## V2 transport-contract failure

At campaign commit `803433e`, the owner authorized exactly one account-OAuth
context canary with retries disabled. The attempt was consumed and failed
closed; no context-capability PASS receipt was issued and M01 was not started.
The v2 evidence is preserved and hash-addressed by these SHA-256 values:

- consent SHA-256: `3bdb6cbb7bd952264ae609b346cef677a277f4fbe50f4b8eda28c1b8ebdd4b82`
- attempt SHA-256: `d81b4214154d57b0d904cecd7ca0c1e734b90307de3d146fc1073c0cca070a28`
- transport-audit SHA-256: `2d03f697e38365aee180a47726aeac75877797dfeef54cd32a49a8b8fdc5239e`

The Pi logical provider hook recorded status 200; this alone
does not prove that the SSE body, assistant message, or usage observation
completed. The raw audit recorded one target POST and two identical CONNECT
requests from the pinned local proxy
`127.0.0.1:7890` to `chatgpt.com:443`. Local reproduction with the same Node
24.15.0 and Undici 8.9.0 showed one target request reaching the server, while a
second CONNECT is opened when the terminal SSE stream is cancelled. The v2
validator incorrectly treated every Undici request creation as another provider
dispatch and therefore would necessarily reject that trace if reached, despite
having no evidence of a second application POST. Thus the v2 transport-audit
contract necessarily could not pass. Its generic failure marker does not reveal
the first failed stage, so an earlier transport or observation failure cannot
be excluded. Because the one-shot contract forbids retry, that evidence is not
reinterpreted into a PASS.

V3 superseded the apparatus without overwriting v2. It used distinct
`context-canary-consent-v3.json` and `context-canary-transport-audit-v3.jsonl`
paths plus `context-capability-probe-v3.json` and its `-attempt` companion;
consent, attempt, and receipt schemas are `_3`, while the raw audit is EVENT_2.
EVENT_2 requires one target POST create, one target `sendHeaders`, and one
target 2xx response-header event. It separately admits and counts only bounded
exact local proxy CONNECT plumbing, rejects a second target POST or
same-request resend, and rejects every foreign request including OAuth refresh.
Query values are never persisted. Failures record a redacted stage and,
when safely available, the partial audit SHA-256 and event count. M01 accepts
only the currently configured receipt revision and independently reparses its
retained audit.

The experiment ID is deliberately unchanged: neither C0 nor M01 nor any world
was started. V3 is a fresh, separately consented apparatus revision, not a
retry of or reinterpretation of the consumed v2 canary.

## V3 PASS and readiness false-negative

At clean campaign commit
`4e46c34291ef31d5fae5cda9d24ed534844362ea` (tree
`63661c246220c25ac4d0afa86458adedc109bc84`), the owner separately authorized
exactly one v3 account-OAuth canary with no retry. It completed with a genuine
PASS on 2026-08-15. The provider reported 348,271 input tokens, 110 output
tokens, and 348,381 total tokens. All three sentinels were exact. The retained
transport audit establishes one target POST create/send/200 lifecycle, two
local-proxy CONNECT create/send lifecycles, no foreign application request,
one model call, one provider response, zero retry, zero tool call, no
compaction, and no session reuse.

The owner-only v3 evidence is preserved without modification:

- consent SHA-256: `1d3f49fb25ba0453738943e011814a4a9627498b328a77a452f448753b79c81c`
- attempt SHA-256: `2eb964912d69ed0641d304bfe91a8c6863f46b9046c0e34e14670aaa036d70a4`
- transport-audit SHA-256: `43a72e2a454610e9868686c4fe9dd3c332824a8c1dac39d0fb5af6e35e83f6e3`
- PASS receipt SHA-256: `9ff130f6295071ed0348bfd87a2bd15ca9dc788aa77e6a44d00fe4fa3b1c11b2`
- canonical apparatus SHA-256 recorded by the receipt:
  `ba6ef1a41b0a239471101d932039c969ac0081e90b597bf3f561627239747edc`

The independent readiness command nevertheless returned
`CONTEXT_CAPABILITY_RECEIPT_INVALID`. Two read-only audits checked all 132
receipt predicates and found exactly one disagreement: readiness carried a
duplicated apparatus-path tuple that omitted
`extension/context-canary-audit.ts`, although the canary producer, launch
validator, and runtime validator all used the canonical tuple containing it.
Adding that one path in memory made the entire receipt predicate pass. Thus the
provider canary did not fail; the diagnostic command produced a false negative.

The gate remained fail-closed. No context-safety manifest, M01 billing consent,
launch authorization, consumption marker, run directory, world, or M01 model
call was created. The valid v3 evidence is not used as if it covered repaired
source: `scripts/readiness.py` is itself part of the hashed apparatus, and a
source repair necessarily changes the Git HEAD, tree, manifest binding, and
apparatus digest that a canary must attest.

## V4 source repair

V4 removes the divergent handwritten list by deriving readiness's paths from
the canonical `host.context_canary.APPARATUS_PATHS`, while retaining an
independent byte-level hash implementation and an equality regression test. It
uses new `-v4` consent, attempt, audit, and receipt paths and `_4` consent,
attempt, and receipt schemas, so the v3 evidence cannot be overwritten or
silently reinterpreted. A v4 canary still requires fresh explicit owner
authorization; preparation and tests do not authorize or perform it.
