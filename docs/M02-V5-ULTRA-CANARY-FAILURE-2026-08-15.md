# M02 v5 literal-ultra canary failure

Status: one authorized account-OAuth canary was consumed and failed closed on
2026-08-15. It was not retried. No M02 safety manifest, billing consent,
launch authorization, run directory, world, or research-model call was
created.

## Bound apparatus

The attempt was bound to campaign commit
`7744907abb397a5bf328d19c976434c21ab1cf3b` and tree
`6664191f30108a45bebce3ead416375a76af6dc0`. Its declared capability was
`OAUTH_CODEX_345K_INPUT_ACCEPTED_WITH_LITERAL_ULTRA_EFFORT`: Pi's CLI thinking
level remained `max`, while the isolated model override mapped it to literal
provider reasoning effort `ultra`.

The owner-only evidence remains unchanged under `.launch/` with these
SHA-256 values:

- consent: `4e7274da4f28dbb69321e896fa0384f929a2c04ade17d752ea36c0e15ad9eece`;
- failed attempt: `afda10e83250e39d9b90d7a0804f913a549f31071a546705537e75a38c2e9353`;
- transport audit: `32e22ff4e7b3380cfcb8474b536347fb76056397780b8bafa1af3fc7c4d2e8f7`.

No `context-capability-probe-v5.json` PASS receipt exists.

## What the retained evidence proves

The nine-event transport audit records:

1. the audit extension loading;
2. a pre-dispatch provider request whose `provider_reasoning_effort` was
   exactly `ultra` and whose effort validation passed;
3. one application POST to `https://chatgpt.com/backend-api/codex/responses`;
4. one local-proxy CONNECT to `chatgpt.com:443`;
5. the two corresponding header sends;
6. HTTP 400 response headers for the application POST;
7. the provider response hook observing the same 400; and
8. orderly session shutdown.

There was no second application POST and no OAuth refresh request. The attempt
receipt is `FAIL` at `TRANSPORT_EXECUTION_FAILURE`, binds the nine-event audit
and its hash, and records both `probe_thinking_level=max` and
`provider_reasoning_effort=ultra`. Prompt and sentinel material were not
persisted. The one-shot gate now rejects another v5 attempt, as intended.

## What it does not prove

The audit intentionally does not retain provider response bodies or raw
exception text because either can contain sensitive material. Therefore it
does not establish the server's exact reason for returning 400.

The closest controlled historical comparison is the M01 v4 account-OAuth
canary at commit `a5abba2b2ea22c606259d486636addbdb09ca131`. It passed with
348,269 observed input tokens and `probe_thinking_level=minimal`. That makes
the newly forced literal `ultra` effort the leading explanation for the v5
rejection, rather than the approximately 345k input size alone. This remains
an inference, not a proven provider diagnosis: the apparatus revision and
campaign tree also changed.

## Consequence

M02 cannot launch under the current v5 contract. The failed evidence must not
be reinterpreted as a capability receipt, and neither the prior v4 receipt nor
any M01 authorization covers this M02 apparatus.

Any continuation requires a new apparatus revision and fresh owner consent.
Keeping literal `ultra` would require a separately authorized diagnostic path
that can establish a provider-supported contract without replaying v5.
Changing to an ordinary supported effort (for example Pi/provider `max`)
changes the treatment and likewise requires a new canary revision. Neither
choice is made by this incident record.

## Successor

The owner subsequently selected ordinary provider `max`. That decision is
implemented as a separately versioned v6 apparatus with fresh evidence paths;
it does not alter, retry, or reinterpret this v5 failure.
