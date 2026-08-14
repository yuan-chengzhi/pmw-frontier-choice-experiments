# OAuth context-canary incident and v3 supersession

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

V3 supersedes the apparatus without overwriting v2. It uses distinct
`context-canary-consent-v3.json` and `context-canary-transport-audit-v3.jsonl`
paths plus `context-capability-probe-v3.json` and its `-attempt` companion;
consent, attempt, and receipt schemas are `_3`, while the raw audit is EVENT_2.
EVENT_2 requires one target POST create, one target `sendHeaders`, and one
target 2xx response-header event. It separately admits and counts only bounded
exact local proxy CONNECT plumbing, rejects a second target POST or
same-request resend, and rejects every foreign request including OAuth refresh.
Query values are never persisted. Future failures record a redacted stage and,
when safely available, the partial audit SHA-256 and event count. M01 accepts
only the v3 receipt and independently reparses its retained v3 audit.

The experiment ID is deliberately unchanged: neither C0 nor M01 nor any world
was started. V3 is a fresh, separately consented apparatus revision, not a
retry of or reinterpretation of the consumed v2 canary.
