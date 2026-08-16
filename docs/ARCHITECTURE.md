# Implemented campaign architecture

```text
agent-math-frontier @ pinned commit
        |
        | neutral experimental projection (3 audited + 11 experimental)
        v
fresh portfolio PMW
  |-- target-card roots
  |-- M03 predecessor wrappers/relays (host-seeded, provenance-bounded)
  |-- informed peer-sealed S0 -- barrier release -- S1 route commits
  `-- target-rooted research subgraphs
          |
          `-- target-specific verifier receipts + tiered review evidence

each life sandbox
  |-- private writable workspace + pinned Lean packages/tools
  |     `-- authorization-bound 4 GiB / 100k entries / 64 MiB-file quota
  `-- shared read-only, hash-pinned NetworkX/SymPy/python-sat compute kit

host runtime authorities
  |-- persistent Pi RPC supervisor (S0 + barrier + S1, one monotonic deadline)
  |     `-- account openai-codex OAuth/SSE identity; no API key; long-valid digest pin
  |-- authenticated/idempotent PMW tool broker with absolute action deadlines
  |     `-- terminal seal + queued/active drain before world snapshot
  |-- exact artifact store + 64 MiB/life integrity/retention settlement
  |-- target verifier runner + 4 MiB/call, 32 MiB/life evidence settlement
  |-- safe Web/search + long jobs with 64 MiB/life log/evidence settlement
  |-- tracked official OpenAI model-catalog authority + context safety manifest v2
  |     `-- full-payload then provider-baseline + monotone-suffix gate
  |         (soft 300k/330k; require conservative bound < 360k)
  |-- post-response provider-usage proofs bound to each frozen request
  |-- one durable generation audit with a 516/life attempt cap
  |-- detached process-group discovery, cleanup, and fail-closed receipts
  `-- immutable treatment consumption and aggregate resource settlement
```

The experiment repository owns protocol, source pins, selection records,
runtime evidence, and settlement. `agent-math-frontier` remains the authority
for candidate curation and active promotion. PMW stores authored research state
and provenance but does not establish truth. Natural-language mathematics is
first-class research state, not a pseudo-verifier. Only a frozen target-specific
exact verifier—or a no-sorry Lean root under a target's explicitly frozen
statement/environment and independent clean build—can establish target-scoped
machine closure. Independent novelty and broader-claim review remain separate.
Portfolio eligibility is deliberately broader than strict activation: all fourteen
cards have a frozen candidate/verifier path, while only three carry the full
independent audit tier. The projection preserves that distinction and the
cards' hard gates. A machine PASS on one of the other eleven does not promote
the card, certify novelty or current status, or become Lean closure.
All fourteen current candidate paths are executable JSON verifiers. The six
`proof_assistant` labels preserve upstream-statement metadata only; no card in
this treatment freezes a Lean-root admission and clean-build authority.
Agent-produced Lean files therefore remain auxiliary artifacts here.
The agent-facing list uses a host-recorded deterministic rotation per life to
reduce position anchoring. This changes only the start of the same fourteen-card
cycle; IDs, eligibility, exact card bytes and projection identity remain the
same, and the order grants no rank.
List rows are deliberately only an ID/ref/hash index; exact semantics come from
`target_get`. The host binds page cursors to the life-specific order hash and
refuses the S0 ballot until that life has enumerated the whole index and loaded
every exact card.
For M04, S0 `pmw_list/get/search` also expose only target cards and exact
predecessor wrappers. This selection read surface grants no orientation credit;
same-wave ballots remain sealed until complete release, and peer routes or
research remain hidden until the reader commits its own route.
The compute kit is apparatus rather than world state: it expands executable
methods uniformly across routes but adds no ranking, claim, fact or closure.
The broker is also a settlement boundary, not only a transport adapter. A
client-side timeout never makes an in-flight handler disappear: queued and
active calls remain tracked, every life is sealed after finish, and the host
waits for quiescence before taking the authoritative snapshot. Failure to
drain is recorded as apparatus failure. Killable Web/search/verifier processes
have absolute host totals; arbitrary local filesystem syscalls are not claimed
to be preemptible and cannot be hidden behind an early successful settlement.

The Frankl repository is not an ancestor world. Its pinned commit is a code and
runtime reference only; copying its canonical world would invalidate the fresh
selection treatment by importing a dense, problem-specific agenda.

## Adapter boundary

There are two deliberately separate wire shapes:

```text
agent tool args (mathematical intent)
        |
        v
host session-state wrapper
        | adds identity, phase, projection/snapshot, ballot/route/target refs
        v
canonical typed record -> PMW admission
```

The host wrapper owns protocol coordinates and exact artifact hashing. The
agent owns choices, reasons, claims, uncertainty, relations, pivot triggers and
artifact paths. This avoids requiring an agent to remember nullable/internal
fields such as `attempt_ref` on every checkpoint while preserving a strict
canonical record and replayable authority boundary. Phase-invalid actions fail
closed; the wrapper never guesses mathematical content.

The runner is implemented, but implementation is not launch authority. It
assembles dormant sessions with all source/runtime identities pinned, then the
charged entrypoint rechecks those identities against separate owner consent,
authorization and an unconsumed treatment marker before starting Pi.

The active M04 v9 context authority is the tracked official OpenAI model-
catalog snapshot and its hash-bound `PMW_CONTEXT_SAFETY_MANIFEST_2`, not a
capacity canary. The catalog declares a 1,050,000-token context window,
922,000 maximum input, and 128,000 maximum output for `gpt-5.6-sol`. These are
catalog identity and stay pinned in the runtime binding. That authority does
not establish that the ChatGPT account-OAuth route accepts the advertised
capacity, and it no longer sizes the gate. The enforced operational ceiling is
a separate 360,000 tokens, derived from measured route evidence: the v6 canary
accepted 345,000 input tokens, and M02's last accepted request carried a
provider-counted input of 367,188 while the following request was rejected by
the provider as exceeding the model context window. A 60,000-token steer
reserve then places checkpoint at 300,000 and finalize at 330,000. Those are
point observations, not a guaranteed stable backend ceiling. No pre-launch
route-capacity observation exists near 922,000, and no capacity canary is
required or claimed. Launch therefore fails closed unless the explicit owner
consent record acknowledges the unverified route-capacity risk along with the
account-use and billing authorization.

The exact Pi runtime binding is `(provider, model, API, base URL, reasoning) =`
`(openai-codex, gpt-5.6-sol, openai-codex-responses,`
`https://chatgpt.com/backend-api, max)`, over account OAuth/SSE with Pi `max`
mapped identically to provider `max`. The actual Node executable, complete Pi
installation tree, isolated settings and model files, tracked catalog
authority, and derived safety manifest are hash-bound in treatment
authorization. The awaited pre-dispatch gate bounds the first complete provider
payload by UTF-8 bytes plus structural margins, then uses each authoritative
provider full-input count, a prior-output replay reserve, and the exact monotone
suffix's bytes and margins. Only a bound strictly below 360,000 is dispatched;
360,000 is blocked.
Soft checkpoint and finalize steers occur at 300,000 and 330,000. Provider-
reported usage is bound to the frozen request only after the response, so it is
observation rather than a pre-dispatch oracle. The 128,000 maximum-output value
is catalog/runtime identity; the `openai-codex` adapter does not guarantee it
as a provider request cap, and output usage is checked post-response.

Historical M01 and v3--v6 capacity-canary receipts and incidents may remain as
archived observations. They are not in the v9 authority chain, cannot authorize
the current launch, and cannot be promoted into a 922,000-token account-route
acceptance claim.

The OAuth adapter is not represented as having a physical refresh-disable
switch. Preflight instead requires validity beyond the run bound, and every
context, pre-provider, and assistant-end hook rechecks the owner-held
`auth.json` path and digest. Any rewrite fails closed; an unchanged digest is
not an absolute wire-level proof that no refresh request was attempted.

For a plain-language description of every state layer and the current M04
34-tool surface (M01 historically had 33), see
[SYSTEM-OVERVIEW.md](SYSTEM-OVERVIEW.md) or
[SYSTEM-OVERVIEW.zh-CN.md](SYSTEM-OVERVIEW.zh-CN.md).
The observed M01 failure modes and the exact M02 apparatus changes are listed
separately in [M01-TO-M02-APPARATUS-FIXES.md](M01-TO-M02-APPARATUS-FIXES.md).
