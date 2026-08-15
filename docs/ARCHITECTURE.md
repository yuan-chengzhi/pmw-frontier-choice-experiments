# Implemented campaign architecture

```text
agent-math-frontier @ pinned commit
        |
        | neutral experimental projection (3 audited + 11 experimental)
        v
fresh portfolio PMW
  |-- target-card roots
  |-- sealed S0 ballots -- barrier release -- S1 route commits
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
  |-- Pi estimate + initial static-prefix upper-bound gate (soft 280k/300k;
  |     block the combined bound at 325k)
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
M01 eligibility is deliberately broader than strict activation: all fourteen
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

The context capability receipt comes from one separately consented fresh
OAuth/SSE canary whose provider-reported input must fall between 345k and 355k.
That receipt establishes only an observed lower bound. Pi's configured 372k
window is catalog metadata, not a backend hard-limit claim. Likewise, the
configured 128k maximum-output value is part of runtime identity, but the
`openai-codex` adapter does not guarantee a provider request cap; output usage
is checked only after the response.
The canary uses an owner-only empty temporary cwd rather than the campaign,
rejects a campaign-local `.pi`, and binds the Node file, complete Pi install
tree, both model catalog files, and its sole explicitly loaded no-tool audit
extension. The sanitized audit independently joins Pi's logical provider hooks
to exactly one target Undici POST create/send/2xx lifecycle. Bounded exact
`127.0.0.1:7890 -> chatgpt.com:443` CONNECT events are retained and counted as
proxy plumbing rather than provider replays; every other origin/path fails.
M01 historically revalidated the retained audit under EVENT_2 semantics. M02
requires a fresh v6 receipt under EVENT_4: Pi's CLI-facing thinking level stays
`max`, while the isolated model override pins an explicit `max`-to-`max`
identity map; the final pre-dispatch hook must observe that exact scalar before
the sole application POST is allowed. Until that canary passes, backend
acceptance of the exact 345k/max request is not claimed.

The OAuth adapter is not represented as having a physical refresh-disable
switch. Preflight instead requires validity beyond the run bound, and every
context, pre-provider, and assistant-end hook rechecks the owner-held
`auth.json` path and digest. Any rewrite fails closed; an unchanged digest is
not an absolute wire-level proof that no refresh request was attempted.

For a plain-language description of every state layer and the prepared M02
34-tool surface (M01 historically had 33), see
[SYSTEM-OVERVIEW.md](SYSTEM-OVERVIEW.md) or
[SYSTEM-OVERVIEW.zh-CN.md](SYSTEM-OVERVIEW.zh-CN.md).
The observed M01 failure modes and the exact M02 apparatus changes are listed
separately in [M01-TO-M02-APPARATUS-FIXES.md](M01-TO-M02-APPARATUS-FIXES.md).
