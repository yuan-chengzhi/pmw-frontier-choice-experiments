# Implemented campaign architecture

```text
agent-math-frontier @ pinned commit
        |
        | active-only neutral projection
        v
fresh portfolio PMW
  |-- target-card roots
  |-- sealed S0 ballots -- barrier release -- S1 route commits
  `-- target-rooted research subgraphs
          |
          `-- target-specific verifier/reviewer receipts

each life sandbox
  |-- private writable workspace + pinned Lean packages/tools
  |     `-- authorization-bound 4 GiB / 100k entries / 64 MiB-file quota
  `-- shared read-only, hash-pinned NetworkX/SymPy/python-sat compute kit

host runtime authorities
  |-- persistent Pi RPC supervisor (S0 + barrier + S1, one monotonic deadline)
  |-- authenticated/idempotent PMW tool broker
  |-- exact artifact store + 64 MiB/life integrity/retention settlement
  |-- target verifier runner + 4 MiB/call, 32 MiB/life evidence settlement
  |-- safe Web/search + long jobs with 64 MiB/life log/evidence settlement
  |-- exact /responses/input_tokens gate (< 922k) before each generation
  |-- independent count/generation audits and 516/life caps for each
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
The compute kit is apparatus rather than world state: it expands executable
methods uniformly across routes but adds no ranking, claim, fact or closure.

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

For a plain-language description of every state layer and all 33 agent tools,
see [SYSTEM-OVERVIEW.md](SYSTEM-OVERVIEW.md) or
[SYSTEM-OVERVIEW.zh-CN.md](SYSTEM-OVERVIEW.zh-CN.md).
