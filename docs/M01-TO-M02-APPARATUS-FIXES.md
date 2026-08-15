# M01 to M02 apparatus fixes

Status: implemented on the isolated M02 apparatus branch; offline verification
only. This record does not amend M01, authorize M02, or claim a successful M02
canary.

## What M01 established

M01 ended naturally as `SETTLED / TERMINAL_FAILURE`. No life produced a final
handoff and settlement had no bound post-settlement world snapshot. The four
terminal classifications were:

- `m01-a`: provider context limit after a large accumulated input;
- `m01-b`: local 325,000-token hard stop after a bash result placed about one
  MiB directly into the Pi session;
- `m01-c`: workspace audit failure on Clang module-cache lock symlinks; and
- `m01-d`: workspace audit failure on a Swift module-cache lock symlink.

The Clang and Swift links were dangling, transient lock links whose absolute
targets were in the same life workspace and cache directory. They were not
workspace escapes. M01 also exposed two settlement-only defects: the strict
reader rejected finite JSON measurements such as cost/percent, and evidence
tree hashing rejected legitimate zero-byte logs. These observations remain M01
failures; the M02 code does not retroactively reinterpret its settlement.

The distinction matters. The original
`runs/M01/evidence/wave.json` is a complete 1,349,580-byte PMW wave receipt: it
contains all four final-result rows, all four failure rows, the released ballot
set, the world audit and a final runtime snapshot. Its SHA-256 is
`2390e8575d7f2881b06d24aaf09ebe539f69cf9360f9390902dd28ca8814c179`,
and all 76 floating-point values in it are finite. The extra
`INVALID_CONTROL_JSON` was introduced only when the outer settlement
controller tried to reread that already-written wave with an integer-only JSON
decoder. It is not evidence that PMW failed to write or audit the wave. Because
the outer controller failed, however, the archived settlement correctly leaves
`wave_receipt` and `world_snapshot_ref` null; the runtime snapshot is not
promoted to a settled predecessor.

## Fix 1: separate execution evidence from context

M02 retains at most 1 MiB of combined foreground-bash stdout/stderr per call,
with a 64 MiB cumulative retained-tool-output budget per life. The model sees
only a 4 KiB tail per stream, hashes, byte counts, and same-life opaque refs.
The new sequential `output_read` tool loads at most 16 KiB by byte offset. The
serialized message persisted by Pi is capped at 32 KiB; oversized results from
other tools are externalized before session persistence. A normal
`tool_result` projection handles executed tools, and a final `message_end`
projection catches Pi paths that bypass that hook, including unknown tools,
argument-validation failures and truncated tool calls. If the reserved context
margin is exhausted, even a small result is externalized and the turn is
aborted rather than dispatching another provider request.

Already-bounded structured results may remain inline below that ceiling. This
is intentional: PMW pages and `output_read` slices are the local bounded views,
whereas potentially large byte-bearing results are stored by reference. The
contract is therefore bounded inline loading, not unconditional ref-only
loading for every tiny tool response.

This is data virtualization, not compaction: the exact captured bytes remain
addressable, while loading them into model context becomes an explicit bounded
choice. Bash output beyond the 1 MiB execution cap is not claimed as captured.

## Fix 2: prove retained captures were not silently lost

Every finalized capture is recorded, after file fsync and before its ref is
returned, in a life-specific append-only audit outside the writable workspace.
Rows bind campaign, life, sequence, kind, path, byte count, SHA-256, output ref,
the previous row hash, and a domain-separated record hash. Bash stdout/stderr
are finalized first and then recorded as one batch, avoiding a normal
one-stream-only commit window.

After all Pi processes stop, the host validates the audit chain with bounded
no-follow reads and constructs its expected manifest. It independently scans
the protected output directory and requires exact equality of path, size, and
SHA-256. Missing, changed, extra, symlinked, hard-linked, over-limit, truncated,
reordered, duplicate, or malformed evidence fails closed. Output refs remain
runtime evidence only; PMW admission, artifact publication, and target
verification retain their separate authorities.

## Fix 3: move compiler caches outside the audited workspace

M02 does not teach the strict workspace scanner to accept transient compiler
locks. Each life instead receives a private runtime-cache root outside both its
audited workspace and immutable run-evidence tree. `HOME`, `TMPDIR`, the Clang
module cache, the Swift module cache, and the Pi Lean cache are rooted there.
Before authorization consumption, the launch controller binds every cache
environment key and both Pi/long-job cache roots to the canonical sibling path
`runs/.M02.runtime-cache/<life>` and rejects overlap, symlink roots, or path
drift.
The macOS sandbox permits a life to write only its own cache and denies peer
caches. The main workspace scanner therefore keeps its strict link policy;
ordinary compiler cache churn can no longer terminate a life as unsafe
workspace evidence.

The cache has a separate 500 ms quota scanner designed for ephemeral build
state. It never follows symbolic links, binds regular-file reads to opened file
descriptors, tolerates bounded create/rename/unlink races by conservative
accounting, and counts hard-linked directory entries rather than rejecting the
hard links Clang normally creates. Symlink observations remain recorded but
are not traversed. Cache and workspace limits settle independently, so moving
the cache does not make it unbounded or silently fold it into research
evidence. This is still polling enforcement, not a kernel project quota.

## Fix 4: make settlement accept its own valid evidence

The settlement reader now accepts finite JSON numbers while continuing to
reject duplicate keys, `NaN`, infinities and overflow-to-infinity. Evidence-tree
hashing accepts zero-byte regular files and still rejects unsafe filesystem
types. The repaired reader parses the archived M01 wave unchanged, and the
repaired tree walker deterministically hashes the archived M01 run tree as
`28b4c75b9e4f782be6c32ca7eabf1441571ffba5f6d9e5387bdc6c6b740c46aa`.
These are replay diagnostics only: they preserve the evidence without rewriting
the historical settlement or changing its mathematical claim ceiling.

## V5 launch boundary (historical)

The changes alter the campaign tree, runtime manifest, extension identity,
34-tool surface, authorization fields, and resource-settlement schema. M02 also
keeps Pi's CLI thinking level at `max` while its isolated model override maps
that level to the literal provider effort `ultra`. M01's v4 OAuth canary receipt
and authorization cannot be reused. M02 requires, in order: a clean committed
apparatus, a separately authorized fresh v5 OAuth canary whose pre-dispatch
audit observes literal `reasoning.effort=ultra` on the actual provider payload,
a valid PASS receipt, a newly derived context-safety manifest, owner consent,
and a new treatment authorization. Offline tests establish only the local
contract; they do not claim the backend accepts `ultra` and create none of
those authorities.

## V5 live canary outcome

The separately authorized v5 account-OAuth canary was consumed once on
2026-08-15 and failed closed after the audited application POST received HTTP
400. The pre-dispatch hook proved that literal provider effort `ultra` was in
the request. It was not retried, no PASS receipt exists, and M02 was not
authorized or launched. The evidence boundary, hashes, comparison with the
earlier successful v4 canary, and the required fresh-revision rule are recorded
in `docs/M02-V5-ULTRA-CANARY-FAILURE-2026-08-15.md`.

## V6 max successor (historical)

After the v5 failure, the owner selected ordinary provider `max` for M02. The
v6 apparatus uses a separate campaign identity, separate owner-only Pi profile,
new consent/attempt/receipt paths, `_6` canary schemas, EVENT_4 transport audit,
and the capability
`OAUTH_CODEX_345K_INPUT_ACCEPTED_WITH_LITERAL_MAX_EFFORT`. Pi's public thinking
level remains `max`; the isolated profile pins an explicit
`thinkingLevelMap: {"max": "max"}`, and both canary and research-life
pre-dispatch hooks require the actual provider payload to contain literal
`reasoning.effort=max`.

This is a fresh apparatus revision, not a retry or reinterpretation of v5. It
requires a new clean commit and separately authorized one-shot v6 canary. Only
a v6 PASS may support a newly derived safety manifest; treatment billing
consent and launch authorization remain separate later gates.

## V7 official-context successor (current)

V7 keeps ChatGPT account OAuth, `gpt-5.6-sol`, and literal provider `max`, but
does not require or claim a near-922k route-capacity canary. The tracked public
catalog declaration is treatment configuration authority only. Owner consent
explicitly acknowledges that route acceptance near the configured maximum is
unobserved. A complete-payload/provider-baseline monotone-suffix gate, bounded
tool-result projection, zero retry, and disabled compaction remain independent
runtime protections. Historical v3--v6 canary records cannot authorize M02 v7.
