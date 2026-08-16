# Decision record: v8 overnight waves M03–M06 (2026-08-15)

Status: owner authorization record. This file documents delegation; it is not
itself a billing consent, launch authorization, or consumption confirmation.
Those artifacts are generated per wave and each cites this record.

## Owner instruction (verbatim, in-session, 2026-08-15)

> 1. 不再执着1m context window； 2. 晚间我需要去睡觉，那么我需要你做的事情
> 是，实现v8，跑M03-6，你觉得是不是应该在M02基础上跑；3. 除非有明确的问题
> 出现，那么按这个计划，你在实验中可以按你的想法追踪； 4. 你认可吗？

Earlier the same day the owner had directed: “context容量先不改，其他的可以
修改，到v8，你来实现，其中subagent使用opus 5”. Point 1 above supersedes the
context-capacity freeze: the owner no longer requires the 1M catalog window,
which authorizes recalibrating the operational soft-landing thresholds to the
measured account-route ceiling.

## Interpretation adopted by the implementing agent

1. **Soft-landing recalibration** (unlocked by point 1): operational gate
   values become checkpoint 300,000 / finalize 330,000 / hard 360,000 input
   tokens, derived from M02 route evidence (last provider-accepted input
   367,188; following request rejected as exceeding the model context
   window; v6 canary acceptance at 345k). The public catalog declaration
   (1.05M window / 922k input / 128k output) remains recorded as catalog
   identity; the operational authority becomes measured route evidence.
2. **Wave plan**: The implementing agent initially recommended a fresh M03
   world. The owner overruled this in-session (verbatim):

   > 注：我认为M02的遗产，应该按某种方式继承，因为当前不是PMW正式关键实
   > 验，当前是看架构真正效果，而token剩余不多，我个人不认为应该把M02的
   > 内容全部遗弃

   M03 therefore runs as an evidence continuation of M02. The mechanism is
   host-wrapped evidence seeding, not world-repository reuse: the M03 world
   is created fresh with its own capabilities, and the host seeds one
   wrapper record per predecessor admission and per preserved predecessor
   artifact, all read at the exact `world_snapshot_ref` bound in the
   archived M02 settlement (an explicit settled predecessor snapshot).
   `imports_m02_world` therefore remains `false`; the lineage block
   `m03_predecessor` in `campaign.json` binds the exact settlement hash,
   snapshot ref, and import mechanism. The M02
   settlement outcome was TERMINAL_FAILURE with a FAILED_CLOSED resource
   accounting; the owner accepts this predecessor by decision because the
   present campaign evaluates architecture effect rather than serving as
   the formal key experiment, and the failure was in runtime accounting,
   not in the audited world content. Predecessor records remain
   distinguishable by their recorded campaign and life identities. S0
   stays uncontaminated: sealed selection sees only the fourteen frozen
   cards; predecessor content becomes visible from the whole-world
   orientation onward. M04–M06 continue the chain, each binding its
   predecessor's settled snapshot. M05/M06 run only as wall-clock time
   permits; healthy waves take about 4.3 hours each and are not shortened
   to fit.
3. **Delegated authority**: the owner delegates generation of the per-wave
   billing consent (acknowledging account usage and the route-capacity
   evidence), launch authorization, and one-shot consumption confirmation
   to the implementing agent for waves M03–M06 tonight. Each generated
   consent cites this record and the verbatim instruction above.
4. **Abort protocol** (point 3): any fail-closed outcome, unexpected
   billing behavior, or condition the implementing agent cannot positively
   classify as designed behavior stops all further waves. Evidence is
   preserved and a report is left for the owner; nothing is retried.
5. OAuth credential validity was checked before this plan was adopted
   (expires ≈ 6 days after this record; no overnight refresh expected).

## Addendum after the M03 settlement (owner rulings for M04, v9)

M03 settled `SETTLED / TERMINAL_FAILURE` with two clean two-phase life
completions and the campaign's first two `FINAL_HANDOFF` records; the two
life failures (a 64 MiB per-file quota violation by an agent-written batch
file, and a hard-link rejection triggered by an honest third-party autoconf
build) are analysed in the wave evidence and repaired in v9 (hard links are
now counted conservatively like the runtime-cache scanner; the prompts warn
about the per-file ceiling and direct third-party builds to the runtime
cache). Continuing the wave plan over this predecessor follows the same
owner reasoning recorded above for M02.

The owner ruled in-session (verbatim), replacing the sealed-selection design
from M04 onward:

> 我会选择B，当前没有说要做选择测试的实验

> 但还是应该让agent把问题都读一遍哈

> 不应该叫先读遗产在选题，应该是问题库，和PMW的当前情形共同形成了数学情况
> 本身，你觉得是不是应该是选题的时候可以同时有读PMW的工具？

Adopted interpretation: from M04 the treatment is **informed selection**.
The problem cards and the records inherited from earlier settled waves
jointly form the mathematical situation; during S0 the standard PMW read
tools (`pmw_list`, `pmw_get`, `pmw_search`) are available over exactly that
selection surface. Same-wave state remains sealed: peer ballots, routes,
and research are invisible throughout S0. After the complete barrier releases,
the ballot set is read through its dedicated tool before route commitment;
generic PMW reads remain restricted to the genesis whitelist until that
commitment, so no peer route or research leaks. The whitelist is enforced at
both the world and tool-authority layers. The host-enforced full fourteen-card
reading requirement is
unchanged. The S0 budget is rebalanced to 2,400,000 ms and 64 tool calls
(S1 13,200,000 ms; the 15,600,000 ms life total is unchanged) so the open
selection surface is readable in practice. The selection-measurement
comparison series (blind M02/M03 ballots) is deliberately closed: this
campaign evaluates architecture effect, not selection behaviour.

M04 continues from the archived M03 settlement
(`38936c322c4f7b10903141637815efe08ea4d71ded5dc642c98098eded977d56`) by the
same wrapped-evidence seeding mechanism; records that are themselves
earlier-wave wrappers are relayed with a `relay_campaign_ids` annotation
instead of being re-wrapped, keeping the M02 → M03 → M04 lineage flat. Two
M03 artifact payloads exceed the 64,000-byte wrapper budget and are recorded
in the import-index skip ledger: an 87,434-byte side-six cross-check dataset
and a 1,104,316-byte reproducibility bundle. Their artifact-submission
metadata remains present among the wrapped native admissions, while the raw
payloads are not seeded; the computations remain reconstructible from the
accompanying code and seed artifacts.
