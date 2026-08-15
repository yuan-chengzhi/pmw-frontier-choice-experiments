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
