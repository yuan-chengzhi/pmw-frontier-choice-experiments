# PMW 多题前沿实验：系统直解

这套系统既不只是一个 graph，也不是传统数据库。它由四层组成：冻结的
问题库提供可选题目，新建的 PMW 保存共享研究状态，独立的 host 权威保存
精确工件并运行题目 verifier，运行层负责 session、工具、安全和结算。

## 1. 四层状态

### 冻结问题库

`agent-math-frontier` 是题目陈述、前沿基线、部分进展标准、候选格式与
verifier 的来源。严格 audited bundle 还可以带 target-specific budget
receipt；campaign 对其余 eligible 题使用相同的 host 资源上限，但不会伪造
这种 receipt。实验固定一个 commit，并精确投影其中 14 题的 experimental
portfolio。策展人的推荐、适合度向量、中文选择意见和 README 排序都不会
暴露给选题 agent。

这 14 题分两层：3 个 `audited_active` 具有完整严格 activation 包，即
degree--diameter `(3,9)`、Erdős--Gyárfás 和有界 stretched
Littlewood--Richardson；另 11 个 `experimental_active` 已有冻结题卡、候选
schema 和离线 verifier，但没有被冒充为已经具备完整的独立题意/状态审核、
verifier 红队、baseline 与预算 receipts。总构成为 6 个固定 Lean 陈述加
8 个 executable specification。

实验 eligibility 不等于严格 active。agent 会看到 role、hard gates、
claim scope 与 caveat；尤其 AIM #60 的 `open_status=fail` 保持可见，它只定义
一个临时 finite-instance 实验。所有题的文献与新颖性状态仍需在研究中核查。
为降低简单的位置锚定，`portfolio_list` 对每个 life 使用由 host 记录的确定性
rotation。四个 life 看到相同的 14 个 ID、projection identity 与精确题卡 bytes；
只有列表起点不同，source order 和展示顺序都不是排名。

### 新建 PMW

PMW 是内容寻址、只追加、以 Git 为底层的研究图，同时提供受限的列表、
搜索、精确读取和 snapshot delta，所以也有数据库的用途。它有两种边：

- 结构父边：记录一项工作从哪里来、延续了什么；
- agent 显式声明的 `USES`、`CHALLENGES`、`DUPLICATES`、
  `SYNTHESIZES`、`BLOCKED_BY` 等关系。

这些边都不是“真理边”或重要性排名。typed record 区分 ballot、路线、
checkpoint、Need、pivot、候选结果和最终交接；raw note 可以探索，但不能
冒充 typed 状态。C0 从仅含 audited degree--diameter 题卡的新世界开始；
M01 从含 14 张 eligible 题卡的新世界开始。两者都不继承 Frankl 的任何
数学记录或路线偏置。

### 精确工件与 verifier

文件先存在每个 life 的私有 workspace。`submit_artifact` 由 host 不跟随
符号链接地复制文件、计算精确 hash，并生成内容寻址 receipt。agent 必须
明确选择：

- `AUXILIARY`：自然语言证明草稿、Lean 引理、程序、数据和日志。只保存，
  不运行目标 verifier，也绝不能产生 closure。
- `TARGET_CANDIDATE`：声称文件符合当前题卡冻结的机器候选格式。无论
  `claim_kind` 怎么写，host 都必须运行这道题自己的 verifier。

每次提交最多 64 MiB；此外，每个 life 所有成功捕获的 payload 合计也只有
64 MiB。内容寻址去重后的重复提交仍按逻辑字节计费，所以改写、删除再提交
不能把单文件上限绕成无限的 host 留存。

不存在“自然语言 verifier”。自然语言数学是正式研究状态，但在转成
更强且有效的权威之前，权威上限仍是 agent 的论证。Campaign 只认两种
target-scoped closure：题卡冻结的 exact verifier；或题卡明确冻结了精确
定理陈述、环境与独立 clean-build 权威时的 no-sorry Lean 根定理。证明草稿、
辅助 Lean 引理、agent 本地声称编译通过或泛用“proof checker”都不能冒充
这两种路径。Verifier PASS 只闭合题卡冻结的可执行目标条件，不会自动证明
当前新颖性或更广的定理。对 `experimental_active` 而言，它也不会制造严格
activation、独立 checker 审核、当前纪录状态或 Lean closure。

本版 14 题的实际 `TARGET_CANDIDATE` 路径全部是 exact executable verifier。
其中 6 题的 `proof_assistant` 仅表示上游存在固定 Lean 陈述；本 treatment
没有实现 Lean-root admission 与独立 clean-build 权威。Agent 写出的 no-sorry
Lean 文件可以作为 `AUXILIARY` 保存，但不能被结算成 target closure。

### Host 运行与证据

Host 控制身份、S0 信息屏障、目标路由、工具幂等、verifier、网络代理、
workspace 配额、context 安全、provider 请求计数、进程清理和不可变结算。
agent 进程拿不到 provider 或 campaign 凭证。

一个 life 只有一个持续的 Pi RPC 进程和一个 session。S0 与 S1 是 host
发进同一 session 的两段 prompt；工具返回后会继续请求模型，所以“两段
prompt”绝不等于“两次模型调用”。

每次 generation 之前，第一个 awaited provider hook 会冻结一份 immutable
generation request，把其中精确影响 tokenization 的字段投影后发送给 OpenAI
的 `/v1/responses/input_tokens`。它同时绑定 count payload 与 generation
payload 的 hash；只有 provider 返回的 exact count 严格满足
`input_tokens < 922000` 才放行原先冻结的 generation request。因此 921,999
可通过，922,000 必须阻断。Generation 完成后，provider 报告的 input usage
还必须与预先 count 一致；count 畸形、payload 不确定或 usage mismatch 都会
fail closed，且不重试。

Count call 与 generation call 是两类独立 provider 操作，各有自己的
hash-chain audit 和每 life 516 次上限。C0 对每本账分别授权 516 次，M01 对
每本账分别授权 2,064 次。每次操作都先把 attempt record 持久化并 `fsync`，
再进行该次 HTTP dispatch。Response、逻辑 assistant error 与 unmatched
attempt 分账保存；例如 count 失败可以消耗一次 count attempt，但不会被伪装
成 generation attempt。

15,600,000 ms 的研究 wall limit 同样是一个跨阶段的累计上限，不会在 S1
重新开始计时。monotonic watchdog 在 S0 前启动，跨过 barrier 等待继续运行；
S1 实际可用时间取其相位上限与总预算剩余量中的较小者。clean settlement
会核验每个 life 的计时证据。

workspace 外的 host 证据也有独立累计账本：artifact payload 每个 life
合计 64 MiB；long-job 日志每个 job 64 MiB、每个 life 合计 64 MiB；verifier
每次输出 4 MiB、最多八次，即每个 life 32 MiB。最终清理不只加总字节，
还会复验 artifact object/receipt、long-job 日志与终态、verifier
receipt/log/apparatus 以及进程清理证据。随后统一结算这三本账与 workspace
quota；任一证据缺失、被篡改、畸形、越界或清理不完整，treatment 都 fail
closed，不能显示为完成。

Workspace quota 本身也进入授权边界：每个 life 是 4 GiB 逻辑文件字节、
100,000 个 entry、单文件 64 MiB、最大深度 256、活跃期每 500 ms 审计。
Billing consent、不可变 launch authorization、装配后的 runtime、audit chain
和 terminal receipt 必须一致。Pi、前台 bash、long job 与 verifier 都使用
受 host 管理的 detached process group；host 发现可见的 descendant group，
按时限发送 TERM/KILL 并验证其消失。仍存活的 group、检测到的逃逸或不完整
清理都会阻止 clean settlement。

## 2. Agent 拿到的 33 个工具

| 工具组 | 数量 | 在数学研究中的直白作用 |
|---|---:|---|
| 题库与阶段协议 | 7 | 看完所有题；密封独立选题；屏障后看同伴 ballot；确定或改变路线；发布 typed 研究进展 |
| PMW 读写、图与关系 | 9 | 找已有工作、保存探索、精确读记录、追溯来源、从 snapshot 发现同波新增成果 |
| 工件与 verifier | 2 | 保存自然证明/Lean/程序等辅助成果，或提交真正的机器候选并读取 verifier 反馈 |
| 安全 Web | 3 | 查最新文献、读取网页、下载公开证据；不给 shell 凭证或直接联网能力 |
| 长任务 | 3 | 启动、查看、取消跨越一次模型回合的 SAT、图搜索、CAS 或编译任务 |
| `bash` | 1 | 在私有 workspace 使用 Git、Lean、编译器、脚本和冻结 Python 工具包 |
| `context_status` | 1 | 查看 context 使用量；独立 awaited 闸门会对同一 immutable projected request 调用 exact `/v1/responses/input_tokens`，只有 count 严格小于 922,000 才允许 generation |
| `pi-lean-tools` | 7 | 查 Mathlib 声明/前提、检查名字和片段、试 tactic、查 Loogle、解释 Lean 错误 |
| **总计** | **33** | |

同一条 assistant 消息中的兄弟工具调用也按顺序执行，避免共享 workspace
发生竞态。`long_job_start` 返回后，受 host 管理的后台进程可以继续运行。
离线 Python 工具包固定了 NetworkX、SymPy、python-sat、mpmath 和 six；
Lean toolchain、Mathlib、依赖包、Loogle 与七个 scout 工具也都固定版本。

## 3. 协调为什么不是 idea 队列

```text
十四张 eligible experimental 题卡
    -> S0：四个 life 各自独立看题并密封 ballot
    -> host 一次性释放完整 ballot 集
    -> S1：原 session 继续并发研究
         -> host 强制在同一 snapshot 分页读完整个世界后才开放研究写入
         -> 尽早写 checkpoint / Need
         -> 读取同波 snapshot delta 和精确记录
         -> 证明、计算、查文献、批判、综合、形式化或 pivot
         -> 保存辅助工件，或提交真正目标候选
         -> 给长期后继写一次 FINAL_HANDOFF
```

中间写入是关键：同伴在路线仍可改变时，才能避开重复、挑战假设、复验
候选或调整路线。Prompt 会明确告诉 agent 当前有几个并发 life、S0 期间
看不到同伴、S1 后同波 PMW 立即可见。
四个 life 只是对 14 题池的一次选择抽样；没有被选的题既没有被否定，也没有
在这轮得到覆盖。

这个顺序也由 host 强制：life 必须先读完整 ballot、提交自己的 route，再
在一个冻结 snapshot 上分页完成全局 orientation。之后只有完整的无过滤
delta 能推进 `last_fully_read_snapshot_ref`；任何写操作返回的 snapshot 只是
write head，不能冒充“已经读过”的水位，因此不会漏掉先于自己 checkpoint
到达的同伴记录。

Clean settlement 会保存这本 host-owned 协调账：每个 life 都必须完成全局
orientation，且不能留下只读了一半的 delta。Host 还会从实时权威重新读取
终局 phase 状态、已释放 ballot 集、PMW snapshot 与 world audit，并要求它们
和 coordinator 返回值精确一致，而不是只相信一份总结对象。

M01 的 handoff 会按长期后继可读的方式保存，但本 treatment 不会自动招募或
启动 M01 之后的新 life。真正接续仍需一个单独版本化的 treatment，明确绑定
前驱 snapshot，并重新取得授权；这里的“长期后继”是写作义务，不是现成
调度器。

## 4. C0 与 M01

`C0` 是一条固定 audited degree--diameter 题的一 life 端到端 canary，只验
真实 session、屏障、工具、verifier 与证据链，不用于分析自主选题；其新
世界也不能注入 M01。

`M01` 才是四 life 的多题实验。四个 agent 看到完全相同的中性 14 题
experimental 投影，分页读完全部题卡后独立选择，屏障释放后再根据同伴判断
确定实时路线。S0 只是全局比较，不要求对 14 题分别做深度文献审计；S1 才对
所选路线进行严肃状态核查。Host 不分配“一人一题”，也不奖励表面多样性；
理性汇聚与理性分散都属于可观察结果。

这仍是描述性 pilot。没有另行批准的纯 files/Git 对照组时，可以报告
选题、pivot、重复、PMW 复用、题目特定的 verifier 结果、失败和工具行为，
但不能声称 PMW 因果性地提升了数学能力。报告必须保留 audited/experimental
证据层、claim scope、机器/Lean closure 方式与工件来源，不能把异质 PASS
相加成一个“解决题数”。

## 5. 真实运行前的硬门

真实模型调用前必须同时满足：所有源码与工具 pin 干净；14 题冻结 verifier
路径全部通过离线预检，且三题 audited 目标的独立 red-team 证据也通过；这些
分层 apparatus attestations 已进入干净的 campaign Git tree；经单独同意的
direct-provider canary 证明真实
1M 路由；由其生成并固定 context-safety manifest；隔离 Pi profile 有有效
凭证；该 treatment 的 billing consent 与 launch authorization 明确绑定两本
provider 操作账、exact input boundary、retained-evidence budgets 与 workspace
quota；操作
者最后输入一次性精确确认语句。

C0 和 M01 分别授权、分别结算。C0 通过不会自动授权 M01。
