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

Provider 路径是现有账号的 `openai-codex` OAuth adapter，通过 SSE 传输；
系统不索取 API key，life 也拿不到账号凭证。每次 generation 前，awaited
context hooks 会绑定精确的 context-message projection 与 provider-payload
hash，读取 Pi 当前的启发式 context 估计；第一次请求还会加上出站
instructions/tools 的 UTF-8 字节数上界，在合成上界达到 325,000 tokens 时阻断
dispatch。得到首个有效 provider usage 后，Pi 的基准已包含静态前缀，后续不再
重复加该上界。
280,000 时进入 checkpoint soft landing，300,000 时进入 finalize soft landing。
账号 OAuth 路径没有独立的 exact preflight token-count endpoint，因此这里是
保守的运行估计闸门，不是 provider 硬边界测量。

每次响应后，extension 会把 `openai-codex` 报告的 input/cache/output usage
绑定到同一请求。Provider 操作只有一本 generation-attempt 账：每个 life 最多
516 次，C0 合计 516 次，四 life 的 M01 或 M02 均合计 2,064 次。每个 attempt 都在 HTTP dispatch
前持久化；transport response、逻辑 assistant error、provider usage observation
与 unmatched attempt 仍分别记录。自动 retry、compaction、replacement 均
禁用。预检要求 OAuth 剩余有效期长于运行边界，因此预期无需 refresh，但不
声称 adapter 的 refresh 机制在物理上被禁用。每次 context、provider dispatch
前及 assistant message 结束时都会重查 owner-held `auth.json` 路径与摘要，漂移
即 fail closed；文件未变也不是“原始网络上绝无 refresh 请求”的绝对证明。

真实 launch 前还必须由单独同意的新 session canary 观测到一次
345,000--355,000-token input 被接受。M02 还要求最终 pre-dispatch hook 在实际
provider payload 上看到 literal `reasoning.effort=max`，并显式固定 Pi CLI-facing
`max` 到 provider `max` 的 identity mapping。input 结果只建立 observed lower bound，不是
稳定阈值。Pi 配置的 372,000 context window 也只是 catalog metadata。配置中
的 128,000 maximum-output 同样不被声称为 provider request cap，因为 OAuth
adapter 不保证执行这个请求上限；系统只在响应后记录 output usage。
canary 在新建的 owner-only 空 cwd 中启动，拒绝 campaign-local `.pi`，并绑定
实际 Node 文件、完整 Pi installation tree 与两个 model catalog。它唯一加载的
扩展只记录 provider 逻辑 hooks、有界的 effort scalar 与每次原始 Undici request（不读 header/body）；
query 只记录是否存在，不保存其内容。PASS 及后续 M01/M02 复核要求目标 POST 的
create/sendHeaders/2xx response headers 各恰好一次。对
`127.0.0.1:7890 -> chatgpt.com:443` 的 1--8 次精确 CONNECT 被单独计作代理
管道；任何其他应用请求（包括 OAuth refresh）均失败。系统会重读保留的
owner-only 脱敏审计文件。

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
Account-use consent、不可变 launch authorization、装配后的 runtime、audit chain
和 terminal receipt 必须一致。Pi、前台 bash、long job 与 verifier 都使用
受 host 管理的 detached process group；host 发现可见的 descendant group，
按时限发送 TERM/KILL 并验证其消失。仍存活的 group、检测到的逃逸或不完整
清理都会阻止 clean settlement。

## 2. M02 中 Agent 拿到的 34 个工具

| 工具组 | 数量 | 在数学研究中的直白作用 |
|---|---:|---|
| 题库与阶段协议 | 7 | 看完所有题；密封独立选题；屏障后看同伴 ballot；确定或改变路线；发布 typed 研究进展 |
| PMW 读写、图与关系 | 9 | 找已有工作、保存探索、精确读记录、追溯来源、从 snapshot 发现同波新增成果 |
| 工件与 verifier | 2 | 保存自然证明/Lean/程序等辅助成果，或提交真正的机器候选并读取 verifier 反馈 |
| 安全 Web | 3 | 查最新文献、读取网页、下载公开证据；不给 shell 凭证或直接联网能力 |
| 长任务 | 3 | 启动、查看、取消跨越一次模型回合的 SAT、图搜索、CAS 或编译任务 |
| `bash` | 1 | 在私有 workspace 使用 Git、Lean、编译器、脚本和冻结 Python 工具包；精确捕获内容留在受保护的 life-local 文件中，context 只进入有界尾部 |
| `output_read` | 1 | 按 byte offset 主动读取同一 life 中经过校验的一小段已捕获/外置输出，避免整份 transcript 自动进入 context |
| `context_status` | 1 | 查看 Pi 估计的 context occupancy 与受信 OAuth receipt；280k/300k 触发 soft action，另一个 awaited hook 会绑定请求并在其受信估计达到 325k 时于 generation 前阻断，provider usage 在响应后记录 |
| `pi-lean-tools` | 7 | 查 Mathlib 声明/前提、检查名字和片段、试 tactic、查 Loogle、解释 Lean 错误 |
| **总计** | **34** | |

同一条 assistant 消息中的兄弟工具调用也按顺序执行，避免共享 workspace
发生竞态。`long_job_start` 返回后，受 host 管理的后台进程可以继续运行。
离线 Python 工具包固定了 NetworkX、SymPy、python-sat、mpmath 和 six；
Lean toolchain、Mathlib、依赖包、Loogle 与七个 scout 工具也都固定版本。

这里的 34 个工具描述的是准备中的 M02 apparatus；历史上的 M01 是 33 个
工具，没有 `output_read`。M02 在 tool-result message 写入 session 之前做投影：
写入 context 的序列化结果最多 32 KiB，接近 context gate 时还可更小。正常的
result hook 处理已执行工具，最终 message hook 则兜住 Pi 不经过前者的未知工具、
参数校验失败、阻断和截断 tool-call 路径。每次 bash
最多捕获 stdout/stderr 合计 1 MiB，按 stream 保留 hash 文件，返回每个 stream
最多 4 KiB 的尾部；`output_read` 每次最多读取 16 KiB。每个 life 的 retained
tool output 总预算是 64 MiB。每次 finalized capture 会先写入 workspace 外的
append-only hash chain；终局要求这条链给出的 path/size/hash 清单与独立的
no-follow 文件扫描完全一致。超出
1 MiB 时进程组被终止，只保留已捕获前缀并明确标记 incomplete；系统不会声称
上限之后的 bytes 也已保留。output ref 是 runtime evidence，不是 PMW admission
或 verifier receipt。

M02 还把瞬态编译状态与研究证据分开。每个 life 有独立的 runtime-cache root，
位置在严格 workspace 与 run-evidence tree 之外；`HOME`、`TMPDIR`、Clang/Swift
module cache 和 pi-lean-tools cache 都落在这里。sandbox 只允许本 life 写自己的
cache；另一套不跟随 symlink、容忍正常 rename/unlink churn 并保守计入 hardlink
目录项的 scanner，以 1 GiB/100,000 entries 为上限独立结算。主 workspace scanner
仍拒绝所有非冻结链接，并没有为了 compiler lock link 而放宽。

由于 M02 改变了冻结的工具面、extension/runtime identity 和授权字段，M01 的
receipt（包括 v4 PASS receipt）与 treatment authorization 都不能沿用。Pi 的
CLI 设置仍是 `thinking=max`，隔离的 M02 model override 显式固定 provider
`max` 的 identity mapping。M02 必须先形成 clean commit，再经单独授权的 v6 OAuth canary，
同时验证实际 pre-dispatch payload 中的这个 literal 与 345k input lower bound，
得到绑定该 apparatus 的 PASS receipt，并重新派生 safety manifest 和 launch
authorization。在 canary 通过前，不声称后端会接受这一个精确的 345k/max 请求。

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

M01 的 handoff 按长期后继可读的方式保存，但它的外层终局 settlement 没有把
runtime snapshot 绑定成可继承前驱。M02 因此从新世界开始，不导入 C0 或 M01。
真正接续仍需一个单独版本化的 treatment，明确绑定已结算前驱 snapshot，并
重新取得授权；这里的“长期后继”是写作义务，不是现成调度器。

## 4. C0、M01 与 M02

`C0` 是一条固定 audited degree--diameter 题的一 life 端到端 canary，只验
真实 session、屏障、工具、verifier 与证据链，不用于分析自主选题；其新
世界也不能注入 M01。

`M01` 才是四 life 的多题实验。四个 agent 看到完全相同的中性 14 题
experimental 投影，分页读完全部题卡后独立选择，屏障释放后再根据同伴判断
确定实时路线。S0 只是全局比较，不要求对 14 题分别做深度文献审计；S1 才对
所选路线进行严肃状态核查。Host 不分配“一人一题”，也不奖励表面多样性；
理性汇聚与理性分散都属于可观察结果。

`M02` 在独立授权下重复同一个四 life 中性选题设计，但更换了 apparatus：所有
tool-result message 进入 context 前都有界，编译缓存与 audited workspace
隔离，结算器接受有限运行测量，并由隔离 model profile 显式固定 Pi/provider
`max` 的 identity mapping。它是 fresh-world rerun，不声称失败的 M01 settlement 产生了
可导入前驱。

这仍是描述性 pilot。没有另行批准的纯 files/Git 对照组时，可以报告
选题、pivot、重复、PMW 复用、题目特定的 verifier 结果、失败和工具行为，
但不能声称 PMW 因果性地提升了数学能力。报告必须保留 audited/experimental
证据层、claim scope、机器/Lean closure 方式与工件来源，不能把异质 PASS
相加成一个“解决题数”。

## 5. 真实运行前的硬门

真实模型调用前必须同时满足：所有源码与工具 pin 干净；14 题冻结 verifier
路径全部通过离线预检，且三题 audited 目标的独立 red-team 证据也通过；这些
分层 apparatus attestations 已进入干净的 campaign Git tree；经单独同意的
新 `openai-codex` OAuth/SSE canary 观测到一次 345k--355k input 被接受，并且
只按 lower bound 使用，同时在实际 pre-dispatch payload 上验证 literal
`reasoning.effort=max`；由其生成并固定 context-safety manifest；隔离 Pi
profile 的账号 OAuth identity、SSE policy、剩余有效期与 owner-held 凭证摘要通过；
该 treatment 的 account-use consent 与 launch authorization 明确绑定每 life
516 次 generation-attempt 上限、325k 运行估计闸门、retained-evidence budgets、
workspace quota 与独立 runtime-cache quota；操作者最后输入一次性精确确认语句。

C0、M01 与 M02 分别授权、分别结算；更早的 treatment 不会自动授权或注入
M02。
