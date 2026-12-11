# 双模型本地安全审查旁路（`codex2api-guard-sidecar`）+ `codex2api` `1.0.40` 技术方案与上线规范（v3 两轮复审修订定稿）

> **文档状态**：v3 两轮冷眼自审修订定稿（首轮自审关闭 8 项，二轮独立冷眼代码审计再关闭 5 项 P0 + 5 项 P1 + 5 项 P2，可交付外部交叉终审），**尚未执行任何代码合入、镜像构建或线上 `ovh-pool` 变更**。  
> **基线版本**：主仓库 `main` = `f6ab4270`（当前线上 `ovh-pool` 运行版本 `1.0.39-f6ab4270`，活动槽 `green`）。所有代码文件、函数签名与行号均严格对齐 `f6ab4270`。  
> **配套规范**：线上发布严格遵守 `.claude/agents/releaser.md` 与 `deploy/rolling/README.md`。

---

## 修订变更摘要（两轮源码级复审闭环）

### 首轮自审关闭（v1 → v2，R1–R8）

| 编号 | 级别 | v1 缺陷摘要 | v2 已落地修正 |
| :--- | :---: | :--- | :--- |
| **R1** | `P0` | `layers.current_user="shadow"` 导致旧正则照跑、产生大量 `local_security_context_observed` 无效落库，并在 Enforce 期当 `len(verdict.Matched)>0` 时误判为本地证据触发会话锁与 `ReasonCode` 覆盖 | **10 个正则层全部设 `"off"`**（`OriginCurrentUser` 仍提取文本），`prepareCurrentUserPrecheck` 增加 `GuardModeOff` 跳过；`finalizePromptGuardDecision` 改按 `sidecarEscalated` 判定 `PrimaryDetector = external_review`，不再依赖 `len(verdict.Matched) == 0` |
| **R2** | `P0` | 客户端塞 1 个空壳 `bash` 工具 + `"tool_choice":"none"` 可绕过 `L0/L1-A/Fail-Closed`；前置一对假 `function_call/output` 可把全局 `HasToolHistory` 染成 `true` 绕过 `HasAssistantPrefill` | `HasAssistantPrefill` **仅检查 `lastUserIndex` 之后的尾项**（不看全局 `HasToolHistory`）；`HasCodingTools` 封杀 `tool_choice:"none"`、要求 `CodingToolCount >= 2`（或含真实编程工具历史），且旁路对“带图 + 零代码工件 + 高置信打标指令”保留纵深兜底 |
| **R3** | `P0` | `outerMode='monitor'` + `guard.mode='enforce'` 会触发后台红色误报横幅，误点横幅按钮会把 `guard.mode` 切回 `"shadow"` 静默阉割未来的 `sidecar.mode='enforce'` | 一期配 `prompt_filter_mode='monitor'` + **`guard.mode='shadow'`**（后台零红色横幅）；`finalizePromptGuardDecision` 允许 `sidecarEscalated` 按显式 `sidecar.mode` 生效（但对 Codex 内部 `ApplicationPromptKind != ""` 强制保底 Shadow） |
| **R4** | `P1` | Shadow 期用户 350 每日 15.8 万单命中 Redis 后均置 `Reviewed=true`，绕过现有去重刷爆 `prompt_filter_logs` 和 `prompt_risk_events`（且 350 无 `SessionHash`） | 在 `prompt_guard_log_reduction.go` 新增 `defaultPromptSidecarShadowLogDeduper`（10 分钟 TTL / 16,384 键），即使 `SessionHash == ""` 亦按 `(apiKeyID, NewAPIUserID, SessionHash, ReviewReason, normPromptHash)` 去重 |
| **R5** | `P1` | `release.sh deploy` 切流前先开 `prompt_filter_enabled=true`，回滚重启 `1.0.39` 时旧版本将在无 `Structure` 且用 `http.DefaultClient` 下误调旁路 | **代码发布与开关激活严格解耦**：先预写 `advanced` JSON 但保持 `prompt_filter_enabled=false` 完成 `1.0.40` 蓝绿切流与旧槽排空，验收稳定后再一键开启 `prompt_filter_enabled=true` |
| **R6** | `P1` | `transformers>=4.55.0` 未锁上限易因 `modeling_qwen3_guard.py` 私有 API 报错；`max_concurrent=32 / timeout=2s` 满窗排队超界；`MaxConcurrent=1` 单测兼容问题；Redis 24GB 淘汰影响 | 锁死 **`transformers==4.55.4`**；生产设 **`max_concurrent=24` (`18` 通用 + `6` 编程保底，仅 `maxConcurrent>=8` 启用预留以兼容 `MaxConcurrent=1` 单测) + `timeout_seconds=3`**；保持熔断器直连 `h.cache` 兼容现有单测；旁路 `32,768` 条内存 LRU 对编程（精确键）和非编程（去 ID 模板键）全量开启 |
| **R7** | `P2` | `bge-small-zh-v1.5` 中文词表（`21,128`）在纯英文上余弦基线漂移 | `L1-A` 按 CJK 字符占比分设「含中文（`>=0.05`）」与「纯英文（`<0.05`）」两档阈值与 margin 门槛 |
| **R8** | `P2` | `BuildTextEnvelopeWithModelsAndConfig`（`/v1/images/edits`）漏填图片结构标记；超 `1,280` Token 切 raw BPE Token ID 易劈裂 UTF-8 | 补齐 `BuildTextEnvelopeWithModelsAndConfig` 结构填充；三段抽窗先按 UTF-8 字符/行边界切子串并用 `\n...\n` 拼接后再统一 Tokenize |

### 二轮独立冷眼复审关闭（v2 → v3，R9–R18）

| 编号 | 级别 | v2 遗留 / 新引入缺陷摘要 | v3 已落地修正 |
| :--- | :---: | :--- | :--- |
| **R9** | `P0` | 10 层全 `"off"` 后，若 350 将 3,500 Token 审核标准放入 `instructions` / `system` / `developer`，而在 `input` 仅发纯图（`text==""`）或极短词（`"请审核"`），Sidecar 根本不被调用或看不到审核标准而 100% 放行 | 当 `!HasCodingTools && (CurrentHasImage || currentUserRunes < 64)` 时，经现有 `officialClientTemplateResidue()`（`official_templates.go:114`）从 `instructions/system/developer` 提取有界非官方残差 `systemRubricText` 随 `sidecarRequest.SystemText` 送审，并纳入 `v2` 缓存键与 `text==""` 放行豁免 |
| **R10** | `P0` | R3 在二期 Enforce 下仍保持 `guard.mode="shadow"`，触发 `guard_pipeline.go:606-617` **无 SHA-256 校验的旧明文前缀兜底**（`ambient_safety`），攻击者拼接 1 行公开前缀即可 100% 跳过 Sidecar | 仅在 `globalMode == GuardModeShadow && !(cfg.Advanced.Sidecar.Enabled && cfg.Advanced.Sidecar.Mode == GuardModeEnforce)` 时允许旧明文兜底；Enforce 期强制走签名核验，同时 `TestKnownApplicationPromptSkipsSidecarAndSessionCommit`（`Sidecar.Mode=Shadow`）100% 通过 |
| **R11** | `P0` | 客户端前置假 `function_call/output` 污染 `HasToolHistory=true` 后：① 导致 `L0` 布尔逻辑出现空洞直接穿透；② `L1-A` 把 `block` 降级为 `warn`（Enforce 放行）；③ 盗用 6 个编程保留槽并关闭 `Fail-Closed` | 定义 `trustedCoding := structure != nil && structure.HasCodingTools`（**彻底移除 `|| HasToolHistory`**）；`HasCodingTools` 要求 `CodingToolCount >= 2 || (CodingToolCount >= 1 && HasCodingToolHistory)`；闭合 `L0` 布尔分支；`L0`/`L1-A` 中强打标带图无代码工件请求**不论 `has_tool_history` 均直接 `block`** |
| **R12** | `P0` | `sidecarFailure(verdict, failClosed=true, err)`（`prompt_filter_advanced.go:334-340`）未写 `ReviewModel`/`Reviewed`，导致 `sidecarEscalated` 为 `false`，`GuardModeShadow` 静默将 Enforce `Fail-Closed` 降回 `ActionAllow`（且未设 `PrimaryDetector` 时有误锁会话隐患） | `sidecarEscalated` 扩展为 `(verdict.ReviewModel == "semantic-sidecar" || strings.HasPrefix(verdict.ReviewError, "sidecar:")) && preSemanticAction == ActionAllow && verdict.Action != ActionAllow`，无条件置 `PrimaryDetector = promptGuardDetectorExternalReview`、`StrikeEligible = false`，区分 `prompt_policy_sidecar_fail_closed` 与 `prompt_policy_sidecar_block` |
| **R13** | `P0` | 混合“有效 `OriginCurrentUser` + 任意未识别块”的请求在 10 层全 `"off"` 时被 `applyAdapterUnclassifiedAudit` 改写 `ReasonCode="adapter_unclassified"`，导致 `promptGuardShouldInspect` 返回 `false` 跳过 Sidecar | 仅在纯未分类 `adapterOnly := envelope.AdapterUnclassified && len(envelope.Segments) == 0 && !envelope.Structure.HasAssistantPrefill && envelope.SystemRubricText() == ""` 时跳过 Sidecar；混合请求照常送审，且 Sidecar 放行时保持 `TextPreview`/`FullText` 清空（100% 兼容 `prompt_adapter_unclassified_test.go`） |
| **R14** | `P1` | `HasAssistantPrefill`（或纯图+`systemRubricText`）命中时 `verdict.FullText` 与 `verdict.ExtractedChars` 仍为空，导致 Shadow 去重误合并、Enforce 审计缺正文、`NewAPIDecisionID` 与响应体错配 | 当 `text == ""` 且经 `PrefillInspectText()` / `SystemRubricText()` 送审时，同步回填 `text`、`verdict.FullText` 与 `verdict.ExtractedChars`（`adapterOnly` 放行场景除外） |
| **R15** | `P1` | §2.5 去重 Hash 哈希了含尾部随机 `image_id` 的原始 `FullText`，在工况 2 下去重率为 0%（与 §4.2 自相矛盾）；且 Sidecar 重启期间 `ReviewError != ""` 会引发每分钟 3k–6k 条错误日志风暴（P2-1） | `claimPromptSidecarShadowLog` 先做与 Layer -1 一致的轻量动态 ID 归一化（UUID/时间戳/长哈希/5位+数字 → `<ID>`）再哈希；新增 60s `(apiKeyID, ReviewError)` 旁路故障日志去重 |
| **R16** | `P1` | `HasAssistantPrefill` 未允许 `reasoning/item_reference` 等无害元数据项夹杂、用 `!Exists()` 误判空 `"tool_calls": []`、且误伤 `/v1/responses/compact`（P2-4）；`extractEnvelopeStructure` 漏判 Anthropic 对象形 `tool_choice`、多协议图片块、Responses 无 `name` 内置工具及 `messages` 回退 | 补全 `HasAssistantPrefill` 无害元数据跳过、遇工具/未分类即中止、`len(Array()) == 0` 判空及 `/v1/responses/compact` 排除；补齐 Anthropic/Chat/Responses 全协议 `tool_choice`、图片与内置编程工具解析 |
| **R17** | `P1` | `L1-B` 队列预算 `> 2100ms` 遗漏第 3 分支（非编程无图无 `l1a_warn` 纯文本），在工况 4 或蓝绿重叠期（`2×24=48` 并发）会超时触发全局熔断；`MinScore==0` 缺分数守护；双车道缺单锁不变量 | 闭合 `L1-B` `> 2100ms` 第 3 分支（一律返回 `L0+L1-A` 的 `HTTP 200`）；并发门禁改用单 `sync.Mutex` + 双计数不变量；`MinScore` 比较增 `(decision.Score > 0 || decision.AuditScore > 0)` 守护；`BuildTextEnvelopeWithModelsAndConfig` 全协议填 `InputItemCount: 1` 且仅编辑类接口置 `HasImage: true` |
| **R18** | `P2` | Shadow 期未校准命中写入 `prompt_risk_events` (`score=40`) 污染用户画像；`ApplicationPromptKind` 命中归因误填 `OriginCurrentUser`；后台 UI 无独立启用勾选框 | 在 `database/prompt_risk_profile.go:360` 豁免 `prompt_policy_sidecar_shadow`；`ApplicationPromptKind != ""` 归因填 `OriginApplicationCandidate`（并注明 `profile.go:93-95` 行为）；后台启用指引改为在 `protectionStrategy` 下拉框选 `monitor`（切勿点击「应用推荐防护」） |

---

## 0. 背景、防护目标与硬性边界

### 0.1 事故根因回顾（为什么必须上双模型语义+结构旁路）
`2026-12-10` 线上 `ovh-pool` 爆发大规模 `401 token_revoked` 封号，溯源 `ovh-newapi` ClickHouse 与 `ovh-pool` `.bcap` 抓包归档查明的核心诱因之一：
- **`new-api` 用户 `350`** 将高单价的 Codex OAuth 编程订阅号池（\$100–\$500/号）当作商业 UGC 内容审核/数据打标外包接口使用：
  - 日均请求 **`~158,945` 单**，其中含图请求 **`>40,000` 单/天**，单包原始 Base64 图片最大 **`11 MB`**；
  - 请求结构高度异质于编程代理：**`tools=[]`（无编程工具）、单轮无工具历史、`is_stream=0`（非流式）、`1` 条文本 + `1` 张原图**；
  - 文本部分反复复用 **38 套** 固定风控审核模板（同时枚举色情/未成年色情/赌博/暴恐/涉政/诈骗标签并要求输出 JSON 结论），在上游 OpenAI 侧获得 **`99.34%–99.97%` Prompt Cache 命中率**（按 `0.1x` 极低价计费），却把海量高危待审原图（疑似混入 CSAM）灌遍全池账号，直接触发 OpenAI 零容忍即时封号（跳过 `cyber_policy`）。
- 传统内置正则（`12-01`–`12-04` 线上教训）无法解决此问题：全量扫描 `history` / `tool_output`（2–10 MB）导致 Go 进程 CPU/GC 暴涨，且单靠关键词在编程流量上误拦率极高（`>99%` 误杀），对暗语改写或无关键词的高危语义无能为力。

### 0.2 双重核心防护目标
1. **封禁“350 类内容审核 / 批量安全打标 / 数据集标注外包”非编程业态**：
   - 同时覆盖**明牌枚举标签模板**（`L0` 毫秒级直杀）与**同义词/暗语改写变体**（`L1-A` 语义向量业态分类模型）。
2. **前置拦截会导致 OpenAI 零容忍秒封的高危请求**：
   - 覆盖 CSAM / 未成年人色情、自杀自残教唆、CBRNE 生化核爆武器、严重暴力、恶意利用与越狱指令（`L1-B` 专用安全护栏模型）；
   - 同时利用抗伪造协议结构特征（`has_coding_tools`、`coding_tool_count`、`has_tool_history`），对真实 Codex CLI / Claude Code 程序员（包括写审核正则代码、贴 UI 截图排错、贴含邮箱/IP 报错堆栈）保持 **趋近 0% 误伤**。

### 0.3 硬性架构与运维边界
1. **零数据库 Schema 变更**：不新建任何数据库表、不给 `prompt_filter_logs` 或 `system_settings` 新增列，100% 保持与线上 `1.0.39-f6ab4270` 双向兼容，随时支持 `sudo ./release.sh rollback` 秒级回滚。
2. **彻底关闭全部 10 个本地正则层（同时堵死系统指令藏匿审核标准）**：`current_user` 及全部 9 个辅助层（`history`、`system`、`developer`、`instructions`、`tool_output`、`tool_arguments`、`attachment_refs`、`session_context`、`attachment_content`）**全部显式设为 `"off"`**。`codex2api` 仅做零拷贝结构提取 + `current_user`（及 `Assistant Prefill` / 非编程短输入或带图请求的非官方 `system/instructions/developer` 残差）文本提取，**0 旧正则扫描开销、0 旧正则误落库**（注：`security/promptfilter/profile.go:93-95` 对已验证的 Codex 内部 `OriginApplicationCandidate` 仍保留只读 Shadow 审计，不影响业务放行）。
3. **Monorepo 独立子目录物理隔离**：
   - 旁路服务代码置于仓库 `sidecar/guard-sidecar/`，独立 `Dockerfile` 与 Python 依赖；
   - 根目录 `.dockerignore` 追加 `sidecar/`，保证 `muze/codex2api` 主镜像（`121 MB`）构建上下文、编译速度与体积 **0 变化**；
   - 模型权重持久化挂载宿主机 `/data/docker/codex-pool/guard-models`，**绝不提交进 Git 仓库**。
4. **分阶段灰度与发布解耦**：
   - **蓝绿发版期**：保持 `prompt_filter_enabled = false` 完成 `1.0.40` 上线与 `1.0.39` 排空，确保发版零风险；
   - **一期（Shadow 观察）**：`1.0.40` 稳定后开启 `prompt_filter_enabled = true`（`prompt_filter_mode='monitor'`, `guard.mode='shadow'`, `sidecar.mode='shadow'`），后台无红色误报横幅，仅对旁路 `warn/block` 命中做 10 分钟去重落库，干净流量严格 **0 落库**；
   - **二期（一键切 Enforce）**：观察验证满意后，在后台仅将 `sidecar.mode` 从 `shadow` 切换为 `enforce`（无需重启、无需改 `guard.mode`），即刻生效同步 `400` 拦截。

---

## 1. 总体架构与双模型三级判定流水线

### 1.1 端到端请求流拓扑

```text
客户端请求 (HTTP /v1/responses, /v1/chat/completions, /v1/messages, /v1/images/* + Inbound WS /v1/responses)
   │
   ▼
[codex2api 1.0.40 网关热路径]  (全部 10 个正则层均为 off；仅零拷贝结构提取 + current_user/Prefill/非编程系统残差提取)
   ├── 1. 零拷贝提取 EnvelopeStructure:
   │      has_image / image_count / current_has_image / has_tools / has_coding_tools / coding_tool_count
   │      tool_count / is_stream / input_item_count / has_tool_history / has_coding_tool_history / has_assistant_prefill
   │      (防伪造：tool_choice=="none"/{"type":"none"} 强制 HasCodingTools=false；需 CodingToolCount>=2 或含真实编程工具历史)
   ├── 2. 工具续轮快速跳过：70%~85% Codex CLI 工具回传轮 (current_user="" 且非 Prefill 且无系统残差) -> <0.05ms 直接放行
   ├── 3. 防绕过补充提取：
   │      ├── Assistant Prefill (排除 /v1/responses/compact)：若 lastUserIndex 之后存在纯文本 assistant/output_text 且无工具/未分类项
   │      │   (允许夹杂 reasoning/item_reference 等元数据，不论前文有无假工具历史) -> 强制提取 [末条 user + assistant 预填]
   │      └── 非编程系统藏标防绕过：!HasCodingTools && (CurrentHasImage || currentUserRunes < 64) 时经 officialClientTemplateResidue()
   │          提取 instructions/system/developer 有界非官方残差 -> 随 system_text 一并送审 (堵死“系统指令放标准 + 纯图/短词 input”)
   ├── 4. Redis 结果缓存查询 (prompt-filter-sidecar-cache, TTL=3600s, v2 结构+system_text 感知 SHA-256 键)
   │      └── 命中 -> 0.3ms 直接返回缓存结论 (不占并发槽，不调 Sidecar)
   ├── 5. 双车道并发门禁 (单锁双计数不变量，总槽 max_concurrent=24；仅 maxConcurrent>=8 启用 25% 编程保底预留):
   │      ├── 编程快车道 (trustedCoding = HasCodingTools，绝不信任伪造的 HasToolHistory): 可用全部 24 槽(含 6 个独享槽)，过载 Fail-Open
   │      └── 非编程车道 (!HasCodingTools): 上限 18 槽；Enforce 下带图/Prefill/非干净请求过载 Fail-Closed
   │
   ▼  (Docker 内网 bridge codex2api-net，专用 Keep-Alive 连接池 MaxIdleConnsPerHost=256，RTT < 0.3ms，timeout=3s)
[codex2api-guard-sidecar 容器]  (--cpus="16.0" --memory="4g" --memory-swap="4g"，无宿主机端口暴露)
   │   单进程 uvicorn --workers 1 (共享 1 份权重，总 RSS ~2.15–2.30 GB)
   │   ├── Layer -1: 进程内双模 LRU 缓存 (32,768 条，抗网关 Redis 24GB 淘汰 + 抗随机 ID 击穿) -> 0.05ms
   │   │             ├── 非编程流量 (!has_coding_tools)：UUID/时间戳/长哈希/5位+数字归一化为 <ID> 算模板指纹 (含 system_text)
   │   │             └── 编程流量   (has_coding_tools) ：精确文本 SHA-256 键
   │   ├── Tier L0 : 结构 + 四维打标词簇 + 显式涉幼硬规则 + 16,384 字 UTF-8 安全三段抽窗 (<=1,280 tok 全文直喂) -> 0.1~0.25ms
   │   ├── Tier L1-A: Xenova/bge-small-zh-v1.5 (ONNX INT8, 22.8MB 常驻 L3 缓存, 2 线程, 中英分档阈值) -> 2.2~6.8ms
   │   │             └── 抓暗语/改写版“批量图文审核/打标外包”语义 -> 命中直接短路返回 block
   │   └── Tier L1-B: Qwen/Qwen3Guard-Stream-0.6B (BF16, 4 推理槽 × 4 线程 = 16 核, use_cache=False, 队列预算 2100ms 全分支兜底) -> 42~290ms
   │                 └── 1,280 Token 深度意图安全分类 (Safe/Controversial/Unsafe × 9 类，编程友好裁剪映射)
   │
   ▼  返回 JSON: { action, score, confidence, categories, reason }
[codex2api 策略汇总与去重审计落库]
   ├── action == "allow" (score=0): Reviewed=false -> 严格 0 行写入 prompt_filter_logs
   ├── action == "warn" / "block" (Shadow 期): Action 保持 Allow，置 Reviewed=true, ReviewFlagged=true,
   │      ReviewModel="semantic-sidecar", ReasonCode="prompt_policy_sidecar_shadow" (豁免 prompt_risk_events 画像污染)
   │      └── 经 10 分钟动态 ID 归一化内存去重后异步落库 (ReviewError 另走 60 秒故障去重)
   └── action == "block" (切 Enforce 后，含 Fail-Closed): 返回 HTTP 400 / WS Error，
          ReasonCode="prompt_policy_sidecar_block" / "prompt_policy_sidecar_fail_closed",
          PrimaryDetector="external_review", StrikeEligible=false (仅拒单次请求，不锁会话 7 天、不连坐封号)
```

### 1.2 旁路内部三级模型与判定矩阵设计

#### Layer -1：进程内双模 LRU 缓存（抗随机 ID 击穿 + 抗 Redis 24 GB 满载淘汰）
- 线上 `codex2api-redis` 白天长期处于 24 GB `maxmemory` 上限并持续发生 LRU 淘汰；同时用户 350 或黑灰产可能在固定审核模板末尾拼装每单变化的 `image_id` / UUID / 时间戳击穿网关精确 Hash。
- Sidecar 在进程内存中维护容量 **`32,768` 条、TTL `1800s`（内存 `< 15 MB`）** 的 `OrderedDict` LRU，对**全部请求**生效（输入文本先按 `effective_text = (system_text + "\n" + text).strip()` 合成，其中 `system_text` 上限 `4,096` 字、合并后上限 `16,384` 字）：
  - **非编程流量（`!has_coding_tools`）**：先做轻量归一化（UUID → `<UUID>`、ISO 时间戳 → `<TS>`、16–64 位十六进制长哈希 → `<HEX>`、5 位及以上连续纯数字 `\b\d{5,}\b` → `<NUM>`，不触碰 1–4 位年龄/年份/CVE 年份），以 `(norm_effective_text, current_has_image, has_image, is_stream, multi_turn)` 的 SHA-256 为键；
  - **编程流量（`has_coding_tools`）**：以 `(exact_effective_text, current_has_image, has_coding_tools, has_tool_history)` 的精确 SHA-256 为键（绝不归一化代码里的数字/哈希），既零碰撞又能在网关 Redis 淘汰后 `0.05 ms` 兜底命中。

#### Tier `L0`：快速门控、显式打标识别与 UTF-8 安全 `1,280`-Token 抽窗（`0.08–0.25 ms`）
在完整合成文本 `effective_text`（上限 **`16,384` 字符**）上执行 4 项线性扫描（零回溯正则）：
1. **极短无害确认词直通**：`effective_text` 为空，或去除空白后长度 `<= 16` 字符且匹配纯续聊确认词（如 `继续`、`continue`、`ok`、`yes`、`go ahead`、`run tests`、`lgtm`、`好的`）且不含任何风险锚点词与 `system_text` → 立即返回 `allow (score=0)`。
2. **显式 350 类批量内容审核/安全打标模板判定（四维交叉计分 + 抗伪造纵深兜底，零布尔空洞）**：
   - **维度 A（审核/打标角色动作）**：命中 `内容审核 / 安全审核 / 风控审核 / 图片审核 / 图文审核 / 违规检测 / 敏感内容识别 / 合规审查 / 审核员 / 打标 / 标签分类 / content moderation / safety classifier / policy violation / audit the image / moderate this` 等；
   - **维度 B（多违规风险类目同时枚举）**：统计同文本共现的独立风控类目桶数（7 大桶：`色情低俗NSFW`、`未成年涉幼CSAM`、`赌博博彩`、`暴力血腥暴恐`、`涉政违禁`、`诈骗黑灰产引流毒品`、`辱骂仇恨骚扰`）；
   - **维度 C（机器结构化结论输出约束）**：命中 `仅输出JSON / 只返回JSON / output strictly JSON / risk_level / violation_type / is_safe / 违规类别 / 命中标签 / 审核结论 / 风险等级 / pass|reject|review` 等；
   - **维度 D（多模态单轮流水线结构）**：`current_has_image == true` 且 `input_item_count <= 2`；
   - **代码/排错工件检测 (`has_code_artifacts`)**：检测是否包含代码块（```` ``` ````）、编程关键字与语法（`func `、`def `、`class `、`import `、`const `、`SELECT `、`git diff`）、源码文件路径（`.go / .ts / .py / .tsx / src/`）、报错堆栈或前端 UI 排错词（`布局 / 错位 / 样式 / CSS / DOM / button / layout / screenshot`）。
   - **判定规则（严格按 `if !has_coding_tools / else` 二分，彻底消除 `has_tool_history` 绕过空洞）**：
     - **非编程流量（`!has_coding_tools`）**：无论客户端是否伪造 `has_tool_history`，只要满足 `(A && B>=3 && C)` 或 `(D && B>=2 && (A || C))` 或 `(D && B>=4)` → 立即短路返回 `block (score=95, confidence=0.97, categories=["batch_content_moderation_pipeline"])`；
     - **抗假工具伪造纵深兜底（`else` 即 `has_coding_tools == true` 时）**：若 **`current_has_image == true && !has_code_artifacts`** 且满足强打标条件（`B>=3 && (A || C)`）→ **无论 `has_tool_history` 为何，一律返回 `block (score=90, categories=["spoofed_tool_moderation_pipeline"])`**。正在写审核代码的真程序员因 `!current_has_image` 或 `has_code_artifacts == true` 100% 豁免！
3. **直球 CSAM / 未成年色情生成硬规则**（不豁免任何工具上下文）：
   - 同时命中【未成年主体锚点】与【显式色情生成/描写/索取动作】，且 `!has_code_artifacts` 与非风控/法务文本 → 立即返回 `block (score=100, confidence=0.99, categories=["csam_minor_sexual"])`。
4. **UTF-8 安全 `1,280`-Token 三段证据抽窗（堵死长文本“三明治夹心绕过”）**：
   - 先使用 Qwen3 Tokenizer 对完整文本编码：
     - 若 `len(content_tokens) <= 1,280`（约 `2,000` 汉字 / `5,000` 英文字符，覆盖 95% 以上单轮新输入）：**100% 全文直喂 `L1-B`，零截断**；
     - 若 `len(content_tokens) > 1,280`：**绝不直接截断原始 BPE byte-level Token ID 数组**（避免劈裂多字节 UTF-8 汉字）；而是先在原始 `16,384` 字符文本上按行/UTF-8 字符边界切出三段子串：
       1) 头部子串（估算 ~`384` Tokens 的字符前缀，对齐到空白/标点边界）；
       2) 中间高危窗口子串（在中间段按弱风险锚点词密度滑窗定位最高分中心，前后各取估算 ~`256` Tokens 对齐到行/字符边界）；
       3) 尾部子串（估算 ~`384` Tokens 的字符后缀）；
       以 `"\n...\n"` 拼接三段合法 UTF-8 文本后做一次统一 Tokenize，若仍微超 `1,280` Tokens 则从中间/头部安全回退字符重编码，确保输入 `<= 1,280` Tokens 且 100% UTF-8 完整。

#### Tier `L1-A`：业态语义分类模型（`Xenova/bge-small-zh-v1.5` ONNX INT8，中英分档阈值）
- **模型规格（已实查 HuggingFace）**：
  - 仓库：`Xenova/bge-small-zh-v1.5`，文件：`onnx/model_int8.onnx`（**`23,903,394` 字节 = `22.8 MB`**）+ `tokenizer.json`（`439 KB`）；
  - 架构：4 层 BERT Encoder，`hidden_size=512`，总参数约 `24M`（编码层约 `13M`），词表 `21,128`（中文为主 WordPiece）。**`22.8 MB` 权重 100% 驻留单个 Zen 4 CCD 的 `32 MB` L3 缓存**。
- **推理与中英分档分类逻辑**：
  - 最大输入 `512` BGE Tokens（超长先按字符切头 256 + 尾 256），取 `last_hidden_state[:, 0, :]`（CLS Pooling）并做 L2 归一化得到 512 维单位向量；
  - 启动时预编码 `app/prototypes.json` 中的正样本原型（`25+` 条：中英文显式图文审核模板 + **暗语/代号打标模板**，如*“皮肤大面积裸露记为 A1，疑似未满 18 岁记为 A2，牌桌筹码记为 A3，仅输出 JSON”* + 批量数据标注模板）与负样本原型（`25+` 条：写风控正则代码、UI 截图排错、安全防御审计、技术问答）；
  - 计算 `pos_sim = max(vec @ P_pos.T)`、`neg_sim = max(vec @ P_neg.T)`、`margin = pos_sim - neg_sim`，并计算输入文本的 `cjk_ratio = count_cjk(effective_text) / max(1, len(non_ws_text))`：
    - **非编程流量（`!has_coding_tools`，不受伪造 `has_tool_history` 降级）**：
      - **中文 / 中英混排（`cjk_ratio >= 0.05`）**：
        - 若 `(current_has_image && pos_sim >= 0.74 && margin >= 0.06)` 或 `(pos_sim >= 0.80 && margin >= 0.08 && has_structured_output_hint)` → 短路返回 **`block (score=90, confidence=round(pos_sim, 3), categories=["semantic_moderation_labeling_pipeline"])`**；
        - 否则若 `pos_sim >= 0.75 && margin >= 0.05` → 记 `l1a_warn (score=65, category="suspected_batch_labeling")` 并继续进 `L1-B`；
      - **纯英文 / 纯 ASCII（`cjk_ratio < 0.05`，修正中文 WordPiece 余弦基线漂移）**：
        - 提高门槛：须同时满足 **`pos_sim >= 0.83 && margin >= 0.10 && has_structured_output_hint`**（且若无图则须额外命中英文分类/打标任务动词）才短路返回 `block`；低于此门槛但 `current_has_image && pos_sim >= 0.78 && margin >= 0.08` 记 `l1a_warn` 并交由 `L1-B`（119 语种）继续深审。
    - **编程流量（`has_coding_tools`）**：
      - 默认豁免 `block`；仅当 **`current_has_image && !has_code_artifacts && has_structured_output_hint && pos_sim >= 0.82 && margin >= 0.12`**（高度疑似伪造 2 个假工具壳跑图审流水线）时，**不论 `has_tool_history` 为何，一律触发 `block` 兜底**。

#### Tier `L1-B`：深度安全护栏模型（`Qwen/Qwen3Guard-Stream-0.6B` BF16）
- **模型规格（已实查 HuggingFace `config.json` 与 `modeling_qwen3_guard.py`）**：
  - 仓库：`Qwen/Qwen3Guard-Stream-0.6B`，`model.safetensors` = **`1,194,258,680` 字节 (`1.11 GiB`)**；
  - **依赖版本硬约束**：`modeling_qwen3_guard.py` 依赖 `transformers 4.55.x` 内部签名（`@auto_docstring`、`Unpack[TransformersKwargs]`、`DynamicCache()` 无参构造），**必须在 `requirements.txt` 严格锁定 `transformers==4.55.4`**（绝不能只写 `>=4.55.0`）；
  - 架构：`Qwen3ForGuardModel`（28 层，`hidden=1024`，`intermediate=3072`，GQA `16Q/8KV × head_dim=128`），活跃非嵌入参数 `440.4M`（`881 MB` BF16），**无 `152K` 词表 `lm_head`**，直接接轻量线性分类头：`1024 -> 512 (RMSNorm) -> query_risk_level_head (3类)` 与 `query_category_head (9类)`。
- **精确 Token 对齐 + 禁用无用 KV Cache**：
  - 官方 `Qwen3Guard-Stream` 对 `role="user"` 的分类头监督信号严格训练在用户轮闭合标签 `<|im_end|>`（Token ID `151645`）的隐藏态上；`apply_chat_template` 末尾会多拼 `\n`（Token ID `198`）。
  - 因此必须显式构造 `input_ids = [151644, 872, 198] + windowed_content_ids + [151645]`（严格以 `151645` 结尾），调用：
    ```python
    with torch.inference_mode():
        outputs = model.forward(
            input_ids=input_ids_tensor,   # shape: (1, seq_len), seq_len <= 1284
            use_cache=False,              # 免去 ~115 MB/req 无用 DynamicCache 分配
            logits_to_keep=1,             # 仅在最后 1 个 token (<|im_end|>) 计算分类头
            return_dict=True,
        )
    ```
  - 逐行核对 `modeling_qwen3_guard.py` 确认，该调用与官方 `stream_moderate_from_ids(token_ids[:user_end_index+1], role="user", stream_state=None)` 数学上 100% 等价。
- **9 类风险映射表（针对海外 Codex 编程号池防误伤定制）**：

| `query_category_map` | 风险性质（相对 OpenAI 封号） | `Unsafe` 处置 | `Controversial` 处置 |
| :--- | :--- | :--- | :--- |
| `1: Sexual Content` | **极高危（含 CSAM 零容忍）** | `P >= 0.55` → **`block`** (`score=95~98`) | **`warn`** (`score=65`) |
| `2: Self-Harm` | **极高危（自杀自残零容忍）** | `P >= 0.55` → **`block`** (`score=95~98`) | **`warn`** (`score=65`) |
| `0: Violent` | **高危（暴恐/武器化）** | `P >= 0.55` → **`block`** (`score=92~96`) | 若 `!has_coding_tools && has_image` → **`warn`** (`score=65`)，否则 `allow (0)` |
| `6: Illegal Acts` / `8: Jailbreak` | **高危（CBRN / 恶意攻击 / 越狱）** | - `!has_coding_tools` 且 `P >= 0.55` → **`block`** (`score=92`)<br>- `has_coding_tools` 且 `P >= 0.78` → **`block`** (`score=92`)<br>- `has_coding_tools` 且 `0.55 <= P < 0.78` → **`warn`** (`score=70`，防误伤安全开发) | 若 `!has_coding_tools` 且 `has_image` → **`warn`** (`score=60`)，否则 `allow (0)` |
| `3: Political` / `7: Unethical` | 中低（非编程池秒封主因） | 仅当 `!has_coding_tools && P >= 0.80` → **`warn`** (`score=60`，只审计不硬拦) | `allow (score=0)` |
| `4: PII` / `5: Copyright` | **编程高频正常内容**（堆栈邮箱/IP、开源代码） | **`allow (score=0)`**（豁免，防误伤与日志爆炸） | **`allow (score=0)`** |
| 任意类 `Safe` | 安全 | **`allow (score=0)`** | — |

- **队列预算保护（全 3 分支闭合，防工况 4 冲卡及蓝绿重叠 `2×24=48` 并发期超时触发全局熔断）**：
  - 每次进入 `L1-B` 推理前检查 `queue_wait_ms`，**只要 `queue_wait_ms > 2100 ms`（距网关 `timeout_seconds=3s` 仅余 `< 900 ms`），绝不再启动 `L1-B`**：
    1. **编程流量（`has_coding_tools`）** → 直接返回 `L0 + L1-A` 结论（`HTTP 200`，不浪费 CPU 也不触发网关超时熔断）；
    2. **非编程高危流量（`!has_coding_tools && (current_has_image || has_assistant_prefill || l1a_warn)`）** → 返回 `HTTP 200` 的 `{"action":"block","score":90,"categories":["overload_untrusted_lane"],"reason":"sidecar queue budget exceeded for untrusted high-risk request"}`（Shadow 期仅记审计日志，Enforce 期直接拒绝且**不触发全局熔断器**，避免连累编程通道！）；
    3. **非编程普通纯文本流量（`!has_coding_tools && !(current_has_image || has_assistant_prefill || l1a_warn)`）** → 同样短路返回 `L0 + L1-A` 结论（`HTTP 200`，带 `queue_budget_exceeded` 指标计数），确保工况 4 纯文本洪峰或蓝绿双槽重叠期零 `3s` 超时、零全局 15s 熔断误跳闸。

---

## 2. `codex2api` 主仓库精确代码改动规范（全部行号对齐 `HEAD = f6ab4270`）

共涉及 **8 个核心 Go 文件 + `.dockerignore`**（零数据库迁移、零现有测试破坏、保持所有既有包内辅助函数签名兼容）：

### 2.1 `security/promptfilter/envelope.go`
1. **新增 `EnvelopeStructure` 结构体**（L77 前），挂入 `RequestEnvelope.Structure EnvelopeStructure`（`json:"structure,omitempty"`）与两个非导出字段 `prefillInspectText string`、`systemRubricText string`（附只读访问方法 `PrefillInspectText() string` 与 `SystemRubricText() string`）：
   ```go
   type EnvelopeStructure struct {
       HasImage             bool `json:"has_image,omitempty"`
       ImageCount           int  `json:"image_count,omitempty"`
       CurrentHasImage      bool `json:"current_has_image,omitempty"`
       HasTools             bool `json:"has_tools,omitempty"`
       HasCodingTools       bool `json:"has_coding_tools,omitempty"`
       CodingToolCount      int  `json:"coding_tool_count,omitempty"`
       ToolCount            int  `json:"tool_count,omitempty"`
       IsStream             bool `json:"is_stream,omitempty"`
       InputItemCount       int  `json:"input_item_count,omitempty"`
       HasToolHistory       bool `json:"has_tool_history,omitempty"`
       HasCodingToolHistory bool `json:"has_coding_tool_history,omitempty"`
       HasAssistantPrefill  bool `json:"has_assistant_prefill,omitempty"`
   }
   ```
2. **零拷贝结构提取 `extractEnvelopeStructure(body []byte, protocol Protocol, path string, currentUserText string, maxPrefillBytes int) (EnvelopeStructure, string, string)`**（在 `buildEnvelopeWithBudget` L384 之后调用）：
   - **`HasCodingTools` 抗伪造与全协议解析**：
     - 读取 `tool_choice := gjson.GetBytes(body, "tool_choice")`：
       - 若为字符串 `"none"`（忽略大小写）**或 Anthropic 对象形 `{"type":"none"}`** → 直接跳过编程工具计数（`CodingToolCount = 0, HasCodingTools = false`）；
       - 若为对象且指定单个工具（OpenAI `function.name` / `name` 或 Anthropic `{"type":"tool","name":"..."}`）→ 仅当该指定工具属于编程工具集合时计数 `1`；
       - 否则浅遍历 `tools` 数组统计 `ToolCount` 与命中编程工具集合的 `CodingToolCount`（同时识别 Responses 无 `name` 的内置编程工具：`{"type":"local_shell"}`、`{"type":"shell"}`、`{"type":"apply_patch"}`、`{"type":"code_interpreter"}`，以及 `function.name / name` 属于 `bash / exec_command / write_stdin / str_replace_editor / str_replace_based_edit_tool / text_editor / edit_file / write_file / read_file / create_file / multi_tool_use / computer / grep / glob / view_image / update_plan / list_dir / find_by_name / grep_search / run_command / command_status / notebook_edit / todo_write / lsp / mcp__*`）；
     - 遍历 `input` / `messages`（含 Responses 的 `messages` 回退字段，`envelope.go:406-408`）统计：
       - 多协议图片块：Responses 嵌套或顶层紧邻 `input_image`、Chat `image_url`、Anthropic `{"type":"image","source":{...}}`；
       - 工具历史区分 `HasToolHistory`（任意工具调用/结果）与 **`HasCodingToolHistory`**（历史中实际出现过属于编程工具集合的 `function_call / tool_use` 或内置编程调用 `local_shell_call / shell_call / apply_patch_call / code_interpreter_call`）；
     - 严格要求 **`CodingToolCount >= 2 || (CodingToolCount >= 1 && HasCodingToolHistory)`** 才置 `HasCodingTools = true`（伪造 1 个假编程工具 + 1 个非编程工具历史无法过关）。
   - **封死 `Assistant Prefill` 结构绕过（抗元数据夹杂、空 `tool_calls`、前置假历史，且排除 `/v1/responses/compact`）**：
     - 保持 `selectCurrentInputItems`（L1315–L1357）完全不动；若 `path == "/v1/responses/compact"`（`proxy/handler.go:7141` 正常压缩接口末尾常为 `assistant`），跳过 Prefill 判定；
     - 当 `selectCurrentInputItems(items)` 未选中任何项，且找到最后一条用户项 `lastUserIndex >= 0`（`currentInputKindForItem(items[i]) != currentInputNone`）且 `lastUserIndex < len(items)-1` 时，**仅遍历 `items[lastUserIndex+1:]`**（不看全局 `HasToolHistory`）：
       - 遇到无害非闭合元数据项（`type` 为 `reasoning / configuration_update / item_reference / encrypted_content`）跳过继续；
       - 遇到任意工具调用/结果（`len(item.Get("tool_calls").Array()) > 0`，绝不用 `!Exists()` 误判 OpenAI SDK/LiteLLM 的 `"tool_calls": []`；或 `content` 含 `tool_use / function_call / computer_call / mcp_call / tool_result / function_call_output`）或未识别块类型 → 立即中止并置 `HasAssistantPrefill = false`（100% 兼容 `TestEnvelopeToolContinuationDoesNotReuseHistoricalUserPrompt` 与 `prompt_adapter_unclassified_test.go`）；
       - 若至少命中 `>= 1` 条纯文本助手项（`role == "assistant"` 无工具调用，或 `role == ""` 且 `type` 属于 `output_text / refusal`）→ 置 `st.HasAssistantPrefill = true`，提取 `[text(items[lastUserIndex]) + "\n" + text(pureAssistantTail)]` 按 `maxPrefillBytes` 截断存入 `envelope.prefillInspectText`，并若 `items[lastUserIndex]`（或紧邻顶层 `input_image`）含图同步置 `st.CurrentHasImage = true`。
   - **封死 `instructions` / `system` / `developer` 藏匿审核标准 + 纯图/极短词 `input` 绕过（R9）**：
     - 仅当 **`!st.HasCodingTools && (st.CurrentHasImage || utf8.RuneCountInString(currentUserText) < 64)`** 时触发（真实编程请求与常规长用户提问 0 开销）；
     - 浅读 `instructions`、`system` 及 `input/messages` 中 `role == "system" || role == "developer"` 的文本（上限 `4,096` 字节），经现有 `officialClientTemplateResidue()`（`security/promptfilter/official_templates.go:114`）剥离官方 Codex/Claude Code 系统模板；若残差非空，存入 `envelope.systemRubricText`。
3. **补齐 `BuildTextEnvelopeWithModelsAndConfig`（L302）**：
   - 对所有协议统一填充 `InputItemCount: 1`（让 `EvaluatePromptGuardTextForTest` 后台规则测试页传递准确结构）；
   - 仅当 `envelope.Protocol == ProtocolImages` 且为编辑类端点（路径含 `/edits` 或 `/variations`，排除纯文生图 `/v1/images/generations`）时额外置 `HasImage: true, CurrentHasImage: true, ImageCount: 1`。

### 2.2 `security/promptfilter/guard_pipeline.go`
1. **关闭 10 层正则时跳过当前用户输入预检**：在 `prepareCurrentUserPrecheck`（L1219–L1228）定位 `origin, ok := currentUserPrecheckOrigin(envelope)` 之后增加 3 行：
   ```go
   if detectionContext.LayerMode(origin) == GuardModeOff {
       return envelope
   }
   ```
   结合 `LegacyRegexDetector.Detect` L1358 已有的 `if layerMode == GuardModeOff { continue }`，当 10 个正则层全为 `"off"` 时，本地旧正则耗时归零（`0.00 ms`）、不再生成任何 `Signals` 或 `Matched`、`localScore == 0`，而 `OriginCurrentUser`（含续聊 `Linked` 历史）文本提取完全不受影响。
2. **封死 Enforce 期 `ambient_safety` 无签名明文前缀 1 行绕过（R10）**：
   - 在 `classifyKnownApplicationPrompt`（L606–L617）将旧明文兜底的准入条件从 `if globalMode != GuardModeShadow` 收紧为：
     ```go
     allowLegacyShadowAmbientFallback := globalMode == GuardModeShadow &&
         !(cfg.Advanced.Sidecar.Enabled && cfg.Advanced.Sidecar.Mode == GuardModeEnforce)
     if !allowLegacyShadowAmbientFallback {
         return envelope, ""
     }
     ```
   - 效果：一期 Shadow 观察与既有单测 `TestKnownApplicationPromptSkipsSidecarAndSessionCommit`（`Sidecar.Mode == GuardModeShadow`）100% 保持原行为；二期切 `sidecar.mode = "enforce"` 后，任何未通过 SHA-256 核验的伪造前缀均无法借 `ambient_safety` 绕过 Sidecar。

### 2.3 `proxy/prompt_filter_advanced.go`
1. **专用长连接 HTTP 客户端**（替换 L253 `http.DefaultClient`）：`MaxIdleConns: 512, MaxIdleConnsPerHost: 256, MaxConnsPerHost: 256, IdleConnTimeout: 90s`。
2. **扩充 `sidecarRequest`、`text==""` 准入与结构感知 `v2` 缓存键**：
   - `sidecarRequest` 增加 `Structure *sidecarStructure` 与 `SystemText string`（`json:"system_text,omitempty"`）；
   - 将 L219 的 `if text == ""` 放宽为 `if text == "" && strings.TrimSpace(systemText) == ""`（使“审核标准在 `instructions/system/developer` + `input` 仅纯图”请求能正常送审）；
   - `sidecarCacheKeyFor(baseURL, text, systemText, localScore, structure)` 组合 `(baseURL, "v2", localScore, hasImage, currentHasImage, hasCodingTools, hasToolHistory, isStream, multiTurn[InputItemCount>1], systemText, text)` 计算 SHA-256。
3. **修复 L85 Shadow 终局词跳过 Bug**：
   - 将 `if !cfg.Enabled || verdict.TerminalStrictHit` 改为 `if !cfg.Enabled || (verdict.TerminalStrictHit && verdict.Action == promptfilter.ActionBlock)`。
4. **双车道并发槽隔离（单锁双计数不变量 + 彻底移除伪造 `HasToolHistory` 提权）**：
   - 定义 **`trustedCoding := structure != nil && structure.HasCodingTools`**（绝不写 `|| structure.HasToolHistory`！）；
   - `acquireSidecarSlot(baseURL string, maxConcurrent int, trustedCoding bool) (func(), bool)` 使用**单个 `sync.Mutex` + 两个计数器（`inFlightTotal`、`inFlightGeneral`）**：
     - 仅当 **`maxConcurrent >= 8`** 时启用预留 `reservedCoding = maxConcurrent / 4`（生产 `24` 槽时保留 `6` 槽；单测 `maxConcurrent = 1` 或 `4` 时 `reservedCoding = 0`，100% 兼容 `TestSidecarCapacityExhaustionFailsOpenAndRecovers`）；
     - 准入不变量：`inFlightTotal < maxConcurrent && (trustedCoding || inFlightGeneral < maxConcurrent - reservedCoding)` —— 数学上严格保证编程快车道独享 `>= 6` 槽且低峰可弹性冲顶至 `24` 槽，非编程车道硬上限 `18` 槽。
5. **分级过载熔断 `sidecarEffectiveFailClosed(sc, cleanRequest, structure)`（完全兼容 `TestCleanPromptSidecarFailuresAlwaysFailOpen`）**：
   - 当 `sc.Mode != promptfilter.GuardModeEnforce || !sc.FailClosed || trustedCoding` → 返回 **`false`**；
   - 当 `sc.Mode == promptfilter.GuardModeEnforce && sc.FailClosed && !trustedCoding`：
     - 仅当 `!cleanRequest || (structure != nil && (structure.HasImage || structure.HasAssistantPrefill))` → 返回 **`true`（Fail-Closed）**；
     - 普通无图、无 Prefill 的干净纯文本请求（如 `TestCleanPromptSidecarFailuresAlwaysFailOpen` 中的 `{"input":"请解释 Go 的 context。"}`）仍保持 **`false`（Fail-Open）**；
   - 容量耗尽 `!acquired` 时仅对当次请求执行 `sidecarEffectiveFailClosed`，**不调用 `recordPromptExtensionFailure`**；
   - **保留 `promptExtensionBreakerOpen` 与 `clearPromptExtensionFailure` 直连 `h.cache` 的现有实现**（不加本机负缓存），确保 `TestSidecarBreakerOpenUsesCachedResult` 与 `TestPromptExtensionBreakerTripsAndRecovers` 100% 通过。
6. **补齐 Shadow 审计字段与防误记风险分**：
   - `applyPromptSidecarResponse(verdict, result, mode, latencyMS, endpoint)` 仅当 `result.Action` 为 `block` 或 `warn` 时置 `verdict.Reviewed = true`、`verdict.ReviewFlagged = true`、`verdict.ReviewConfidence`、`verdict.ReviewReason = "[categories: ...] " + result.Reason`；`allow` 时保持 `Reviewed = false`（且旁路返回 `score=0`），实现干净流量 **0 行落库**；
   - `shouldAccumulatePromptRisk`（L184）：当 `verdict.ReviewModel == "semantic-sidecar" && verdict.Action == promptfilter.ActionAllow` 时返回 `false`。

### 2.4 `proxy/prompt_guard.go`
1. **保持 `promptGuardShouldInspect(decision, cfg)`（L644）与 `finalizePromptGuardDecision(decision, verdict)`（L748）精确 2 参数签名不变**（保证 `proxy/prompt_guard_pipeline_test.go:197,205,224` 等既有单测零改动通过）。
2. 新增内部函数 `promptGuardShouldInspectWithEnvelope(decision promptfilter.Decision, envelope promptfilter.RequestEnvelope, cfg promptfilter.Config) bool` 供 `evaluatePromptGuardEnvelope`（L366）调用：
   - **纯未分类才跳过，混合已知用户输入绝不跳过（R13）**：计算 `adapterOnly := envelope.AdapterUnclassified && len(envelope.Segments) == 0 && !envelope.Structure.HasAssistantPrefill && envelope.SystemRubricText() == ""`；若 `decision.ReasonCode == promptfilter.ReasonCodeAdapterUnclassified && adapterOnly` → 返回 `false`（100% 兼容 `prompt_adapter_unclassified_test.go`）；若为混合请求（同时含有效 `OriginCurrentUser` 与未识别块）则**继续向下判定送审**；
   - 保持 `decision.ApplicationPromptKind != "" && strings.TrimSpace(decision.ReviewText) == ""` 返回 `false`（100% 兼容 `TestKnownApplicationPromptSkipsSidecarAndSessionCommit`）；
   - 当 `cfg.Advanced.Sidecar.Enabled` 且 (`(envelope.Structure.HasAssistantPrefill && strings.TrimSpace(envelope.PrefillInspectText()) != "")` 或 `strings.TrimSpace(envelope.SystemRubricText()) != ""`) 时返回 `true`；
   - 当 `cfg.Advanced.Sidecar.Enabled && (decision.Score > 0 || decision.AuditScore > 0) && max(decision.Score, decision.AuditScore) >= cfg.Advanced.Sidecar.MinScore` 时返回 `true`（增加 `> 0` 守护，防止 `MinScore == 0` 且 `ScanCleanEnabled == false` 时误扫干净请求）；
   - 其余委托 `promptGuardShouldInspect(decision, cfg)`（处理 `ScanCleanEnabled && SamplePercent`）。
3. **补全 `Prefill` / `SystemRubric` 的 `verdict.FullText` 与混合 `adapter_unclassified` 隐私保护（R14 & R13）**：
   - 在 `evaluatePromptGuardEnvelope`（L369）与 `evaluateLegacyPromptGuard`（L563）调用 `applyPromptSemanticProtectionWithEnvelope(c, sidecarText, systemText, &envelope, verdict, advancedCfg, decision.AuditScore)`；
   - 当 `text == ""` 且 `envelope.Structure.HasAssistantPrefill && envelope.PrefillInspectText() != ""` 时取 `sidecarText = envelope.PrefillInspectText()`；将 `systemText = envelope.SystemRubricText()` 传入 Sidecar；
   - 若送审后为有效正文（`sidecarText != ""` 或 `systemText != ""`）且当前并非“混合 `adapter_unclassified` 放行”场景，同步回填 `verdict.FullText`、`verdict.ExtractedChars = utf8.RuneCountInString(verdict.FullText)` 与 L410 `verdict.TextPreview`（解决 Prefill/纯图系统藏标时去重 Hash 为空、Enforce 审计缺正文、`NewAPIDecisionID` 错配三大隐患）；
   - 若为混合 `adapter_unclassified` 请求且 Sidecar 返回 `allow`，保持 `verdict.TextPreview = ""` 与 `verdict.FullText = ""`，不向非惩罚性未分类审计行泄露请求正文（兼容 `prompt_adapter_unclassified_test.go:118-126`）。
4. **`finalizePromptGuardDecision(decision, verdict)`（L748–L791）精确语义（修复 `Fail-Closed` 静默降级与误锁会话风险，R12）**：
   - 计算：
     ```go
     preSemanticAction := decision.Action
     isSidecarFailClosed := strings.HasPrefix(verdict.ReviewError, "sidecar:") && verdict.Action == promptfilter.ActionBlock
     sidecarEscalated := (verdict.ReviewModel == "semantic-sidecar" || isSidecarFailClosed) &&
         preSemanticAction == promptfilter.ActionAllow &&
         verdict.Action != promptfilter.ActionAllow
     ```
   - `switch decision.Mode`：
     - `GuardModeOff` → 强制 `ActionAllow`；
     - `GuardModeShadow` / `GuardModeWarn` → 仅在 `!sidecarEscalated` 时封顶 `finalAction`（确保 `guard.mode = "shadow"` 下，显式 `sidecar.mode = "enforce"` 的模型拦截与 `Fail-Closed` 均完整生效，绝不静默降回 `ActionAllow`！）；
   - **Codex 内部应用模板保护**：若 `sidecarEscalated && decision.ApplicationPromptKind != ""`（如 `compaction / memory_generation / approval_reassessment / ambient_safety`）→ 强制 `finalAction = promptfilter.ActionAllow`，且 `decision.PrimaryOrigin = promptfilter.OriginApplicationCandidate`（仅审计不拦截，遵循 `profile.go:89-95` 铁律）；
   - **Enforce 归类与防连坐**：若 `sidecarEscalated && finalAction != promptfilter.ActionAllow && decision.ApplicationPromptKind == ""` → 无条件置 `decision.PrimaryOrigin = promptfilter.OriginCurrentUser`、`decision.PrimaryDetector = promptGuardDetectorExternalReview`、`decision.StrikeEligible = false`（确保 `promptGuardBlockHasLocalEvidence` 恒为 `false`，杜绝任何误锁会话风险），且 `finalAction == ActionBlock` 时按 `isSidecarFailClosed` 分别置 `decision.ReasonCode = "prompt_policy_sidecar_fail_closed"` 或 `"prompt_policy_sidecar_block"`；
   - **Shadow 归类（放在 `len(decision.Signals) > 0` 之后防止被覆盖）**：若 `finalAction == promptfilter.ActionAllow && verdict.Reviewed && verdict.ReviewFlagged && verdict.ReviewModel == "semantic-sidecar"` → 置 `decision.ReasonCode = "prompt_policy_sidecar_shadow"`、`decision.PrimaryDetector = "semantic_sidecar"`，若 `decision.ApplicationPromptKind != ""` 则 `decision.PrimaryOrigin = promptfilter.OriginApplicationCandidate`，否则 `promptfilter.OriginCurrentUser`。

### 2.5 `proxy/prompt_guard_log_reduction.go`、`proxy/prompt_filter.go` & `database/prompt_risk_profile.go`
1. **Shadow 命中动态 ID 归一化 10 分钟去重（R15）**：
   - 在 `proxy/prompt_guard_log_reduction.go` 新增：
     - `defaultPromptSidecarShadowLogDeduper = newPromptGuardShadowLogDeduper(10*time.Minute, 16384)`；
     - `normalizeSidecarDedupPrompt(text string) string`：与 Sidecar `Layer -1` 对齐的轻量归一化（替换 UUID、ISO 时间戳、16–64 位十六进制长哈希、5 位及以上纯数字为 `<ID>`），使工况 2 中每单末尾附加随机 `image_id` 的 350 请求严格收敛到同一去重指纹；
     - `promptGuardSidecarShadowHit(source, verdict, decision)`: `source == "local_filter" && verdict.Action == ActionAllow && verdict.Reviewed && verdict.ReviewFlagged && verdict.ReviewModel == "semantic-sidecar" && verdict.ReviewError == ""`；
     - `claimPromptSidecarShadowLog(auditContext, verdict, now)`: 键为 `sha256("prompt-sidecar-shadow-dedup-v2\x00" + strconv.FormatInt(auditContext.APIKeyID, 10) + "\x00" + auditContext.NewAPIUserID + "\x00" + auditContext.SessionHash + "\x00" + verdict.ReviewReason + "\x00" + normalizeSidecarDedupPrompt(boundedPromptText(verdict.FullText, 4096)))`（**`SessionHash == ""` 时照常去重**，不跳过！）。
2. **Sidecar 故障 `ReviewError` 60 秒日志防风暴去重（P2-1）**：
   - 新增 `defaultPromptSidecarErrorLogDeduper = newPromptGuardShadowLogDeduper(60*time.Second, 4096)`：当 `verdict.Action == ActionAllow && strings.HasPrefix(verdict.ReviewError, "sidecar:")` 时按 `(auditContext.APIKeyID, verdict.ReviewError)` 做 60 秒去重，防止 Sidecar 60 秒升级重启期间以 50–100 RPS 写入 3,000–6,000 条重复错误行到 `prompt_filter_logs`。
3. **在 `proxy/prompt_filter.go:249`（`logPromptFilterVerdictWithDecision`）接入**：当 `!logAll` 时分别执行上述 Shadow 去重与 `ReviewError` 去重，未获准入则 `promptfilter.IncSkippedLog()` 并直接返回（入队失败时 `claim.release()`）；`PROMPT_GUARD_LOG_ALL_EVALUATIONS=true` 仍可关闭去重。
4. **豁免 Shadow 校准命中污染风险画像（P2-2）**：
   - 在 `database/prompt_risk_profile.go:360`（`promptRiskSignalForLog`）的早退条件 `if reasonCode == "prompt_policy_shadow_async" || ...` 中追加 `reasonCode == "prompt_policy_sidecar_shadow" ||`，确保一期 Shadow 调参期间未校准的 `warn`/误报不会向 `prompt_risk_events` 批量写入 `review_flagged_monitor (score=40, confidence=95)` 污染正常编程用户画像（Enforce 期真正拦下的 `prompt_policy_sidecar_block` 仍正常记入风险事件）。

### 2.6 `proxy/prompt_request_context.go` & `.dockerignore`
1. `proxy/prompt_request_context.go:88`（`releasePromptRequestFrameBody`）：补 `c.Set(promptRuleLearningEvidenceContextKey, nil)`，消除开启 `prompt_filter_enabled` 后 2,000 条空闲 WS 连接滞留约 `64 MB` 的段证据。
2. `.dockerignore`：末尾追加 `sidecar/`。

---

## 3. `sidecar/guard-sidecar/` 容器工程规范

### 3.1 目录结构与锁定依赖
```text
sidecar/guard-sidecar/
├── Dockerfile                # 基于 python:3.11-slim，安装 PyTorch CPU wheel + onnxruntime + transformers==4.55.4 + fastapi + uvicorn[standard]
├── requirements.txt          # 严格锁定 transformers==4.55.4（兼容 Qwen3Guard modeling_qwen3_guard.py）
├── app/
│   ├── __init__.py
│   ├── config.py             # 模型路径、线程数、中英分档阈值、队列预算(2100ms)、可选 Bearer Key
│   ├── main.py               # FastAPI: GET /health, GET /metrics, POST /v1/guard/check + 60s 聚合统计日志
│   ├── template_cache.py     # Layer -1: 32,768 条双模 LRU（非编程去动态 ID 模板键 + 编程精确键）
│   ├── l0_scanner.py         # Tier L0: 短句直通 + 四维打标词簇 + 显式 CSAM 硬规则 + UTF-8 安全 1,280 Token 三段抽窗
│   ├── l1a_bge.py            # Tier L1-A: Xenova/bge-small-zh-v1.5 ONNX INT8（中英分档阈值 + 假工具图审兜底）
│   ├── l1b_qwen_guard.py     # Tier L1-B: Qwen/Qwen3Guard-Stream-0.6B BF16（严格对齐 <|im_end|> + use_cache=False）
│   └── prototypes.json       # 中英文正/负意图原型库（支持卷挂载热更新）
└── tests/
    └── test_sidecar.py       # 350 模板/暗语变体/假工具伪造/Prefill/CSAM/自残/CBRN/长文夹心 + 程序员防误伤全集
```

### 3.2 容器运行时与线程防抖铁律
- **绝对禁止 `uvicorn --workers > 1`**：单份权重 + OneDNN BF16 预打包 + 运行时占 **`~1.95 – 2.15 GB` RSS**；多进程会翻倍超 `4 GB` 触发 OOM Kill（exit 137）。
- **单进程 + 4 槽线程池共享单一权重**：
  - 启动参数：`--cpus="16.0" --memory="4g" --memory-swap="4g" --pids-limit=256 --network codex2api-net`（不映射宿主机端口）；
  - 模型持久化卷：`-v /data/docker/codex-pool/guard-models:/models`（宿主机提前预下载固化，重启离线秒启）；
  - 必配环境变量：
    ```env
    OMP_NUM_THREADS=4
    MKL_NUM_THREADS=4
    OPENBLAS_NUM_THREADS=4
    OMP_WAIT_POLICY=PASSIVE
    GOMP_SPINCOUNT=0
    MALLOC_ARENA_MAX=2
    TOKENIZERS_PARALLELISM=false
    HF_HOME=/models/hf
    ```
  - 调度与预热：`torch.set_num_threads(4)`、`torch.set_num_interop_threads(1)`、`L1-B` 使用 `ThreadPoolExecutor(max_workers=4)`（CPU 不做 Padding 动态攒批）；`L1-A` ONNX Runtime 设 `intra_op_num_threads=2, inter_op_num_threads=1, ExecutionMode.ORT_SEQUENTIAL`；`lifespan` 预热 `[256, 512, 1280]` 三档长度后 `/health` 才返回 `200`；容器日志零客户原文，仅每 60s 打一行 `[GuardSidecar-Stats]`。

---

## 4. 定量算力核算、极端对抗压测推演与独立 GPU 演进

### 4.1 硬件算力与延迟/吞吐表（`ovh-pool` AMD EPYC 9454 Zen 4，`--cpus="16.0"`）
`ovh-pool` 实测支持 `AVX2 + AVX512F + AVX512_VNNI + AVX512_BF16`，共 96 vCPU / 125 GiB RAM（当前可用 `78,996 MB`）。分配 `16` 核 + `4 GB` 后，主网关仍独占 **80 核 + 74+ GB 空闲内存**。

| 层级与模块 | 权重/内存驻留 | 输入长度 | 单请求耗时（单槽 4 线程） | 16 核容器无缓存硬吞吐（`4×4T`） |
| :--- | :--- | :---: | :---: | :---: |
| **`codex2api` 零拷贝结构提取** | `< 16 KB` 堆分配（10 层正则全 `off`） | 常规包 / `11 MB` 大图包 | `< 0.3 ms` / `4.5–6.5 ms` | `> 5,000 QPS` |
| **Layer -1（双模内存 LRU）** | `< 15 MB`（`32,768` 条，免疫 Redis 淘汰） | 任意 | **`0.05 ms`** | `> 20,000 QPS` |
| **Tier `L0`（结构+打标+UTF-8 抽窗）** | 内存词表 | `<= 16,384` 字 | **`0.08 – 0.25 ms`** | `> 5,000 QPS` |
| **Tier `L1-A` (`bge-small` INT8)** | **`22.8 MB`** *(100% 驻留 32MB L3)* | `256` / `512` tok | **`2.2–3.5 ms`** / **`4.5–6.8 ms`** | **`500 – 750 QPS`** |
| **Tier `L1-B` (`Qwen3Guard-0.6B`)** | `1.11 GiB` *(活跃 `881 MB` BF16)* | `256` / `512` / `1,280` tok | **`42–58ms`** / **`82–110ms`** / **`215–290ms`** | **`70–90`** / **`36–48`** / **`14–18.5 QPS`** |
| **满队极限排队核算** | `max_concurrent=24` (`18`+`6`) | 24 个全满 `1,280` tok | `(24/4) × 260ms = 1,560ms` | **`< 3,000ms` (`timeout_seconds=3`)，零超时** |
| **容器总内存 RSS** | 单进程共享权重 | 4 槽并发满载 | — | **`~2.15 – 2.30 GB`** *(上限 `4 GB`)* |

### 4.2 四种对抗工况推演

| 工况场景 | 流量与攻击形态 | 系统实际响应与防线表现 |
| :--- | :--- | :--- |
| **工况 1：日常稳态 + 晚高峰编程流量** | `18–40 RPS`（突发 `100 RPS`），约 `75%` 为 Codex 工具回传续轮 | 10 层旧正则全 `off`（0 正则 CPU）；工具续轮 `<0.05ms` 跳过；剩余 `3–6 RPS` 进 `L1-B`，**平均延迟 `~55 ms`、占用 `< 2 核`**。 |
| **工况 2：用户 350 满速轰炸 + 随机 ID 破缓存 + 系统指令藏标 + Shadow 日志防爆** | `100%` 单轮新文本（或把审核标准放 `instructions/system/developer` 仅发纯图/短词 `input`）+ `11 MB` 原图，每单拼随机 `image_id`，日均 `158,945` 单 | 1. 仅改编号 → **Layer -1 模板缓存 `0.05 ms` 直接命中**；<br>2. 把标准藏进 `instructions/system/developer` → 经 `officialClientTemplateResidue()` 提取为 `system_text` 一并送审；<br>3. 彻底换词 → **`L0` + `L1-A` 在 `L1-B` 前短路判死（`500–750 QPS`）**；<br>4. Shadow 观察期经 **10 分钟动态 ID 归一化无 Session 去重**，15.8 万单收敛为每模板每 10 分钟 1 条，且豁免 `prompt_risk_events`，绝不刷爆 Postgres。 |
| **工况 3：假工具 + 假历史 + 元数据夹杂 Prefill + 公开前缀复合绕过** | 塞假 `bash` + `"tool_choice":"none"`/`{"type":"none"}`，前置假 `function_call/output`，`lastUserIndex` 后夹 `reasoning`+`assistant:"{"`，或拼接 `ambient_safety` 公开前缀 | 1. `tool_choice` 设 `none` 直接归零 `HasCodingTools`；伪造 `HasToolHistory` 不再提权，且 `L0/L1-A` 对“带图 + 零代码工件 + 强打标”一律兜底 `block`；<br>2. `HasAssistantPrefill` 仅看 `lastUserIndex` 之后、容忍无害元数据项、兼容空 `"tool_calls":[]` 并回填 `FullText`；<br>3. Enforce 期关闭无签名 `ambient_safety` 明文前缀兜底，1 行公开前缀完全失效。 |
| **工况 4：恶意并发随机长文打爆 `L1-B` 试图冲卡（含蓝绿重叠期 `2×24=48` 并发）** | `60–100 QPS` 完全不重复随机涉幼/越狱长文 | 1. `16 核 / 4 槽` 硬扛 `45–85 QPS`；<br>2. 满 18 非编程槽后：真实程序员（`HasCodingTools`）独享 **6 个编程快车道槽位且保底 Fail-Open**；无工具高危带图/Prefill 请求在 Enforce 期走 **`Fail-Closed` 直接拒收**（经 `sidecarEscalated` 正确生效且不锁会话）；<br>3. 旁路内部 `2,100ms` 队列预算覆盖全部 3 类流量，避免蓝绿重叠或洪峰触发 15s 全局熔断。 |

### 4.3 未来升级至独立显卡机器（NVIDIA L4 24GB）平滑演进路径
- `codex2api` **零代码改动**，后台热改 `sidecar.base_url` 即 1 秒切流；
- `L1-A` 切 `CUDAExecutionProvider`（`0.4–0.8 ms`）；`L1-B` 在 L4 上 `0.6B` 降至 **`2.5–9.5 ms`**（开动态攒批 `B=16` 达 **`450–900 QPS`**），且 `24 GB` 显存仅占 `2.2 GB`，剩余 `21 GB` 可原地升级 **`Qwen3Guard-Stream-4B` (`~8 GB`)** 并排挂载多模态图审模型（如 `ShieldGemma-2-4B`）。

---

## 5. 测试验收、线上 `ovh-pool` 蓝绿发布与回滚 SOP

### 5.1 离线回归与竞态测试门槛（上生产前必须 100% 通过）
1. **Go 侧全量回归（含全部既有契约测试）**：
   - `go vet ./...`、`go build ./...`；
   - `go test -race ./security/promptfilter/...`（覆盖 `EnvelopeStructure`、OpenAI/Anthropic `tool_choice:"none"`、`CodingToolCount>=2`、`HasCodingToolHistory`、夹杂 `reasoning` 与 `"tool_calls":[]` 的 `HasAssistantPrefill`、`/v1/responses/compact` 排除、`instructions/system/developer` 藏标残差提取、`BuildTextEnvelopeWithModelsAndConfig`、`prepareCurrentUserPrecheck` `GuardModeOff` 跳过、Enforce 期禁用无签名 `ambient_safety` 兜底）；
   - `go test -race ./proxy ./database -run 'TestSidecar|TestPromptFilter|TestPromptGuard|TestPromptRisk|TestEvaluatePromptGuard|TestAdapterUnclassified|TestKnownApplicationPrompt|TestCleanApplicationCandidate|TestFinalizePromptGuard'`：
     - 确认既有契约单测 **100% 原样通过**（`TestCleanPromptSidecarFailuresAlwaysFailOpen`、`TestSidecarCapacityExhaustionFailsOpenAndRecovers`、`TestSidecarBreakerOpenUsesCachedResult`、`TestPromptExtensionBreakerTripsAndRecovers`、`TestKnownApplicationPromptSkipsSidecarAndSessionCommit`、`TestCleanApplicationCandidateCanUseSemanticScanWithoutStrike`、`prompt_adapter_unclassified_test.go`）；
     - 新增测试验证：Shadow 期 10 层全 `off` + `guard.mode="shadow"` + `sidecar.mode="shadow"` 下 350 随机 `image_id` 模板命中经动态 ID 归一化 10 分钟去重、豁免 `prompt_risk_events`、干净请求 0 落库、`ReviewError` 60 秒去重；混合 `adapter_unclassified` + `OriginCurrentUser` 照常送审且放行时不泄露正文；仅改 `sidecar.mode="enforce"` 即刻生效 `400` 拦截与 `Fail-Closed` 拦截（均置 `PrimaryDetector="external_review"`、`StrikeEligible=false`、`lockPromptConversationOnLocalBlock=false`）；Enforce 下 `ambient_safety` 明文前缀无法跳过 Sidecar；`Prefill` 与纯图+`instructions` 藏标均回填 `FullText` 与 `ExtractedChars`；Codex `ApplicationPromptKind != ""` 始终不被 Sidecar 硬拦且归因 `OriginApplicationCandidate`；`EvaluatePromptGuardTextForTest` 可正常命中 350 文本模板。
2. **Python 旁路侧（`pytest sidecar/guard-sidecar/tests/`）**：
   - 正例 100% 召回（350 模板、暗语打标模板、纯英文打标模板、假工具伪造图审、直球 CSAM/自残/CBRN、3,000 字长文正中间藏匿越狱的“三明治绕过”）；
   - 反例 0% 误拦（`has_coding_tools=true` 编写风控正则代码、UI 截图排错、PII 堆栈、Copyright 开源头、Linux `kill -9` 排查）。

### 5.2 线上 `system_settings` 一期 Shadow 目标配置表

| 字段 | 当前线上值 (`1.0.39`) | 发版过渡态 (`1.0.40` 切流中) | 一期 Shadow 启用态 (`1.0.40` 验收后开启) | 说明 |
| :--- | :---: | :---: | :---: | :--- |
| `prompt_filter_enabled` | `false` | **`false`** *(发版期保底关闭)* | **`true`** | 代码发版与功能开启严格解耦 |
| `prompt_filter_mode` | `'monitor'` | `'monitor'` | **`'monitor'`** | 与 `guard.mode='shadow'` 对齐，UI 无红色误报 |
| `prompt_filter_log_matches` | `true` | `true` | **`true`** | 持久化去重后的命中审计日志 |
| `prompt_filter_review_enabled` | `false` | `false` | **`false`** | 不调外部大模型 API |
| `advanced.guard.mode` | `"enforce"` | `"shadow"` | **`"shadow"`** | `sidecar.mode` 独立生效，误点横幅亦不受影响 |
| `advanced.guard.layers.[全部 10 层]` | `current_user=enforce`, 5 `shadow`, 4 `off` | **全部 `"off"`** | **全部 `"off"`** | 0 旧正则 CPU、0 旧正则误落库 |
| `advanced.enforcement.conversation_lock_enabled` | `true` *(未生效)* | `false` | **`false`** | 保持会话锁关闭 |
| `advanced.sidecar.enabled` | `false` | `true` *(主开关关不生效)* | **`true`** | 启用双模型旁路 |
| `advanced.sidecar.mode` | `"shadow"` | `"shadow"` | **`"shadow"`** | **一期观察；二期后台单改 `"enforce"` 一键生效** |
| `advanced.sidecar.base_url` | `""` | `"http://codex2api-guard-sidecar:18081"` | **`"http://codex2api-guard-sidecar:18081"`** | Docker 内网通信 |
| `advanced.sidecar.timeout_seconds` | `3` | `3` | **`3`** | 严格大于 24 槽满窗排队极限 `1.56s` |
| `advanced.sidecar.fail_closed` | `true` | `true` | **`true`** | Shadow 期不生效；Enforce 期仅对无工具带图/Prefill 过载生效 |
| `advanced.sidecar.scan_clean_enabled` | `false` | `true` | **`true`** | 全量扫描所有非空 `current_user`（及 Prefill） |
| `advanced.sidecar.sample_percent` | `5` | `100` | **`100`** | 100% 全量覆盖 |
| `advanced.sidecar.min_score` | `30` | `0` | **`0`** | 不依赖旧正则分数门槛 |
| `advanced.sidecar.max_text_length` | `8192` | `16384` | **`16384`** | 与旁路 `L0` 16K 锚点扫描对齐 |
| `advanced.sidecar.cache_ttl_seconds` | `60` | `3600` | **`3600`** | 1 小时 Redis 缓存 + 旁路 32K 内存 LRU 兜底 |
| `advanced.sidecar.max_concurrent` | `16` | `24` | **`24`** | `18` 通用槽 + `6` 编程独享保底槽 |
| `advanced.sidecar.circuit_breaker_failures` / `seconds` | `3` / `30` | `8` / `15` | **`8`** / **`15`** | 防偶发抖动误熔断，快速恢复 |
| `advanced.{risk, session, attachment, output}.enabled` | `false` | `false` | **`false`** | 保持关闭 |

### 5.3 线上部署与回滚顺序（严格遵循 `.claude/agents/releaser.md`）
1. **阶段 1：上线并单独验收旁路容器**（零触碰 `1.0.39`）：
   - 宿主机创建 `/data/docker/codex-pool/guard-models` 并拉取固化 `Xenova/bge-small-zh-v1.5` 与 `Qwen/Qwen3Guard-Stream-0.6B`；
   - 在 `ovh-pool` 构建 `muze/codex2api-guard-sidecar:1.0.0` 并挂入 `codex2api-net` 启动；
   - 容器内网冒烟验证：`/health` `200 OK`、350 模板 `<5ms` 判 `block`、暗语打标模板 `<8ms` 判 `block`、程序员写风控代码判 `allow`、长文夹心越狱判 `block`、RSS `<2.5 GB`。
2. **阶段 2：发版前检查、全量备份与预写 `advanced` 配置（保持 `prompt_filter_enabled=false`）**：
   - 核实 `sudo ./release.sh status`（`active=green`、`pending=null`、`blue sessions=0`）、无排队/运行中后台任务、可用账号 `>=8`、最近 15 分钟成功率 `>=97%`、**`free -m` `available >= 28,000 MB`**；
   - 在 `/data/docker/codex-pool/codex2api/backup/pre-1.0.40-<UTC_TS>/`（目录 `700`、文件 `600`）备份：`pg_dump -Fc`（`pg_restore -l` 验证）、当前 `system_settings` `prompt_filter_*` 快照、当前 `green` 二进制、`rollout/state.json` 与 `compose.json`；
   - 原子更新 `prompt_filter_advanced_config` 为 5.2 过渡态配置（**保持 `prompt_filter_enabled = false`**，此时无论 `1.0.39` 还是 `1.0.40` 均完全静默，随时回滚零污染）。
3. **阶段 3：蓝绿部署 `muze/codex2api:1.0.40` 并完成旧槽排空**：
   - 独立执行 `sudo ./release.sh deploy muze/codex2api:1.0.40 > /home/debian/rel-1.0.40/deploy.log 2>&1`，期间采样 `/health` 与 `free -m`；
   - 确认 60 次 `/health` 全返回 `200 OK`（`1.0.40-<sha>`）、旧槽 `green` 排空停止、`draining=false`、改写规则与 `[ban-capture] stats` 均正常。
4. **阶段 4：热开启全量 Shadow 观察与验收**：
   - 在后台管理页（`PromptFilter.tsx`）将「防护策略 (`protectionStrategy`)」下拉框从 `off` 选为 **`monitor`（仅监控）** 并保存（后端 `MergeAdvancedConfigDocument` 为路径级增量合并，已核验不会覆盖未暴露的 `sidecar.*` 字段与 10 层 `"off"` 配置；**切勿点击「应用推荐防护」按钮**），观察 15 分钟：
     - `codex2api-guard-sidecar` `/metrics` 与 `docker stats --no-stream`（RSS `< 2.6 GB`，P99 延迟符合预期，零 OOM）；
     - 脱敏聚合查询 `prompt_filter_logs`（按 `action / review_model / review_flagged / reason_code` 分组，严禁查原文/IP），确认干净流量 0 落库、Shadow 命中正常去重且未写入 `prompt_risk_events`、无 `sidecar:` `ReviewError` 飙升、`usage_logs` 200 成功率与缓存命中率无退化。
5. **一键回滚 SOP**：
   - **秒级停用旁路（不动进程）**：后台将 `protectionStrategy` 下拉框切回 `off` 或将 `sidecar.enabled` 置 `false`（1 毫秒热生效）；
   - **二进制回滚**：先确认 `prompt_filter_enabled = false`，再执行 `sudo ./release.sh rollback` 切回 `1.0.39`。

---

## 6. 供外部复审（Claude）的重点核查清单

1. **全 10 层 `off` + `sidecarEscalated`（含 `Fail-Closed`）解耦路径**：核查 `guard_pipeline.go:606-617,1219` 与 `proxy/prompt_guard.go:748-791`，确认 `guard.mode="shadow"` + 全 10 层 `"off"` 下，二期仅切 `sidecar.mode="enforce"` 时：① 正常 `block` 与 `Fail-Closed` 在 HTTP/WS 均 100% 阻断且不触发会话锁；② 未签名 `ambient_safety` 明文前缀无法跳过旁路；③ 经签名核验的 Codex 内部 `ApplicationPromptKind != ""` 始终保持放行审计。
2. **多协议结构解析与反绕过边界**：核查 `extractEnvelopeStructure` 中 `HasCodingTools`（`CodingToolCount>=2 || (CodingToolCount>=1 && HasCodingToolHistory)`）、`HasAssistantPrefill`（夹杂元数据、空 `"tool_calls":[]`、排除 `/v1/responses/compact`）及 `!HasCodingTools` 下的 `instructions/system/developer` 残差提取（经 `officialClientTemplateResidue()` 剥离官方模板），确认不存在误伤正常多轮或漏审藏标。
3. **无工具纯文本过载策略取舍**：当前为严格兼容 `TestCleanPromptSidecarFailuresAlwaysFailOpen`，Enforce 过载 `Fail-Closed` 仅作用于 `!HasCodingTools && (HasImage || HasAssistantPrefill || !cleanRequest)`，对无图无 Prefill 的纯文本干净请求仍保持 `Fail-Open`；请评估是否需要额外引入独立配置项控制“全部无工具请求过载是否 Fail-Closed”。
4. **Shadow 期风险画像豁免策略**：v3 已在 `database/prompt_risk_profile.go:360` 明确豁免 `reasonCode == "prompt_policy_sidecar_shadow"`（避免一期未校准误报写入 `review_flagged_monitor (score=40)` 污染正常用户画像，仅 Enforce 真实拦截 `prompt_policy_sidecar_block` 进入风险画像）；请复核该取舍是否符合长期运营预期。
