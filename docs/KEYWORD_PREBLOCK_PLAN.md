# 关键词前置拦截方案与 Mac 开发交接

**状态：设计稿，尚未实现。** 仓库基线 `778beea5`。接手者在 Mac Studio 上开发和验证 Go 网关、管理后台即可。本功能不依赖 Colab、GPU、外部审核 Key 或 Sidecar 模型。首轮只做本地开发与测试，生产启用另行确认。

## 1. 要解决什么问题

运营希望把极少数已经核实、误伤率低的业务特征短语加入拦截清单。即使普通 Guard 仍在观察、语义模型没有启用，也能阻止这次请求进入上游。正常编程、审核系统开发、策略讨论、截图理解要继续可用。判定依据是当前请求要求执行的任务，不能按某个用户、渠道、IP、客户端、请求长度或是否带图直接拒绝。

现有能力存在三个不同的边界：

- **敏感词用于发现线索。** [filter.go](../security/promptfilter/filter.go) 的 `sensitive_word` 权重为 25，`SignalOnly: true`。命中产生审计分，不直接增加执行分。把它改为强拦截会让所有历史配置立即改变含义。像“审核”“标签”“JSON”这样的普通词也会在正常开发请求中出现。
- **自定义正则适合表达上下文。** 它与内置规则一起经过评分、上下文处理、执行模式和复核。它能处理复杂意图，但运营人员只想添加一个确定短语时，不应被迫编写正则、调整阈值或开启整套强制审查。
- **完整模板指纹适合确认过的固定指令。** [现有专项方案](TEMPLATE_BLOCK_AND_REVIEW_PLAN.md) 解决了已知批量图文审核、路由和打标指令的精准匹配。一个工作流可以有多个版本，完整指令发生变化时，稳定的任务短语与输出要求可能仍然存在。关键词层用来验证这部分增量覆盖，不能把所有未命中指纹的请求视作漏拦。

**决定：新增独立的本地关键词前置策略，保留原有敏感词、正则、指纹、BGE、Qwen 和外部复核。** 只让本层的明确命中提前结束当前请求。未命中继续原流程。预期收益是减少已知目标请求进入模型及业务上游的次数；若匹配率很低，本层主要提供确定性的策略控制，不承诺明显降低整体延迟。

## 2. 灵感来自哪里，哪些行为值得借鉴

参考项目：Sub2API `v0.2.28 (r26h)`，提交 `1dfa5c9`。调查时 Windows 源码目录名 `sub2api-20261211`。从朋友提供的“前置拦截同步状态 / 审核 Key 负载”截图追到以下代码，Mac 没有参考仓库也可以按下表实现。

| Sub2API 文件（相对其仓库根目录） | 已核对的行为 | 本项目取舍 |
|---|---|---|
| `backend/internal/service/content_moderation.go` 的 `Check`、`normalizeBlockedKeywords` | 前置模式下先判关键词，命中后不调用外部模型；支持 `keyword_only`、`keyword_and_api`、`api_only`。上限 10,000 词、单词 200 字符 | 借鉴先做确定性匹配及清晰配置。词库容量由本项目实测决定，不直接复制上限 |
| `backend/internal/service/content_moderation_keyword_matcher.go` 与 `content_moderation_deep_guard.go` | 配置变更时编译多词匹配器，区分当前轮与 `ctx:` 扩展范围 | 复用现有文本提取与边界语义。首版不扫描历史对话，不引入前缀语言 |
| `backend/internal/service/content_moderation_input.go` | 按协议提取输入，区分关键词检查与外部模型送审的数据 | 网关本地只读当前有效文本，不扫描整个 JSON、图片数据和工具历史 |
| `frontend/src/views/admin/RiskControlView.vue`、`content_moderation.go` 的 `recordPreBlockSyncMetric` / `GetStatus` | 前端显示同步审核累计均值；关键词、缓存、未采样等路径可能以 0 ms 进入分母 | 单独看匹配耗时、命中量和实际模型调用数。截图里的 180 ms 不能当成 OpenAI 单次耗时或本功能验收指标 |

参考实现的三个模式控制其内容审核模块。本项目还有独立的模板、会话、身份及通用安全策略。**首版不增加“仅关键词，未命中直接放行整个请求”的全局开关。** 若只需要关键词检查，可按现有独立开关管理模型；关键词开关只改变本层，不能隐式启停其他模块。借鉴行为，不搬运参考项目代码。

## 3. 对管理员的功能契约

在“提示词过滤”现有规则配置区提供一个单独的“关键词前置拦截”区域，与原“敏感词（仅审计）”分开。初始清单为空，不从旧词表、模板指纹或历史抓包自动迁移。沿用 `prompt_filter_advanced_config` JSON 文档，建议增加一个顶层对象，无需数据库迁移。

```json
{
  "keyword_preblock": {
    "mode": "shadow",
    "phrases": ["演示专用海报质检任务甲"],
    "groups": [
      {"id": "poster-demo", "all": ["逐张裁定投稿海报", "回传版式退回原因码"]}
    ]
  }
}
```

上例仅用于无害合成测试，不能作为内置生产词表。字段名为建议契约，前后端保持一致。

| 条件 | 本层行为 | 后续流程 |
|---|---|---|
| 提示词过滤总开关关闭，或对象缺省、`off`、空清单 | 不提取、不编译、不匹配 | 完全沿用原路径 |
| `shadow` 命中 | 仅记录本层“拟拦截”，不改变原评分、动作和复核范围 | 原流程仍可自行拦截 |
| `block` 命中 | 以 `prompt_policy_keyword_block` 拒绝当前请求或当前 WS 帧 | 不调用后续语义模型、外部复核或业务上游，不分配新上游账号 |
| 任一启用模式未命中 | 不改变原判定 | 继续普通 Guard 和原有模型路由 |

`block` 和现有独立指纹拦截一样，遵循提示词过滤总开关，但不受普通 Guard 的 monitor/shadow 降级。后台启用前要明确告知“普通 Guard 处于观察模式时，关键词强拦截仍会拒绝请求”。从 `shadow` 切换到 `block` 由管理员显式执行。关闭后保留词表。

### 匹配语义

- `phrases` 为一行一个字面短语，任一完整短语命中即可。多条规则之间为 OR。`groups` 为具名组合，每条 `all` 的所有不同短语必须同时出现在**同一个候选文本段**，顺序不限。分属不同角色、不同消息或不同轮次的片段不能凑成一组。禁止把短语作为正则执行。首版不做嵌套表达式、模糊匹配、通配符或自定义脚本。
- 管理端按 `phrases` 顺序优先，其次按 `groups` 顺序展示首个命中；同一请求无论命中几条，本层只计一次。组 ID 唯一。配置与输入复用 `normalizeForScan`；英文术语按 `sensitiveWordMatchIndex` 的 ASCII 边界规则，中文按连续子串匹配。归一化丢弃的空行不算规则；词条按归一化结果去重，保留首次出现次序。组合去重后不足两个不同短语应明确拒绝保存，避免退化为单词拦截。
- 首版建议上限为单条 200 个 Unicode 字符，单词和组合内成员合计 1,000 项，每组 2～8 项。作为实现起点，先核对现有配置体积限制及基准测试。非法模式、重复组 ID、空组和超限配置返回具体字段错误，保留上一版有效配置，不静默截断。空清单和缺省值不改变历史行为。
- 使用当前用户轮直接文本、客户端当前生效的 `instructions` / `system` / `developer` 文本，以及已有图片或纯文本入口中的用户提示。保留字段来源；排除网关自己注入的指令、旧轮次、助手回复、工具参数与结果、工具定义、图片二进制、Base64 图片和密文。原始 JSON 不能作为字符串匹配目标。直接命中按字面生效，无法理解引用意图；可能出现在代码、文档或引用中的通用短语先做观察，必要时留给现有意图规则。

### 管理界面

1. 展示模式、独立警示、单词输入框、组合行编辑器、归一化去重后的条数和保存错误。保留现有敏感词输入框及说明。
2. “测试匹配”仅对未保存草稿和管理员输入的合成文本运行同一个后端匹配器。区分“本层未命中 / 拟拦截 / 强拦截”，展示来源和本地规则序号或组合 ID。测试不发送给模型，不写业务统计、不触发处罚。明确结果仅代表本层。
3. 优先使用现有审计筛选及统计组件，展示启用后的检查数、拟拦截数、实际拦截数，注明统计窗口和采集范围。若不能可靠区分本层检查次数，先提供独立命中原因和计数，避免用网关请求总数推算命中率。延迟统计应使用真实测量，区分本地匹配和外部复核。

## 4. 研发接入路径

### 4.1 顺序与边界

```text
原有身份校验、会话限制与入口约束（保持顺序）
  → 现有模板指纹检查（命中或已有故障决策时沿用原处理）
  → 本地关键词前置检查（仅 block 命中时返回）
  → 原有 Guard、敏感词、正则、Sidecar / 外部复核和调度
```

这是逻辑顺序，具体入口以当前代码为准。模板路径可能已调用 `/v1/guard/templates/check`，不能把关键词命中说成“所有网络请求为零”。验收对象是**后续模型调用、业务上游调用和新增处罚均为零**。两层同时命中时模板优先，保留 `prompt_policy_template_block`，避免双计数。Sidecar 仅模板模式或模型关闭时仍可做本地关键词匹配；既有模板不可用策略不变。

### 4.2 修改位置与容易遗漏的分支

| 位置 | 接手任务 |
|---|---|
| [advanced.go](../security/promptfilter/advanced.go)、[guard_prepared_config.go](../security/promptfilter/guard_prepared_config.go) | 跟随现有高级配置解析、合并、规范化、序列化和 `PrepareConfig` 快照。检查未知字段保留、显式清空数组、禁用后重新开启、切换配置后不复用旧匹配器。留意已有快照比较和缓存键是否涉及新字段 |
| [filter.go](../security/promptfilter/filter.go)、[blocked_template.go](../security/promptfilter/blocked_template.go)、[envelope.go](../security/promptfilter/envelope.go) | 新匹配器放在 `security/promptfilter`。先核对 `RequiresRequestText` 和现有协议提取器。优先复用已构建的原始请求文本段；确需提前提取时复用当前轮选择、角色分类与文本解析逻辑。不得拿摘要做短语查找，不得把模板专用的 3,348～45,743 字节长度门槛套给关键词。短请求也要能命中 |
| [prompt_guard.go](../proxy/prompt_guard.go) | 从 `evaluatePromptGuardWithConfig` 的模板早返回及纯文本入口入手。关键词走同一份请求配置快照，保持原有 `evaluateLivePromptTemplate` 语义。正常未命中只构建一次 envelope，不让多个入口重复扫描同一轮 |
| [prompt_filter.go](../proxy/prompt_filter.go)、[responses_ws.go](../proxy/responses_ws.go) | 对照所有 `promptTemplateBlockReasonCode` 分支，必要时共享一个“只拒绝本次请求”的判断，但保留不同原因码。核对 HTTP、Anthropic、Compact、签名请求、内部分析短路及 WS 后续帧。内部审计任务遵循既有防递归语义，不因分析样本含关键词误锁用户 |
| [newapi_policy.go](../proxy/newapi_policy.go) | 保留原始签名请求的身份验证。关键词拒绝与模板拒绝同样使用空证据和一致的事件标识；`StrikeEligible=false`。校验客户端响应与审计的决策 ID 一致，不新增会话锁、指纹冷却、用户处罚、账号黑名单或自动学习 |
| [admin/prompt_filter.go](../admin/prompt_filter.go)、[admin/handler.go](../admin/handler.go) | 检查独立图片入口 `inspectImagePromptFilter`、设置保存路径和管理端测试。图片只查文本提示。管理端匹配测试与真实入口复用同一规则语义，避免草稿触发真实业务调用 |
| [PromptFilter.tsx](../frontend/src/pages/PromptFilter.tsx)、[配置补丁测试](../frontend/src/lib/promptAdvancedConfig.test.mjs) | 沿用 `applyAdvancedPatches` 局部更新 `keyword_preblock`。验证与 `template_block_enabled`、Sidecar、复核、未知字段互不覆盖。按仓库现有语言文件补齐文案 |

### 4.3 性能与隐私

- 配置发布时规范化并编译一次。先验证当前词量下直接字面匹配的成本。`literalIndex.match` 仍然逐词 `strings.Contains`，不能假定已是线性多模式匹配。若基准显示长输入或千词清单明显退化，再评估复用 `advanced.go` 的多模式匹配能力作候选筛选，最终仍需保证英文边界和确定性顺序。不额外引入 Redis、数据库热路径、独立服务或一套结果缓存。
- 参照 `template_block` 的隔离审计语义，建议独立来源 `keyword_block`，观察单独计数。只记录必要的原因码、规则序号和来源类型；不把命中短语、正文、图片、请求头、密钥写入该层日志、客户端错误或外部模型。检查现有 `local_filter` 日志是否会生成风险事件，不能仅靠将分值设为 0 避免处罚。观察模式不改变原有其他审计策略。
- 规则使用无害合成文本开发。历史生产抓包、真实用户提示词和线上词库留在原环境，不能用于仓库测试夹具或上传 Colab。需要历史验证时另行授权在原环境离线输出脱敏统计。已知业务模板来自历史调查，不能把模板出现与具体用户身份、封号原因直接画等号。

## 5. 验收与交接清单

### 第一步：先锁定测试，再实现

| 用例 | 必须观察到的结果 |
|---|---|
| 总开关关闭、旧配置无新字段、`off`、空表 | 行为与改前一致；关闭时无新正文遍历、模型调用或词表编译 |
| 仅在原“敏感词”中配置同一短语 | 仍是 `SignalOnly`，不会因本功能变成强拦截 |
| 上例单短语；组合全命中、少一项、跨角色、跨轮次 | 只有完整短语或同段全部条件可命中；角色与历史隔离正确 |
| 中文、英文边界、空白和大小写、相同词重复、短输入和长输入 | 与约定一致；多处命中只记一次，不借用模板长度门槛 |
| 正常页面开发、审核模块单测、翻译说明、工具读取仓库、历史引用、仅图片 | 关键负样本无新增拦截；刻意包含完整强制短语的直接引用用例单独标明预期，评估是否适合启用该词 |
| `shadow`、`block`，普通 Guard 为观察，模型关闭或开启 | `shadow` 不改变原动作；`block` 命中时后续模型和业务上游调用次数均为 0，未命中仍由原策略决定 |
| 指纹与关键词同时命中、模板不可用、未命中 | 沿用指纹优先级和故障策略；只返回一个原因码，不重复计数或构造 envelope |
| HTTP Responses、Chat、Messages、Compact、纯文本及图片提示、WS 首帧和后续帧 | 保持协议错误结构；WS 拒绝当前帧后可继续正常下一帧，写失败按已有逻辑处理 |
| 签名与非签名、开关热更新、管理端草稿 | 无额外处罚、锁会话、风险事件或原文泄露，签名信息一致，草稿不发布、不写业务统计 |

参考已有 [敏感词回归](../security/promptfilter/sensitive_word_boundary_regression_test.go)、[模板 HTTP 测试](../proxy/prompt_template_block_test.go)、[模板 WS 测试](../proxy/prompt_template_ws_test.go) 和 [高级配置回写测试](../security/promptfilter/advanced_document_test.go)。实现后新增同类测试，至少执行：

```bash
go test ./security/promptfilter ./proxy ./admin -run 'KeywordPreblock|SensitiveWord|PromptTemplate|BlockedTemplate|AdvancedConfigTemplateBlock|ImageStudioPromptTemplate' -count=1
(cd frontend && node --test src/lib/promptAdvancedConfig.test.mjs && npm run typecheck)
```

对比关闭、启用未命中、启用命中三种路径，在相同机器上测 10/100/1,000 项、短文本和长文本。记录 `ns/op`、`B/op`、`allocs/op`、首次编译成本及未命中额外开销；集成测试记录分位数与上游调用次数。不要用本地 HTTP 模拟耗时推断真实模型性能。

### 第二步：交付与上线决策

1. Mac 助手交付实现差异、配置示例、通过的测试、性能对比、误伤样本分类及未解决问题。区分实测和假设。无需训练模型，也不要顺手调整外部模型、采样率或现有敏感词库。
2. 后续获得部署授权时，先保持 `off`，再用小规模、人工核验过的词表进入 `shadow`。重点对比**模板未命中时的新增候选**与正常编程误伤，统计去重后的代表案例；观察命中数不能直接作为节省的模型调用量。
3. 仅在关键回归通过、确认新增收益、误拦可接受且管理员同意后切 `block`。异常时只将 `keyword_preblock.mode` 改回 `shadow` 或 `off`，确认新快照生效、原模板和模型开关保持不变。首轮不增加新的发布流程。
