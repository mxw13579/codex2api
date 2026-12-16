# V2 可选第三方外审 CPU 本机联调协议

当前版本用 Go 网关独立检查模板指纹和 AC 关键词。以下联调仅适用于可选外审，单网关使用见[候选版启动、验证与回滚](GUARD_V2_RELEASE.md)。部署不等于激活或授权外发。

**这里描述第三方首版联调范围，不定义最终产品开关。** 产品目标和六种组合参见[五层方案](GUARD_FIVE_LAYER_DESIGN.md)。当前 `guard-v2` 联调对应「L1-A 无实际推理，L1-B 使用外审适配器」。未加载 Qwen ≠ 关闭 L1-B；当前无供应商是必需审核未完成，不是管理员明确关闭 L1-B。现有 `business`、`rules` 和模态覆盖字段不能替代两个独立模型开关及后端选择。未来新增策略语义须做版本协商，不得把旧服务返回的 `missing` 当作主动关闭。

本机联调进程不导入、初始化、预热或回退到 Qwen，不强制 BGE，不做 GPU 部署。以下仅用合成输入和模拟供应商验证，不是正式配置或外发授权。

## 获批后的启动与外审控制（单网关进程、单 Sidecar 进程）

1. V2 是唯一输入审核链路。按 [Sidecar 说明](../sidecar/guard-sidecar/README.v2.md) 启动独立回环服务。外审和 V2 管理优先使用 `PROMPT_GUARD_V2_SIDECAR_URL`，未设置才使用历史模板地址 `advanced.sidecar.base_url`。两种地址均须为受控 HTTP 回环源，`localhost` 固定至 `127.0.0.1`；配置错误不是方案 B 的降级条件。首次启动和网关重启均仅按原总开关、按 Key 范围及独立配置执行模板和关键词前置，不启动 L0 或外审。`Off` 不审核，`LocalOnly` 不外审。`PROMPT_GUARD_V2_ENABLED=true` 仅开放后台外审控制，启动、查询和保存草稿不触发供应商请求。
2. 管理员确认 `prompt_filter_enabled` 已获授权开启，核对已保存 revision、槽位与可用数量、超时。`GET /api/admin/prompt-filter/guard-v2/execution` 返回网关本进程 `enabled/active/revision/rules/l1a/l1b/degraded`。`enabled` 表示开放控制，`active` 仅表示外审已激活，不等于供应商就绪。`degraded` 为必填非负整数，累计降级请求或 WS 帧数（同一请求或帧只记一次，进程重启归零）。首版仅 L0 `off|observe|required`、业务层 `business=off`、L1-B 第三方；local、业务模型未支持。
3. **仅获准外发后**，管理员单独确认并 POST 同路径，例如 `{"action":"activate","revision":1,"rules":"observe","l1a":false,"l1b":"third_party"}`。网关复核草稿后以内部 Bearer 调用 `POST /v1/guard/v2/activate`，仅传 `{"revision":1}`。首次激活会向供应商发送固定合成文本；同版已激活幂等。仅协议、策略版本、revision 和 `ready:true` 匹配才切换，检查超时为草稿 `timeout_ms` 加 1 秒。此后新请求的业务文本及图片可能外发，`rules=off` 也不关闭外审。
4. 格式错误 400、冲突 409、总开关关闭 412、未就绪 503；激活失败不替换执行状态。总关不会触发业务审核 503，也不会自动开启。POST `{"action":"deactivate"}` 不依赖 Sidecar，仅将新请求恢复为前置，不撤销在途请求、既有 WS 或 Sidecar 绑定。变更绑定前先停用外审、排空，再重启 Sidecar、重新核对并显式激活。程序回滚依赖旧镜像及兼容配置，不提供旧引擎切换。

## 管理员槽位启停

管理前缀下 `GET/POST /prompt-filter/guard-v2/slots` 经网关回环访问 Sidecar `GET/POST /v1/guard/v2/slots`，沿用 profile 的管理员认证和内部 Bearer。以 Sidecar 为准，成功均直接返回 `generation`、`revision`、`slots`。每个槽仅含连续编号 `slot`（从 1 起，共 1–64 个）、布尔 `enabled` 和非负安全整数计数 `calls = in_flight + http_ok + failed + cancelled`。本地拒绝不计；`http_ok` 仅表示 HTTP 成功，不代表审核通过。

先 GET，再 POST 且仅传 `generation`、`revision`、`slot`、`enabled`。`generation` 是每池随机 128 位标识（32 位小写十六进制），不是凭据或密钥指纹。槽位 `revision` 独立于草稿，从 0 起，仅实际切换加一，计数变化和同值操作不递增。代次过期、停最后一个启用槽或变更将超过 2147483647 时返回 409，重新 GET 核对；格式错误 400，不可用 503，错误脱敏，响应不缓存。**停启仅本次运行有效，Sidecar 重启复位。**

## 当前联调契约

- 网关已有 `proxy/guard_v2.go` 为唯一决策协调器，新增 `newGuardV2HTTPCheck(baseURL, token string) guardV2Check`，只使用传入参数；独立传输仅本机回环，不重试、不跟随重定向。Sidecar 显式设置 `GUARD_RUNTIME_MODE=v2`（与 `template_only`、`rules_only` 隔离），沿用已有内部认证，`POST /v1/guard/v2/check`；V2 必须有内部 Bearer 认证，拒绝无密钥、未授权或非 v2 模式。禁止用供应商密钥充当内部令牌。HTTP 200 只代表成功解析，按覆盖做决策。
- 请求 JSON 必填，例：`{"protocol":"guard-v2","policy_version":"local-v2-1","request_id":"fixture-1","rules":"observe","business":"off","segments":[{"source":"current_user","text":"日历示例"}],"images":[]}`。模式 `off|observe|required`。图片为原始字节的标准 Base64 字符串数组（不接受 URL），文本与图片不能同时为空。受控上限：请求体 8 MiB，最多 256 段、总文本 UTF-8 1 MiB，最多 8 图共 4 MiB；协议、版本或输入异常一律不完整，不可静默截断。来源 current_user/system/instructions/developer/prompt/style。关联号 ASCII 安全标识，1–128 字符。首版唯一策略版本 `local-v2-1`，非该版本拒绝，不做版本猜测。
- 响应 JSON 例：`{"protocol":"guard-v2","policy_version":"local-v2-1","request_id":"fixture-1","coverage":{"rules":"pass","business":"missing","text":"pass","images":"missing","images_covered":0}}`。示例四个顶层字段及覆盖子字段全部必需。判定仅 `missing|pass|violation`，图片数为非负整数，禁止布尔冒充计数。未提供的模态、未执行、错误都不能报 pass；出现已确认图片违规可以优先拒绝但不虚填覆盖数。文本与图片各自独立，不能把聚合违规推测为两者均违规。禁止记录请求/响应、供应商原始异常或密钥。失败只返回脱敏错误。
- 仅明确服务故障时在上述响应顶层增加 `unavailable`，严格为 `"provider"`（外审）、`"rules"`（L0）或 `"both"`。对应未完成项仍须为 `missing`，保留其他层已确认结果。正常响应不带该字段；拒绝未知、重复、冲突、歧义、错版本或错关联号。单独 `missing` 不能证明故障。
- **方案 B，仅业务期，HTTP 与 WS 一致**：已确认必需违规优先拒绝；其次，非故障导致的必要材料缺失、图文仅部分覆盖或无效协议仍不可用；只有明确服务故障导致未完成才继续业务，记 `guard_v2_degraded`，不算审核通过或违规，不处罚。本地模板检查不调用 Sidecar，也不计入外审降级。无故障且必需项完整通过才算通过。
- 服务故障包括到 Sidecar 的传输失败、超时、429/5xx，以及外审不可达、超时、供应商 401/403/429/5xx、额度/并发耗尽、冷却、池或槽不可用、激活后 Sidecar 重启尚无 provider。不得把内部鉴权失败、无效请求、非法或缺项的 200、平台业务鉴权和上游错误泛化为审核故障。不重试、不换 Key、不回旧。激活探测和管理操作不适用业务降级。
- Sidecar 直接复用 `app/moderation/`，`ModerationResult` 增加 `text_verdict` 和 `images_verdict` 属性，取上述三值。`app/v2_pipeline.py` 导出 `async evaluate_v2(payload: dict, provider: ModerationProvider | None, *, status: V2Status | None = None) -> dict`，校验失败抛 `ValueError`。L0 仅代表规则层，block 才映射违规，模糊/未运行不能声称安全通过。一次调用全量覆盖，不附加上游请求。`app/main.py` 的 `SidecarState.v2_provider` 默认 None，授权探测成功后才发布执行者；未就绪时 capabilities 如实显示。`v2` 进程旧 `/v1/guard/check` 不可用。不得用外部或本地模型作隐式兜底。
- 网关保留身份/会话约束及模板、关键词优先级，客户端不能选择执行者或目标。以下为激活后的送审边界；不能表示的输入、图片、附件等显式不完整，不能把关键词提取缺失当作审核通过。拒绝只拒本次，未完成不是违规；两者均不处罚、不持久化正文。未经覆盖验证的入口不接入生产。
- 借鉴 Sub2API 分层提取直接输入的思路。本地契约区分三种审核范围，不按整份 JSON 的字段白名单决定 503；业务协议仍由网关验证。普通工具定义、调用及输出不是用户任务，不进入模板、关键词、外审或日志。
- **需审核**：保留协议允许的 `instructions`、`system`、`developer`，以及最后一次助手消息或模型调用之后的全部新用户内容。工具结果不划分新轮；混合轮仍审新文字、图片，工具续接有有效指令也须审核。
- **不适用**：仅当本轮确定只有标准纯文本工具结果且无其他适用输入时，网关标记 `not_applicable`，不调用 Sidecar。业务可继续，不计审核通过或违规。
- **不完整**：空输入、助手或未闭合调用结尾、重复字段、未知内容块、来源歧义、无法覆盖的媒体或文件，以及原始与改写请求的范围或有效图文不一致，均按不可用处理。`previous_response_id` 不是正文或授权凭据，不能单独证明工具续接，也不免除新输入审核。
- 原请求上限 8 MiB。历史用户和助手文本仍校验结构及不支持的媒体，不占实际送审的 1 MiB、256 段预算。仅支持相应 HTTP 入口明确用户角色的当前轮内嵌 PNG/JPEG Base64 data URL，最多 8 图共 4 MiB，校验后只传图片字节的 Base64，不抓取远程资源。Compact、WS 不支持图片。超限不截断放行。
- V2 的 `GET/PUT /v1/guard/v2/profile` 保持原路径，PUT 仅收 `revision`、`draft`。默认进程内保存；仅配置 `GUARD_V2_PROFILE_DB` 时使用本机 SQLite，成功响应在原四字段外增加 `storage: "sqlite"`。无效输入 400，版本冲突 409，存储故障固定脱敏 503，不回退、不写穿。保存或恢复均不启用供应商。
- `SidecarState` 可显式注入 `V2SendBindings`，默认空。单项目绑定 1–64 个异步发送句柄，等量原子轮换只影响后续调用，不重置项目额度池、不重试；撤销后新调用未完成。无外部绑定管理接口。
- 测试以本机合成样例覆盖规则、文本、图片、混合、违规、部分、版本、超时、拒绝、取消及无模型启动。无需 GPU、模型下载、真实供应商或网络；各线程按文件归属实施，联调可启动只监听 127.0.0.1 的临时测试进程，结束必须清理。