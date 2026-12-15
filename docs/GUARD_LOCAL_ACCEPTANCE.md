# 单网关候选验收记录 · guard-local-134bab9e-rc1

2026-12-14。启动、切流前检查及回滚见[操作说明](GUARD_V2_RELEASE.md)。**结论仅限隔离候选：单进程本地模板和 AC 验收通过，不是生产放行。**

## 起点和配置

- 基线 `134bab9e3bef55588ccaeb83d4943d4c12c9b106`。从上轮 `replace/guard-v2-b-134bab9e.patch`（SHA-256 `ddc5a138e42ba2b9815eb70d6a5cb5995c26433ef28445e69b484b68d1615ebe`）在独立空树重放，逐项核对原 RC 的状态、252 个文件哈希、36 个删除项后再开发。交付的新补丁直接作用于基线，不需先应用旧补丁。
- macOS 27.2 / Apple M5 Max / arm64；Go 1.26.11、Node 26.13.0、npm 11.20.0。网关只用临时 SQLite、内存缓存、回环随机端口、空账号和合成输入。运行沙箱禁止外联。正式启动未使用 Sidecar、外审 token、第三方服务、模型、生产设置或真实请求。
- 隔离库显式保存 `prompt_filter_enabled=true`、高级配置 `template_block_enabled=true`、`keyword_preblock.mode=block`，2 个合成短语、0 个组合；环境 `PROMPT_GUARD_V2_ENABLED=false`。交付目录中的 `candidate.settings.json` 与操作说明示例一致，已实际 PUT、读回和重启核验。**配置不内置为产品默认值；空库仅启动进程不等于检查已开启。**

## 库与入口分开验收

1. **摘要级。** 对照原 RC `blocked_templates.py` 的 `_TEMPLATES` 字面量，逐一比较全部 55 个完整 SHA-256 和 38 组映射，55 个真值全命中，55 个单比特变体全未命中。按 `digest 空格 group 换行` 排序拼接的 SHA-256 为 `424c300af047e9429bd49f54b7d98e8f3d09cb49157cfd9ad82de9820bbb92a5`。空批次不计，非空批次至多一次检查、一次命中。11 类错误清单、并发计数、输入选择和归一化测试通过。独立副本移除 Go 索引时编译失败；人为漂移时一致性测试失败，重生成后与交付表逐字节一致。
2. **真实入口。** [单进程脚本](../deploy/guard-v2/local_smoke.py) 依次启动普通构建和测试专用 overlay 构建，每次只有一个网关。读取嵌入的生产 HTML 与 JS 并比对构建产物。正式库对 3348 B 合成正文未命中；仅在临时编译覆盖文件中替换一个 T01 指纹后，相同正文命中，改一字节未命中。标记后加空格满足 AC 单词边界且不改变模板摘要：双命中只拒当前请求、AC 检查数不增加；关闭模板同一输入由 AC 拒绝。短词、正常开发文本、总关、模板关和重新开启均核对了检查与命中增量。
3. **协议与状态。** `/v1/responses` HTTP、同一 WebSocket 三轮、图片生成和编辑、管理工作室生成和编辑均过。每轮完整脚本矩阵计数（模板检查/拦截，AC 检查/拦截）：正式包 `9/0，13/9`；仅测试指纹包 `9/7，6/3`。正式指纹的命中证据来自逐摘要验证，不声称重放过原模板。未命中用审核之后的空工具名 `400 invalid_parameter` 与 `400 prompt_blocked` 区分。图片拒绝不发起生成；另以 Go 入口测试验证 Messages、Chat、Compact、独立搜索、multipart、门户、按 Key 的 Off/LocalOnly、签名与脱敏审计、`prompt_policy_template_block`、无处罚、拦截时模拟上游和外审调用均为零、同一 WS 后续正常轮完成，以及 Messages 重试相同摘要去重、变化复查。
4. **隔离和升级。** 无凭据、无效旧地址不影响本地检查；另用合成内部 token 和旧地址被动监听口复核，模板检查与状态查询产生 **0 个 TCP 连接**。`source=local, healthy=true, enabled=true`，38 组/55 个指纹；外审 `enabled=false, active=false, degraded=0`，无额外审核 503。以同一临时 SQLite 验证 `baseline-134bab9e → guard-local-134bab9e-rc1 → baseline-134bab9e → guard-local-134bab9e-rc1`，每次核对 `/api/admin/health` 的版本、空账号和文件标识；旧阈值、旧地址、明确关闭、新版已保存模板与 AC 均按阶段保留。仅验证程序版本往返，不代表旧版外部依赖已就绪。
5. **界面。** Chrome 登录正式嵌入页面，检查本地就绪、组数、指纹数、初始计数 0/0 和已生效开关；模板开→关→开，每次保存并刷新，核对 AC 与旧地址未被改写，未自动探测外审。

## 性能：同一入口、串行计时

同机，`GOMAXPROCS=1`，先编译再依次执行旧版、正式版、测试 overlay 版 `BenchmarkGuardLocal`，每项 `-benchmem -cpu=1 -count=3 -benchtime=300ms`，取三轮各指标中位数。每次建 Gin 请求并调用 `InspectPromptFilterOpenAI`（`/v1/responses`），包含实际请求解析、适用检查、拒绝写回；不含网络、数据库、真实上游或日志落盘。旧版开启原本地 `block/enforce` 并断言构建一次旧审核信封，关闭远程模板、精确段缓存、异步影子辅助与外审。新版两组均实际启用 256 个合成 AC 短语、0 组合、`block`，不启用外审。旧版和仅 AC 不做模板摘要；下表“摘要”为模板+AC 路径实际非空检查次数，本组每次恰好 1 个摘要或没有。预热及资格校验在计时外，检查/拦截增量逐组断言。

**每格为 µs/op ／ B/op ／ allocs/op**；增量为同一样本的“模板+AC − 仅 AC”。正文长度不含 JSON。前 7 行是正式表，最后一行是测试专用的同样本命中对照（该行两种新版模式均用同一测试构建）。

| 合成输入 | JSON 字节 | 摘要 | 结果（模板+AC） | 旧本地审核 | 仅 AC | 模板+AC | 模板增量 |
|---|---:|---:|---|---:|---:|---:|---:|
| 256 B | 314 | 0 | 未中 | 271.464 / 29314 / 142 | 4.920 / 9369 / 31 | 4.877 / 9049 / 30 | −0.043 / −320 / −1 |
| 16 KiB | 16442 | 1 | 未中 | 15409.131 / 681709 / 144 | 105.908 / 27481 / 31 | 140.958 / 25609 / 36 | +35.050 / −1872 / +5 |
| 160 KiB 代码 | 169018 | 0 | 未中 | 7930.372 / 2699291 / 130 | 1151.740 / 516960 / 33 | 1255.038 / 394111 / 35 | +103.298 / −122849 / +2 |
| 768 KiB 历史 + 29 B 问题 | 789543 | 0 | 未中 | 5209.959 / 1659878 / 159 | 416.382 / 827888 / 38 | 338.415 / 33288 / 39 | −77.967 / −794600 / +1 |
| 3348 B 单字节变体 | 3406 | 1 | 未中 | 3117.895 / 109845 / 139 | 20.497 / 12505 / 31 | 27.645 / 12681 / 36 | +7.148 / +176 / +5 |
| 3348 B 正文 | 3406 | 1 | 未中 | 3064.787 / 109845 / 139 | 20.490 / 12505 / 31 | 27.151 / 12681 / 36 | +6.661 / +176 / +5 |
| 4096 B 含关键词 | 4154 | 1 | AC 拦截 | 3827.656 / 186342 / 144 | 50.249 / 40498 / 57 | 59.314 / 39906 / 62 | +9.065 / −592 / +5 |
| 3348 B 正文（仅测试） | 3406 | 1 | 模板拦截，AC 0 次 | 3064.787 / 109845 / 139 | 21.431 / 12505 / 31 | 17.193 / 17745 / 56 | −4.238 / +5240 / +25 |

短文本不足下限，长代码超过归一化上限，长历史只取当前短问题；没有摘要也可能有遍历成本。模板+AC 共用输入选择并使用 JSON 视图，仅 AC 的解析路径不同，模板命中还会跳过 AC。因此增量可正可负，不是单次哈希耗时。旧本地审核的检查内容不同；数据不代表线上吞吐、P95、真实业务耗时或识别率。

## 回归、构建和限制

- Go 定向回归和 `-race` 分别通过 **938 项**（含子测试，359 个顶层，`proxy` 662、`admin` 163、`security/promptfilter` 104、`auth` 9）。各默认跳过 3 个可选跨进程测试，另行以隔离 TestClient/回环桥和末端 Mock 在 `-race` 下全部通过，未启动 Uvicorn、部署 Sidecar 或请求真实供应商。双服务 `smoke.py` 同步更新并做语法核验，不作为本次单进程运行证据。
- 前端 `npm test` 663/663、`npm run typecheck`、`npm run build`、3 组原有 Chrome 交互和上述正式页面测试通过。原生 macOS/arm64 及静态 Linux/amd64 构建均在排除 `sidecar/` 的源码副本完成，Linux 构建 PATH 仅含 Go 工具。两份普通二进制均含原 55 个摘要，不含测试正文标记、合成摘要、测试短语或旧模板 RPC 路径。未发布测试二进制。
- **另行复核的 7 项历史失败在干净基线和本候选均失败**：`TestConfigureRequestBodyMiddlewareOrder`（编译器内联函数名）、`TestAcceptanceScenario24_RealPipelineTTFTAndCPUGates`（本机进程 CPU 计时不可用）、`TestFetchOpenAIResponsesModelIDsSupportsV1BaseURL`（User-Agent 断言）、`TestImagePipelineQueueSavesEachOutputWithoutBase64Aggregation`、`TestImagePipelineUploadsContinueWhileEarlierJobsWait`、`TestUpstreamCookieAdminRequestsAndImageSpooling`、`TestUpstreamErrorLogQueuedImageCorrelation`（队列/转发夹具出现请求字节差异或无可用账号）。不是本地前置检查的 503。没有以修改号池、旧断言或跳过本轮入口验证来消除失败；如需全库放行，另在 Linux 复验 CPU 门槛并单独核对上述基线夹具。本轮不是全仓全绿声明。
- 本机无 Docker/Podman CLI，未验容器构建与执行、Linux 运行、PostgreSQL、Redis、真实业务上游、真实外审、生产流量或蓝绿切换。按操作说明另获授权后才可补做部署前检查；本轮未部署、未推送、未改生产策略。
