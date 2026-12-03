# Codex 官方请求格式兼容

本功能针对 Codex CLI `rust-v0.160.0` 的 HTTP、原生 WebSocket 与压缩 v2 请求格式，提供可选的账号设备标识固定与请求字段保留。实现直接包含在 Go 源码中，使用仓库现有 Dockerfile 或 Release 工作流正常编译即可。

三个环境变量均为可选配置。未配置时保留原有行为；修改后重启应用。环境变量只用于网关内部，不会作为新增字段发给上游。

## 固定账号安装 ID

在管理后台开启账号指纹模式，推荐 `single_machine_multi_window`。然后在 `.env` 中按账号的数据库 ID 配置：

```dotenv
CODEX_ACCOUNT_INSTALLATION_IDS={"1":"11111111-1111-4111-8111-111111111111","2":"11111111-1111-4111-8111-111111111111","3":"22222222-2222-4222-8222-222222222222"}
```

示例中的 UUID 仅供测试。实际部署请用 `python -c "import uuid; print(uuid.uuid4())"` 生成自己的值，并持久保存配置。

- 键是网关账号记录的数据库 ID，不是邮箱或上游 workspace ID。
- 同一上游账号的多个工作区记录可配置同一个 UUID；不同账号使用不同 UUID。
- 显式配置优先于旧的账号自定义安装 ID 头和自动派生值，下游安装 ID 改变不会改变配置值。
- UUID 必须为小写、带连字符的标准 UUIDv4。错误配置会在启动时被拒绝，错误信息不输出配置内容。
- 指纹模式 `off` 时不会改写请求体中的账号身份。未配置的账号继续使用原有身份规则。
- 会话与线程继续按原有规则隔离；固定设备不表示将不同用户的对话合并。
- 已有 `client_metadata` 中的安装 ID 会被改写。没有相应 metadata 的请求不会凭空增加这些字段。

对配置了安装 ID 的账号，最终出站装配会移除独立的 `X-Codex-Installation-Id` 请求头。安装 ID 位于请求体 metadata 内；`x-codex-turn-metadata` 头中的 JSON 投影保留安装 ID，但排除体积较大的 `tool_namespaces_info`，完整信息仍在请求体中。WebSocket 的 turn state 留在每个 `response.create` 帧中，不放进握手头。

## 未固定账号的安装 ID 派生范围

未在上面配置固定安装 ID 的账号，在指纹模式 `single_machine_multi_window` 下，安装 ID 按 `CODEX_INSTALLATION_ID_SCOPE` 选择的范围处理：

| 取值 | 行为 |
| --- | --- |
| `account_source`（未设置时的默认值） | 按「上游账号 + 客户端原值」派生（UUIDv4），不含下游 Key。同一终端用户的同一会话经不同下游 Key（例如按模型分 Key 的前置网关）进来时，在同一账号上得到同一个安装 ID，与 `session-id` / `prompt_cache_key` 跨 Key 相同保持一致。 |
| `key_account_source` | 按「下游 Key + 上游账号 + 客户端原值」派生（UUIDv4）。同一终端用户经不同下游 Key 进来时得到不同的安装 ID。 |
| `account` | 旧行为：每个上游账号一个恒定的安装 ID。 |

两种派生范围的共同点：同一账号上的不同终端用户（原值不同）得到不同的安装 ID，同一终端用户换到另一个账号也得到不同的值，相同输入跨请求、跨重启、HTTP/WS 恒定。两者种子不同，即使下游 Key 为空也不会得到相同的值。

- 只改写客户端确实发过的位置（turn metadata 的 `installation_id`、`client_metadata.x-codex-installation-id`、`client_metadata.installation_id`、下游发了的 `X-Codex-Installation-Id` 头），每个位置用该位置自己的原值派生；原值为空的位置保持原样，不会补写。
- `key_account_source` 下，下游 Key 以其 Bearer 值的哈希参与派生（原文不进入种子）；没有下游 Key 的内部请求按 Key 为空处理。
- 显式配置的固定安装 ID 仍然最优先。
- 只在 `single_machine_multi_window` 档生效。`device` / `session` / `full` 档始终是每个账号一个固定的安装 ID（三种取值都一样）：这三档的 WebSocket 复用连接不按终端用户分区，握手头冻结的安装 ID 必须对同一连接上的所有用户都成立。

```dotenv
# 仅影响 single_machine_multi_window 档：account_source（默认）| key_account_source | account
CODEX_INSTALLATION_ID_SCOPE=
```

启动时读取一次，非法值拒绝启动；实际生效值写在启动日志和 `/health` 的 `codex_installation_id_scope` 中。

## 派生标识的时间戳与请求标识

```dotenv
# shift（默认）| keep
CODEX_IDENTITY_SOURCE_TIME=
```

会话 / 线程 / 窗口 / 谱系 / turn 标识、`prompt_cache_key` 等派生 UUIDv7 在原值是近期 UUIDv7 时：

| 取值 | 行为 |
| --- | --- |
| `shift`（未设置时的默认值） | 时间戳取「原值时间戳 − δ」，δ ∈ [60 秒, 2 小时) 由「该处派生种子（含上游账号）+ 原值」确定。派生值不再带客户端原值的毫秒时间戳；同一下游会话落到不同账号时，两边的时间戳位也不同。同一（账号, 原值）跨请求、跨重启恒定。 |
| `keep` | 1.0.29 的时间戳行为：原样保留原值时间戳，本开关管辖的派生值（会话 / 线程 / 窗口 / 谱系 / turn 标识、`prompt_cache_key`）与 1.0.29 逐位相同。不受本开关控制的是 `x-client-request-id`：独立取值时 1.0.30 起在两种取值下都按账号派生（1.0.29 原样透传），`keep` 下该派生值保留原值时间戳。 |

`x-client-request-id`：等于客户端自报的 thread / session 标识时取出站 `thread-id` / `session-id` 的值（官方客户端恒等于 thread-id）；两者都不等时（1.0.30 起）按「上游账号 + 原值」派生，不再原样透传，HTTP 头与 WS 握手头取值一致。`device` 档不做会话级收敛，此头维持原样；指纹 `off` 时不改写。

启动时读取一次，非法值拒绝启动；实际生效值写在启动日志和 `/health` 的 `codex_identity_source_time` 中。不设本变量升级到这一版，等同于从 `keep` 切到 `shift`：进行中的会话出示给上游的会话标识与 `prompt_cache_key` 全部换新，上线后这些会话的上游缓存会集中失效一轮；要避免就在上线时设 `keep`。细节见 `docs/codex-identity-time.md`。

## TLS 会话缓存范围

```dotenv
# transport（默认）| global
CODEX_TLS_SESSION_CACHE_SCOPE=
```

Go 标准 TLS 与 uTLS 的会话缓存都按服务器名取票据。全进程共用一个缓存时，经 B 账号代理发起的握手会出示经 A 账号代理拿到的会话票据（ClientHello 带 `pre_shared_key`），等于把不同账号、不同出口的连接在 TLS 层串在一起。

| 取值 | 行为 |
| --- | --- |
| `transport`（未设置时的默认值） | 每个标准 transport、每个 uTLS RoundTripper 实例各有一个自己的会话缓存（容量 8）。连接池按「账号 + 代理 + 用途」分 transport，所以会话恢复只发生在同一账号、同一代理、同一用途内；同一账号自己的重连仍走 resumption。transport 被池淘汰 / 轮转后，新 transport 的第一次握手是完整握手。 |
| `global` | 旧行为：所有标准 transport 共用一个缓存，所有 uTLS 连接共用另一个缓存。 |

只改缓存的归属，不改 TLS 的其他参数（套件、扩展、ALPN、是否发会话票据扩展）。uTLS 使用的 Chrome 指纹（utls v1.8.2 的 `HelloChrome_Auto`）不带 `pre_shared_key` 扩展，对 TLS 1.3 服务端本来就不做会话恢复，它的会话缓存只在 TLS 1.2（`session_ticket` 扩展）上起作用。WebSocket 上游拨号不使用这两个缓存。启动时读取一次，非法值拒绝启动；实际生效值写在启动日志和 `/health` 的 `codex_tls_session_cache_scope` 中。

## 网页端订阅同步

```dotenv
# off（默认）| on
CODEX_SUBSCRIPTION_WEB_SYNC=
```

`GET https://chatgpt.com/backend-api/subscriptions?account_id=…` 是网页端端点，官方 Codex 客户端不调用。它有两个自动触发点：wham 用量探针成功后按需补订阅到期时间（`MaybeSyncSubscriptionExpiry`，导入预热、用量探针、批量测试都会经过），以及陈旧到期时间被清理（推断已续费）后的立即确认（`OnStaleSubscriptionCleared`）。

| 取值 | 行为 |
| --- | --- |
| `off`（未设置时的默认值） | 两个自动触发点都不发请求，也不写 `subscription_checked_at`、不改订阅来源 / 同步状态。令牌里自带到期时间的账号照常显示（来源 `jwt`）；令牌不带到期时间的账号（如 Business）到期时间保持未知。 |
| `on` | 旧行为。 |

管理面板上手动「刷新订阅」（直接调用同步）在两种取值下都可用、行为不变。启动时读取一次，非法值拒绝启动；实际生效值写在启动日志和 `/health` 的 `codex_subscription_web_sync` 中。

## 关闭自动生成的证明

```dotenv
CODEX_DISABLE_GENERATED_ATTESTATION=true
```

开启后，统一 attestation 装配不发送 `X-OAI-Attestation`，包括冻结快照中的值。默认关闭此开关，继续执行原有证明策略。

## 保留官方格式请求字段

```dotenv
CODEX_PRESERVE_OFFICIAL_REQUEST_FIELDS=true
```

仅当 Responses 请求同时具备以下 metadata 时生效：

1. `client_metadata.x-codex-installation-id` 非空。
2. `client_metadata.x-codex-turn-metadata` 是 JSON 对象的字符串表示。
3. 嵌入对象的 `installation_id` 与前述安装 ID 相同，且 `session_id`、`thread_id`、`request_kind` 均非空。

这只识别请求格式，不认证客户端来源；下游仍需正常鉴权。

生效后保留 `input[].id`、`input[].internal_chat_message_metadata_passthrough`；HTTP `/responses` 与 WebSocket 帧不补缺失的 `instructions`，也不自动注入默认图片工具和桥接提示。已有 instructions 和显式工具继续接受正常处理。账号身份映射、缓存隔离、工具配对及其他格式修复继续生效。

压缩 v2 走 `/responses`，同样适用。旧 `/responses/compact` 端点仍保留原有 instructions 补齐行为。普通请求或关闭开关时，仍采用原有字段清理与兼容默认值。

HTTP zstd 是现有管理后台的 `codex_request_compression` 设置，与这些环境变量独立。

## 从源码构建与验证

```sh
docker build --build-arg BUILD_VERSION=dev-official-wire -t codex2api:dev-official-wire .
```

也可以按贡献指南构建前端后执行 `go build .`，或使用 `docker-compose.local.yml` 从源码部署。仓库的 Docker/Release 工作流同样从源码构建，无需在官方预构建镜像上替换二进制。

针对性回归命令：

```sh
go test ./proxy ./proxy/wsrelay -run 'TestOfficialFields|TestOfficialWire' -count=1
```

测试覆盖开关启闭、无配置兼容、无会话 metadata、多个账号与工作区、HTTP 压缩、请求头投影、WebSocket 帧与冻结握手的一致性。所有测试使用模拟 token、本地上游及虚构 UUID。

上述兼容仅涉及请求头与请求体；TLS 握手、HTTP/2 设置和 WebSocket 压缩协商不因此等同于官方客户端。
