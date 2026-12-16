# 单网关候选版：构建、启动、验收与版本回滚

**本轮首发只启动 `codex2api`。** Go 网关按现有输入范围提取摘要，精确匹配内置模板，未命中才检查 AC 关键词。模板命中只拒当前请求或当前 WS 轮次，不新增处罚；内部原因码为 `prompt_policy_template_block`，客户端沿用原协议。默认策略不因升级自动改变。首发不部署 Sidecar，不启用 L0、L1-A、L1-B、第三方审核或旧评分引擎。以下均是隔离操作说明，不是执行结果、部署或外发授权。

## 1. 离线构建正式候选

起点是 `134bab9e3bef55588ccaeb83d4943d4c12c9b106` 加本轮**完整替换补丁**，含新增与删除；不要叠加上一轮补丁。按交付清单核对基线、补丁哈希、应用结果及删除项。只在无 `.env`（含前端各模式文件）、无服务配置、无真实数据的独立树操作。使用可信工具、Go 1.26.11、预装 Node 和独立 `frontend/node_modules`、离线 Go 缓存。示例从候选根目录执行，输出到树外新目录；先生成真实前端再嵌入网关。

```bash
set -eu
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
OUT=$(mktemp -d)
(cd frontend && npm --offline run build)
test -s frontend/dist/index.html
go test -mod=readonly -count=1 ./security/promptfilter -run '^TestBlockedTemplate'
go build -mod=readonly -o "$OUT/codex2api" .
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -o "$OUT/codex2api-linux-amd64" .
shasum -a 256 "$OUT/codex2api" "$OUT/codex2api-linux-amd64"
```

[原始 `_TEMPLATES`](../sidecar/guard-sidecar/app/blocked_templates.py) 是唯一维护源。核验在完整源码树进行，覆盖 55 个完整 SHA-256、38 组映射、55 个单比特反例、损坏/重复、生成物一致性及计数。若权威库经批准变更，先核对清单和校验约束，再用 `go generate ./security/promptfilter` 重建 [Go 索引](../security/promptfilter/blocked_templates_gen.go)，复查差异和测试，禁止手改表或跳过校验。网关构建和运行只需生成物，不依赖 Python、`sidecar/` 或外部挂载；根 `.dockerignore` 排除 `sidecar/` 不影响正式构建。**发布用普通 `go build`，不得带 `-overlay`。**

## 2. 仅在隔离本机启动并确认开关

使用空目录、SQLite、内存缓存和合成管理员口令。不要载入现有环境、账号或数据库。绑定回环并不禁止后台同步外联；下例要求 macOS `sandbox-exec`，其他系统须另备等效出站阻断，不能裸跑。示例先在独立干净 shell 中设置 `GW` 为上一步正式二进制绝对路径；`18080` 必须空闲。简便的自动配置与联调见第 3 节。

```bash
RUN=$(mktemp -d)
cd "$RUN"
export ADMIN_SECRET="$(openssl rand -hex 32)"
# 仅在此隔离 shell 保存临时口令，勿开启 shell 跟踪或输出口令。
env -i PATH=/usr/bin:/bin HOME="$RUN" TMPDIR="$RUN" GODEBUG=netdns=go \
  CODEX_BIND=127.0.0.1 CODEX_PORT=18080 ADMIN_SECRET="$ADMIN_SECRET" \
  DATABASE_DRIVER=sqlite DATABASE_PATH="$RUN/gateway.sqlite" CACHE_DRIVER=memory \
  PROMPT_GUARD_V2_ENABLED=false \
  /usr/bin/sandbox-exec -p '(version 1)(allow default)(deny network*)(allow network-bind network-inbound (local tcp "localhost:18080"))' \
  "$GW" &
PID=$!
```

在该空库上，等 `/health` 可用后通过管理台或受控管理客户端（`X-Admin-Key` 使用上述临时口令）向 `PUT /api/admin/settings` 提交如下补丁。`prompt_filter_advanced_config` 是 **JSON 字符串**，不是环境变量。词表仅用于此次隔离验收，不能写入发布默认值或用于覆盖现有规则。

```json
{
  "prompt_filter_enabled": true,
  "prompt_filter_advanced_config": "{\"template_block_enabled\":true,\"keyword_preblock\":{\"mode\":\"block\",\"phrases\":[\"orchid poster demo\",\"synthetic-private-marker\"],\"groups\":[]}}"
}
```

- GET `/api/admin/settings`，解析已保存值并复核 Key 范围。总关或范围 `Off` 时不检查；`LocalOnly` 允许本地检查、不外审。只关模板时 AC 可独立生效。旧库升级前保留设置备份，不把用户明确关闭视作缺省或自行打开。保存失败、配置异常时停止并查明，不以重置覆盖旧配置。
- GET `/api/admin/prompt-filter/sidecar/status`。兼容路由和 `sidecar` 字段名不代表远程请求；`source=local`，`enabled` 表示已生效的总开关与模板开关同时开启，`healthy` 表示编译库就绪，与开关无关。`sidecar.template_groups=38`、`template_fingerprints=55`；非空摘要批次计一次 `template_checks`，命中计一次 `template_blocks`，短文本不一定加一。无地址、凭据或分组明细。
- GET `/api/admin/prompt-filter/keyword-preblock/stats` 核对 AC `checks/blocks`。GET `/api/admin/prompt-filter/guard-v2/execution` 必须 `enabled=false, active=false, revision=0, rules=off, l1a=false, degraded=0`。`l1b=third_party` 是保留的后端类型，**不表示激活**。不需要设置远端地址或 token，也不调用外审 `status/profile/slots` 来证明模板就绪。
- 进程统计重启归零。用 `kill -TERM "$PID"; wait "$PID"` 只停止刚启动的进程，复用同一隔离库和环境重新启动，逐项核对有效值与增量；结束后停止进程并销毁临时材料。

## 3. 自动化：正式前端、单进程升级与命中对照

[local_smoke.py](../deploy/guard-v2/local_smoke.py) 用 Python 3 标准库作测试驱动；运行网关本身不需要 Python。准备独立、干净的 `134bab9e` 旧树（下例 `OLD` 为绝对路径，使用其自己的正式前端和离线依赖），在候选根继续执行。`T` 必须是树外空目录，所有 overlay 材料都是临时测试输入。

```bash
(cd "$OLD/frontend" && npm --offline run build)
(cd "$OLD" && go build -mod=readonly -o "$OUT/legacy" .)
T=$(mktemp -d)
python3 -I -B deploy/guard-v2/local_smoke.py overlay --out "$T" --old-tree "$OLD"
go build -mod=readonly -overlay="$T/local.json" -o "$T/synthetic" .
python3 -I -B deploy/guard-v2/local_smoke.py run \
  --gateway "$OUT/codex2api" --old-gateway "$OUT/legacy" --synthetic "$T/synthetic"
```

测试目标与证据（核对退出码及各项 `PASS`，不能以编译代替执行）：

1. 每次只运行一个真实网关，macOS Seatbelt 拒绝出站，临时 SQLite、随机回环端口、合成 Key、空账号。读取嵌入的 `/admin/` 和入口 JS 并与候选生产构建逐字节对照；非浏览器交互测试。旧版保存开启的总开关、模板、旧阈值及失效地址 → 正式版升级、保存 AC、重启核对明确关闭 → 测试版核对开关 → 旧版回读保留值 → 正式版再升级。全过程不启动 Sidecar。无凭据及无效地址之外，另设合成 token 和被动回环监听口，沙箱仅允许向该端口发起连接，断言无连接到达。
2. `local.json` 只把测试构建中的一个 T01 摘要替换为 3348 字节合成正文的 SHA-256，不改源码、库大小、业务入口或正式二进制。相同正文在正式库未命中、测试库命中；单字节变体不命中。重合样本在标记后插入空格，既建立 AC 单词边界又不改变模板摘要。核对两组计数增量，模板命中时 AC 不执行。
3. `/v1/responses`、同连接 WS 三轮、图片生成/编辑及管理工作室；命中只拒当前请求，检查无额外审核 503 或假降级。正常开发文本或未命中请求用空工具名触发审核**之后**的 `400 invalid_parameter`，与 `400 prompt_blocked` 区分。图片只验证拒绝路径，不实际生成。配合 `proxy`、`admin` 入口测试查验签名、脱敏、Key 范围、其他协议和零上游/外审调用。真实上游成功、生产客户端、容器、PostgreSQL、Redis 和蓝绿切换不由该脚本证明。

## 4. 性能对照（由验收负责人串行执行）

同机同 Go 版本，停止并发构建和其他测试；复用第 3 节的 `T`。`old.json` 仅给旧树虚拟添加共享样本、计时循环和[旧版适配器](../deploy/guard-v2/testdata/old_bench_adapter.go.txt)，不修改任何树。新版两组用同一份测试表，仅 `TemplateSample` 应命中模板。若需正式表对照，再以不带 overlay 的候选命令复核该样本未命中。

```bash
(cd "$OLD" && go test -mod=readonly -overlay="$T/old.json" ./proxy -run '^$' \
  -bench '^BenchmarkGuardLocal$' -benchmem -count=3 -benchtime=300ms)
go test -mod=readonly -overlay="$T/local.json" ./proxy -run '^$' \
  -bench '^BenchmarkGuardLocal$' -benchmem -count=3 -benchtime=300ms
```

[BenchmarkGuardLocal](../proxy/guard_local_bench_test.go) 对三组均新建 Gin 请求并调用 `InspectPromptFilterOpenAI`（`/v1/responses`），不计数据库、网络或供应商。旧本地审核 `block/enforce`，验证实际构造检查信封，关闭远程模板、精确段缓存、异步影子辅助及外审；旧版无 AC。新版 AC 和模板加 AC 均采用 256 个合成短语、`block`，外审关闭。均关闭命中日志。256 B、16 KiB、160 KiB 代码及 768 KiB 历史加短问题按解码正文计，另有 3348 B 候选与单字节差异、4096 B 关键词命中。

记录每组 `ns/op`、`B/op`、`allocs/op` 的三轮中位数、实际 JSON 和当前文本字节数。`eligible/op` 是计时外的可提取摘要数；`digests/op` 是实际非空检查批次（这里每批恰好一个摘要），另核对 `template-blocks/op`、`ac-checks/op`、`ac-blocks/op`。模板增量按同一样本“模板加 AC − 仅 AC”报告，区分命中短路、未命中与无摘要，不能当作端到端业务耗时或线上收益。验收后销毁 `T` 及模拟二进制，不将其打包。

## 5. 切流条件和按版本回滚

**没有切流授权。** 后续获批前须核验构建/哈希、备份、配置和数据兼容性、各槽实际版本、前端、运行库、已生效开关、Key 范围、经授权的正式词表以及重启后的受控证据。模板库不就绪、数量不符、仅有进程健康、仅有开关、未核验合成命中或外审意外激活，都不能视作就绪。不要为验证改生产策略。使用[两步发版](../deploy/rolling/README.md#日常发版与回滚)前先暂停并排空生图等异步任务。确认宿主机脚本支持 `stage` 和 `promote`，用 `stage` 启动候选并核对本地模板状态、AC 配置及外审开关。完成独立验收并获准切流后，`promote` 才会复查并切流。一步式 `deploy` 无人工验收窗口。

1. 另存上个成功版本的不可变镜像或二进制（含其前端）、兼容配置、依赖和数据快照。核对旧版本自身的模板/审核服务依赖；单进程候选回滚到依赖外部模板的版本不等于旧模板自动可用。
2. 先在隔离环境按第 3 节验证版本往返；旧版只做健康和配置读回，不以此证明旧外部审核可用。发生故障时按获批流程停止引入新流量、排空请求与长连接、恢复上一版本及对应配置，核对健康、业务和旧版检查状态。没有新版内切回旧引擎的开关。
3. 使用已有滚动流程时核对 `status`、`rollback --no-force-stop`、`drain --no-force-stop`；退出码 2 表示仍需排空。确认旧槽连接与排队归零再停其依赖。程序回滚不自动恢复数据库、缓存或策略，数据恢复需独立授权和兼容性检查；不要直接改 HAProxy 或对原项目执行 `down`。

## 附：可选外审兼容性，不属于首发

[smoke.py](../deploy/guard-v2/smoke.py) **不是单进程脚本**。仅在另行安排的隔离兼容验收中，使用 [轻量依赖](../sidecar/guard-sidecar/requirements-v2.txt)、macOS 沙箱和供应商传输末端 Mock；合成双槽、草稿恢复、显式激活、重启、违规、覆盖缺失、服务故障及离线停用的检查仍独立保留。普通 Sidecar 镜像不含该 Mock，假 Key 也可能外发。`docker-compose.guard-v2*.yml` 是可选双服务材料，不作为本轮启动方式。

- 只有另经授权，网关才设 `PROMPT_GUARD_V2_ENABLED=true` 开放控制；Sidecar 用 `GUARD_RUNTIME_MODE=v2`。外审地址优先用 `PROMPT_GUARD_V2_SIDECAR_URL`，变量不存在时用保存的 `sidecar.base_url`，需合法 HTTP 回环源及匹配的内部 `PROMPT_FILTER_SIDECAR_API_KEY`。供应商凭据只由授权方在 Sidecar 侧独立只读挂载，不进管理请求、网关或源码。`GUARD_V2_EXTERNAL_ENABLED` 另需外发许可。以上都不是本地模板依赖。
- 管理路由前缀 `/api/admin/prompt-filter/guard-v2/`。保存 `profile` 不激活；核对草稿版本、`slots`、`status` 和范围，明确授权后才可 POST `execution` 激活，首次探测会占用额度。网关重启不会自动激活。停用外审用 `{"action":"deactivate"}` 并复查 `active=false`，不依赖 Sidecar 在线；保留依赖直至在途请求及已有 WS 排空。
- 仅激活后的外审明确服务故障按原规则继续可用检查并记 `execution.degraded`，不算审核通过；明确违规仍拒绝，必要覆盖缺失、协议错误等仍可能返回审核 503。**不存在模板服务降级路径**。参见[外审契约](GUARD_V2_CPU_CONTRACT.md)，其中历史首发及远程模板描述由本说明取代。
