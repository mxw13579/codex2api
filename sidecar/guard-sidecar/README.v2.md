# V2 本机 CPU 离线复测

先看[候选版启动、验证与回滚](../../docs/GUARD_V2_RELEASE.md)。独立 Compose 和本目录构建共用 [Dockerfile](Dockerfile) 与 [.dockerignore](.dockerignore)，仅安装 [requirements-v2.txt](requirements-v2.txt) 中的轻量依赖。程序回滚使用原版本镜像和兼容数据。普通镜像不含供应商 Mock，不能用假 Key 激活。

从仓库根目录在不继承服务配置、无真实凭据的隔离环境复跑。`PYTHON` 指向已备好 FastAPI、Pydantic、Uvicorn 和 HTTPX 的 Python 3.13 解释器，不安装旧推理依赖。

```sh
(cd sidecar/guard-sidecar && "$PYTHON" -m unittest discover -s tests -p 'test_v2_*.py')
GOPROXY=off go test -mod=readonly -p 2 -count=1 ./proxy ./admin -run '^TestGuardV2(Media|Input|Control|Execution)'
```

仅用合成夹具和本机回环。TestClient 无模型检查不验证真实供应商；`/v1/guard/v2/check` 未注入供应商时图文覆盖为 `missing`，顶层 `unavailable` 标记 `provider`（若规则也故障则为 `both`，仅规则故障为 `rules`）。无服务故障时仅返回原四字段，HTTP 200 不代表通过。Mock 验收不等于生产就绪，未切换生产流量。

## 网关与 Sidecar 的输入边界

网关独立验证业务协议，只向 Sidecar 发送适用指令和本轮新用户图文，不发送工具定义、调用或结果。混合轮仍审新输入；仅标准纯文本工具续接且无其他适用内容时，网关记为 `not_applicable`，不发送空请求，也不计为审核通过。非故障导致的必要输入缺失、部分覆盖或协议错误仍按不可用处理。历史文本校验、送审预算和图片限制见[输入契约](../../docs/GUARD_V2_CPU_CONTRACT.md)。

## 第三方首版（仅获批后配置，非离线测试步骤）

仅监听本机回环，双方用 `PROMPT_FILTER_SIDECAR_API_KEY` 作独立内部 Bearer。模板指纹由 Go 网关本地检查。可选外审优先用 `PROMPT_GUARD_V2_SIDECAR_URL`，未设才使用历史模板地址；两者均须为受控 HTTP 回环源。V2 是唯一输入审核链路；网关首次启动、重启或 POST `execution` 停用外审（`{"action":"deactivate"}`）后，新请求仅按原配置执行模板和关键词，不回旧评分。`PROMPT_GUARD_V2_ENABLED=true` 只开放外审控制，激活前必须已开启 `prompt_filter_enabled`。

Sidecar 启动时须同时设置 `GUARD_RUNTIME_MODE=v2`、`GUARD_V2_EXTERNAL_ENABLED=true`、`GUARD_V2_KEYS_FILE`（本机受控挂载的绝对路径）才构造发送池。文件须为 root 或服务有效用户所有的普通文件，权限 `0400` 或 `0600`，UTF-8，每行一个同项目服务密钥，忽略空行，1–64 个，不重复。凭据不交给网关、管理 API 或草稿；多个槽位共享项目额度。缺失或无效时不能激活。

固定 `https://api.openai.com/v1/moderations`，验证 TLS，禁用环境代理、重定向和重试，限制超时与响应大小。构造池不探测；须另获外发授权，管理员显式激活时先发探测，成功后业务图文可能外发，见[激活与停用](../../docs/GUARD_V2_CPU_CONTRACT.md)。真实供应商与生产链路未验证。

## 运行期槽位

[管理员槽位启停](../../docs/GUARD_V2_CPU_CONTRACT.md#管理员槽位启停)只切换同项目预绑定槽，不激活外审，不接收密钥、路径或 URL。激活按全池核对，`slot_count` 是配置总数。停用立即排除后续轮转，不终止或重发在途调用。全池共享项目额度和 429 冷却，停启不刷新额度，429 不换槽重试。

**停用不是撤销密钥。** Sidecar 重启重建池，生成新代次，全部槽位恢复启用，版本和计数归零。真实密钥增删或替换只能由授权人员更新受控挂载文件；先停用外审并排空，重启后重新核对总数、草稿及槽位，再另行确认激活。管理接口不能修改文件或撤销供应商凭据。

## 草稿与故障处理

**业务期方案 B**：激活外审后，Sidecar 或供应商故障（含超时、限流、额度或并发耗尽）时继续可用检查，明确必需违规优先拦截；没有其他必要缺失才降级继续业务。不算通过、不处罚、不重送。网关 `execution.degraded` 为本进程累计降级请求/WS 帧数，单次去重。Sidecar 单独重启不会清除网关激活状态，未恢复 provider 时可能降级；探测和管理失败不能按降级成功处理。

`GUARD_RUNTIME_MODE=v2` 下默认仅进程内保存。可由服务端设置 `GUARD_V2_PROFILE_DB` 为本机非共享目录中的绝对文件路径。SQLite 仅恢复已校验的非敏感草稿和版本，不保存凭据、句柄、运行状态或调用数据。保存和重启均不自动激活供应商；绑定与项目额度池由运行期管理，轮换句柄不刷新额度。

[接口契约](../../docs/GUARD_V2_CPU_CONTRACT.md) 中的 profile PUT 遇 409 应重新 GET 并核对版本。存储异常返回 503，停止写入，检查配置和文件可用性，修复后重启并 GET 核对。不要删除原库或用空草稿覆盖。明确回滚到内存模式需撤销该配置并重启；不会导入原库，也不会把内存变更同步回库。
