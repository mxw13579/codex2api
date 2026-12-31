# Compose 平滑发版

这套流程把固定 HTTP 入口交给 HAProxy，在两个应用容器之间切换新请求。PostgreSQL、Redis 继续由原 Compose 项目管理，应用的环境变量、持久挂载和共享网络从现有容器读取。无需 Swarm，也不在运行中的容器里替换二进制。

```text
固定入口 / 已有 TLS 反向代理
             │
         HAProxy
             ├── blue  ─┐
             └── green ─┴── 原 PostgreSQL / Redis
```

**单网关本地审核版本建议使用 [stage 和 promote 两步发版](#日常发版与回滚)。** 正常发版保持入口运行，旧 HTTP/SSE 响应和已升级的 WS 连接继续由旧应用处理。`promote` 等旧槽连接与排队归零再停止旧应用，排空超时保留仍有连接的旧槽并返回 `2`。原有 `deploy`、`rollback` 和 `drain` 默认仍可能在超时后强制停止，需要保留长连接时加 `--no-force-stop`。

**适用范围：**Linux Docker Engine、Docker Compose v2+、Python 3.9+，标准 codex2api 镜像中提供 BusyBox `wget`，PostgreSQL + Redis，主要服务同步 HTTP、SSE 和 Responses WebSocket。Docker socket 权限等同宿主机管理权限。脚本使用本地 Unix socket 操作 HAProxy；建议以 `sudo python3` 运行。

## 一次准备

把本目录放在宿主机，例如 `/opt/codex2api/deploy/rolling/`。状态默认放在 `/var/lib/codex2api-rollout`，权限必须是 `700`。其中 `state.json`、`compose.json` 含环境变量和凭据，文件权限为 `600`；不要提交到 Git、打印 `docker compose config` 的完整输出或把状态目录打包分享。

```bash
sudo python3 /opt/codex2api/deploy/rolling/release.py prepare \
  --source codex2api \
  --bind 127.0.0.1 \
  --port 18910
```

`prepare` 只读取现有应用容器、生成配置并执行 Compose 配置校验，不启动/停止任何容器。原来应用与 PostgreSQL、Redis 在同一个 Compose 文件里不影响这一操作：新生成的 Compose 只定义 `blue`、`green`、`edge` 三个服务，通过 **external 网络和 volume** 复用已有资源。

应用没有宿主机端口，两个版本可使用相同容器内部端口（从 `CODEX_PORT` / `PORT` 读取）。只有 HAProxy 暴露选定的固定端口。两个应用不能被客户端绕过入口直连，否则入口连接数不足以证明应用已排空。

自定义状态目录必须在每条命令的子命令之前指定：

```bash
sudo python3 release.py --state-dir /var/lib/my-pool-rollout prepare --source codex2api
```

准备好本次发布镜像，再启动第一个受管理的版本：

```bash
sudo python3 /opt/codex2api/deploy/rolling/release.py bootstrap \
  muze/codex2api:YOUR_VERSION --pull
sudo python3 /opt/codex2api/deploy/rolling/release.py status
curl --fail http://127.0.0.1:18910/health
```

不使用 `--pull` 时只使用本地已有镜像，适合本机构建的版本。应用镜像在准备发布时解析为不可变的本地 image ID；回滚不会重新解析一个已经改变的标签。不要清理仍在状态文件中引用的镜像。HAProxy 默认 `haproxy:3.2-alpine`，需要更严格的镜像管理时，在 `prepare --proxy-image` 中传入审核过的 digest。日常应用发版不更新 HAProxy。

`bootstrap` 首次执行即保存镜像 ID。若首候选健康失败，且尚未进入 edge 启动阶段、Docker 成功确认 edge 容器不存在，可用另一镜像再次执行 `bootstrap` 替换未服务候选。查询失败不会按“容器不存在”处理。进入 edge 启动阶段会先持久化标记；一旦进入该阶段或发现已有 edge（包括仅创建、已停止的容器），恢复只能使用保存的镜像，并以 `--no-recreate` 保留应用和入口。不会因为同名标签后来改变而替换正在服务的容器；完成初始化后用 `deploy` 发布另一版本。

首次 `bootstrap` 会另外启动新版应用。**原 `codex2api` 仍然运行，原 Compose 中的数据库、Redis 均不受操作。** 在第一次启动第二实例前完成下述数据库兼容性、并发和后台任务检查。

## 首次入口迁移

首次接入与以后发版分开处理。假设旧应用占用宿主机 `18909`、新代理准备在 `127.0.0.1:18910`：

- 如果调用方经过已有 Nginx，可把相应 `proxy_pass` 切到 `http://127.0.0.1:18910`，执行配置检查和平滑 reload。旧应用继续运行，等旧入口连接结束后再单独停止旧应用。SSE/WS 要保留 HTTP/1.1、Upgrade/Connection 头、长读超时及关闭响应缓冲。TLS 仍由原 Nginx 负责。
- 如果调用方直接访问 `IP:18909`，它们不会自动走新入口。可使用单独的新入口地址逐步迁移调用方，保留原端口给旧连接；也可安排一次迁移窗口，把原端口释放给代理。**普通 Docker 端口映射不能把旧容器上的活动连接迁移到新容器，不能保证首次强占同一端口完全无感。**
- `--bind 127.0.0.1` 仅供宿主机本地反向代理使用；其他容器内的 `127.0.0.1` 指向它们自身。若需要直接公开新端口，首次 `prepare` 时明确设置 `--bind 0.0.0.0`，并按现有入口配置 TLS、防火墙和鉴权。

只有确认所有调用方已切到新入口、原入口请求排空后，才单独停止原应用服务。不要对原项目执行 `docker compose down`，它仍负责 PostgreSQL、Redis 和共享网络。切换后也不要通过原项目的无参数 `docker compose up -d` 重新启动旧应用；维护数据库时指定服务名。

原容器上的连接不经过新代理，脚本不能替你判断它们是否排空。首次迁移需按旧入口实际连接情况处理；后续发版由脚本自动计数。

## 日常发版与回滚

### 双槽内存预检

检查分两次：

| 时点 | 要求宿主机 `MemAvailable` 不少于 |
|---|---|
| 第一次：`stage`、`deploy` 解析镜像后，改写候选槽及启动候选前 | 活动槽工作集 + `MemTotal` 的 10% |
| 第二次：`promote`、`deploy` 写切流日志前，候选已在运行 | max(活动槽工作集 − 候选工作集, 0) + `MemTotal` 的 10% |

第二次扣除候选工作集，是因为候选占用的内存已经反映在 `MemAvailable` 里。候选读数无效时按 0 扣除。

脚本从本机 `/proc/meminfo` 读取容量，用 Linux `docker stats --no-stream` 的内存使用量估算工作集（扣除非活跃文件缓存，不是容器上限）。必须在 Docker 所在宿主机运行，不要使用远程 Docker 上下文。`docker stats` 失败或读数无效时，间隔 2 秒最多重试 2 次。预检不假设旧槽排空期间会释放内存。采样不能预测流量峰值、新版额外开销或其他服务增长，不能保证不会 OOM。

**活动槽已停止时：**重试后仍无有效读数，脚本用 `docker inspect` 查看容器状态。确认已停止（`exited`、`dead`、`created`）时工作集按 0 算，打印警告，仍要求留出 10%。这样活动槽挂掉后，内存检查不会拦住修复版。容器在运行、暂停、反复重启，或状态读不到时，读数无效一律拒绝。反复重启不算停止，因为容器随时会再次占用内存。

**被拒绝时：**容量不足或读数不可用时退出 `1`，不切流、不自动停止容器。

- 第一次检查被拒：候选没有启动，释放或扩充内存后重试。
- `deploy` 第二次检查被拒：候选仍在运行，流量未切换。用 `drain --no-force-stop` 停掉候选，腾出内存后重新 `deploy`。
- `promote` 被拒：候选仍在运行并保留 `staged`，流量未切换。腾出内存后重新 `promote`，或用 `discard` 停掉候选。此时 `drain` 会拒绝执行。
- `drain` 和 `discard` 都要求活动槽为 `UP`。活动槽已停止时，只能从别处腾出内存后重试。
- 不要用 `rollback` 清理候选，它会把流量切到更早保存的版本。

**跳过检查：**`stage`、`deploy`、`promote` 可加 `--skip-memory-check`，默认关闭，只对当次命令有效，`stage` 和 `promote` 要分别加。它只跳过内存检查并打印警告，其他检查照常。仅在读数不可用（例如 `docker stats` 持续失败），且已用 `free -h` 确认内存足够时使用。脚本明确报内存不足时不要用它，应先腾出内存。

活动槽反复重启或暂停时，跳过内存检查也不保证能完成切换：HAProxy 可能把它显示为 `DOWN`，而切换确认只接受旧槽为 `DRAIN` 或 `MAINT`，这时会报 `Switch not confirmed` 并留下待恢复的切换记录。

服务器上如果通过 `release.sh` 发版，注意它是本仓库之外的包装脚本。使用前确认它会把 `--skip-memory-check` 原样传给 `release.py`，或直接运行 `release.py`。

`drain`、`discard`、`recover`、紧急 `rollback` 和首次 `bootstrap` 不受此检查限制，另起实例前需自行确认容量。

### 单网关 Guard 上线

**在启动任何新实例前**，备份数据库、配置和可回滚镜像，暂停异步生图等任务提交并确认队列和执行中任务已清空。两槽共享数据，默认模式下网关启动就可能将未完成的生图任务标记为中断。脚本不会暂停或检查这些任务。已有活动实例应继续提供服务。

确认脚本与目标镜像版本匹配。使用本机 Linux Docker Engine，发布进程需能直连候选容器在 `<project>-ingress` 私网内的应用端口。管理检查只向该容器发 GET，不经过公网入口、环境代理或重定向。默认使用 `prepare` 快照中的 `ADMIN_SECRET`。如果密钥由数据库管理，可为每条需要验收的命令加 `--admin-key-stdin`，从权限受限的文件或密钥管理器重定向一行密钥。不要将密钥写入参数或日志。

先启动非活动槽。以下示例假定已完成 `bootstrap`，仅在获准操作的环境执行。

```bash
R=/opt/codex2api/deploy/rolling/release.py
sudo python3 "$R" status
sudo python3 "$R" stage muze/codex2api:YOUR_NEXT_VERSION --pull
sudo python3 "$R" status
```

`stage` 固定镜像 ID、启动候选并等到健康，然后核对三个管理接口。验收成功后，`status` 的 `staged` 显示候选槽，`active` 保持原槽。验收失败时不写切流日志、不改变活动路由、不停止旧应用，候选容器可能已运行。修正问题后重新执行 `stage`。脚本不修改审核策略。

| 只读接口（前缀 `/api/admin/`） | 通过条件 |
|---|---|
| `settings` | 审核总开关和模板开关均开启，AC 模式为 `shadow`（仅观察）或 `block`（拦截），短语或组合至少有一项；`off` 不通过 |
| `prompt-filter/sidecar/status` | `source=local`，`enabled=true`，`healthy=true`，38 组、55 个指纹 |
| `prompt-filter/guard-v2/execution` | 外审控制和激活均关闭，规则关闭，L1-A 关闭，版本号和降级计数均为零 |

**停在这里完成独立验收。** 以上检查读取当前模板状态和已保存的 AC 配置，无法证明正式词表已获批准、目标 Key 范围正确或真实请求命中。按[候选版说明](../../docs/GUARD_V2_RELEASE.md)核对制品、重启后配置、合成命中及正常请求、HTTP、WS 后续轮次、图片入口和旧版回滚依赖。不要把测试词、测试指纹或临时配置写入生产。验收期间冻结策略变更。

获准切流后单独执行以下命令。

```bash
sudo python3 "$R" promote
```

`promote` 复查容器健康、镜像、容器 ID、启动时间、私网 IP、以上三项检查及 AC 配置摘要。容器重建、重启、AC 模式或词表变化后必须重新 `stage` 并复验。复查通过才进行 HAProxy 切换，排空超时返回 `2` 时新请求已切换，后续用 `drain --no-force-stop` 等待旧连接。切换途中故障按下文的 `recover` 流程处理。

若决定暂不上线，`discard` 仅在活动槽为 UP、已验收的候选槽不接流量且连接和排队均为零时停止候选。已切流后如需恢复上一个成功版本，使用 `rollback --no-force-stop`。回滚到经本脚本标记为本地 Guard 的版本也会检查审核状态。原有旧镜像可能依赖独立模板服务，须另行确认其依赖和策略。首次 `bootstrap` 使用不同于源容器的镜像时也会在启动入口前检查本地 Guard。

### 一步发版

原 `deploy` 在健康检查后同样会核验本地 Guard，通过即自动切流，没有独立验收窗口。存在已验收的 `staged` 槽时拒绝一步发版。

```bash
sudo python3 /opt/codex2api/deploy/rolling/release.py deploy \
  muze/codex2api:YOUR_NEXT_VERSION --pull
```

默认启动等待 `180` 秒、排空等待 `180` 秒，可用 `--ready-timeout` / `--drain-timeout` 调整。

HTTP keep-alive 的后续请求可去新版；正在传输的响应留在旧版。已升级的 WS 作为一条长连接保留在旧版，包括该连接上的后续 turn。长时间不关闭的 WS 不再让旧版无限期保留：排空等待到期后默认强制停止。

### 排空超时与强制停止

- `deploy`、`rollback`、`drain` 的 `--drain-timeout` 默认 `180` 秒。超时时旧应用仍有连接或排队，默认执行与正常路径相同的 `docker compose stop --timeout 120 <旧槽>`，打印一行 `Drain timeout: force stopping ...`（含当时剩余连接数、排队数），退出码 `0`。
- `--no-force-stop`：保持旧行为，超时后旧应用继续运行，退出码 `2`，稍后再运行 `drain`。
- `--drain-timeout 0`：立即检查一次。无连接时停止旧应用；**有连接时默认立即强制停止**，带 `--no-force-stop` 时退出码 `2`。以前用 `drain --drain-timeout 0` 做“只检查一次”的操作习惯，现在必须加 `--no-force-stop`。
- 强制停止与正常停止的安全前提相同，并在每次轮询（包括最后触发强制停止的那次）重新检查：活动槽在 HAProxy 中必须是 `UP`，旧槽必须是 `DRAIN`/`MAINT`，否则报错退出、不停止任何应用。只会停止非活动槽。
- 强制停止时在途请求的实际宽限：`compose stop` 先发 SIGTERM，应用进入优雅关闭——停止后台任务、不再接受新连接，`http.Server.Shutdown` 最多等 **110 秒** 让在途 HTTP/SSE 响应结束；等待期间上游连接池、账号调度照常可用，在途请求的重试/取连不受影响。已升级的下游 WS 不在等待范围内，它们一直工作到进程退出（约等于在途 HTTP/SSE 结束或 110 秒到期，再加几秒收尾）时断开。`120` 秒是 Docker 发 SIGKILL 的上限，110 秒之后留约 10 秒给收尾步骤。因此默认参数下旧槽最晚约在切流后 180 + 110 秒（再加几秒收尾）停止。

### 排空模式（旧槽释放上游连接）

上游出口代理按账号限制并发连接数。旧槽进入 DRAIN 后若仍握着大量空闲上游 WebSocket 连接，会挤占新槽的握手名额。支持排空模式的版本收到信号后：

- **SIGUSR1 进入排空模式**：立即关闭空闲的上游 WS 连接（无会话槽位、空闲保留的会话连接、溢出兄弟连接等）并清除指向它们的续链绑定；之后每个请求结束时上游 WS 连接直接关闭、不再放回池里；关闭 HTTP 上游连接池中的空闲连接；下游 HTTP 服务关闭 keep-alive（空闲 keep-alive 连接关闭，在途响应带 `Connection: close`）。在途请求和在途的下游 WS 不会被主动断开；排空模式下新到的请求照常处理，只是用完即关。
- 例外：仍存活的下游 WS 会话（`/v1/responses` WS 入站、realtime）最近一轮产出的响应如果绑定在某条空闲上游连接上，这条连接保留，否则该会话下一轮 `previous_response_id` 续链会得到“上下文不可用”。下游 WS 断开后，后台每 30 秒一次的巡检会关闭这些连接；强制停止时一并结束。
- **SIGUSR2 退出排空模式**：恢复正常的连接保留和下游 keep-alive；已关闭的连接不重建。回滚到曾被排空的槽时使用。
- 进入/退出各有一行日志：`[Drain] entered closed_idle_upstream_ws=<n> kept_busy_upstream_ws=<n> kept_downstream_bound_upstream_ws=<n> http_clients_idle_closed=<n>`、`[Drain] exited`。重复信号无副作用。调度、重试、计费和降智检测、令牌刷新等后台任务在排空模式下照常运行。
- `/health` 新增 `drain_mode_supported`（该版本已注册信号处理，恒为 `true`）和 `draining`（当前是否处于排空模式）。

脚本发信号的时机：`switch` 在目标槽接流量前先对它发一次 SIGUSR2，确认切换成功后再对新的活动槽发 SIGUSR2、对旧槽发 SIGUSR1；`drain` 第一轮安全检查通过后对当前活动槽补发 SIGUSR2，旧槽仍有连接时再对旧槽发 SIGUSR1，发完立即重新读取 HAProxy 计数并重新检查安全前提后才可能停止旧槽；任何路径都不会对当前活动槽发 SIGUSR1；`recover --abort` 对恢复为活动的槽发 SIGUSR2、另一槽发 SIGUSR1。信号用 `docker compose kill -s SIGUSR1 <槽>` 发送，发送失败只打印警告，不影响发版结果。

**兼容旧版本：**Go 程序收到没有注册处理函数的 SIGUSR1/SIGUSR2 会直接终止进程，而旧槽可能仍是不支持排空模式的旧版本。因此脚本发信号前先在目标容器内用与容器健康检查相同的方式读取 `/health`（`wget -q -O - http://127.0.0.1:<应用端口>/health`，不带任何凭据），只有返回 JSON 中 `drain_mode_supported` 恰为 `true` 才发信号；容器未运行、读取失败、不是 JSON 或字段不存在时一律跳过，并打印 `Drain mode SIGUSR1 to <槽> skipped: <原因>`。对旧版本而言，流程与以前相同，只是超时后会强制停止。

```bash
# 查看当前版本、切换日志状态、每个后端的连接/队列数和 draining（不打印凭据；
# 槽已停止或为旧版本时 draining 为 null）
sudo python3 /opt/codex2api/deploy/rolling/release.py status

# 再等最多 180 秒让旧连接结束，超时强制停止旧应用
sudo python3 /opt/codex2api/deploy/rolling/release.py drain

# 只检查一次，有连接则保留旧应用（退出码 2）
sudo python3 /opt/codex2api/deploy/rolling/release.py drain --drain-timeout 0 --no-force-stop

# 把新请求切回上一个成功版本；当前版本尚未结束的连接在排空超时后被强制停止，
# 需要保留时加 --no-force-stop
sudo python3 /opt/codex2api/deploy/rolling/release.py rollback
```

`rollback` 在旧版仍运行、健康且实际 image ID 与保存版本一致时直接复用；旧版已停止或候选容器与保存版本不同，则在确认无连接后重新启动保存的镜像。首次初始化时把源应用镜像记作初始回滚版本，后续保存上一个成功切换版本；候选版启动失败不会覆盖它。回滚应用镜像不回滚数据库 schema 或业务数据。

切流前先持久化目标路由和操作日志，HAProxy 重启后按已保存目标恢复。若脚本在切流期间中断，其他修改命令会拒绝继续：

```bash
# 完成被中断的目标切换
sudo python3 /opt/codex2api/deploy/rolling/release.py recover

# 或恢复切换前的路由（旧版必须仍健康）
sudo python3 /opt/codex2api/deploy/rolling/release.py recover --abort
```

两种恢复都保留已有连接；之后运行 `drain`。不要手动删除操作日志或独立操作 HAProxy 的后端状态。运行中的发版命令持有宿主机文件锁，避免并行发版；进程退出后锁自动释放。

退出码 `0` 表示该命令完成，`stage` 完成时尚未切流。`promote` 或带 `--no-force-stop` 的命令返回 `2` 表示已切流但旧连接尚未排空，旧应用保留。`1` 表示检查或操作失败，`130` 表示被中断。自动化流水线应把 `2` 识别为“等待排空”，不要据此执行 `down` 或强制删容器。

## 部署边界

- **数据库迁移必须兼容新旧版本同时运行。** 新应用启动可能执行迁移；脚本的 `/health` 检查不证明旧版能读取新 schema。涉及删除/重命名字段、破坏性数据迁移或不兼容共享缓存格式时，应分阶段迁移或安排维护窗口。首次启动第二实例前做好数据库备份；脚本不自动迁移/恢复数据库。
- **账号并发和部分限流计数仍在进程内。** “旧版不接收新 HTTP 连接”不代表它已经没有上游工作，长期 WS 也可能继续发起 turn。新旧版的合计账号并发可能高于单进程设置；本流程没有实现跨实例并发租约。满载号池应预留容量、控制新流量，并在排空后观察 429；不要把“双实例”当作可把每号并发翻倍的许可。
- **续聊状态不等于连接迁移。** 已有 WS 保留原连接；新连接或新的 HTTP 请求会进入新版。Redis 可共享部分响应上下文和会话绑定，但不会迁移旧进程内的上游 WS、连接绑定或全部运行态。仅有 `previous_response_id` 且依赖连接内状态的调用，需要在自己的客户端用例中验证续链恢复。
- **该流程不排空异步后台任务。** 显式启用 `IMAGE_JOB_WORKERS` 时脚本拒绝准备；默认旧式图片任务也可能脱离 HTTP 请求继续执行，且旧版启动会标记遗留任务中断。首次和后续发版前确保没有排队/执行中的图片、质量测试等异步任务，并在重叠期间暂停这类任务提交。需要长期多副本图片队列时应另行实现任务租约、共享输入存储和集群并发控制。
- **共享的是已持久化的配置和挂载。** 源容器 writable layer 内的手改文件不会复制；显式声明却未挂载的镜像数据目录会被拒绝。绑定源目录缺失时不自动创建空目录。环境变量是 `prepare` 时快照；以后修改原 `.env` 不会自动更新这个快照。需要变更环境配置时在私有状态中的 `base.environment` 维护，并通过后续发布生效，不要绕过脚本重新创建在用槽。
- **HAProxy 自身是单入口。** 日常应用切换通过管理 socket 完成，不重启它；入口容器/宿主机故障或代理升级仍会断连接。本方案提供应用平滑发版，不提供跨主机高可用。代理 HTTP/SSE 空闲超时为 1 小时，WS 隧道空闲超时为 24 小时，不是发版排空的硬截止时间。

## 验证

离线安全行为测试不调用 Docker、不访问上游：

```bash
python3 -m unittest discover -s deploy/rolling -p 'test_release.py' -v
```

真实容器测试仅使用合成后端，建立 SSE 和 WS 后切流、回滚，验证旧连接继续收发、新请求进入新版、活跃槽不可覆盖、`--no-force-stop` 时零连接才停止旧版、代理重启后保持已选版本，以及默认排空超时后强制停止仍有连接的旧版。合成后端的 `/health` 不报告 `drain_mode_supported`，同时验证脚本不会向不支持的版本发信号：

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o /tmp/rolling-fixture ./deploy/rolling/fixture
docker pull haproxy:3.2-alpine
docker pull redis:7-alpine
sudo python3 deploy/rolling/integration_test.py --fixture /tmp/rolling-fixture
```

这里 Redis 镜像仅作为包含 BusyBox 的合成后端基础镜像，测试不启动 Redis 服务，也不连接任何真实数据库。测试使用独立随机命名的镜像、网络、容器和回环临时端口，在 `finally` 中清理。测试结果不替代实际账号负载、schema 兼容性和续链场景验证。
