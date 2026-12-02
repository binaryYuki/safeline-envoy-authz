# safeline-envoy-authz

一个 Envoy **gRPC ext_authz** 服务：把请求转成长亭雷池（SafeLine）detector 的 **T1K 协议**做检测，按结果放行或拦截。

```
Client → CDN → Envoy Gateway ──gRPC ext_authz──▶ safeline-envoy-authz ──T1K/TCP──▶ safeline-detector
```

gRPC ext_authz 默认把**所有请求头**都转发给鉴权服务，不需要像 HTTP ext_authz 那样逐个列出要检测的头。

## 行为

- **一律 fail-open**：detector 连不上、超时、协议出错、请求无法解析，或者服务自身 panic，都放行并记录日志。WAF 的任何问题都不会让业务请求失败。
- **两种模式**（`T1K_MODE`）：`monitor` 只记录，始终放行；`block` 在 detector 判定为攻击时返回拦截响应。
- **结果判定**：只有 detector 明确返回拦截动作（T1K 首字节 `?`）才算攻击；`.` 是放行；其他未知动作一律放行并计入 `unknown`。没有加载策略的 detector 返回的是 `,`，不会被当成拦截。
- **真实客户端 IP**：取 `x-forwarded-for` 从右往左第 `XFF_TRUSTED_HOPS + 1` 个条目；条目不够或不是合法 IP 时用连接的对端地址。
- **拦截响应**：HTTP 状态码用 detector 给出的值（默认 403），`cache-control: no-store`，带 `event_id`。浏览器（`Accept` 里有 `text/html`）拿到 HTML 拦截页，其他客户端拿到 JSON。
- **浏览器验证（可选）**：配置了 `CHALLENGE_SECRET` 且是 `block` 模式时启用，见下面的"HashWX 浏览器验证"。
- **攻击日志**：每次判定为攻击（不论模式）输出一行 JSON，`msg` 为 `safeline_detect`，包含 `mode`、`action`、`event_id`、`status`、`method`、`host`、`path`、`client_ip`、`xff`、`request_id`。正常放行的请求不打日志；故障日志按类别限速，每 10 秒最多一条。

## 配置

全部通过环境变量，配置不合法时启动失败。

| 变量 | 默认值 | 说明 |
|---|---|---|
| `DETECTOR_ADDR` | `safeline-detector:8000` | detector 的 T1K 地址 |
| `GRPC_LISTEN` | `:9000` | ext_authz gRPC 监听地址（明文 h2c） |
| `HTTP_LISTEN` | `:8081` | 健康检查、canary、metrics |
| `T1K_MODE` | `monitor` | `monitor` 或 `block` |
| `DETECT_TIMEOUT` | `500ms` | 单次检测的总超时，包含等待连接、建连和读写 |
| `POOL_SIZE` | `32` | 到 detector 的最大长连接数，也是并发检测的上限 |
| `XFF_TRUSTED_HOPS` | `1` | 与网关 ClientTrafficPolicy 的 `numTrustedHops` 保持一致 |
| `MAX_BODY_BYTES` | `131072` | 送给 detector 的请求体上限，超出的部分截断 |
| `LOG_LEVEL` | `info` | `debug`、`info`、`warn`、`error` |
| `CHALLENGE_SECRET` | 空 | HashWX 验证的 HMAC 密钥，至少 32 字节，所有副本必须相同。为空表示不启用验证。从 Secret 注入，不要写进仓库 |
| `CHALLENGE_DIFFICULTY` | `3000000` | 解一次验证平均需要的哈希次数（1 到 2^40） |
| `CHALLENGE_PASS_TTL` | `5m` | 通过验证后免验证的时长（1m 到 24h） |
| `CHALLENGE_STRIKES` | `5` | 同一个 IP 10 分钟内对同一个域名攻击这么多次以后，接下来 10 分钟它对这个域名的所有请求都要先通过验证。`0` 表示关闭 |
| `CHALLENGE_STRIKES_IGNORE_PATH_PREFIX` | 空 | 路径以它开头的攻击不计入攻击次数（照常检测和拦截）。网关配了自定义错误页时，设成错误页的路径前缀，见下文 |

## HashWX 浏览器验证

用 [HashWX](https://github.com/tevador/hashwx) 做工作量证明：浏览器在验证页里用 WebAssembly 暴力求解，服务端只算一次哈希就能验证。只在 `block` 模式下、配置了 `CHALLENGE_SECRET` 时启用。

| 情况 | 浏览器（`Accept` 里有 `text/html`） | 其他客户端 |
|---|---|---|
| `.` 放行 | 放行 | 放行 |
| `?` 攻击 | 拦截页，带不带验证 cookie 都一样 | JSON 拦截响应 |
| 未知动作（如 `,`，策略没加载） | 没有有效的验证 cookie 时返回验证页；通过后 `CHALLENGE_PASS_TTL` 内不再验证 | 放行（没法做验证，保持 fail-open） |
| 检测失败、超时 | 放行 | 放行 |
| **可疑 IP**：同一个 IP 10 分钟内对同一个域名攻击 `CHALLENGE_STRIKES` 次，之后 10 分钟它对这个域名的请求 | 都要先通过验证，否则返回验证页，不再送检 | 403 JSON（提示用浏览器打开验证），不再送检 |

- **请求太频繁要重新验证**：同一个验证 cookie 1 分钟内超过 600 次请求就作废。
- **可疑 IP 才是真正增加攻击者成本的地方**：单次攻击不做验证（拦截结果与验证无关，脚本可以直接无视验证页）。进入可疑状态后，每 5 分钟、每 600 次请求都要重新算一次，通过验证的请求仍然照常检测，攻击照样拦截。IPv4 按完整地址统计，IPv6 按 /64，双栈用户的两个地址分开计数。注意共用出口 IP（NAT、公司网络）的用户会一起受影响；`CHALLENGE_STRIKES=0` 可以关掉这一项。
- **可疑状态按域名分开**：验证 cookie 是按域名保存的，在一个站点上通过验证帮不了另一个站点，API 域名又不会出验证页。所以攻击哪个域名，只限制哪个域名。同一个域名下、页面自己发起的 API 请求会带上 cookie，不受影响。
- **自定义错误页**：如果网关把 403 内部重定向到错误页路径（例如 `/__errors/403`），被拦截的请求会带着原来的参数再过一遍 ext_authz，每次攻击被检测、记录两次。把 `CHALLENGE_STRIKES_IGNORE_PATH_PREFIX` 设成错误页的路径前缀，第二遍就不再计入攻击次数；重复检测本身要在网关那边解决（让错误页路由不经过 ext_authz 的话，要先确认验证页和拦截页还能原样返回给浏览器）。
- 验证页由 ext_authz 直接返回（状态码 403，`cache-control: no-store`），wasm 和求解脚本内嵌在页面里，**不需要改 Envoy 配置**。
- 挑战是无状态的：签发时间、难度、客户端绑定（网段 + User-Agent 的哈希）用 HMAC 签名后交给浏览器；解出后浏览器把答案写进 `pawpatrol_pass` cookie。绑定的是网段（IPv4 /24、IPv6 /64），手机切换基站、IPv6 地址轮换不用重新验证；换网络或换浏览器要重新验证。
- 每个副本各自缓存验证结果、各自计数，所以多副本时频率上限和攻击次数都是"每个副本"的。只有解出来的 cookie 才占缓存。
- HashWX 的 wasm 实例（约 16MiB）在第一次需要验证时才创建，平时不占内存。
- 难度 300 万时，桌面浏览器一般 1～3 秒，手机可能要 5～15 秒。页面按浏览器语言显示中文或英文，支持深色模式；浏览器禁用 Cookie、反复被要求验证、个别 Worker 出错时都有相应的提示或容错。
- HashWX 本身出错时放行（fail-open）并记录 `category=challenge` 的日志。

## 端口

**gRPC `:9000`**：`envoy.service.auth.v3.Authorization/Check`，另外注册了标准的 gRPC health 服务。

**HTTP `:8081`**：

| 路径 | 说明 |
|---|---|
| `GET /healthz` | 进程存活，始终 200 |
| `GET /readyz` | detector 的 TCP 端口可连时 200，否则 503 |
| `GET /canary` | 用一条固定的 SQL 注入请求实际检测一次，不受 `T1K_MODE` 影响。识别出来 200；没识别出来 503（策略丢了）；检测失败 502。body 里写明原因 |
| `GET /metrics` | Prometheus 文本格式 |

detector 的检测策略由 safeline-mgt 推送，只存在内存里；detector 单独重启后策略就丢了。在 fail-open 加 monitor 模式下这种失效完全看不出来。

日常发现靠指标告警：没有策略的 detector 对所有请求都返回未知动作，`safeline_authz_detection_results_total{result="unknown"}` 会随流量增长，例如对 `increase(...{result="unknown"}[5m]) > 0` 告警。`/canary` 用于手动确认，**不要定时调用**：每次调用都会在雷池里留下一条攻击记录（来源 IP 是 `192.0.2.1`，User-Agent 是 `safeline-envoy-authz-canary`）。

### 指标

| 指标 | 类型 | 说明 |
|---|---|---|
| `safeline_authz_detections_total` | counter | 检测总数 |
| `safeline_authz_detection_results_total{result}` | counter | 按结果分类：`pass`、`detect`、`error`、`timeout`、`unknown` |
| `safeline_authz_detection_duration_seconds` | histogram | 检测耗时（含等待连接） |

`unknown` 持续增长说明 detector 没有加载策略。

## 镜像

`ghcr.io/binaryyuki/safeline-envoy-authz`，多架构（`linux/amd64`、`linux/arm64`），基于 distroless static，以 nonroot 用户运行。

标签：`sha-<短 commit>`（main 分支的每次提交）、`vX.Y.Z`（git tag）、`latest`。部署时请用 `sha-` 或版本号标签，不要用 `latest`。

## 开发

**不在本地编译**：编译、测试和镜像构建都在 GitHub Actions 上完成（`.github/workflows/ci.yml`），本地只写代码。

- `go.sum` 由 CI 生成：分支上的 push 如果让 `go mod tidy` 产生了变化，CI 会把结果提交回该分支。
- 单元测试：`go vet` 加 `go test -race`。detector 层用进程内的假 T1K 服务器测试，authz 层用假的 detector。
- 集成测试（`test/integration`）：CI 里用真实的 `chaitin/safeline-detector-g` 镜像单独运行 snserver。它没有策略、不识别任何攻击，所以只验证 T1K 往返成功、block 模式下不误拦、`/canary` 返回 503，以及 detector 停掉之后的 fail-open。识别率要在集群里验证。

目录结构：

```
cmd/safeline-envoy-authz/   入口：读配置、启动 gRPC 和 HTTP、处理信号
internal/authz/             Check() 实现、CheckRequest 到检测请求的转换、XFF 解析
internal/detector/          T1K 客户端：结果判定、连接池、超时
internal/httpapi/           /healthz /readyz /canary /metrics
internal/metrics/           手写的 Prometheus 指标
internal/config/            环境变量解析和校验
test/integration/           集成测试（build tag: integration）
scripts/                    CI 用的脚本
.agents/                    需求、设计、计划和环境记录
```
