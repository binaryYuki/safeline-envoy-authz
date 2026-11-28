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
- **拦截响应**：HTTP 状态码用 detector 给出的值（默认 403），`content-type: application/json`，`cache-control: no-store`，body 里带 `event_id`。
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
