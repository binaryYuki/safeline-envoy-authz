# 设计

## 请求链路
```
Client → CDN → Envoy Gateway ──gRPC ext_authz──▶ safeline-envoy-authz ──T1K/TCP──▶ safeline-detector (snserver:8000)
                    │                                                                ▲
                    └── OK → 后端                                     策略由 safeline-mgt 推送（只存在内存里）
```

## 目录结构（建议）
```
cmd/safeline-envoy-authz/main.go   # 读配置、启动 gRPC 和 HTTP、信号处理
internal/authz/server.go           # Check() 实现
internal/authz/request.go          # CheckRequest → detection.Request（Header/Body/Extra）
internal/authz/clientip.go         # XFF 解析
internal/detector/detector.go      # Detector 接口、结果判定（Classify）、RawRequest
internal/detector/pool.go          # 自己实现的连接池
internal/detector/client.go        # T1K 客户端：超时、失效连接重试、空闲心跳
internal/httpapi/httpapi.go        # /healthz /readyz /canary /metrics
internal/metrics/metrics.go        # 手写的 Prometheus 计数器和直方图
internal/config/config.go          # 环境变量解析和校验
test/integration/                  # 集成测试（build tag: integration）
Dockerfile
.github/workflows/ci.yml
```

## 配置（环境变量）
| 变量 | 默认值 | 说明 |
|---|---|---|
| `DETECTOR_ADDR` | `safeline-detector:8000` | detector 的 T1K 地址 |
| `GRPC_LISTEN` | `:9000` | ext_authz gRPC 监听地址 |
| `HTTP_LISTEN` | `:8081` | 健康检查、canary、metrics |
| `T1K_MODE` | `monitor` | `monitor` 或 `block`，其他值启动时报错退出 |
| `DETECT_TIMEOUT` | `500ms` | 单次检测的总超时（含取连接） |
| `POOL_SIZE` | `32` | 到 detector 的长连接数 |
| `XFF_TRUSTED_HOPS` | `1` | 与网关 ClientTrafficPolicy 的 `numTrustedHops` 保持一致 |
| `MAX_BODY_BYTES` | `131072` | 送给 detector 的请求体上限，超出的部分截断（Envoy 那边也有上限） |
| `LOG_LEVEL` | `info` | slog 日志级别 |
| `CHALLENGE_SECRET` | 空 | HashWX 浏览器验证的 HMAC 密钥（≥32 字节，所有副本相同）；为空不启用，monitor 模式下也不启用 |
| `CHALLENGE_DIFFICULTY` | `3000000` | 解一次验证平均需要的哈希次数 |
| `CHALLENGE_PASS_TTL` | `5m` | 通过验证后免验证的时长 |
| `CHALLENGE_STRIKES` | `5` | 同一个 IP 10 分钟内对同一个域名攻击这么多次后，接下来 10 分钟它对这个域名的所有请求都要先通过验证；`0` 关闭 |
| `CHALLENGE_STRIKES_IGNORE_PATH_PREFIX` | 空 | 路径以它开头的攻击不计数（网关自定义错误页的内部重定向） |

## detection.Request 的实现
t1k-go 的接口：
```go
type Request interface {
    Header() ([]byte, error)              // 原始请求行 + 请求头 + 空行
    Body() (uint32, io.ReadCloser, error)
    Extra() ([]byte, error)               // detection.MakeRequestExtra(...)
}
```
- **Header**：`"<METHOD> <PATH> HTTP/1.1\r\nHost: <host>\r\n"`，接着输出其余请求头，最后加 `\r\n`。
  - `PATH` 用 `http.path`（已经包含 query）。
  - 跳过 `:` 开头的伪头部，也跳过 `host`（已单独输出）。
  - 按 key 排序（稳定排序），保证测试结果稳定。
  - Envoy 用逗号合并多值头，原样输出即可。如果开启了 `encode_raw_headers`，Envoy 改用 `header_map`（不合并的原始列表），此时同名头逐行输出。
- **Body**：`raw_body`（bytes）优先，没有再用 `body`（string），截断到 `MAX_BODY_BYTES`。
- **Extra**：`detection.MakeRequestExtra(scheme, "envoy", clientIP, clientPort, localAddr, localPort, uuid, "n", "n", beginTime)`。`beginTime` 优先取 `attributes.request.time`，没有再用 `misc.Now()`；单位是**微秒**（已确认，测试里有断言）。客户端 IP 取自 XFF 时端口填 0。

## 结果判定
T1K 结果的首字节：`.` 放行，`?` 拦截。**不要用 t1k-go 的 `Result.Blocked()`**：它的定义是 `!Passed()`，而没有加载策略的 detector 返回的首字节是 `,`（实测，见 context.md），会被它当成拦截，导致 block 模式下拦截全部流量、canary 误报正常。

`detector.Classify()` 的规则：只有 `?` 算攻击；`.` 放行；其他一律是 unknown，按 fail-open 放行，计入 `unknown` 并打限速的 warn 日志。这和 lua-resty-t1k 的处理一致。

事件 ID 和状态码也自己解析（`detector.EventID()`、`detector.StatusCode()`），拦截页 JSON 自己拼，不用 t1k-go 的 `EventID()` / `BlockMessage()`，原因见 context.md 的 t1k-go 一节。

## 超时与 fail-open
t1k-go 自带的连接池（`t1k.Server`）不满足 fail-open：v1.5.0 在构造时就要连满所有连接（detector 不在则启动失败），`GetConn()` 会无限期阻塞，`count` 的读写有数据竞争；主干上未发版的代码里心跳还会死循环。所以只用 t1k-go 无状态的协议函数（`t1k.DetectRequest`、`t1k.DoHeartbeat`、`detection` 包），连接池自己实现（`internal/detector/pool.go`）：

1. 连接按需建立，detector 不可用时服务照常启动。
2. `Detect()` 用 `context.WithTimeout(ctx, DETECT_TIMEOUT)` 作为总超时：等待并发名额、建连都受 ctx 控制，读写用同一个截止时间设 conn deadline。不需要每个请求起 goroutine。
3. 出错的连接直接丢弃，不放回池里。复用的空闲连接如果已被对端关闭（detector 重启过），在剩余时间内换新连接重试一次。
4. 空闲连接每 20 秒发一次 T1K 心跳（和 t1k-go 一致），失效的直接关掉。
5. 写入经过缓冲，在读响应前一次刷出：一次检测的多个 T1K section 合并成一次系统调用。
6. `Check()` 里出错计 `error`，超时计 `timeout`，未知动作计 `unknown`，都以 `warn` 级别记录日志（限速：同类每 10 秒最多一条，防止 detector 挂掉时刷屏）。`Check()` 自身的 panic 也会被 recover 并放行。

## 请求内容的转义
来自客户端的畸形内容不拒绝（拒绝等于 fail-open 放行，会成为绕过手段），而是做最小限度的转义后照常送检：请求目标里的空白和控制字符做百分号编码；方法和 Host 里的替换成 `_`；头的值里的 CR、LF、NUL 替换成空格；头名不合法的丢弃。写进 Extra 段（按行分隔）的值都经过校验：IP 必须能解析，请求 ID 只允许字母数字和 `-`、`_`，否则重新生成。

## 响应
- 放行：`CheckResponse{Status: OK, HttpResponse: OkHttpResponse{}}`。
- 拦截（block 模式）：`Status: PERMISSION_DENIED`，`DeniedHttpResponse{Status: <code>, Headers: content-type、cache-control, Body: <json>}`。
- monitor 模式即使判定为攻击也返回 OK，只记日志。

## canary（F8）
构造固定请求：`GET /?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1`，Host 为 `canary.local`，走和 `Check()` 相同的检测路径（同一个连接池），但不受 `T1K_MODE` 影响，也不计入检测指标。判定为攻击（`?`）返回 200；放行或未知动作返回 503；出错返回 502。请求的来源 IP 填 `192.0.2.1`（TEST-NET-1），User-Agent 是 `safeline-envoy-authz-canary`，方便在雷池的日志里识别。它只用于手动排查，不定时调用：每次调用都会在雷池里留下一条攻击记录。日常发现策略丢失靠 `unknown` 指标告警（见 open-questions.md Q2）。
