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
internal/detector/client.go        # 封装 t1k-go：连接池、超时、fail-open
internal/httpapi/httpapi.go        # /healthz /readyz /canary /metrics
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
  - 按 key 排序，保证测试结果稳定。
  - Envoy 用逗号合并多值头，原样输出即可。
- **Body**：`raw_body`（bytes）优先，没有再用 `body`（string），截断到 `MAX_BODY_BYTES`。
- **Extra**：`detection.MakeRequestExtra(scheme, "envoy", clientIP, clientPort, localAddr, localPort, uuid, "n", "n", misc.Now())`。实现前先确认 `misc.Now()` 的时间单位（微秒还是纳秒），并在测试里断言。

## 超时与 fail-open
t1k-go 的 `Server.GetConn()` 会在连接池为空时阻塞，`conn` 读写也没有 deadline。处理方式：
1. 用 `t1k.NewFromSocketFactoryWithPoolSize`，自己提供 socket 工厂：`net.DialTimeout`，返回的 conn 包一层，每次 Read/Write 前设置 deadline（取 `DETECT_TIMEOUT`）。
2. `Check()` 里把检测放进 goroutine，用 `select` 加 `ctx.Done()` 和 `time.After(DETECT_TIMEOUT)` 等结果；超时直接返回 OK（fail-open），goroutine 结束后会自己归还连接。
3. 出错时计数 `error`，超时时计数 `timeout`，并以 `warn` 级别记录日志（限速：同类错误每 10 秒最多一条，防止 detector 挂掉时刷屏）。

## 响应
- 放行：`CheckResponse{Status: OK, HttpResponse: OkHttpResponse{}}`。
- 拦截（block 模式）：`Status: PERMISSION_DENIED`，`DeniedHttpResponse{Status: <code>, Headers: content-type、cache-control, Body: <json>}`。
- monitor 模式即使判定为攻击也返回 OK，只记日志。

## canary（F8）
构造固定请求：`GET /?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1`，Host 为 `canary.local`，走和 `Check()` 相同的检测路径（同一个连接池），但不受 `T1K_MODE` 影响。`Blocked()` 返回 200，`Passed()` 返回 503，出错返回 502。gitops 里的 CronJob 或告警会调用它（见 gitops-integration.md）。
