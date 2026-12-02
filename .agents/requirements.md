# 需求

## 背景
- 网关是 Envoy Gateway v1.9.x（数据面 Envoy v1.39.x），所有流量都从 CDN 回源。
- WAF 检测由雷池社区版的 detector（snserver）完成，它只支持 T1K 协议（TCP 上的二进制协议，端口 8000）。
- Envoy 无法直接讲 T1K，需要一个 ext_authz 服务做协议转换，也就是本项目。
- 现有的 HTTP ext_authz 版本有一个硬伤：**HTTP ext_authz 默认只转发 Host、Method、Path、Content-Length、Authorization 这 5 个头**，其余要检测的头必须在 `headersToExtAuth` 里逐个列出，很容易漏。**gRPC ext_authz 默认转发所有请求头**，这是迁移到 gRPC 的主要原因。

## 功能需求
| ID | 需求 |
|---|---|
| F1 | 实现 `envoy.service.auth.v3.Authorization/Check`（gRPC，明文 h2c，监听端口可配，默认 `:9000`）。 |
| F2 | 用 `CheckRequest.attributes.request.http` 拼出原始 HTTP/1.1 请求（请求行、Host、所有非伪头部的请求头、请求体），交给 detector 检测。请求体优先用 `raw_body`，没有再用 `body`。 |
| F3 | 往 T1K 的 Extra 段填入**真实客户端 IP**：取 `x-forwarded-for` 从右往左第 `XFF_TRUSTED_HOPS+1` 个（默认 `XFF_TRUSTED_HOPS=1`，即倒数第二个）；条目数不够时用 `attributes.source.address`。同时填入 Scheme、本地地址和端口（取 `attributes.destination`）、UUID（优先用 `x-request-id`，没有就生成）、请求开始时间。 |
| F4 | 两种模式，由环境变量 `T1K_MODE` 决定：`monitor`（默认）只记录、始终放行；`block` 在 detector 判定拦截时返回 Denied。只有 T1K 首字节为 `?` 才算拦截，未知动作按 fail-open 放行（见 design.md 的"结果判定"）。 |
| F5 | Denied 响应：HTTP 状态码用 detector 返回的值（`Result.StatusCode()`，默认 403），`content-type: application/json`，body 是与 `Result.BlockMessage()` 字段相同的 JSON（含 `event_id`，但由本服务自己解析，见 context.md 的 t1k-go 一节），再加一个 `cache-control: no-store` 头，避免 CDN 缓存拦截页。 |
| F6 | **一律 fail-open**：detector 连不上、超时、协议出错、请求无法解析时，返回 OK 并记录错误。单次检测的总超时可配（`DETECT_TIMEOUT`，默认 `500ms`），包括从连接池取连接的等待时间。 |
| F7 | 每次判定为攻击时（不论哪种模式），往 stdout 输出一行 JSON 日志，至少包含 `msg=safeline_detect`、`mode`、`action`（`block` 或 `monitor`）、`event_id`、`status`、`method`、`host`、`path`、`client_ip`、`xff`、`request_id`。正常放行的请求不打日志。 |
| F8 | 另开一个 HTTP 端口（默认 `:8081`）：`GET /healthz` 表示进程存活，始终返回 200；`GET /readyz` 在 detector 的 TCP 可连时返回 200，否则 503；`GET /canary` 用一条固定的 SQL 注入请求实际检测一次，**识别出来返回 200，没识别出来返回 503**（说明 detector 的策略丢了），连不上返回 502。canary 的 body 写明原因。 |
| F9 | `GET /metrics`（同一个 HTTP 端口，Prometheus 文本格式）：检测总数、按结果（pass/detect/error/timeout/unknown）分类的计数、检测耗时直方图。不依赖第三方 metrics 库也可以，手写计数器即可。 |
| F10 | 收到 SIGTERM 时优雅退出：gRPC `GracefulStop`，最多等 10 秒，超时后强制停止。 |

## 非功能需求
| ID | 需求 |
|---|---|
| N1 | 多架构镜像 `linux/amd64` 和 `linux/arm64`，运行时基础镜像用 distroless static，以 nonroot 用户运行，`CGO_ENABLED=0`。 |
| N2 | 镜像标签：`sha-<短 commit>`、`vX.Y.Z`（打 git tag 时），以及 `latest`。gitops 里只用 `sha-` 或版本号标签，不用 latest。 |
| N3 | 空闲时内存 < 32Mi；检测本身（不含 detector）增加的延迟 p50 < 1ms。连接池大小可配（`POOL_SIZE`，默认 32）。 |
| N4 | 依赖：`github.com/chaitin/t1k-go`、`github.com/envoyproxy/go-control-plane/envoy`、`google.golang.org/grpc`，日志用标准库 `log/slog`。不引入其他重依赖。例外：HashWX 浏览器验证用 `github.com/tetratelabs/wazero`（纯 Go、无其他依赖）在服务端运行 hashwx.wasm。 |
| N5 | 单元测试覆盖：请求头拼装（包括伪头部过滤、Host 处理、多值头）、客户端 IP 选择、模式和 fail-open 逻辑（用假的 detector）。CI 里必须跑 `go vet` 和 `go test -race`。 |
| N6 | 集成测试（CI 中运行）：用 `chaitin/safeline-detector-g`（amd64）作为 service container。detector 单独运行**不识别任何攻击**（见 context.md），所以 CI 里只验证 T1K 往返成功（结果落在 pass 或 unknown，而不是 error 或 timeout）、block 模式下不误拦、canary 返回 503，以及 detector 停掉之后的 fail-open，不验证识别率。识别率的验证在集群里做。 |

## 浏览器验证（HashWX，可选）
| ID | 需求 |
|---|---|
| C1 | 配置 `CHALLENGE_SECRET` 且 `T1K_MODE=block` 时启用；monitor 模式下不启用，保证 monitor 不影响任何请求。 |
| C2 | detector 返回 `?` 时照常拦截（浏览器 HTML、其他 JSON），不做验证：拦截结果与验证无关，脚本可以无视验证页，对单次攻击做验证增加不了攻击者的成本。 |
| C3 | detector 返回未知动作（如 `,`）时，浏览器必须带有效的验证 cookie，否则返回验证页；通过后 `CHALLENGE_PASS_TTL`（默认 5 分钟）内不再验证；同一个 cookie 1 分钟内超过 600 次请求即作废，要求重新验证。非浏览器放行（F6 的 fail-open 对它们仍然成立）。这是仓库所有者对 F4/F6 的有意调整。 |
| C4 | 默认难度 3,000,000 次哈希（`CHALLENGE_DIFFICULTY`）。HashWX 出错时放行（fail-open）。 |
| C5 | 同一个 IP 10 分钟内对同一个域名攻击 `CHALLENGE_STRIKES`（默认 5，0 关闭）次后，接下来 10 分钟它对这个域名的所有请求都必须带有效的验证 cookie（按域名分开，因为 cookie 按域名保存；路径以 `CHALLENGE_STRIKES_IGNORE_PATH_PREFIX` 开头的攻击不计数，用于网关自定义错误页的内部重定向）：浏览器拿到验证页，其他客户端拿到 403，都不再送检。通过验证的请求照常检测。这是用验证增加攻击者成本的方式。 |
| C6 | 只缓存解出来的 cookie；HashWX 的 wasm 实例在第一次需要验证时才创建（N3 的空闲内存目标不受影响）；cookie 绑定网段（IPv4 /24、IPv6 /64）和 User-Agent。 |
| C7 | 验证页和拦截页：按浏览器语言显示中文或英文，支持深色模式，不加载外部字体；验证页在 Cookie 被禁用、反复要求验证、个别 Worker 出错时给出提示或容错，并提供重试按钮。 |
