# 环境事实与踩坑记录（实测，2026-11）

## 雷池组件
- 版本 9.4.7（GitHub Release 最新正式版）。镜像按架构区分：`chaitin/safeline-<组件>-g`（amd64）和 `-g-arm`（arm64），`-g` 是国际版。仓库里的 `version.json` 已经很久没更新，写的是 9.2.7，不要以它为准。
- **detector 单独运行时不识别任何攻击**。检测策略由 `safeline-mgt` 推送，只保存在 snserver 内存里；detector 单独重启后策略就丢了，要等 mgt 重启才会重新推送。**在 fail-open 加 monitor 模式下，这种失效完全看不出来**。发现手段是 `unknown` 指标的告警，`/canary` 用于手动确认（见 open-questions.md Q2）。
- **没有策略的 detector 返回的 T1K 首字节是 `,`**（9.4.7 实测，心跳和检测请求都是），既不是放行的 `.` 也不是拦截的 `?`。t1k-go 的 `Blocked()` 是 `!Passed()`，会把它当成拦截，所以本服务自己判定（见 design.md）。
- detector 容器的 PID 1 是 `koopa`（进程管理器），它会定期向 `http://safeline-mgt/inner/detector` 拉配置，拉不到就以 exit 2 退出。CI 里单独跑 detector 时，要把 entrypoint 最后的 `exec koopa` 换成 `cd /detector && exec /detector/snserver -c /detector/detector.yml`（现成的写法见 `scripts/ci-start-detector.sh`，启动后一两秒就能响应 T1K）。
- detector 的配置覆盖方式：入口脚本把 `/resources/detector/detector.yml` 里的每一行覆盖到默认配置上（按 key 删掉旧行再追加）。默认监听的是 unix socket，改 TCP 需要：
  ```
  bind_addr: 0.0.0.0
  listen_port: 8000
  ```
  入口脚本会对 `/resources/detector` 执行 `chown`，所以这个目录必须可写，不能直接挂只读的 ConfigMap 或文件。
- `web_log` 不能设成空字符串（会报 `Invalid config: empty string`）。不配置的话，每 400ms 会打印一条 "failed to send web log" 警告，CI 里可以忽略。
- detector 管理端口 8001 由 koopa 代理，要求带 `DETECTOR_MGMT_TOKEN`（环境变量，koopa、fvm、luigi 共用）。本服务不需要用到 8001。

## Envoy Gateway 侧
- 网关的 ClientTrafficPolicy 设置了 `numTrustedHops: 1`。经 CDN 进来时，ext_authz 看到的 XFF 是 `<真实客户端>, <CDN 节点>`，所以取倒数第二个；直连源站时 XFF 只有一个值。
- EG 的 `bodyToExtAuth` 只有 `maxRequestBytes`，**没有 allowPartialMessage**：请求体超过上限时 Envoy 直接返回 413。网关每个连接的缓冲上限默认是 32KiB。所以请求体检测只能按路由开启（只开在 JSON API 上），本服务对请求体只做截断。
- 路由级的 SecurityPolicy 默认会覆盖 Gateway 级的（不合并），要合并需要在路由级策略上设置 `mergeType: StrategicMerge`（v1.9.2 的 CRD 已支持）。
- EG 的 HTTP 过滤器顺序里，ext_authz 排在 api_key_auth 之前：未通过源站鉴权的请求也会先经过 WAF。

## 现有 HTTP 版（要被替换的对象）的实测数据
- 每个副本约 7Mi 内存，单次检测约 1.2ms（同节点）。整套雷池（detector、mgt、fvm、luigi、chaos、postgres）约 463Mi、27m CPU。
- 用的检测用例（可以直接用于验收）：
  - `/?id=1' OR 1=1--` → 识别
  - `/item?id=1 UNION SELECT username,password FROM users--` → 识别
  - `/?q=<script>alert(1)</script>` → 识别
  - `Cookie: sid=1' UNION SELECT password FROM users--` → 识别
  - `User-Agent: Mozilla' AND SLEEP(5)--` → 识别
  - JSON 请求体 `{"user":"admin' OR '1'='1"}` → 识别
  - JSON 请求体里出现正常的 SQL 代码块（`SELECT id, name FROM users WHERE id = $1;`）→ **不识别**（无误报）

## t1k-go
- `go get` 解析到的最新版本是 **v1.5.0**（2024-08）。仓库主干上还有未发版的改动（健康检查等），其中 `broadcastHeartbeat` 在连接池非空时不会退出，不要升级到主干的伪版本。
- 协议层（`t1k.DetectRequest`、`t1k.DoHeartbeat`、`detection`、`misc`）在 v1.5.0 和主干之间没有差别，本服务只用这一部分。
- `misc.Now()` 返回的是**微秒**。
- **不要用 `Result.EventID()` 和 `Result.BlockMessage()`**：detector 直接把 Extra 段里的 UUID 当作事件 ID 返回，本服务传的是 `x-request-id`（带 `-` 的 UUID），而 `EventID()` 的正则只允许 `[a-zA-Z0-9]`，匹配不上就返回空串，还会用标准库 log 打一行非结构化的 `t1k regexp not match event id`。v0.1.0 因此攻击日志和拦截页里的 `event_id` 全是空的。现在用 `detector.EventID()` 和 `detector.StatusCode()`。

## 镜像
- 镜像的 `USER` 必须是数字（`65532:65532`）。写成 `nonroot` 时，kubelet 无法校验 `runAsNonRoot`，Pod 起不来，除非在 securityContext 里另外设置 `runAsUser: 65532`。v0.1.0 是用户名，v0.1.1 起改成数字。

## 线上观察（2026-12-02，v0.2.0）
- 网关配了自定义错误页：ext_authz 返回 403 后，Envoy 把请求内部重定向到 `/__errors/403?<原来的 query>`，`x-request-id` 不变，这个请求会**再过一遍 ext_authz**。用户最终看到的是第二遍返回的页面。后果：每次攻击被检测两次、在雷池里留两条记录。攻击次数的重复计数用 `CHALLENGE_STRIKES_IGNORE_PATH_PREFIX=/__errors/` 排除。
- 同一个浏览器会在 IPv4 和 IPv6 之间切换（CDN 双栈），两个地址在按 IP 的统计里是两个客户端。
- 同一个 IP 会同时访问多个域名（页面在一个域名，API 和 WebSocket 在另一个）。验证 cookie 按域名保存，所以可疑状态必须按域名分开，否则 API 域名上的请求没有任何办法通过。
