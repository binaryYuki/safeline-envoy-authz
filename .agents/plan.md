# 实现计划

每一步做完都要让 CI 变绿再进入下一步。全程不在本地编译（见 README.md 的约束）。

## 第 1 步：仓库骨架和 CI
- `go.mod`：`module github.com/<owner>/safeline-envoy-authz`，Go 版本用 CI 里 `actions/setup-go` 装的 stable 版。
- `.github/workflows/ci.yml`：
  - `on: push`（所有分支）、`pull_request`、`tags: v*`。
  - **test** job：`setup-go`（stable，开缓存）→ `go mod tidy` → 如果 `go.sum` 或 `go.mod` 有变化，main 分支上的 push 由 bot 提交回去，PR 则失败并提示 → `go vet ./...` → `go test -race ./...`。
  - **image** job（依赖 test，只在 main 分支和 tag 上运行）：`docker/setup-qemu-action`、`setup-buildx-action`、`login-action`、`metadata-action`（标签见 requirements N2）、`build-push-action`，`platforms: linux/amd64,linux/arm64`，开 GHA 缓存。
  - 镜像推到 GHCR（open-questions.md Q1 已决定）。image job 在所有分支和 PR 上都构建，用来验证 Dockerfile，但只在 main 分支和 tag 上推送。
- `Dockerfile`：`golang:<stable>-alpine` 作为构建阶段，用 `--platform=$BUILDPLATFORM`，交叉编译 `GOOS=$TARGETOS GOARCH=$TARGETARCH CGO_ENABLED=0`，`-trimpath -ldflags="-s -w"`；运行阶段用 `gcr.io/distroless/static-debian12:nonroot`，`EXPOSE 9000 8081`。

## 第 2 步：核心逻辑和单元测试
- `internal/authz/clientip.go`、`request.go` 及对应测试（见 requirements N5）。
- `internal/detector/client.go`：先定义一个接口，方便注入假实现做测试：
  ```go
  type Detector interface { Detect(ctx context.Context, req detection.Request) (*detection.Result, error) }
  ```
- `internal/authz/server.go`：`Check()`，覆盖以下测试：monitor 模式检测到攻击时返回 OK；block 模式返回 Denied 且 body 里有 event_id；detector 出错或超时都返回 OK。

## 第 3 步：HTTP 端点和 main
- `/healthz`、`/readyz`、`/canary`、`/metrics`。
- main：读取和校验配置、启动两个监听、处理 SIGTERM。

## 第 4 步：CI 集成测试
- 在 workflow 里用 service container 启动 `chaitin/safeline-detector-g:<版本>`（amd64）。detector 默认只监听 unix socket，要改成 TCP 8000：参考 context.md 里覆盖 `detector.yml` 的写法，可以通过挂载文件或自定义 entrypoint 实现。
- 启动 safeline-envoy-authz，用 `grpcurl`（或一个 Go 测试客户端）发一个 `Check` 请求，断言返回 OK；访问 `/canary`，断言返回 503（单独运行的 detector 没有策略，这是**预期行为**）；访问 `/readyz`，断言返回 200。
- 实际做法：detector 用 `scripts/ci-start-detector.sh` 以 `docker run` 启动（service container 不方便改 entrypoint 的参数），集成测试是 `test/integration` 下带 `integration` build tag 的 Go 测试。单独运行的 detector 返回的是未知动作 `,` 而不是放行，所以断言的是"往返成功且没有被拦截"。
- 如果在 CI 里跑 detector 太麻烦（koopa 会因为找不到 mgt 而定期退出，见 context.md），可以直接把 entrypoint 换成 `snserver -c ...`。这一步可以放宽为"尽力而为"，但要在 PR 描述里说明。

## 第 5 步：发布
- 打 `v0.1.0` tag，CI 推送多架构镜像。
- 在 PR 或 README 里记下镜像的 digest。

## 验收标准（在集群中由 gitops 侧验证）
1. 正常请求放行；URL、Cookie、User-Agent、**任意自定义请求头**里的 SQL 注入都能在 monitor 模式下记录到日志。第 4 条是 HTTP 版做不到的。
2. JSON 请求体里的 SQL 注入能识别（前提是 gitops 侧开了 `bodyToExtAuth`）。
3. 博客正文里正常出现的 SQL 代码片段不误报（雷池自身的能力，回归验证）。
4. detector 停掉以后请求照常放行（fail-open），日志限速，没有刷屏。
5. 每个副本空闲内存 < 32Mi，额外延迟 p50 < 1ms。
6. detector 重启导致策略丢失时，`/canary` 返回 503。
