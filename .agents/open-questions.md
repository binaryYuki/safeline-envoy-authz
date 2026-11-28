# 待仓库所有者决定

## Q1：镜像推到哪里？
- **A. GHCR**：`ghcr.io/<owner>/safeline-envoy-authz`，用 workflow 自带的 `GITHUB_TOKEN`（需要 `permissions: packages: write`），不用配 secret。如果仓库是私有的，镜像包默认也是私有，要么把包设为公开，要么给集群配 imagePullSecret。
- **B. Docker Hub**：和现有服务一样推到 `docker.io/akkk1234/safeline-envoy-authz`。需要在仓库里配置 `DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN` 两个 secret。

在决定之前，CI 只构建不推送。

## Q2：canary 发现策略丢失（返回 503）时怎么处理？
1. 自动修复：在 gitops 里由 CronJob 删除 safeline-mgt 的 Pod，触发它重新推送策略。
2. 只告警：例如通过 Better Stack 心跳告警，由人工处理。
3. 暂不处理。

## Q3：仓库是公开还是私有？
这会影响 Q1 里 GHCR 的拉取权限，也决定文档里能写多少环境细节。目前按"可能公开"来写。
