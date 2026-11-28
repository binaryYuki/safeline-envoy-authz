# 待仓库所有者决定

状态：Q1、Q3 已决定；Q2 仍待定（属于 gitops 侧，不影响本仓库的实现）。

## Q1：镜像推到哪里？（已决定：A，GHCR）
- **A. GHCR**：`ghcr.io/<owner>/safeline-envoy-authz`，用 workflow 自带的 `GITHUB_TOKEN`（需要 `permissions: packages: write`），不用配 secret。如果仓库是私有的，镜像包默认也是私有，要么把包设为公开，要么给集群配 imagePullSecret。
- **B. Docker Hub**：和现有服务一样推到 `docker.io/akkk1234/safeline-envoy-authz`。需要在仓库里配置 `DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN` 两个 secret。

CI 在 main 分支和 `v*` tag 上推送到 `ghcr.io/binaryyuki/safeline-envoy-authz`，其他分支和 PR 只构建不推送。首次推送后需要在 GitHub 上确认镜像包是公开的，否则集群拉不到。

## Q2：canary 发现策略丢失（返回 503）时怎么处理？
1. 自动修复：在 gitops 里由 CronJob 删除 safeline-mgt 的 Pod，触发它重新推送策略。
2. 只告警：例如通过 Better Stack 心跳告警，由人工处理。
3. 暂不处理。

## Q3：仓库是公开还是私有？（已确认：公开）
这会影响 Q1 里 GHCR 的拉取权限，也决定文档里能写多少环境细节。文档按公开仓库来写，不包含密钥、内网地址和真实域名。
