# .agents — 给实现者（人或 AI agent）的说明

本仓库实现 **safeline-envoy-authz**：一个 Envoy **gRPC ext_authz** 服务，把请求转成长亭雷池（SafeLine）detector 的 **T1K 协议**做检测，按结果放行或拦截。它要替换目前用 OpenResty + lua-resty-t1k 实现的 HTTP ext_authz 版本（`t1k-authz`）。

| 文件 | 内容 |
|---|---|
| [requirements.md](requirements.md) | 功能和非功能需求（必须满足的条件） |
| [design.md](design.md) | 架构、协议映射、配置项、日志、错误处理 |
| [plan.md](plan.md) | 分步实现任务、CI、验收标准 |
| [context.md](context.md) | 部署环境的已知事实和踩过的坑（实测数据） |
| [gitops-integration.md](gitops-integration.md) | 镜像出来以后 gitops 仓库要做的改动（不在本仓库实现） |
| [open-questions.md](open-questions.md) | 待仓库所有者决定的事项 |

## 约束（实现者必须遵守）
- **不在开发机本地编译**：编译、测试、构建镜像全部在 GitHub Actions 上做。本地只写代码，不装 Go 工具链。
- `go.sum` 由 CI 生成并校验：可以接受 CI 里的 `go mod tidy` 第一次生成后提交回仓库，之后 CI 用 `go mod verify` 加 `git diff --exit-code` 保证一致。
- 不要把任何密钥、内网地址、真实域名写进本仓库，因为它可能公开。
