# AGENTS.md

开始工作前先读 `.agents/README.md`，需求、设计、计划和环境里的坑都在 `.agents/` 目录下。

要点：
- 这是一个 Envoy gRPC ext_authz 服务，把请求转成 T1K 协议交给雷池 detector 检测。
- **不要在本地编译**：所有编译、测试、构建镜像都在 GitHub Actions 上完成。
- 一律 fail-open：WAF 出任何问题都不能导致业务请求失败。
- 不要提交任何密钥、内网地址或真实域名。
