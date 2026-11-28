# gitops 侧要做的改动（不在本仓库实现，镜像发布后由 gitops 仓库完成）

1. **部署**：把现在的 `t1k-authz`（OpenResty）Deployment 换成本服务的镜像，2 个副本，requests `10m/16Mi`，limits `64Mi`。端口：9000（grpc，Service 的 `appProtocol: kubernetes.io/h2c`）、8081（http）。readinessProbe 用 `/readyz`，livenessProbe 用 `/healthz`。环境变量 `T1K_MODE=monitor`、`DETECTOR_ADDR=safeline-detector.safeline.svc.cluster.local:8000`。
2. **SecurityPolicy**：`extAuth.http` 改成 `extAuth.grpc`，指向新 Service 的 9000 端口；**删掉 `headersToExtAuth`**，因为 gRPC 默认转发所有请求头。保留 `failOpen: true` 和 `timeout: 1s`。
3. **NetworkPolicy**：允许 envoy-gateway-system 访问的端口从 8080 改成 9000；8081 只对 safeline 命名空间内部开放。
4. **策略丢失告警**：抓取 8081 端口的 `/metrics`，对 `increase(safeline_authz_detection_results_total{result="unknown"}[5m]) > 0` 告警，处理方式见 open-questions.md Q2。**不要**建定时调用 `/canary` 的 CronJob（每次调用都会在雷池里留下一条攻击记录）；`/canary` 只在排查时手动调用。
5. **删除** ConfigMap `t1k-authz-nginx`、`t1k-lua-main`、`t1k-lua-lib`，以及仓库里 vendored 的 `t1k/` 目录。
6. 验证完 rr 路由以后，再按 context.md 里的合并方式推广到 Gateway 级。
