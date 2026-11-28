# syntax=docker/dockerfile:1

ARG GO_VERSION=1.27

# 构建阶段始终跑在构建机自己的架构上，用 Go 的交叉编译产出目标架构的二进制，不需要 QEMU 模拟。
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY cmd ./cmd
COPY internal ./internal

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/safeline-envoy-authz ./cmd/safeline-envoy-authz

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/safeline-envoy-authz /safeline-envoy-authz
# 9000: ext_authz gRPC（h2c）；8081: 健康检查、canary、metrics
EXPOSE 9000 8081
# 用数字 UID/GID（distroless 的 nonroot 是 65532）：kubelet 校验 runAsNonRoot 时
# 只认数字，写成用户名会导致 Pod 起不来，除非另外在 securityContext 里设置 runAsUser。
USER 65532:65532
ENTRYPOINT ["/safeline-envoy-authz"]
