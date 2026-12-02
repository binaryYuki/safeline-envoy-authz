// safeline-envoy-authz 是一个 Envoy gRPC ext_authz 服务：
// 把请求转成 T1K 协议交给雷池 detector 检测，按结果放行或拦截。
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/binaryYuki/safeline-envoy-authz/internal/authz"
	"github.com/binaryYuki/safeline-envoy-authz/internal/challenge"
	"github.com/binaryYuki/safeline-envoy-authz/internal/config"
	"github.com/binaryYuki/safeline-envoy-authz/internal/detector"
	"github.com/binaryYuki/safeline-envoy-authz/internal/httpapi"
	"github.com/binaryYuki/safeline-envoy-authz/internal/metrics"
)

const (
	// gracefulTimeout 是收到 SIGTERM 后等待在途请求结束的最长时间。
	gracefulTimeout = 10 * time.Second
	// httpShutdownTimeout 是 gRPC 停止之后留给 HTTP 端口收尾的时间。
	httpShutdownTimeout = 2 * time.Second
)

// version 在构建镜像时通过 -ldflags 注入。
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "safeline-envoy-authz:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.FromEnv(os.Getenv)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	// SetDefault 同时接管标准库 log 的输出，t1k-go 内部的 log.Printf 也会变成 JSON。
	slog.SetDefault(logger)

	m := metrics.New()
	client, err := detector.NewClient(detector.Options{
		Addr:     cfg.DetectorAddr,
		PoolSize: cfg.PoolSize,
		Timeout:  cfg.DetectTimeout,
		Logger:   logger,
	})
	if err != nil {
		return fmt.Errorf("create detector client: %w", err)
	}
	defer client.Close()

	gate, closeGate := newChallengeGate(cfg, logger)
	defer closeGate()

	grpcServer := grpc.NewServer()
	authv3.RegisterAuthorizationServer(grpcServer, authz.NewServer(client, authz.Options{
		Mode:         cfg.Mode,
		TrustedHops:  cfg.XFFTrustedHops,
		MaxBodyBytes: cfg.MaxBodyBytes,
		Logger:       logger,
		Metrics:      m,
		Challenge:    gate,

		StrikeIgnorePathPrefix: cfg.StrikeIgnorePathPrefix,
	}))
	healthpb.RegisterHealthServer(grpcServer, health.NewServer())

	httpServer := &http.Server{
		Handler: httpapi.NewHandler(httpapi.Options{
			Detector: client,
			Pinger:   client,
			Metrics:  m,
			Logger:   logger,
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}

	grpcListener, err := net.Listen("tcp", cfg.GRPCListen)
	if err != nil {
		return fmt.Errorf("listen grpc: %w", err)
	}
	httpListener, err := net.Listen("tcp", cfg.HTTPListen)
	if err != nil {
		_ = grpcListener.Close()
		return fmt.Errorf("listen http: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	serveErr := make(chan error, 2)
	go func() {
		if err := grpcServer.Serve(grpcListener); err != nil {
			serveErr <- fmt.Errorf("grpc server: %w", err)
		}
	}()
	go func() {
		if err := httpServer.Serve(httpListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- fmt.Errorf("http server: %w", err)
		}
	}()

	logger.Info("started",
		"version", version,
		"grpc_listen", grpcListener.Addr().String(),
		"http_listen", httpListener.Addr().String(),
		"detector_addr", cfg.DetectorAddr,
		"mode", string(cfg.Mode),
		"detect_timeout", cfg.DetectTimeout.String(),
		"pool_size", cfg.PoolSize,
		"xff_trusted_hops", cfg.XFFTrustedHops,
		"max_body_bytes", cfg.MaxBodyBytes,
		"challenge", gate != nil,
		"challenge_difficulty", cfg.ChallengeDifficulty,
		"challenge_pass_ttl", cfg.ChallengePassTTL.String(),
		"challenge_strikes", cfg.ChallengeStrikes,
		"challenge_strikes_ignore_path_prefix", cfg.StrikeIgnorePathPrefix,
	)

	var runErr error
	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received, draining", "timeout", gracefulTimeout.String())
	case runErr = <-serveErr:
		logger.Error("server failed, shutting down", "error", runErr.Error())
	}
	stop() // 再次收到信号时按默认行为立即退出

	shutdown(logger, grpcServer, httpServer)
	logger.Info("stopped")
	return runErr
}

// newChallengeGate 在配置了 CHALLENGE_SECRET 时创建 HashWX 验证。
// HashWX 的 wasm 实例在第一次需要验证时才创建，平时不占内存。
// 创建失败时不启用验证而不是退出：验证出问题不能影响业务（fail-open）。
func newChallengeGate(cfg config.Config, logger *slog.Logger) (*challenge.Gate, func()) {
	noop := func() {}
	if cfg.ChallengeSecret == "" {
		return nil, noop
	}
	if cfg.Mode != authz.ModeBlock {
		logger.Warn("CHALLENGE_SECRET is set but T1K_MODE is not block; the challenge is disabled")
		return nil, noop
	}
	hasher := &challenge.LazyHasher{}
	gate, err := challenge.New(challenge.Options{
		Secret:     []byte(cfg.ChallengeSecret),
		Difficulty: cfg.ChallengeDifficulty,
		PassTTL:    cfg.ChallengePassTTL,
		Strikes:    cfg.ChallengeStrikes,
		Hash:       hasher,
	})
	if err != nil {
		logger.Error("cannot create the challenge, it is disabled", "error", err.Error())
		return nil, noop
	}
	return gate, func() { _ = hasher.Close(context.Background()) }
}

// shutdown 先优雅停止 gRPC（最多等 gracefulTimeout，超时后强制停止），再关闭 HTTP 端口。
// HTTP 端口最后关，排空期间探针仍然可用。
func shutdown(logger *slog.Logger, grpcServer *grpc.Server, httpServer *http.Server) {
	drained := make(chan struct{})
	go func() {
		grpcServer.GracefulStop()
		close(drained)
	}()

	timer := time.NewTimer(gracefulTimeout)
	defer timer.Stop()
	select {
	case <-drained:
	case <-timer.C:
		logger.Warn("graceful stop timed out, forcing stop")
		grpcServer.Stop()
		<-drained
	}

	ctx, cancel := context.WithTimeout(context.Background(), httpShutdownTimeout)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		logger.Warn("http shutdown failed", "error", err.Error())
	}
}
