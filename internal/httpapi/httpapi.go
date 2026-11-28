// Package httpapi 提供运维用的 HTTP 端点：存活与就绪探针、canary 和 metrics。
package httpapi

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/chaitin/t1k-go/detection"
	"github.com/chaitin/t1k-go/misc"

	"github.com/binaryYuki/safeline-envoy-authz/internal/detector"
	"github.com/binaryYuki/safeline-envoy-authz/internal/metrics"
)

const (
	// canaryHeader 是一条固定的 SQL 注入请求（id=1' OR '1'='1），加载了策略的 detector 一定会拦截它。
	canaryHeader = "GET /?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1\r\n" +
		"Host: canary.local\r\n" +
		"User-Agent: safeline-envoy-authz-canary\r\n" +
		"\r\n"
	// canaryClientIP 属于 TEST-NET-1（RFC 5737），不会与真实客户端混淆。
	canaryClientIP = "192.0.2.1"
)

// Pinger 检查 detector 是否可连。
type Pinger interface {
	Ping(ctx context.Context) error
}

// Options 是 HTTP 端点的依赖。
type Options struct {
	// Detector 与 Check() 使用同一个实例，这样 canary 走的是相同的检测路径和连接池。
	Detector detector.Detector
	Pinger   Pinger
	Metrics  *metrics.Metrics
	// Logger 为空时使用 slog.Default()。
	Logger *slog.Logger
}

type handler struct {
	det     detector.Detector
	pinger  Pinger
	metrics *metrics.Metrics
	log     *slog.Logger
}

// NewHandler 返回注册了 /healthz、/readyz、/canary 和 /metrics 的 http.Handler。
func NewHandler(opts Options) http.Handler {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	h := &handler{det: opts.Detector, pinger: opts.Pinger, metrics: opts.Metrics, log: logger}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", h.healthz)
	mux.HandleFunc("GET /readyz", h.readyz)
	mux.HandleFunc("GET /canary", h.canary)
	mux.HandleFunc("GET /metrics", h.serveMetrics)
	return mux
}

// healthz 只表示进程存活，始终返回 200。
func (h *handler) healthz(w http.ResponseWriter, _ *http.Request) {
	writeText(w, http.StatusOK, "ok")
}

// readyz 在 detector 的 TCP 端口可连时返回 200，否则 503。
func (h *handler) readyz(w http.ResponseWriter, r *http.Request) {
	if err := h.pinger.Ping(r.Context()); err != nil {
		writeText(w, http.StatusServiceUnavailable, "detector unreachable: "+err.Error())
		return
	}
	writeText(w, http.StatusOK, "ok")
}

// canary 用一条固定的 SQL 注入请求实际检测一次，不受 T1K_MODE 影响：
// detector 识别出来返回 200；没识别出来返回 503，说明策略丢了；检测本身失败返回 502。
func (h *handler) canary(w http.ResponseWriter, r *http.Request) {
	res, err := h.det.Detect(r.Context(), CanaryRequest())
	if err != nil {
		h.log.Warn("canary detection failed", "error", err.Error())
		writeText(w, http.StatusBadGateway, "detector error: "+err.Error())
		return
	}
	switch detector.Classify(res) {
	case detector.VerdictAttack:
		writeText(w, http.StatusOK, fmt.Sprintf("ok: detector flagged the canary SQL injection (event_id=%s)", detector.EventID(res)))
	case detector.VerdictPass:
		h.log.Warn("canary was not detected: detector passed a known SQL injection")
		writeText(w, http.StatusServiceUnavailable, "policy missing: detector passed the canary SQL injection")
	default:
		action := ""
		if res != nil {
			action = fmt.Sprintf("%q", res.Head)
		}
		h.log.Warn("canary was not detected: detector returned an unknown action", "action", action)
		writeText(w, http.StatusServiceUnavailable,
			"policy missing: detector returned unknown action "+action+" for the canary SQL injection (policy probably not loaded)")
	}
}

func (h *handler) serveMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if err := h.metrics.WritePrometheus(w); err != nil {
		h.log.Debug("writing metrics failed", "error", err.Error())
	}
}

// CanaryRequest 构造 canary 使用的检测请求。
func CanaryRequest() detection.Request {
	extra := detection.MakeRequestExtra(
		"http", "envoy",
		canaryClientIP, 0,
		"127.0.0.1", 80,
		detector.NewRequestID(),
		"n", "n",
		misc.Now(),
	)
	return detector.NewRawRequest([]byte(canaryHeader), nil, extra)
}

func writeText(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body + "\n"))
}
