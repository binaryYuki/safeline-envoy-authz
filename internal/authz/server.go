// Package authz 实现 Envoy 的 gRPC ext_authz 服务：把请求交给雷池 detector 检测，
// 按模式放行或拦截。任何内部错误都 fail-open。
package authz

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/chaitin/t1k-go/detection"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"

	"github.com/binaryYuki/safeline-envoy-authz/internal/challenge"
	"github.com/binaryYuki/safeline-envoy-authz/internal/detector"
	"github.com/binaryYuki/safeline-envoy-authz/internal/metrics"
)

// Mode 决定检测到攻击之后的处理方式。
type Mode string

const (
	// ModeMonitor 只记录，始终放行。
	ModeMonitor Mode = "monitor"
	// ModeBlock 在 detector 判定为攻击时拦截。
	ModeBlock Mode = "block"
)

// ParseMode 解析 T1K_MODE 的取值。
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case ModeMonitor, ModeBlock:
		return Mode(s), nil
	default:
		return "", fmt.Errorf("invalid mode %q (want %q or %q)", s, ModeMonitor, ModeBlock)
	}
}

const (
	// DefaultWarnInterval 是同类故障日志的最小间隔。
	DefaultWarnInterval = 10 * time.Second

	attackLogMessage = "safeline_detect"
	maxLoggedLen     = 2048

	// 限速日志的类别，必须是固定常量。
	failBuildRequest  = "build_request"
	failDetectError   = "detect_error"
	failDetectTimeout = "detect_timeout"
	failUnknownAction = "unknown_action"
	failChallenge     = "challenge"
	// noteSuspect 不是故障，但同样要限速：可疑 IP 的每个请求都会走到这里。
	noteSuspect = "suspect_ip"

	// challengeRequiredMessage 是可疑 IP 的非浏览器请求得到的提示。
	challengeRequiredMessage = "Paws up! Too many blocked requests from your network. Open this site in a browser to verify."

	// 验证页上显示的原因，对应页面脚本里的文案。
	reasonRate    = "rate"
	reasonStrikes = "strikes"

	blockMessage      = "Paws up! This request was caught by CatYuki PawPatrol."
	fallbackBlockBody = `{"event_id":"","message":"` + blockMessage + `","status":403,"success":false}`
)

// Options 是 Server 的配置。
type Options struct {
	Mode         Mode
	TrustedHops  int
	MaxBodyBytes int
	// Logger 为空时使用 slog.Default()。
	Logger *slog.Logger
	// Metrics 为空时内部创建一个不对外暴露的实例。
	Metrics *metrics.Metrics
	// WarnInterval 是同类故障日志的最小间隔，0 表示用 DefaultWarnInterval。
	WarnInterval time.Duration
	// StrikeIgnorePathPrefix 不为空时，路径以它开头的攻击不计入按 IP 的攻击次数。
	// 用于网关的自定义错误页：被拦截的请求会被内部重定向到错误页路径，带着原来的参数
	// 再过一遍 ext_authz，不排除的话每次攻击会被记两次。
	StrikeIgnorePathPrefix string
	// Challenge 不为空且是 block 模式时启用 HashWX 验证：
	// detector 返回未知动作时，浏览器要先通过验证；攻击太多的 IP 的所有请求都要先通过验证。
	Challenge *challenge.Gate
}

// Server 实现 envoy.service.auth.v3.Authorization。
type Server struct {
	authv3.UnimplementedAuthorizationServer

	det     detector.Detector
	mode    Mode
	reqOpts RequestOptions
	log     *slog.Logger
	metrics *metrics.Metrics
	limiter *logLimiter
	// gate 只在 block 模式下设置，monitor 模式承诺不影响任何请求。
	gate *challenge.Gate
	// strikeIgnore 见 Options.StrikeIgnorePathPrefix。
	strikeIgnore string
}

// NewServer 创建 ext_authz 服务。
func NewServer(det detector.Detector, opts Options) *Server {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	m := opts.Metrics
	if m == nil {
		m = metrics.New()
	}
	interval := opts.WarnInterval
	if interval <= 0 {
		interval = DefaultWarnInterval
	}
	mode := opts.Mode
	if mode != ModeBlock {
		mode = ModeMonitor
	}
	var gate *challenge.Gate
	if mode == ModeBlock {
		gate = opts.Challenge
	}
	return &Server{
		gate:    gate,
		det:     det,
		mode:    mode,
		reqOpts: RequestOptions{TrustedHops: opts.TrustedHops, MaxBodyBytes: opts.MaxBodyBytes},
		log:     logger,
		metrics: m,
		limiter: newLogLimiter(interval),

		strikeIgnore: opts.StrikeIgnorePathPrefix,
	}
}

// Check 检测一个请求。它从不返回 gRPC 错误：检测链路上的任何问题都按放行处理。
func (s *Server) Check(ctx context.Context, req *authv3.CheckRequest) (resp *authv3.CheckResponse, rpcErr error) {
	start := time.Now()
	defer func() {
		if r := recover(); r != nil {
			s.metrics.Observe(metrics.ResultError, time.Since(start))
			s.log.Error("panic in Check, failing open", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			resp, rpcErr = allowResponse(), nil
		}
	}()

	detReq, info, err := BuildRequest(req, s.reqOpts)
	if err != nil {
		s.metrics.Observe(metrics.ResultError, time.Since(start))
		s.warn(failBuildRequest, "cannot build detection request, failing open", info, slog.String("error", err.Error()))
		return allowResponse(), nil
	}

	// 攻击太多的 IP：没有通过验证的请求直接拒绝，不再送检。
	passed := false
	if s.gate != nil && s.gate.Suspect(info.ClientIP, info.Host) {
		if resp := s.requirePass(ctx, info, reasonStrikes, false); resp != nil {
			s.warn(noteSuspect, "request from a suspect IP has no valid challenge pass, denying", info,
				slog.String("client_ip", info.ClientIP))
			return resp, nil
		}
		passed = true
	}

	res, err := s.det.Detect(ctx, detReq)
	elapsed := time.Since(start)
	if err != nil {
		result, category, msg := metrics.ResultError, failDetectError, "detection failed, failing open"
		if detector.IsTimeout(err) {
			result, category, msg = metrics.ResultTimeout, failDetectTimeout, "detection timed out, failing open"
		}
		s.metrics.Observe(result, elapsed)
		s.warn(category, msg, info, slog.String("error", err.Error()))
		return allowResponse(), nil
	}

	switch detector.Classify(res) {
	case detector.VerdictPass:
		s.metrics.Observe(metrics.ResultPass, elapsed)
		return allowResponse(), nil
	case detector.VerdictAttack:
		s.metrics.Observe(metrics.ResultDetect, elapsed)
		return s.onAttack(ctx, res, info), nil
	default:
		s.metrics.Observe(metrics.ResultUnknown, elapsed)
		return s.onUnknown(ctx, res, info, passed), nil
	}
}

// requirePass 检查请求有没有有效的验证 cookie。有就返回 nil；没有就返回要回给客户端的响应：
// 浏览器拿到验证页，其他客户端在 allowOthers 为 true 时放行（返回 nil），否则拿到 JSON 的 403。
// 验证本身出问题（HashWX 出错、页面渲染失败）时返回 nil，即 fail-open。
func (s *Server) requirePass(ctx context.Context, info RequestInfo, reason string, allowOthers bool) *authv3.CheckResponse {
	result, err := s.gate.Check(ctx, info.Cookie, info.ClientIP, info.UserAgent)
	if err != nil {
		s.warn(failChallenge, "challenge verification failed, failing open", info, slog.String("error", err.Error()))
	}
	if result == challenge.ResultPass {
		return nil
	}
	if !wantsHTML(info.Accept) {
		if allowOthers {
			return nil
		}
		body := fallbackBlockBody
		if encoded, err := json.Marshal(blockBody{Message: challengeRequiredMessage, Status: http.StatusForbidden}); err == nil {
			body = string(encoded)
		}
		return deniedResponse(http.StatusForbidden, "application/json", body)
	}
	if result == challenge.ResultRateLimited {
		reason = reasonRate
	}
	page, err := s.renderChallenge(info, reason)
	if err != nil {
		s.warn(failChallenge, "cannot render challenge page, failing open", info, slog.String("error", err.Error()))
		return nil
	}
	return deniedResponse(http.StatusForbidden, "text/html; charset=utf-8", page)
}

// onUnknown 处理 detector 返回的未知动作（通常是没有加载策略）。
// 没有启用验证时放行；启用时，浏览器必须带着有效的验证 cookie，否则返回验证页。
// 非浏览器请求（API、curl）没法做验证，一律放行，保持 fail-open。
// passed 表示这个请求已经检查过验证 cookie（可疑 IP），不用再查一遍。
func (s *Server) onUnknown(ctx context.Context, res *detection.Result, info RequestInfo, passed bool) *authv3.CheckResponse {
	if s.gate == nil {
		s.warn(failUnknownAction, "detector returned an unknown action (policy probably not loaded), failing open",
			info, slog.String("action", actionString(res)))
		return allowResponse()
	}
	s.warn(failUnknownAction, "detector returned an unknown action (policy probably not loaded), browsers must pass the challenge",
		info, slog.String("action", actionString(res)))
	if passed {
		return allowResponse()
	}
	if resp := s.requirePass(ctx, info, "", true); resp != nil {
		return resp
	}
	return allowResponse()
}

// onAttack 记录攻击日志，并按模式决定放行还是拦截。
func (s *Server) onAttack(ctx context.Context, res *detection.Result, info RequestInfo) *authv3.CheckResponse {
	status := blockStatus(res)
	action := string(ModeMonitor)
	if s.mode == ModeBlock {
		action = string(ModeBlock)
	}
	s.log.LogAttrs(ctx, slog.LevelInfo, attackLogMessage,
		slog.String("mode", string(s.mode)),
		slog.String("action", action),
		slog.String("event_id", detector.EventID(res)),
		slog.Int("status", status),
		slog.String("method", truncate(info.Method)),
		slog.String("host", truncate(info.Host)),
		slog.String("path", truncate(info.Path)),
		slog.String("client_ip", info.ClientIP),
		slog.String("xff", truncate(info.XFF)),
		slog.String("request_id", info.RequestID),
	)
	if s.mode != ModeBlock {
		return allowResponse()
	}
	// 记一次攻击。同一个 IP 对同一个域名攻击太多次以后，它对这个域名的所有请求
	// 都要先通过验证（见 Check）。
	if s.gate != nil && !s.ignoresStrike(info.Path) {
		s.gate.Strike(info.ClientIP, info.Host)
	}
	return denyResponse(status, res, info.Accept)
}

// ignoresStrike 报告这个路径上的攻击是否不计入攻击次数。
func (s *Server) ignoresStrike(path string) bool {
	return s.strikeIgnore != "" && strings.HasPrefix(path, s.strikeIgnore)
}

// warn 输出一条限速的故障日志。
func (s *Server) warn(category, msg string, info RequestInfo, extra slog.Attr) {
	ok, suppressed := s.limiter.allow(category)
	if !ok {
		return
	}
	s.log.LogAttrs(context.Background(), slog.LevelWarn, msg,
		slog.String("category", category),
		extra,
		slog.Int("suppressed", suppressed),
		slog.String("method", truncate(info.Method)),
		slog.String("host", truncate(info.Host)),
		slog.String("path", truncate(info.Path)),
	)
}

// blockStatus 返回拦截时使用的 HTTP 状态码。Envoy 会校验状态码必须是它认识的枚举值，
// 所以 detector 给出的值不合法时退回 403。
func blockStatus(res *detection.Result) int {
	code := detector.StatusCode(res)
	if code < 200 || code > 599 {
		return http.StatusForbidden
	}
	if _, known := typev3.StatusCode_name[int32(code)]; !known {
		return http.StatusForbidden
	}
	return code
}

func actionString(res *detection.Result) string {
	if res == nil {
		return ""
	}
	return fmt.Sprintf("%q", res.Head)
}

func truncate(s string) string {
	if len(s) <= maxLoggedLen {
		return s
	}
	return s[:maxLoggedLen]
}

func allowResponse() *authv3.CheckResponse {
	return &authv3.CheckResponse{
		Status:       &rpcstatus.Status{Code: int32(codes.OK)},
		HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{}},
	}
}

// blockBody 是拦截页的 JSON，字段与 t1k-go 的 Result.BlockMessage() 一致。
// 自己拼而不用 BlockMessage()，因为后者里的 event_id 来自有缺陷的 EventID()。
type blockBody struct {
	EventID string `json:"event_id"`
	Message string `json:"message"`
	Status  int    `json:"status"`
	Success bool   `json:"success"`
}

func denyResponse(status int, res *detection.Result, accept string) *authv3.CheckResponse {
	eventID := detector.EventID(res)
	contentType, body := "application/json", fallbackBlockBody
	if encoded, err := json.Marshal(blockBody{
		EventID: eventID,
		Message: blockMessage,
		Status:  status,
	}); err == nil {
		body = string(encoded)
	}
	// 浏览器直接访问时返回 HTML 拦截页；渲染失败就退回 JSON。
	if wantsHTML(accept) {
		if page, err := renderBlockPage(status, eventID); err == nil {
			contentType, body = "text/html; charset=utf-8", page
		}
	}
	return deniedResponse(status, contentType, body)
}

// deniedResponse 返回一个由 Envoy 直接回给客户端的响应。
func deniedResponse(status int, contentType, body string) *authv3.CheckResponse {
	return &authv3.CheckResponse{
		Status: &rpcstatus.Status{Code: int32(codes.PermissionDenied)},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{
			DeniedResponse: &authv3.DeniedHttpResponse{
				Status: &typev3.HttpStatus{Code: typev3.StatusCode(int32(status))},
				Headers: []*corev3.HeaderValueOption{
					overwriteHeader("content-type", contentType),
					// 同一个 URL 按 Accept 返回不同内容。
					overwriteHeader("vary", "Accept"),
					// 避免 CDN 把拦截页缓存下来。
					overwriteHeader("cache-control", "no-store"),
				},
				Body: body,
			},
		},
	}
}

func overwriteHeader(key, value string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header:       &corev3.HeaderValue{Key: key, Value: value},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}
}
