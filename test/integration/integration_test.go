//go:build integration

// Package integration 针对一个已经启动的 safeline-envoy-authz 进程做端到端测试，
// 由 CI 在真实的雷池 detector 旁边运行（见 .github/workflows/ci.yml）。
//
// 环境变量：
//   - AUTHZ_GRPC_ADDR：ext_authz gRPC 地址，默认 127.0.0.1:9000
//   - AUTHZ_HTTP_URL：HTTP 端口的基础 URL，默认 http://127.0.0.1:8081
//   - DETECTOR_STATE：up（detector 在运行，但没有策略）或 down（detector 已停止）
package integration

import (
	"context"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func requireState(t *testing.T, want string) {
	t.Helper()
	if got := os.Getenv("DETECTOR_STATE"); got != want {
		t.Skipf("DETECTOR_STATE=%q, this test needs %q", got, want)
	}
}

func httpGet(t *testing.T, path string) (int, string) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(env("AUTHZ_HTTP_URL", "http://127.0.0.1:8081") + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("GET %s: read body: %v", path, err)
	}
	return resp.StatusCode, string(body)
}

func wantStatus(t *testing.T, path string, want int) string {
	t.Helper()
	code, body := httpGet(t, path)
	t.Logf("GET %s -> %d %s", path, code, strings.TrimSpace(body))
	if code != want {
		t.Errorf("GET %s = %d, want %d", path, code, want)
	}
	return body
}

// metricValue 从 /metrics 的输出里取一个样本的值。
func metricValue(t *testing.T, metrics, sample string) float64 {
	t.Helper()
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(sample) + ` (\S+)$`)
	match := re.FindStringSubmatch(metrics)
	if match == nil {
		t.Fatalf("sample %q not found in metrics:\n%s", sample, metrics)
	}
	v, err := strconv.ParseFloat(match[1], 64)
	if err != nil {
		t.Fatalf("sample %q has a non-numeric value %q", sample, match[1])
	}
	return v
}

func resultCount(t *testing.T, metrics, result string) float64 {
	t.Helper()
	return metricValue(t, metrics, `safeline_authz_detection_results_total{result="`+result+`"}`)
}

func socketAddress(ip string, port uint32) *corev3.Address {
	return &corev3.Address{
		Address: &corev3.Address_SocketAddress{
			SocketAddress: &corev3.SocketAddress{
				Address:       ip,
				PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: port},
			},
		},
	}
}

// sqlInjectionCheck 通过 gRPC 发送一个带 SQL 注入的 Check 请求。
func sqlInjectionCheck(t *testing.T) *authv3.CheckResponse {
	t.Helper()
	conn, err := grpc.NewClient(env("AUTHZ_GRPC_ADDR", "127.0.0.1:9000"),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc client: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := authv3.NewAuthorizationClient(conn).Check(ctx, &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Source:      &authv3.AttributeContext_Peer{Address: socketAddress("198.51.100.1", 40000)},
			Destination: &authv3.AttributeContext_Peer{Address: socketAddress("10.0.0.5", 10443)},
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{
					Method: "POST",
					Path:   "/item?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
					Host:   "integration.test",
					Scheme: "https",
					Headers: map[string]string{
						":method":         "POST",
						":authority":      "integration.test",
						"user-agent":      "Mozilla' AND SLEEP(5)--",
						"cookie":          "sid=1' UNION SELECT password FROM users--",
						"content-type":    "application/json",
						"x-forwarded-for": "203.0.113.7, 198.51.100.1",
						"x-request-id":    "6f1c2b9a-8e4d-4f30-92ab-45cd00000001",
					},
					RawBody: []byte(`{"user":"admin' OR '1'='1"}`),
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Check returned a gRPC error (must always fail open): %v", err)
	}
	return resp
}

func assertAllowed(t *testing.T, resp *authv3.CheckResponse) {
	t.Helper()
	if code := codes.Code(resp.GetStatus().GetCode()); code != codes.OK {
		t.Errorf("Check status = %s, want OK", code)
	}
	if resp.GetOkResponse() == nil {
		t.Error("Check response has no OkHttpResponse")
	}
}

// 单独运行的 detector 没有策略（策略由 safeline-mgt 推送）：T1K 往返要成功，
// 但它不识别任何攻击。服务以 block 模式启动，用来确认这种状态下不会误拦。
func TestDetectorWithoutPolicy(t *testing.T) {
	requireState(t, "up")

	wantStatus(t, "/healthz", http.StatusOK)
	wantStatus(t, "/readyz", http.StatusOK)
	// 没有策略就识别不了 canary，503 是预期行为。
	if body := wantStatus(t, "/canary", http.StatusServiceUnavailable); !strings.Contains(body, "policy missing") {
		t.Errorf("canary body %q does not explain that the policy is missing", body)
	}

	before := wantStatus(t, "/metrics", http.StatusOK)
	assertAllowed(t, sqlInjectionCheck(t))
	after := wantStatus(t, "/metrics", http.StatusOK)

	// 往返成功意味着这次检测落在 pass 或 unknown 上，而不是 error 或 timeout。
	completed := func(m string) float64 { return resultCount(t, m, "pass") + resultCount(t, m, "unknown") }
	if got := completed(after) - completed(before); got != 1 {
		t.Errorf("completed T1K round trips increased by %v, want 1", got)
	}
	for _, result := range []string{"error", "timeout", "detect"} {
		if got := resultCount(t, after, result); got != 0 {
			t.Errorf("result %q = %v, want 0", result, got)
		}
	}
	if total := metricValue(t, after, "safeline_authz_detections_total"); total < 1 {
		t.Errorf("safeline_authz_detections_total = %v, want at least 1", total)
	}
}

// detector 停掉之后请求必须照常放行（fail-open）。
func TestDetectorDown(t *testing.T) {
	requireState(t, "down")

	wantStatus(t, "/healthz", http.StatusOK)
	wantStatus(t, "/readyz", http.StatusServiceUnavailable)
	wantStatus(t, "/canary", http.StatusBadGateway)

	before := wantStatus(t, "/metrics", http.StatusOK)
	start := time.Now()
	for i := 0; i < 20; i++ {
		assertAllowed(t, sqlInjectionCheck(t))
	}
	t.Logf("20 fail-open checks took %s", time.Since(start))
	after := wantStatus(t, "/metrics", http.StatusOK)

	failed := func(m string) float64 { return resultCount(t, m, "error") + resultCount(t, m, "timeout") }
	if got := failed(after) - failed(before); got != 20 {
		t.Errorf("failed detections increased by %v, want 20", got)
	}
}
