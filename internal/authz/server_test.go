package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/chaitin/t1k-go/detection"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc/codes"

	"github.com/binaryYuki/safeline-envoy-authz/internal/metrics"
)

// detector 把我们传的 UUID（即 x-request-id）原样作为事件 ID 返回，带 '-'。
const testEventID = "6f1c2b9a-8e4d-4f30-92ab-45cd00000001"

func attackResult() *detection.Result {
	return &detection.Result{
		Head:      '?',
		Body:      []byte("403"),
		ExtraBody: []byte("<!-- event_id: " + testEventID + " -->"),
	}
}

// fakeDetector 是可注入的假 detector。
type fakeDetector struct {
	res   *detection.Result
	err   error
	panic bool

	mu    sync.Mutex
	calls []detection.Request
}

func (f *fakeDetector) Detect(_ context.Context, req detection.Request) (*detection.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	if f.panic {
		panic("boom")
	}
	return f.res, f.err
}

func (f *fakeDetector) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type testEnv struct {
	server  *Server
	metrics *metrics.Metrics
	logs    *bytes.Buffer
}

func newTestEnv(det *fakeDetector, mode Mode) *testEnv {
	logs := &bytes.Buffer{}
	m := metrics.New()
	return &testEnv{
		server: NewServer(det, Options{
			Mode:         mode,
			TrustedHops:  1,
			MaxBodyBytes: 1024,
			Logger:       slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
			Metrics:      m,
		}),
		metrics: m,
		logs:    logs,
	}
}

func (e *testEnv) check(t *testing.T, req *authv3.CheckRequest) *authv3.CheckResponse {
	t.Helper()
	resp, err := e.server.Check(context.Background(), req)
	if err != nil {
		t.Fatalf("Check returned a gRPC error (must always fail open): %v", err)
	}
	if resp == nil {
		t.Fatal("Check returned a nil response")
	}
	return resp
}

// logLines 把输出的 JSON 日志逐行解析出来。
func (e *testEnv) logLines(t *testing.T) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for _, raw := range strings.Split(strings.TrimSpace(e.logs.String()), "\n") {
		if raw == "" {
			continue
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", raw, err)
		}
		lines = append(lines, line)
	}
	return lines
}

func (e *testEnv) wantCounts(t *testing.T, want map[metrics.Result]uint64) {
	t.Helper()
	for _, r := range []metrics.Result{
		metrics.ResultPass, metrics.ResultDetect, metrics.ResultError, metrics.ResultTimeout, metrics.ResultUnknown,
	} {
		if got := e.metrics.Count(r); got != want[r] {
			t.Errorf("metric %s = %d, want %d", r, got, want[r])
		}
	}
}

func assertAllowed(t *testing.T, resp *authv3.CheckResponse) {
	t.Helper()
	if code := codes.Code(resp.GetStatus().GetCode()); code != codes.OK {
		t.Errorf("status = %s, want OK", code)
	}
	if resp.GetOkResponse() == nil {
		t.Error("response has no OkHttpResponse")
	}
	if resp.GetDeniedResponse() != nil {
		t.Error("allowed response carries a DeniedHttpResponse")
	}
}

func TestCheckPassIsSilent(t *testing.T) {
	env := newTestEnv(&fakeDetector{res: &detection.Result{Head: '.'}}, ModeBlock)
	assertAllowed(t, env.check(t, newCheckRequest(nil)))

	env.wantCounts(t, map[metrics.Result]uint64{metrics.ResultPass: 1})
	if env.logs.Len() != 0 {
		t.Errorf("a passed request must not be logged, got: %s", env.logs)
	}
}

func TestCheckMonitorModeAllowsAndLogsAttack(t *testing.T) {
	env := newTestEnv(&fakeDetector{res: attackResult()}, ModeMonitor)
	assertAllowed(t, env.check(t, newCheckRequest(nil)))

	env.wantCounts(t, map[metrics.Result]uint64{metrics.ResultDetect: 1})
	lines := env.logLines(t)
	if len(lines) != 1 {
		t.Fatalf("got %d log lines, want 1: %s", len(lines), env.logs)
	}
	want := map[string]any{
		"msg":        "safeline_detect",
		"level":      "INFO",
		"mode":       "monitor",
		"action":     "monitor",
		"event_id":   testEventID,
		"status":     float64(403),
		"method":     "GET",
		"host":       "example.test",
		"path":       "/search?q=1",
		"client_ip":  "203.0.113.7",
		"xff":        "203.0.113.7, 198.51.100.1",
		"request_id": "6f1c2b9a-8e4d-4f30-92ab-45cd00000001",
	}
	for k, v := range want {
		if lines[0][k] != v {
			t.Errorf("log[%s] = %v, want %v", k, lines[0][k], v)
		}
	}
}

func TestCheckBlockModeDeniesAttack(t *testing.T) {
	env := newTestEnv(&fakeDetector{res: attackResult()}, ModeBlock)
	resp := env.check(t, newCheckRequest(nil))

	if code := codes.Code(resp.GetStatus().GetCode()); code != codes.PermissionDenied {
		t.Errorf("status = %s, want PermissionDenied", code)
	}
	denied := resp.GetDeniedResponse()
	if denied == nil {
		t.Fatal("response has no DeniedHttpResponse")
	}
	if got := int(denied.GetStatus().GetCode()); got != 403 {
		t.Errorf("http status = %d, want 403", got)
	}

	headers := map[string]string{}
	for _, h := range denied.GetHeaders() {
		headers[h.GetHeader().GetKey()] = h.GetHeader().GetValue()
	}
	if headers["content-type"] != "application/json" {
		t.Errorf("content-type = %q, want application/json", headers["content-type"])
	}
	if headers["cache-control"] != "no-store" {
		t.Errorf("cache-control = %q, want no-store", headers["cache-control"])
	}

	var body map[string]any
	if err := json.Unmarshal([]byte(denied.GetBody()), &body); err != nil {
		t.Fatalf("body is not JSON: %q: %v", denied.GetBody(), err)
	}
	if body["event_id"] != testEventID {
		t.Errorf("body event_id = %v, want %s", body["event_id"], testEventID)
	}
	if body["status"] != float64(403) || body["success"] != false {
		t.Errorf("unexpected body: %v", body)
	}

	env.wantCounts(t, map[metrics.Result]uint64{metrics.ResultDetect: 1})
	lines := env.logLines(t)
	if len(lines) != 1 || lines[0]["msg"] != "safeline_detect" || lines[0]["action"] != "block" || lines[0]["mode"] != "block" {
		t.Errorf("unexpected attack log: %s", env.logs)
	}
}

func TestCheckBlockStatusCode(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int
	}{
		{"detector status is used", "405", 405},
		{"empty status defaults to 403", "", 403},
		{"non-numeric status falls back to 403", "abc", 403},
		{"status unknown to envoy falls back to 403", "299", 403},
		{"out of range status falls back to 403", "999", 403},
		{"zero status falls back to 403", "0", 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := attackResult()
			res.Body = []byte(tc.body)
			env := newTestEnv(&fakeDetector{res: res}, ModeBlock)
			denied := env.check(t, newCheckRequest(nil)).GetDeniedResponse()
			if denied == nil {
				t.Fatal("response has no DeniedHttpResponse")
			}
			if got := int(denied.GetStatus().GetCode()); got != tc.want {
				t.Errorf("http status = %d, want %d", got, tc.want)
			}
			var body map[string]any
			if err := json.Unmarshal([]byte(denied.GetBody()), &body); err != nil {
				t.Fatalf("body is not JSON: %v", err)
			}
			if body["status"] != float64(tc.want) {
				t.Errorf("body status = %v, want %d", body["status"], tc.want)
			}
		})
	}
}

func TestCheckFailsOpen(t *testing.T) {
	cases := []struct {
		name       string
		det        *fakeDetector
		wantResult metrics.Result
		wantLog    string
	}{
		{"detector error", &fakeDetector{err: errors.New("connection refused")}, metrics.ResultError, "detect_error"},
		{"detector timeout", &fakeDetector{err: context.DeadlineExceeded}, metrics.ResultTimeout, "detect_timeout"},
		// 没有加载策略的 detector 返回 ','：不能当成拦截。
		{"unknown action", &fakeDetector{res: &detection.Result{Head: ','}}, metrics.ResultUnknown, "unknown_action"},
		{"nil result", &fakeDetector{}, metrics.ResultUnknown, "unknown_action"},
	}
	for _, mode := range []Mode{ModeMonitor, ModeBlock} {
		for _, tc := range cases {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				env := newTestEnv(tc.det, mode)
				assertAllowed(t, env.check(t, newCheckRequest(nil)))

				env.wantCounts(t, map[metrics.Result]uint64{tc.wantResult: 1})
				lines := env.logLines(t)
				if len(lines) != 1 {
					t.Fatalf("got %d log lines, want 1: %s", len(lines), env.logs)
				}
				if lines[0]["level"] != "WARN" || lines[0]["category"] != tc.wantLog {
					t.Errorf("unexpected log line: %v", lines[0])
				}
				if lines[0]["msg"] == "safeline_detect" {
					t.Error("a failure was logged as an attack")
				}
			})
		}
	}
}

func TestCheckFailsOpenOnUnparseableRequest(t *testing.T) {
	det := &fakeDetector{res: attackResult()}
	env := newTestEnv(det, ModeBlock)

	for _, req := range []*authv3.CheckRequest{
		nil,
		{},
		newCheckRequest(func(a *authv3.AttributeContext) { a.Request.Http = nil }),
	} {
		assertAllowed(t, env.check(t, req))
	}
	if det.callCount() != 0 {
		t.Errorf("detector was called %d times for unparseable requests", det.callCount())
	}
	env.wantCounts(t, map[metrics.Result]uint64{metrics.ResultError: 3})
}

func TestCheckFailsOpenOnPanic(t *testing.T) {
	env := newTestEnv(&fakeDetector{panic: true}, ModeBlock)
	assertAllowed(t, env.check(t, newCheckRequest(nil)))

	env.wantCounts(t, map[metrics.Result]uint64{metrics.ResultError: 1})
	lines := env.logLines(t)
	if len(lines) != 1 || lines[0]["level"] != "ERROR" || lines[0]["panic"] != "boom" {
		t.Errorf("unexpected panic log: %s", env.logs)
	}
}

func TestCheckRateLimitsFailureLogs(t *testing.T) {
	env := newTestEnv(&fakeDetector{err: errors.New("connection refused")}, ModeMonitor)
	for i := 0; i < 50; i++ {
		assertAllowed(t, env.check(t, newCheckRequest(nil)))
	}
	env.wantCounts(t, map[metrics.Result]uint64{metrics.ResultError: 50})
	if lines := env.logLines(t); len(lines) != 1 {
		t.Errorf("got %d log lines for 50 identical failures, want 1", len(lines))
	}
}

func TestCheckSendsBuiltRequestToDetector(t *testing.T) {
	det := &fakeDetector{res: &detection.Result{Head: '.'}}
	env := newTestEnv(det, ModeMonitor)
	env.check(t, newCheckRequest(func(a *authv3.AttributeContext) {
		a.Request.Http.Method = "POST"
		a.Request.Http.RawBody = []byte(`{"user":"admin' OR '1'='1"}`)
	}))

	if det.callCount() != 1 {
		t.Fatalf("detector called %d times, want 1", det.callCount())
	}
	header, err := det.calls[0].Header()
	if err != nil {
		t.Fatalf("Header: %v", err)
	}
	if !bytes.HasPrefix(header, []byte("POST /search?q=1 HTTP/1.1\r\nHost: example.test\r\n")) {
		t.Errorf("unexpected header sent to detector: %q", header)
	}
	size, _, err := det.calls[0].Body()
	if err != nil || size != 27 {
		t.Errorf("body size = %d, err = %v; want 27, nil", size, err)
	}
}

func TestParseMode(t *testing.T) {
	for _, s := range []string{"monitor", "block"} {
		if m, err := ParseMode(s); err != nil || string(m) != s {
			t.Errorf("ParseMode(%q) = %q, %v", s, m, err)
		}
	}
	for _, s := range []string{"", "Block", "off", "monitor "} {
		if _, err := ParseMode(s); err == nil {
			t.Errorf("ParseMode(%q) succeeded, want error", s)
		}
	}
}

func TestNewServerDefaultsToMonitor(t *testing.T) {
	s := NewServer(&fakeDetector{res: attackResult()}, Options{Mode: "bogus", Logger: slog.New(slog.DiscardHandler)})
	resp, err := s.Check(context.Background(), newCheckRequest(nil))
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	assertAllowed(t, resp)
}

// t1k-go 的 EventID()、StatusCode() 解析失败时会用标准库 log 打非结构化日志。
// 攻击路径上不能再调用它们：标准库 log 在这个测试期间不应该有任何输出。
func TestCheckAttackDoesNotUseT1KGoLogging(t *testing.T) {
	var stdlog bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&stdlog)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})

	for _, status := range []string{"403", "not-a-number"} {
		res := attackResult()
		res.Body = []byte(status)
		for _, mode := range []Mode{ModeMonitor, ModeBlock} {
			env := newTestEnv(&fakeDetector{res: res}, mode)
			env.check(t, newCheckRequest(nil))
			if lines := env.logLines(t); len(lines) != 1 || lines[0]["event_id"] != testEventID {
				t.Errorf("%s/%s: unexpected attack log: %s", mode, status, env.logs)
			}
		}
	}
	if stdlog.Len() != 0 {
		t.Errorf("standard library log received output: %q", stdlog.String())
	}
}

func TestDenyResponseBody(t *testing.T) {
	denied := denyResponse(405, attackResult(), "").GetDeniedResponse()
	want := `{"event_id":"` + testEventID + `","message":"Paws up! This request was caught by CatYuki PawPatrol.","status":405,"success":false}`
	if denied.GetBody() != want {
		t.Errorf("body = %s\nwant   %s", denied.GetBody(), want)
	}

	// detector 没给事件 ID 时，字段仍然存在，只是为空。
	denied = denyResponse(403, &detection.Result{Head: '?'}, "application/json").GetDeniedResponse()
	if denied.GetBody() != fallbackBlockBody {
		t.Errorf("body without event id = %s\nwant %s", denied.GetBody(), fallbackBlockBody)
	}
}

func TestCheckBlockModeReturnsHTMLToBrowsers(t *testing.T) {
	env := newTestEnv(&fakeDetector{res: attackResult()}, ModeBlock)
	resp := env.check(t, newCheckRequest(func(a *authv3.AttributeContext) {
		a.GetRequest().GetHttp().GetHeaders()["accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	}))

	denied := resp.GetDeniedResponse()
	if denied == nil {
		t.Fatal("response has no DeniedHttpResponse")
	}
	headers := map[string]string{}
	for _, h := range denied.GetHeaders() {
		headers[h.GetHeader().GetKey()] = h.GetHeader().GetValue()
	}
	if headers["content-type"] != "text/html; charset=utf-8" {
		t.Errorf("content-type = %q, want text/html; charset=utf-8", headers["content-type"])
	}
	if headers["vary"] != "Accept" || headers["cache-control"] != "no-store" {
		t.Errorf("unexpected headers: %v", headers)
	}
	body := denied.GetBody()
	for _, want := range []string{"<!DOCTYPE html>", "403 Forbidden", "You were caught by CatYuki PawPatrol", testEventID} {
		if !strings.Contains(body, want) {
			t.Errorf("html body missing %q", want)
		}
	}
}

func TestBlockPageEscapesEventID(t *testing.T) {
	page, err := renderBlockPage(403, `<script>alert(1)</script>`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page, "<script>alert(1)") {
		t.Errorf("event id not escaped: %s", page)
	}
	// 没有事件 ID 时不显示这一项。
	page, err = renderBlockPage(403, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page, "Event ID") {
		t.Errorf("empty event id still rendered: %s", page)
	}
}

func TestWantsHTML(t *testing.T) {
	for accept, want := range map[string]bool{
		"":                                  false,
		"*/*":                               false,
		"application/json":                  false,
		"text/html":                         true,
		"TEXT/HTML;q=0.9":                   true,
		"text/html,application/xhtml+xml":   true,
		"application/json, text/html;q=0.1": true,
	} {
		if got := wantsHTML(accept); got != want {
			t.Errorf("wantsHTML(%q) = %v, want %v", accept, got, want)
		}
	}
}
