package httpapi

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chaitin/t1k-go/detection"

	"github.com/binaryYuki/safeline-envoy-authz/internal/metrics"
)

type fakeDetector struct {
	res  *detection.Result
	err  error
	reqs []detection.Request
}

func (f *fakeDetector) Detect(_ context.Context, req detection.Request) (*detection.Result, error) {
	f.reqs = append(f.reqs, req)
	return f.res, f.err
}

type fakePinger struct{ err error }

func (f fakePinger) Ping(context.Context) error { return f.err }

func newHandler(det *fakeDetector, pingErr error, m *metrics.Metrics) http.Handler {
	if m == nil {
		m = metrics.New()
	}
	return NewHandler(Options{
		Detector: det,
		Pinger:   fakePinger{err: pingErr},
		Metrics:  m,
		Logger:   slog.New(slog.DiscardHandler),
	})
}

func do(t *testing.T, h http.Handler, method, path string) (int, string, http.Header) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	body, err := io.ReadAll(rec.Result().Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return rec.Code, string(body), rec.Result().Header
}

func TestHealthzIsAlwaysOK(t *testing.T) {
	// detector 不可用也不影响存活探针。
	h := newHandler(&fakeDetector{err: errors.New("down")}, errors.New("down"), nil)
	if code, body, _ := do(t, h, http.MethodGet, "/healthz"); code != http.StatusOK || body != "ok\n" {
		t.Errorf("GET /healthz = %d %q, want 200 ok", code, body)
	}
}

func TestReadyz(t *testing.T) {
	h := newHandler(&fakeDetector{}, nil, nil)
	if code, _, _ := do(t, h, http.MethodGet, "/readyz"); code != http.StatusOK {
		t.Errorf("GET /readyz with reachable detector = %d, want 200", code)
	}

	h = newHandler(&fakeDetector{}, errors.New("connection refused"), nil)
	code, body, _ := do(t, h, http.MethodGet, "/readyz")
	if code != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz with unreachable detector = %d, want 503", code)
	}
	if !strings.Contains(body, "connection refused") {
		t.Errorf("body %q does not explain the failure", body)
	}
}

func TestCanary(t *testing.T) {
	cases := []struct {
		name     string
		det      *fakeDetector
		wantCode int
		wantBody string
	}{
		{
			"detected",
			&fakeDetector{res: &detection.Result{Head: '?', Body: []byte("403"), ExtraBody: []byte("<!-- event_id: 0b5e4c1d-aa11-4c2b-9d3e-000000000001 -->")}},
			http.StatusOK, "event_id=0b5e4c1d-aa11-4c2b-9d3e-000000000001",
		},
		{"passed means the policy is gone", &fakeDetector{res: &detection.Result{Head: '.'}}, http.StatusServiceUnavailable, "policy missing"},
		// 没有加载策略的 detector 实际返回 ','。
		{"unknown action means the policy is gone", &fakeDetector{res: &detection.Result{Head: ','}}, http.StatusServiceUnavailable, `unknown action ','`},
		{"nil result", &fakeDetector{}, http.StatusServiceUnavailable, "policy missing"},
		{"detector error", &fakeDetector{err: errors.New("connection refused")}, http.StatusBadGateway, "connection refused"},
		{"detector timeout", &fakeDetector{err: context.DeadlineExceeded}, http.StatusBadGateway, "deadline exceeded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body, header := do(t, newHandler(tc.det, nil, nil), http.MethodGet, "/canary")
			if code != tc.wantCode {
				t.Errorf("GET /canary = %d, want %d (body %q)", code, tc.wantCode, body)
			}
			if !strings.Contains(body, tc.wantBody) {
				t.Errorf("body %q does not contain %q", body, tc.wantBody)
			}
			if header.Get("Cache-Control") != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", header.Get("Cache-Control"))
			}
			if len(tc.det.reqs) != 1 {
				t.Fatalf("detector called %d times, want 1", len(tc.det.reqs))
			}
		})
	}
}

func TestCanaryRequest(t *testing.T) {
	req := CanaryRequest()

	header, err := req.Header()
	if err != nil {
		t.Fatalf("Header: %v", err)
	}
	if !strings.HasPrefix(string(header), "GET /?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1\r\nHost: canary.local\r\n") {
		t.Errorf("unexpected canary header: %q", header)
	}
	if !strings.HasSuffix(string(header), "\r\n\r\n") {
		t.Errorf("canary header is not terminated by an empty line: %q", header)
	}

	size, _, err := req.Body()
	if err != nil || size != 0 {
		t.Errorf("canary body size = %d, err = %v; want 0, nil", size, err)
	}

	extra, err := req.Extra()
	if err != nil {
		t.Fatalf("Extra: %v", err)
	}
	for _, line := range []string{"Scheme:http\n", "ProxyName:envoy\n", "RemoteAddr:192.0.2.1\n", "UUID:"} {
		if !strings.Contains(string(extra), line) {
			t.Errorf("canary extra is missing %q: %q", line, extra)
		}
	}
}

func TestMetricsEndpoint(t *testing.T) {
	m := metrics.New()
	m.Observe(metrics.ResultDetect, time.Millisecond)
	code, body, header := do(t, newHandler(&fakeDetector{}, nil, m), http.MethodGet, "/metrics")
	if code != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", code)
	}
	if ct := header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Errorf("Content-Type = %q", ct)
	}
	if !strings.Contains(body, `safeline_authz_detection_results_total{result="detect"} 1`) {
		t.Errorf("metrics output is missing the detect counter:\n%s", body)
	}
}

func TestOnlyGetIsAllowed(t *testing.T) {
	h := newHandler(&fakeDetector{}, nil, nil)
	for _, path := range []string{"/healthz", "/readyz", "/canary", "/metrics"} {
		if code, _, _ := do(t, h, http.MethodPost, path); code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s = %d, want 405", path, code)
		}
	}
	if code, _, _ := do(t, h, http.MethodGet, "/nope"); code != http.StatusNotFound {
		t.Errorf("GET /nope = %d, want 404", code)
	}
}
