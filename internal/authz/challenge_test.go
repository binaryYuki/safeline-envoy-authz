package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chaitin/t1k-go/detection"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc/codes"

	"github.com/binaryYuki/safeline-envoy-authz/internal/challenge"
	"github.com/binaryYuki/safeline-envoy-authz/internal/metrics"
)

// 与 newCheckRequest 一致：XFF 取倒数第二个，UA 是浏览器的。
const (
	browserIP = "203.0.113.7"
	browserUA = "Mozilla/5.0 (test)"
)

// zeroHash 让任何 nonce 都算解出（0 一定小于目标值），这样测试不用真的去算。
type zeroHash struct{ err error }

func (z zeroHash) Hash(context.Context, [challenge.SeedSize]byte, uint64) (uint64, error) {
	return 0, z.err
}

func newGate(t *testing.T, hash challenge.HashFunc) *challenge.Gate {
	t.Helper()
	g, err := challenge.New(challenge.Options{Secret: []byte("0123456789abcdef0123456789abcdef"), Hash: hash})
	if err != nil {
		t.Fatalf("challenge.New: %v", err)
	}
	return g
}

func newChallengeEnv(det *fakeDetector, mode Mode, gate *challenge.Gate) *testEnv {
	logs := &bytes.Buffer{}
	m := metrics.New()
	return &testEnv{
		server: NewServer(det, Options{
			Mode:         mode,
			TrustedHops:  1,
			MaxBodyBytes: 1024,
			Logger:       slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
			Metrics:      m,
			Challenge:    gate,
		}),
		metrics: m,
		logs:    logs,
	}
}

// browserRequest 返回一个浏览器发起的页面请求，cookie 为空表示没有验证过。
func browserRequest(cookie string) *authv3.CheckRequest {
	return newCheckRequest(func(a *authv3.AttributeContext) {
		h := a.Request.Http.Headers
		h["accept"] = "text/html,application/xhtml+xml,*/*;q=0.8"
		h["user-agent"] = browserUA
		if cookie != "" {
			h["cookie"] = "theme=dark; " + challenge.CookieName + "=" + cookie
		}
	})
}

func solvedCookie(t *testing.T, g *challenge.Gate) string {
	t.Helper()
	ch, err := g.Issue(browserIP, browserUA)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	return ch.Token + ".0"
}

func assertChallengePage(t *testing.T, resp *authv3.CheckResponse, wantStatus int) string {
	t.Helper()
	denied := resp.GetDeniedResponse()
	if denied == nil {
		t.Fatalf("expected the challenge page, got %v", resp)
	}
	if code := codes.Code(resp.GetStatus().GetCode()); code != codes.PermissionDenied {
		t.Errorf("grpc status = %s", code)
	}
	if got := int(denied.GetStatus().GetCode()); got != wantStatus {
		t.Errorf("http status = %d, want %d", got, wantStatus)
	}
	headers := map[string]string{}
	for _, h := range denied.GetHeaders() {
		headers[h.GetHeader().GetKey()] = h.GetHeader().GetValue()
	}
	if headers["content-type"] != "text/html; charset=utf-8" || headers["cache-control"] != "no-store" {
		t.Errorf("headers = %v", headers)
	}
	body := denied.GetBody()
	for _, want := range []string{"Checking your browser", `"token":`, `"wasm":"AGFzbQ`, `"cookie":"pawpatrol_pass"`} {
		if !strings.Contains(body, want) {
			t.Errorf("challenge page does not contain %q", want)
		}
	}
	return body
}

func TestUnknownActionChallengesBrowsers(t *testing.T) {
	env := newChallengeEnv(&fakeDetector{res: &detection.Result{Head: ','}}, ModeBlock, newGate(t, zeroHash{}))
	body := assertChallengePage(t, env.check(t, browserRequest("")), http.StatusForbidden)
	if !strings.Contains(body, `"reload":true`) || !strings.Contains(body, `"method":"GET"`) {
		t.Error("an unknown-action challenge must reload the page after solving")
	}
	if strings.Contains(body, `id="pp-blocked"`) {
		t.Error("an unknown-action challenge must not carry the block page")
	}
	env.wantCounts(t, map[metrics.Result]uint64{metrics.ResultUnknown: 1})
}

func TestUnknownActionAllowsSolvedBrowsers(t *testing.T) {
	gate := newGate(t, zeroHash{})
	env := newChallengeEnv(&fakeDetector{res: &detection.Result{Head: ','}}, ModeBlock, gate)
	cookie := solvedCookie(t, gate)
	for i := 0; i < 3; i++ {
		assertAllowed(t, env.check(t, browserRequest(cookie)))
	}
}

func TestUnknownActionRechallengesWhenTooFast(t *testing.T) {
	gate := newGate(t, zeroHash{})
	env := newChallengeEnv(&fakeDetector{res: &detection.Result{Head: ','}}, ModeBlock, gate)
	cookie := solvedCookie(t, gate)
	for i := 0; i < challenge.RateLimit; i++ {
		assertAllowed(t, env.check(t, browserRequest(cookie)))
	}
	assertChallengePage(t, env.check(t, browserRequest(cookie)), http.StatusForbidden)
}

// API 客户端没法做验证，未知动作时仍然 fail-open。
func TestUnknownActionAllowsNonBrowsers(t *testing.T) {
	env := newChallengeEnv(&fakeDetector{res: &detection.Result{Head: ','}}, ModeBlock, newGate(t, zeroHash{}))
	assertAllowed(t, env.check(t, newCheckRequest(nil)))
}

// monitor 模式承诺不影响任何请求，即使配置了验证也不启用。
func TestChallengeIsOffInMonitorMode(t *testing.T) {
	env := newChallengeEnv(&fakeDetector{res: &detection.Result{Head: ','}}, ModeMonitor, newGate(t, zeroHash{}))
	assertAllowed(t, env.check(t, browserRequest("")))

	env = newChallengeEnv(&fakeDetector{res: attackResult()}, ModeMonitor, newGate(t, zeroHash{}))
	assertAllowed(t, env.check(t, browserRequest("")))
}

// 没配置验证时，未知动作照旧放行。
func TestUnknownActionWithoutChallengeFailsOpen(t *testing.T) {
	env := newChallengeEnv(&fakeDetector{res: &detection.Result{Head: ','}}, ModeBlock, nil)
	assertAllowed(t, env.check(t, browserRequest("")))
}

// HashWX 出错时放行，并记一条限速日志。
func TestChallengeFailsOpenOnHashError(t *testing.T) {
	gate := newGate(t, zeroHash{err: errors.New("wasm trap")})
	env := newChallengeEnv(&fakeDetector{res: &detection.Result{Head: ','}}, ModeBlock, gate)
	assertAllowed(t, env.check(t, browserRequest(solvedCookie(t, gate))))
	found := false
	for _, line := range env.logLines(t) {
		if line["category"] == failChallenge {
			found = true
		}
	}
	if !found {
		t.Errorf("hash error was not logged: %s", env.logs)
	}
}

// 攻击请求：浏览器先做验证，算完看到的仍然是拦截页；验证过也照样拦截。
func TestAttackChallengesBrowsersThenBlocks(t *testing.T) {
	gate := newGate(t, zeroHash{})
	env := newChallengeEnv(&fakeDetector{res: attackResult()}, ModeBlock, gate)
	for _, cookie := range []string{"", solvedCookie(t, gate)} {
		body := assertChallengePage(t, env.check(t, browserRequest(cookie)), http.StatusForbidden)
		for _, want := range []string{`"reload":false`, `id="pp-blocked" hidden`, "403 Forbidden", testEventID, "You were caught by CatYuki PawPatrol"} {
			if !strings.Contains(body, want) {
				t.Errorf("attack challenge page does not contain %q", want)
			}
		}
	}
	env.wantCounts(t, map[metrics.Result]uint64{metrics.ResultDetect: 2})
}

func TestAttackFromNonBrowserGetsJSON(t *testing.T) {
	env := newChallengeEnv(&fakeDetector{res: attackResult()}, ModeBlock, newGate(t, zeroHash{}))
	denied := env.check(t, newCheckRequest(nil)).GetDeniedResponse()
	if denied == nil || !strings.HasPrefix(denied.GetBody(), "{") {
		t.Fatalf("non-browser attack must get the JSON block body, got %v", denied)
	}
}

// 请求里的内容进了页面脚本，必须被转义，不能提前结束 <script>。
func TestChallengePageEscapesRequestData(t *testing.T) {
	env := newChallengeEnv(&fakeDetector{res: &detection.Result{Head: ','}}, ModeBlock, newGate(t, zeroHash{}))
	req := browserRequest("")
	req.Attributes.Request.Http.Method = "</script><b>x"
	body := assertChallengePage(t, env.check(t, req), http.StatusForbidden)
	if strings.Contains(body, "</script><b>") {
		t.Error("request method was not escaped in the challenge page")
	}
}

// renderedScripts 从验证页里取出求解 Worker 的源码（经过 JSON）和页面上的内联脚本。
func renderedScripts(t *testing.T, body string) (worker string, inline []string) {
	t.Helper()
	const prefix = "var PAWPATROL = "
	i := strings.Index(body, prefix)
	if i < 0 {
		t.Fatal("challenge page has no PAWPATROL data")
	}
	rest := body[i+len(prefix):]
	end := strings.Index(rest, ";</script>")
	if end < 0 {
		t.Fatal("PAWPATROL data is not terminated")
	}
	var data challengeScript
	if err := json.Unmarshal([]byte(rest[:end]), &data); err != nil {
		t.Fatalf("PAWPATROL is not valid JSON: %v", err)
	}
	for _, part := range strings.Split(body, "<script>")[1:] {
		script, _, ok := strings.Cut(part, "</script>")
		if !ok {
			t.Fatal("unterminated <script>")
		}
		inline = append(inline, script)
	}
	return data.Worker, inline
}

// html/template 会把模板文本里的 '<' 转义成 &lt;，脚本里一旦出现 HTML 实体就无法执行。
// 这是 v0.2.0 的线上故障："Uncaught SyntaxError: Unexpected token '&'"。
func TestChallengePageScriptsAreNotHTMLEscaped(t *testing.T) {
	env := newChallengeEnv(&fakeDetector{res: &detection.Result{Head: ','}}, ModeBlock, newGate(t, zeroHash{}))
	body := assertChallengePage(t, env.check(t, browserRequest("")), http.StatusForbidden)
	worker, inline := renderedScripts(t, body)

	if worker != challengeWorkerSource {
		t.Error("the worker source must reach the page unchanged")
	}
	if !strings.Contains(worker, "i < 16") {
		t.Error("worker source does not look like the solver")
	}
	scripts := append([]string{worker}, inline...)
	for i, script := range scripts {
		for _, entity := range []string{"&lt;", "&gt;", "&amp;", "&#"} {
			if strings.Contains(script, entity) {
				t.Errorf("script %d contains the HTML entity %q", i, entity)
			}
		}
	}

	// CI 会对这里写出的文件跑 node --check。
	if dir := os.Getenv("CHALLENGE_JS_DIR"); dir != "" {
		for i, script := range scripts {
			name := filepath.Join(dir, fmt.Sprintf("script-%d.js", i))
			if err := os.WriteFile(name, []byte(script), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}
