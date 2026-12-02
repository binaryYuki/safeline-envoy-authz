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
	g, err := challenge.New(challenge.Options{Secret: []byte("0123456789abcdef0123456789abcdef"), Strikes: challenge.DefaultStrikes, Hash: hash})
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
	if !strings.Contains(body, `"method":"GET"`) || !strings.Contains(body, `"reason":""`) {
		t.Error("an unknown-action challenge must carry the request method and no reason")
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
	body := assertChallengePage(t, env.check(t, browserRequest(cookie)), http.StatusForbidden)
	if !strings.Contains(body, `"reason":"rate"`) {
		t.Error("a rate-limited challenge must tell the page why")
	}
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

// 单次攻击：照常拦截，不出验证页。
func TestAttackGetsTheBlockPage(t *testing.T) {
	gate := newGate(t, zeroHash{})
	env := newChallengeEnv(&fakeDetector{res: attackResult()}, ModeBlock, gate)
	denied := env.check(t, browserRequest(solvedCookie(t, gate))).GetDeniedResponse()
	if denied == nil {
		t.Fatal("an attack must be blocked even with a valid pass")
	}
	body := denied.GetBody()
	if !strings.Contains(body, "You were caught by CatYuki PawPatrol") || strings.Contains(body, "PAWPATROL_STATIC") {
		t.Error("a single attack must get the plain block page, not the challenge")
	}
}

// 同一个 IP 攻击太多次以后，它的所有请求都要先通过验证，正常请求也一样。
func TestRepeatedAttacksGateTheWholeIP(t *testing.T) {
	gate := newGate(t, zeroHash{})
	det := &fakeDetector{res: attackResult()}
	env := newChallengeEnv(det, ModeBlock, gate)
	for i := 0; i < challenge.DefaultStrikes; i++ {
		if env.check(t, newCheckRequest(nil)).GetDeniedResponse() == nil {
			t.Fatalf("attack %d was not blocked", i+1)
		}
	}
	calls := det.callCount()

	// 之后 detector 会放行的请求也被挡住，而且不再送检。
	det.res = &detection.Result{Head: '.'}
	body := assertChallengePage(t, env.check(t, browserRequest("")), http.StatusForbidden)
	if !strings.Contains(body, `"reason":"strikes"`) {
		t.Error("the challenge must tell the page why")
	}
	denied := env.check(t, newCheckRequest(nil)).GetDeniedResponse()
	if denied == nil || int(denied.GetStatus().GetCode()) != http.StatusForbidden {
		t.Fatalf("a non-browser request from a suspect IP must get 403, got %v", denied)
	}
	var got blockBody
	if err := json.Unmarshal([]byte(denied.GetBody()), &got); err != nil || got.Message != challengeRequiredMessage || got.Status != http.StatusForbidden {
		t.Errorf("body = %q (err %v)", denied.GetBody(), err)
	}
	if det.callCount() != calls {
		t.Error("requests without a pass must not reach the detector")
	}

	// 通过验证以后照常检测：正常请求放行，攻击照样拦截。
	cookie := solvedCookie(t, gate)
	assertAllowed(t, env.check(t, browserRequest(cookie)))
	det.res = attackResult()
	if env.check(t, browserRequest(cookie)).GetDeniedResponse() == nil {
		t.Error("an attack with a valid pass must still be blocked")
	}
	if det.callCount() != calls+2 {
		t.Errorf("requests with a pass must be detected, calls = %d, want %d", det.callCount(), calls+2)
	}

	// 别的 IP 不受影响。
	det.res = &detection.Result{Head: '.'}
	assertAllowed(t, env.check(t, newCheckRequest(func(a *authv3.AttributeContext) {
		a.Request.Http.Headers["x-forwarded-for"] = "198.51.100.77, 198.51.100.1"
	})))

	// 同一个 IP 访问别的域名也不受影响：验证 cookie 按域名保存，那边没法通过验证。
	assertAllowed(t, env.check(t, newCheckRequest(func(a *authv3.AttributeContext) {
		a.Request.Http.Host = "api.example.test"
	})))
}

// 网关的自定义错误页会把被拦截的请求内部重定向到错误页路径再过一遍 ext_authz，
// 这一遍照常检测和拦截，但不能再记一次攻击。
func TestStrikeIgnorePathPrefix(t *testing.T) {
	det := &fakeDetector{res: attackResult()}
	env := newChallengeEnv(det, ModeBlock, newGate(t, zeroHash{}))
	env.server.strikeIgnore = "/__errors/"
	errorPage := func(a *authv3.AttributeContext) { a.Request.Http.Path = "/__errors/403?q=1" }

	for i := 0; i < challenge.DefaultStrikes-1; i++ {
		env.check(t, newCheckRequest(nil))
	}
	for i := 0; i < 20; i++ {
		if env.check(t, newCheckRequest(errorPage)).GetDeniedResponse() == nil {
			t.Fatal("an attack on the error page path must still be blocked")
		}
	}
	det.res = &detection.Result{Head: '.'}
	assertAllowed(t, env.check(t, newCheckRequest(nil)))

	// 再来一次真正的攻击才凑满。
	det.res = attackResult()
	env.check(t, newCheckRequest(nil))
	det.res = &detection.Result{Head: '.'}
	if env.check(t, newCheckRequest(nil)).GetDeniedResponse() == nil {
		t.Error("the IP must be suspect after the last real attack")
	}
}

// 可疑 IP 又遇上未知动作时，验证 cookie 只计一次请求。
func TestSuspectIPWithUnknownActionCountsOnce(t *testing.T) {
	gate := newGate(t, zeroHash{})
	det := &fakeDetector{res: attackResult()}
	env := newChallengeEnv(det, ModeBlock, gate)
	for i := 0; i < challenge.DefaultStrikes; i++ {
		env.check(t, newCheckRequest(nil))
	}
	det.res = &detection.Result{Head: ','}
	cookie := solvedCookie(t, gate)
	for i := 0; i < challenge.RateLimit; i++ {
		assertAllowed(t, env.check(t, browserRequest(cookie)))
	}
	assertChallengePage(t, env.check(t, browserRequest(cookie)), http.StatusForbidden)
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
	const prefix = "var PAWPATROL_STATIC = "
	i := strings.Index(body, prefix)
	if i < 0 {
		t.Fatal("challenge page has no PAWPATROL_STATIC data")
	}
	rest := body[i+len(prefix):]
	end := strings.Index(rest, ";</script>")
	if end < 0 {
		t.Fatal("PAWPATROL_STATIC data is not terminated")
	}
	var data challengeStatic
	if err := json.Unmarshal([]byte(rest[:end]), &data); err != nil {
		t.Fatalf("PAWPATROL_STATIC is not valid JSON: %v", err)
	}
	if data.Cookie != challenge.CookieName || data.NonceBits != challenge.NonceBits || data.Wasm == "" {
		t.Errorf("static data = cookie %q, nonceBits %d, wasm %d bytes", data.Cookie, data.NonceBits, len(data.Wasm))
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
