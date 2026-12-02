package challenge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	sharedHasher     *Hasher
	sharedHasherErr  error
	sharedHasherOnce sync.Once
)

func testHasher(t *testing.T) *Hasher {
	t.Helper()
	sharedHasherOnce.Do(func() {
		sharedHasher, sharedHasherErr = NewHasher(context.Background())
	})
	if sharedHasherErr != nil {
		t.Fatalf("NewHasher: %v", sharedHasherErr)
	}
	return sharedHasher
}

func paddedSeed(s string) [SeedSize]byte {
	var seed [SeedSize]byte
	copy(seed[:], s)
	return seed
}

// 上游 src/tests.c 里的测试向量，保证内嵌的 wasm 和上游实现算出一样的结果。
func TestHasherMatchesUpstreamVectors(t *testing.T) {
	h := testHasher(t)
	seed1 := paddedSeed("This is a test seed for hashwx")
	seed2 := paddedSeed("Lorem ipsum dolor sit amet")
	cases := []struct {
		seed  [SeedSize]byte
		nonce uint64
		want  uint64
	}{
		{seed1, 0, 0x973684176f8ee362},
		{seed1, 123456, 0x401983bb07d69b07},
		{seed2, 123456, 0x4af38d834a9a8d3d},
		{seed2, 987654321123456789, 0x6a8a5514432e17a3},
	}
	for _, c := range cases {
		got, err := h.Hash(context.Background(), c.seed, c.nonce)
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}
		if got != c.want {
			t.Errorf("Hash(%q, %d) = %#x, want %#x", strings.TrimRight(string(c.seed[:]), "\x00"), c.nonce, got, c.want)
		}
	}
}

// 跨语言向量：用验证页里的 JS（编译模式）在 node 里解出来的结果，
// 保证服务端的种子派生和哈希与浏览器完全一致。
func TestHasherMatchesBrowserSolution(t *testing.T) {
	c, _ := hex.DecodeString("cc1888a77e5a5e5744e03a55bbff985aa7aaa3068faadb4469ed64c43464bb73")
	const nonce = 2109
	got, err := testHasher(t).Hash(context.Background(), Seed(c, nonce), nonce)
	if err != nil {
		t.Fatal(err)
	}
	if got != 0x7cdd829b07d22 {
		t.Errorf("hash = %#x, want 0x7cdd829b07d22", got)
	}
	if got >= target(5000) {
		t.Error("the browser solution must be below the target for difficulty 5000")
	}
}

// 内嵌的 wasm 必须是 README 里登记的那一份。
func TestEmbeddedWasmChecksum(t *testing.T) {
	const want = "b1a0dbb3ef444d3c7069e0a5e0a0273ffa4cf8fef62cbbe43761c02f7cd6aff5"
	sum := sha256.Sum256(hashwxWasm)
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Errorf("hashwx.wasm sha256 = %s, want %s", got, want)
	}
	if Wasm() == nil || &Wasm()[0] == &hashwxWasm[0] {
		t.Error("Wasm() must return a copy")
	}
}

const (
	testIP = "203.0.113.7"
	testUA = "Mozilla/5.0 test"
)

var testSecret = []byte("0123456789abcdef0123456789abcdef")

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestGate(t *testing.T, hash HashFunc, c *clock) *Gate {
	t.Helper()
	g, err := New(Options{Secret: testSecret, Difficulty: 8, Hash: hash, Now: c.now})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return g
}

// solve 像浏览器一样暴力求解，返回要写进 cookie 的值。
func solve(t *testing.T, h HashFunc, ch Challenge) string {
	t.Helper()
	c, err := hex.DecodeString(ch.C)
	if err != nil {
		t.Fatalf("challenge C is not hex: %v", err)
	}
	tgt, err := strconv.ParseUint(ch.Target, 10, 64)
	if err != nil {
		t.Fatalf("target: %v", err)
	}
	for n := uint64(0); n < 1<<20; n++ {
		v, err := h.Hash(context.Background(), Seed(c, n), n)
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}
		if v < tgt {
			return ch.Token + "." + strconv.FormatUint(n, 10)
		}
	}
	t.Fatal("no solution found")
	return ""
}

func cookie(v string) string { return "theme=dark; " + CookieName + "=" + v + "; lang=en" }

func TestGateRoundTrip(t *testing.T) {
	h := testHasher(t)
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	g := newTestGate(t, h, c)

	ch, err := g.Issue(testIP, testUA)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if ch.MaxAge != int((DefaultPassTTL+SolveGrace)/time.Second) {
		t.Errorf("MaxAge = %d", ch.MaxAge)
	}
	value := solve(t, h, ch)

	check := func(header, ip, ua string) Result {
		t.Helper()
		res, err := g.Check(context.Background(), header, ip, ua)
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		return res
	}
	if got := check(cookie(value), testIP, testUA); got != ResultPass {
		t.Fatalf("solved cookie: got %v, want pass", got)
	}
	// 缓存命中的路径也要检查绑定。
	if got := check(cookie(value), "198.51.100.9", testUA); got != ResultNone {
		t.Errorf("other IP: got %v, want none", got)
	}
	if got := check(cookie(value), testIP, "curl/8.0"); got != ResultNone {
		t.Errorf("other UA: got %v, want none", got)
	}
	if got := check("", testIP, testUA); got != ResultNone {
		t.Errorf("no cookie: got %v, want none", got)
	}

	c.t = c.t.Add(DefaultPassTTL + SolveGrace + time.Second)
	if got := check(cookie(value), testIP, testUA); got != ResultNone {
		t.Errorf("expired cookie: got %v, want none", got)
	}
}

func TestGateRejectsBadCookies(t *testing.T) {
	h := testHasher(t)
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	g := newTestGate(t, h, c)
	ch, err := g.Issue(testIP, testUA)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	value := solve(t, h, ch)
	payload, mac, _ := strings.Cut(ch.Token, ".")

	other, err := New(Options{Secret: []byte("another secret that is long enough!!"), Difficulty: 8, Hash: h, Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := other.Issue(testIP, testUA)
	if err != nil {
		t.Fatal(err)
	}

	for name, v := range map[string]string{
		"garbage":         "not-a-token",
		"two parts":       ch.Token,
		"bad nonce":       ch.Token + ".abc",
		"tampered mac":    payload + "." + strings.Repeat("A", len(mac)) + ".1",
		"tampered body":   flipFirst(payload) + "." + mac + ".1",
		"other secret":    solve(t, h, foreign),
		"too long":        value + strings.Repeat("0", maxCookieLen),
		"unsolved nonce":  wrongNonce(t, h, ch),
		"empty cookie":    "",
		"solved, padding": value + ".",
	} {
		res, err := g.Check(context.Background(), cookie(v), testIP, testUA)
		if err != nil || res != ResultNone {
			t.Errorf("%s: got %v (err %v), want none", name, res, err)
		}
	}
}

func flipFirst(s string) string {
	if s[0] == 'A' {
		return "B" + s[1:]
	}
	return "A" + s[1:]
}

// wrongNonce 找一个解不开的 nonce。
func wrongNonce(t *testing.T, h HashFunc, ch Challenge) string {
	t.Helper()
	c, _ := hex.DecodeString(ch.C)
	tgt, _ := strconv.ParseUint(ch.Target, 10, 64)
	for n := uint64(0); ; n++ {
		v, err := h.Hash(context.Background(), Seed(c, n), n)
		if err != nil {
			t.Fatal(err)
		}
		if v >= tgt {
			return ch.Token + "." + strconv.FormatUint(n, 10)
		}
	}
}

func TestGateRateLimit(t *testing.T) {
	h := testHasher(t)
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	g := newTestGate(t, h, c)
	ch, err := g.Issue(testIP, testUA)
	if err != nil {
		t.Fatal(err)
	}
	value := solve(t, h, ch)

	for i := 0; i < RateLimit; i++ {
		if res, _ := g.Check(context.Background(), cookie(value), testIP, testUA); res != ResultPass {
			t.Fatalf("request %d: got %v, want pass", i+1, res)
		}
	}
	if res, _ := g.Check(context.Background(), cookie(value), testIP, testUA); res != ResultRateLimited {
		t.Fatalf("request over the limit: got %v, want rate limited", res)
	}
	// 作废以后，即使到了下一个窗口也要重新验证。
	c.t = c.t.Add(RateWindow)
	if res, _ := g.Check(context.Background(), cookie(value), testIP, testUA); res != ResultRateLimited {
		t.Errorf("revoked cookie in the next window: got %v, want rate limited", res)
	}

	// 一个新的答案可以继续用。
	fresh := solve(t, h, mustIssue(t, g))
	if res, _ := g.Check(context.Background(), cookie(fresh), testIP, testUA); res != ResultPass {
		t.Errorf("fresh cookie: got %v, want pass", res)
	}
}

func TestGateWindowResets(t *testing.T) {
	h := testHasher(t)
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	g := newTestGate(t, h, c)
	value := solve(t, h, mustIssue(t, g))
	for round := 0; round < 3; round++ {
		for i := 0; i < RateLimit; i++ {
			if res, _ := g.Check(context.Background(), cookie(value), testIP, testUA); res != ResultPass {
				t.Fatalf("round %d request %d: got %v", round, i+1, res)
			}
		}
		c.t = c.t.Add(RateWindow)
	}
}

func mustIssue(t *testing.T, g *Gate) Challenge {
	t.Helper()
	ch, err := g.Issue(testIP, testUA)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

type failingHash struct{}

func (failingHash) Hash(context.Context, [SeedSize]byte, uint64) (uint64, error) {
	return 0, errors.New("boom")
}

// HashWX 出错时 fail-open：签名正确的 cookie 视为通过，错误交给调用方记录。
func TestGateFailsOpenOnHashError(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	g := newTestGate(t, failingHash{}, c)
	ch := mustIssue(t, g)
	res, err := g.Check(context.Background(), cookie(ch.Token+".1"), testIP, testUA)
	if res != ResultPass || err == nil {
		t.Errorf("got %v (err %v), want pass with an error", res, err)
	}
}

func TestNewValidates(t *testing.T) {
	if _, err := New(Options{Secret: []byte("short"), Hash: failingHash{}}); err == nil {
		t.Error("short secret must be rejected")
	}
	if _, err := New(Options{Secret: testSecret}); err == nil {
		t.Error("nil hash must be rejected")
	}
	g, err := New(Options{Secret: testSecret, Hash: failingHash{}})
	if err != nil {
		t.Fatal(err)
	}
	if g.difficulty != DefaultDifficulty || g.passTTL != DefaultPassTTL {
		t.Errorf("defaults: difficulty %d, ttl %s", g.difficulty, g.passTTL)
	}
}

func TestCookieValue(t *testing.T) {
	for header, want := range map[string]string{
		"":                                      "",
		"pawpatrol_pass=abc":                    "abc",
		"a=1; pawpatrol_pass=abc.def.1; b=2":    "abc.def.1",
		"a=1, pawpatrol_pass=abc":               "abc",
		`pawpatrol_pass="abc"`:                  "abc",
		"xpawpatrol_pass=abc; pawpatrol_pass=z": "z",
		"pawpatrol_pass":                        "",
	} {
		if got := cookieValue(header, CookieName); got != want {
			t.Errorf("cookieValue(%q) = %q, want %q", header, got, want)
		}
	}
}

func TestTarget(t *testing.T) {
	if target(1) != ^uint64(0) {
		t.Error("difficulty 1 must accept almost everything")
	}
	if got := target(DefaultDifficulty); got != ^uint64(0)/DefaultDifficulty {
		t.Errorf("target = %d", got)
	}
}

// 答错的 cookie 不能占缓存：否则换着 nonce 发请求就能把缓存撑满，让频率统计失效。
func TestGateCachesOnlySolvedCookies(t *testing.T) {
	h := testHasher(t)
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	g := newTestGate(t, h, c)
	ch := mustIssue(t, g)
	for _, v := range []string{"garbage", ch.Token + ".abc", wrongNonce(t, h, ch)} {
		if res, _ := g.Check(context.Background(), cookie(v), testIP, testUA); res != ResultNone {
			t.Fatalf("%q: got %v, want none", v, res)
		}
	}
	if n := len(g.passes); n != 0 {
		t.Fatalf("invalid cookies were cached: %d entries", n)
	}
	if res, _ := g.Check(context.Background(), cookie(solve(t, h, ch)), testIP, testUA); res != ResultPass {
		t.Fatalf("solved cookie: got %v, want pass", res)
	}
	if n := len(g.passes); n != 1 {
		t.Errorf("solved cookie was not cached: %d entries", n)
	}
}

// cookie 绑定的是网段：同一个 /24（或 IPv6 /64）里换地址不用重新验证。
func TestGateBindsToNetworkPrefix(t *testing.T) {
	h := testHasher(t)
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	g := newTestGate(t, h, c)
	value := solve(t, h, mustIssue(t, g))
	for ip, want := range map[string]Result{
		"203.0.113.7":   ResultPass,
		"203.0.113.250": ResultPass,
		"203.0.114.7":   ResultNone,
		"2001:db8::1":   ResultNone,
	} {
		if res, _ := g.Check(context.Background(), cookie(value), ip, testUA); res != want {
			t.Errorf("%s: got %v, want %v", ip, res, want)
		}
	}

	ch, err := g.Issue("2001:db8:1:2:aaaa::1", testUA)
	if err != nil {
		t.Fatal(err)
	}
	v6 := solve(t, h, ch)
	for ip, want := range map[string]Result{
		"2001:db8:1:2:bbbb::9": ResultPass,
		"2001:db8:1:3::1":      ResultNone,
	} {
		if res, _ := g.Check(context.Background(), cookie(v6), ip, testUA); res != want {
			t.Errorf("%s: got %v, want %v", ip, res, want)
		}
	}
}

const testHost = "example.test"

func TestGateStrikes(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	g, err := New(Options{Secret: testSecret, Strikes: 3, Hash: failingHash{}, Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	if g.Suspect(testIP, testHost) {
		t.Fatal("a fresh IP must not be suspect")
	}
	if g.Strike(testIP, testHost) || g.Strike(testIP, testHost) {
		t.Fatal("two strikes must not be enough")
	}
	if !g.Strike(testIP, testHost) || !g.Suspect(testIP, testHost) {
		t.Fatal("the third strike must make the IP suspect")
	}
	// 只在被攻击的域名上可疑：验证 cookie 按域名保存，别的站点上没法通过验证。
	if g.Suspect(testIP, "api.example.test") {
		t.Error("the IP must not be suspect on another host")
	}
	// 域名不区分大小写，不带端口。
	if !g.Suspect(testIP, "Example.Test:8443") {
		t.Error("host matching must ignore case and port")
	}
	// IPv4 按完整地址统计，邻居不受牵连；IPv6 按 /64。
	if g.Suspect("203.0.113.8", testHost) {
		t.Error("a neighbour in the same /24 must not be suspect")
	}
	for i := 0; i < 3; i++ {
		g.Strike("2001:db8:1:2::1", testHost)
	}
	if !g.Suspect("2001:db8:1:2:ffff::9", testHost) || g.Suspect("2001:db8:1:3::1", testHost) {
		t.Error("IPv6 strikes must cover exactly the /64")
	}

	c.t = c.t.Add(StrikePenalty + time.Second)
	if g.Suspect(testIP, testHost) {
		t.Error("the penalty must expire")
	}

	// 分散在不同窗口里的攻击不累计。
	g.Strike("198.51.100.1", testHost)
	g.Strike("198.51.100.1", testHost)
	c.t = c.t.Add(StrikeWindow)
	if g.Strike("198.51.100.1", testHost) {
		t.Error("strikes from an old window must not count")
	}

	// 分散在不同域名上的攻击也不累计。
	for _, host := range []string{"a.example.test", "b.example.test", "c.example.test"} {
		if g.Strike("198.51.100.2", host) {
			t.Error("strikes on different hosts must not add up")
		}
	}
}

func TestStrikeKey(t *testing.T) {
	for _, tc := range []struct{ ip, host, want string }{
		{"203.0.113.7", "example.test", "203.0.113.7/32 example.test"},
		{"203.0.113.7", "EXAMPLE.test:443", "203.0.113.7/32 example.test"},
		{"2001:db8:1:2:3::4", "example.test", "2001:db8:1:2::/64 example.test"},
		{"203.0.113.7", "[2001:db8::1]:8080", "203.0.113.7/32 [2001:db8::1]"},
		{"203.0.113.7", "[2001:db8::1]", "203.0.113.7/32 [2001:db8::1]"},
		{"not-an-ip", "", "not-an-ip "},
	} {
		if got := strikeKey(tc.ip, tc.host); got != tc.want {
			t.Errorf("strikeKey(%q, %q) = %q, want %q", tc.ip, tc.host, got, tc.want)
		}
	}
}

func TestGateStrikesDisabled(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	g := newTestGate(t, failingHash{}, c)
	for i := 0; i < 100; i++ {
		if g.Strike(testIP, testHost) {
			t.Fatal("strikes are disabled")
		}
	}
	if g.Suspect(testIP, testHost) {
		t.Error("strikes are disabled")
	}
}

func TestLazyHasher(t *testing.T) {
	var l LazyHasher
	got, err := l.Hash(context.Background(), paddedSeed("This is a test seed for hashwx"), 0)
	if err != nil || got != 0x973684176f8ee362 {
		t.Fatalf("Hash = %#x, %v", got, err)
	}
	if err := l.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// 没用过就关闭：不创建实例，之后的调用返回错误（调用方会 fail-open）。
	var unused LazyHasher
	if err := unused.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := unused.Hash(context.Background(), paddedSeed("x"), 0); err == nil {
		t.Error("Hash after Close must fail")
	}
}
