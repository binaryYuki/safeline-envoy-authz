// Package challenge 实现基于 HashWX 的浏览器工作量证明（PoW）验证。
//
// 协议（参照 HashWX README 的 client puzzle）：
//   - 服务端签发 token = base64url(payload) "." base64url(mac)，mac = HMAC-SHA256(secret, label || payload 部分)。
//     payload 里有签发时间、难度和客户端绑定（IP + UA 的哈希），不需要服务端保存状态。
//   - 挑战串 C 就是 mac 的 32 字节。浏览器要找到 nonce N，使
//     H(N) < T，其中 H = hashwx_make(sha256(C || le64(N >> 16)))，T = ⌊(2^64-1) / 难度⌋。
//     每个哈希函数用 65536 个 nonce（HashWX 对浏览器的建议值），平均要算"难度"次哈希。
//   - 浏览器把 token "." N 写进 cookie，之后的请求带着它。服务端验证一次后缓存结果，
//     同时按 cookie 统计请求频率，太快就作废，要求重新验证。
//   - 另外按"客户端 IP + 域名"统计被判定为攻击的次数：短时间内攻击太多的 IP 在这个域名上
//     进入"可疑"状态，这段时间里它对这个域名的所有请求都必须带有效的验证 cookie。
//     按域名分开是因为验证 cookie 是按域名保存的：在一个站点上通过验证，帮不了另一个站点。
package challenge

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// SeedSize 是 hashwx_make 的种子长度。
	SeedSize = 32
	// NonceBits：每个哈希函数覆盖 2^NonceBits 个 nonce。
	NonceBits = 16

	// CookieName 是通过验证后浏览器带上的 cookie。
	CookieName = "pawpatrol_pass"

	// DefaultDifficulty 是平均需要计算的哈希次数。
	DefaultDifficulty = 3_000_000
	// DefaultPassTTL 是通过验证后免验证的时长。
	DefaultPassTTL = 5 * time.Minute

	// SolveGrace 是留给浏览器求解的时间：token 的有效期是签发后 PassTTL + SolveGrace。
	SolveGrace = 2 * time.Minute
	// RateWindow 和 RateLimit：同一个 cookie 在一个窗口内超过 RateLimit 次请求就作废。
	// 一次正常的页面加载连同静态资源一般在一两百个请求以内，600 次/分钟（平均 10 次/秒）
	// 给正常浏览留足余量，脚本化的高频访问会被要求重新验证。
	RateWindow = time.Minute
	RateLimit  = 600

	// DefaultStrikes、StrikeWindow 和 StrikePenalty：同一个 IP 在 StrikeWindow 内被判定为攻击
	// DefaultStrikes 次，之后的 StrikePenalty 时间里所有请求都要先通过验证。
	DefaultStrikes = 5
	StrikeWindow   = 10 * time.Minute
	StrikePenalty  = 10 * time.Minute

	payloadVersion = 1
	payloadSize    = 1 + 8 + 8 + bindingSize + 16
	bindingSize    = 16
	macLabel       = "pawpatrol-challenge-v1\n"
	maxCookieLen   = 256
	// maxClockSkew 允许多个副本之间的时钟有少量偏差。
	maxClockSkew = time.Minute

	// maxTracked 是每个副本最多记住的 cookie 数（以及 IP 数），超过以后新 cookie 仍然验证，
	// 但不再统计频率。只有解出来的 cookie 才会被记住，所以占满它需要付出相应的计算量。
	maxTracked    = 100_000
	sweepInterval = 30 * time.Second
)

// MinSecretLen 是 HMAC 密钥的最小长度。
const MinSecretLen = 32

// HashFunc 计算 H_seed(nonce)，*Hasher 实现了它；测试里可以换成假的。
type HashFunc interface {
	Hash(ctx context.Context, seed [SeedSize]byte, nonce uint64) (uint64, error)
}

// Options 是 Gate 的配置。
type Options struct {
	// Secret 是签名用的 HMAC 密钥，所有副本必须相同，长度至少 MinSecretLen。
	Secret []byte
	// Difficulty 是平均需要计算的哈希次数，0 表示用 DefaultDifficulty。
	Difficulty uint64
	// PassTTL 是通过验证后免验证的时长，0 表示用 DefaultPassTTL。
	PassTTL time.Duration
	// Strikes 是进入可疑状态需要的攻击次数，0 表示不按 IP 统计。
	Strikes int
	// Hash 是 HashWX 的实现。
	Hash HashFunc
	// Now 为空时用 time.Now。
	Now func() time.Time
}

// Gate 签发挑战、验证 cookie，并按 cookie 统计请求频率。所有方法并发安全。
type Gate struct {
	secret     []byte
	difficulty uint64
	passTTL    time.Duration
	hash       HashFunc
	now        func() time.Time

	strikeLimit int

	mu        sync.Mutex
	passes    map[string]*pass
	strikes   map[string]*strike
	nextSweep time.Time
}

// strike 记录一个 IP 最近被判定为攻击的次数。
type strike struct {
	windowStart  time.Time
	count        int
	suspectUntil time.Time
}

func (s *strike) expired(now time.Time) bool {
	return now.After(s.suspectUntil) && now.Sub(s.windowStart) >= StrikeWindow
}

type pass struct {
	binding     [bindingSize]byte
	expires     time.Time
	windowStart time.Time
	count       int
	revoked     bool
}

// New 创建 Gate。
func New(opts Options) (*Gate, error) {
	if len(opts.Secret) < MinSecretLen {
		return nil, errors.New("challenge secret is too short")
	}
	if opts.Hash == nil {
		return nil, errors.New("challenge hash function is nil")
	}
	g := &Gate{
		secret:     append([]byte(nil), opts.Secret...),
		difficulty: opts.Difficulty,
		passTTL:    opts.PassTTL,
		hash:       opts.Hash,
		now:        opts.Now,
		passes:     map[string]*pass{},
		strikes:    map[string]*strike{},
	}
	if opts.Strikes > 0 {
		g.strikeLimit = opts.Strikes
	}
	if g.difficulty == 0 {
		g.difficulty = DefaultDifficulty
	}
	if g.passTTL <= 0 {
		g.passTTL = DefaultPassTTL
	}
	if g.now == nil {
		g.now = time.Now
	}
	return g, nil
}

// Challenge 是渲染验证页需要的数据。
type Challenge struct {
	// Token 是签名后的挑战，答案写成 Token "." nonce 放进 cookie。
	Token string
	// C 是挑战串（十六进制），用来派生每个哈希函数的种子。
	C string
	// Target 是十进制的目标值，哈希结果小于它才算解出。
	Target string
	// Difficulty 是平均需要计算的哈希次数，只用来显示进度。
	Difficulty uint64
	// MaxAge 是 cookie 的有效期（秒）。
	MaxAge int
}

// Issue 为某个客户端签发一个新挑战。
func (g *Gate) Issue(clientIP, userAgent string) (Challenge, error) {
	var payload [payloadSize]byte
	payload[0] = payloadVersion
	binary.BigEndian.PutUint64(payload[1:9], uint64(g.now().Unix()))
	binary.BigEndian.PutUint64(payload[9:17], g.difficulty)
	b := binding(clientIP, userAgent)
	copy(payload[17:17+bindingSize], b[:])
	if _, err := rand.Read(payload[17+bindingSize:]); err != nil {
		return Challenge{}, err
	}
	p := base64.RawURLEncoding.EncodeToString(payload[:])
	mac := g.sign(p)
	return Challenge{
		Token:      p + "." + base64.RawURLEncoding.EncodeToString(mac),
		C:          hex.EncodeToString(mac),
		Target:     strconv.FormatUint(target(g.difficulty), 10),
		Difficulty: g.difficulty,
		MaxAge:     int((g.passTTL + SolveGrace) / time.Second),
	}, nil
}

// Result 是 Check 的结果。
type Result int

const (
	// ResultNone 表示没有 cookie，或者 cookie 无效、过期、不属于这个客户端。
	ResultNone Result = iota
	// ResultPass 表示 cookie 有效。
	ResultPass
	// ResultRateLimited 表示 cookie 有效但请求太频繁，已作废，需要重新验证。
	ResultRateLimited
)

// Check 检查请求带的 cookie，并把这次请求计入频率。
// HashWX 本身出错时按 fail-open 视为通过，并把错误返回给调用方记录。
func (g *Gate) Check(ctx context.Context, cookieHeader, clientIP, userAgent string) (Result, error) {
	value := cookieValue(cookieHeader, CookieName)
	if value == "" || len(value) > maxCookieLen {
		return ResultNone, nil
	}
	now := g.now()
	b := binding(clientIP, userAgent)

	g.mu.Lock()
	if p, ok := g.passes[value]; ok {
		res := p.observe(now, b)
		if now.After(p.expires) {
			delete(g.passes, value)
		}
		g.mu.Unlock()
		return res, nil
	}
	g.mu.Unlock()

	// 只有解出来的 cookie 才缓存。无效的每次重新判断（最多算一次哈希）：
	// 缓存它们的话，随便换 nonce 就能把缓存撑满，让频率统计失效。
	p, err := g.verify(ctx, value, now)
	if p == nil || p.binding != b {
		return ResultNone, nil
	}
	if err != nil {
		// HashWX 出错：这一次放行，但不缓存，恢复以后重新验证。
		return ResultPass, err
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if existing, ok := g.passes[value]; ok {
		// 并发的请求已经插入过了。
		return existing.observe(now, b), nil
	}
	g.sweepLocked(now)
	if len(g.passes) < maxTracked {
		g.passes[value] = p
	}
	return p.observe(now, b), nil
}

// observe 判断这个 cookie 对当前客户端是否有效，有效时计入一次请求。调用方持有 g.mu。
func (p *pass) observe(now time.Time, b [bindingSize]byte) Result {
	if now.After(p.expires) || p.binding != b {
		return ResultNone
	}
	if p.revoked {
		return ResultRateLimited
	}
	if now.Sub(p.windowStart) >= RateWindow {
		p.windowStart, p.count = now, 0
	}
	p.count++
	if p.count > RateLimit {
		p.revoked = true
		return ResultRateLimited
	}
	return ResultPass
}

// verify 解析并验证 cookie，无效（签名不对、过期、答案不对）时返回 nil。
// HashWX 出错时返回记录和错误，由调用方按 fail-open 处理。
func (g *Gate) verify(ctx context.Context, value string, now time.Time) (*pass, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return nil, nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(payload) != payloadSize || payload[0] != payloadVersion {
		return nil, nil
	}
	mac, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(mac, g.sign(parts[0])) {
		return nil, nil
	}

	issued := time.Unix(int64(binary.BigEndian.Uint64(payload[1:9])), 0)
	difficulty := binary.BigEndian.Uint64(payload[9:17])
	p := &pass{expires: issued.Add(g.passTTL + SolveGrace), windowStart: now}
	copy(p.binding[:], payload[17:17+bindingSize])

	nonce, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil || difficulty == 0 || issued.After(now.Add(maxClockSkew)) || now.After(p.expires) {
		return nil, nil
	}
	h, err := g.hash.Hash(ctx, Seed(mac, nonce), nonce)
	if err != nil {
		return p, err
	}
	if h >= target(difficulty) {
		return nil, nil
	}
	return p, nil
}

// Strike 记录一次来自 clientIP、针对 host 的攻击，返回这个 IP 在这个域名上是否（因此）处于可疑状态。
func (g *Gate) Strike(clientIP, host string) bool {
	if g.strikeLimit == 0 {
		return false
	}
	now := g.now()
	key := strikeKey(clientIP, host)

	g.mu.Lock()
	defer g.mu.Unlock()
	st, ok := g.strikes[key]
	if !ok {
		g.sweepLocked(now)
		if len(g.strikes) >= maxTracked {
			return false
		}
		st = &strike{windowStart: now}
		g.strikes[key] = st
	}
	if now.Sub(st.windowStart) >= StrikeWindow {
		st.windowStart, st.count = now, 0
	}
	st.count++
	if st.count >= g.strikeLimit {
		st.suspectUntil = now.Add(StrikePenalty)
	}
	return now.Before(st.suspectUntil)
}

// Suspect 报告 clientIP 现在在 host 这个域名上是否处于可疑状态。
func (g *Gate) Suspect(clientIP, host string) bool {
	if g.strikeLimit == 0 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.strikes) == 0 {
		return false
	}
	st, ok := g.strikes[strikeKey(clientIP, host)]
	return ok && g.now().Before(st.suspectUntil)
}

func (g *Gate) sign(payload string) []byte {
	m := hmac.New(sha256.New, g.secret)
	m.Write([]byte(macLabel))
	m.Write([]byte(payload))
	return m.Sum(nil)
}

// sweepLocked 定期清掉过期的记录。调用方持有 g.mu。
func (g *Gate) sweepLocked(now time.Time) {
	if now.Before(g.nextSweep) {
		return
	}
	g.nextSweep = now.Add(sweepInterval)
	for k, p := range g.passes {
		if now.After(p.expires) {
			delete(g.passes, k)
		}
	}
	for k, st := range g.strikes {
		if st.expired(now) {
			delete(g.strikes, k)
		}
	}
}

// Seed 返回 nonce 所在的哈希函数的种子：sha256(C || le64(nonce >> NonceBits))。
func Seed(c []byte, nonce uint64) [SeedSize]byte {
	var idx [8]byte
	binary.LittleEndian.PutUint64(idx[:], nonce>>NonceBits)
	h := sha256.New()
	h.Write(c)
	h.Write(idx[:])
	var seed [SeedSize]byte
	h.Sum(seed[:0])
	return seed
}

// target 返回难度对应的目标值，平均 difficulty 次哈希能找到一个小于它的结果。
func target(difficulty uint64) uint64 {
	return math.MaxUint64 / difficulty
}

// binding 把 cookie 绑定到客户端所在的网段和 User-Agent，被偷走的 cookie 换个地方用不了。
// 绑定网段（IPv4 /24、IPv6 /64）而不是完整 IP：手机切换基站、IPv6 隐私地址轮换时不用重新验证。
func binding(clientIP, userAgent string) [bindingSize]byte {
	sum := sha256.Sum256([]byte(ipPrefix(clientIP, 24) + "\x00" + userAgent))
	var b [bindingSize]byte
	copy(b[:], sum[:])
	return b
}

// maxHostLen 限制键里域名的长度：Host 头来自客户端。
const maxHostLen = 255

// strikeKey 是统计攻击时用的键：IP 加域名。IPv4 用完整地址（同网段的邻居不受牵连），
// IPv6 用 /64（一个用户通常拥有整个 /64）；域名不区分大小写，不带端口。
func strikeKey(clientIP, host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	// 去掉端口；"[::1]:8080" 这种带方括号的 IPv6 字面量保留方括号里的部分。
	if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	if len(host) > maxHostLen {
		host = host[:maxHostLen]
	}
	return ipPrefix(clientIP, 32) + " " + host
}

// ipPrefix 返回 IP 所在的网段：IPv4 取 v4Bits 位，IPv6 取 /64。不是合法 IP 时原样返回。
func ipPrefix(ip string, v4Bits int) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	bits := 64
	if addr.Is4() {
		bits = v4Bits
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return ip
	}
	return prefix.String()
}

// cookieValue 从 Cookie 头里取出某个 cookie 的值。多个 Cookie 头可能被合并成
// "a=1; b=2" 或 "a=1, b=2"，两种分隔符都支持（token 和 nonce 里不会出现这两个字符）。
func cookieValue(header, name string) string {
	for _, part := range strings.FieldsFunc(header, func(r rune) bool { return r == ';' || r == ',' }) {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && k == name {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}
