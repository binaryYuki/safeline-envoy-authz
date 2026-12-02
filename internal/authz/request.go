package authz

import (
	"bytes"
	"errors"
	"slices"
	"strings"

	"github.com/chaitin/t1k-go/detection"
	"github.com/chaitin/t1k-go/misc"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"

	"github.com/binaryYuki/safeline-envoy-authz/internal/detector"
)

const (
	proxyName       = "envoy"
	unknownAddr     = "0.0.0.0"
	maxRequestIDLen = 128
)

var (
	errNoHTTPAttributes = errors.New("check request has no http attributes")
	errNoMethod         = errors.New("check request has no http method")
	errNoPath           = errors.New("check request has no http path")
)

// RequestOptions 控制 CheckRequest 到检测请求的转换。
type RequestOptions struct {
	// TrustedHops 是 x-forwarded-for 里可信代理的层数，与网关的 numTrustedHops 一致。
	TrustedHops int
	// MaxBodyBytes 是送给 detector 的请求体上限，超出的部分截断。
	MaxBodyBytes int
}

// RequestInfo 是请求里用于日志的字段。
type RequestInfo struct {
	Method    string
	Host      string
	Path      string
	ClientIP  string
	XFF       string
	RequestID string
	// Accept 是客户端的 Accept 头，用来决定拦截页返回 HTML 还是 JSON。
	Accept string
	// UserAgent 和 Cookie 用于 HashWX 验证：cookie 绑定客户端 IP 和 UA。不要写进日志。
	UserAgent string
	Cookie    string
}

type headerField struct {
	key   string
	value string
}

// BuildRequest 把 ext_authz 的 CheckRequest 转成 detector 能检测的原始 HTTP/1.1 请求。
//
// 来自客户端的内容只做最小限度的转义（见各 sanitize 函数），而不是拒绝：
// 拒绝意味着 fail-open 放行，攻击者就可以用畸形请求绕过检测。
// 只有缺少 HTTP 属性、方法或路径时才返回错误；即使出错，已经解析出的字段也会放进 RequestInfo。
func BuildRequest(req *authv3.CheckRequest, opts RequestOptions) (*detector.RawRequest, RequestInfo, error) {
	attrs := req.GetAttributes()
	httpReq := attrs.GetRequest().GetHttp()
	if httpReq == nil {
		return nil, RequestInfo{}, errNoHTTPAttributes
	}

	headers := collectHeaders(httpReq)

	method := firstNonEmpty(httpReq.GetMethod(), headerValue(headers, ":method"))
	path := firstNonEmpty(httpReq.GetPath(), headerValue(headers, ":path"))
	host := firstNonEmpty(httpReq.GetHost(), headerValue(headers, ":authority"), headerValue(headers, "host"))
	xff := headerValue(headers, "x-forwarded-for")

	info := RequestInfo{
		Method:    method,
		Host:      host,
		Path:      path,
		XFF:       xff,
		Accept:    headerValue(headers, "accept"),
		UserAgent: headerValue(headers, "user-agent"),
		Cookie:    headerValue(headers, "cookie"),
	}
	if method == "" {
		return nil, info, errNoMethod
	}
	if path == "" {
		return nil, info, errNoPath
	}

	source := attrs.GetSource().GetAddress().GetSocketAddress()
	clientIP, clientPort := unknownAddr, uint16(0)
	if ip, ok := clientIPFromXFF(xff, opts.TrustedHops); ok {
		clientIP = ip
	} else if ip, ok := normalizeIP(source.GetAddress()); ok {
		clientIP, clientPort = ip, toPort(source.GetPortValue())
	}

	destination := attrs.GetDestination().GetAddress().GetSocketAddress()
	localAddr, localPort := unknownAddr, uint16(0)
	if ip, ok := normalizeIP(destination.GetAddress()); ok {
		localAddr, localPort = ip, toPort(destination.GetPortValue())
	}

	requestID := headerValue(headers, "x-request-id")
	if !validRequestID(requestID) {
		requestID = detector.NewRequestID()
	}

	// T1K 的 ReqBeginTime 单位是微秒（与 misc.Now() 一致）。
	beginTime := misc.Now()
	if ts := attrs.GetRequest().GetTime(); ts.IsValid() && ts.AsTime().UnixMicro() > 0 {
		beginTime = ts.AsTime().UnixMicro()
	}

	info.ClientIP = clientIP
	info.RequestID = requestID

	extra := detection.MakeRequestExtra(
		requestScheme(httpReq.GetScheme(), headerValue(headers, "x-forwarded-proto")),
		proxyName,
		clientIP, clientPort,
		localAddr, localPort,
		requestID,
		"n", "n", // 不做响应检测
		beginTime,
	)

	return detector.NewRawRequest(
		buildHeader(method, path, host, headers),
		requestBody(httpReq, opts.MaxBodyBytes),
		extra,
	), info, nil
}

// collectHeaders 取出请求头并按 key 排序（稳定排序，同名头保持原有顺序）。
//
// Envoy 默认用 headers（map，多值头已用逗号合并）；开启 encode_raw_headers 后
// 改用 header_map（不合并的原始列表）。两种都支持，后者优先。
func collectHeaders(httpReq *authv3.AttributeContext_HttpRequest) []headerField {
	var fields []headerField
	if raw := httpReq.GetHeaderMap().GetHeaders(); len(raw) > 0 {
		fields = make([]headerField, 0, len(raw))
		for _, h := range raw {
			value := h.GetValue()
			if rawValue := h.GetRawValue(); len(rawValue) > 0 {
				value = string(rawValue)
			}
			fields = append(fields, headerField{key: strings.ToLower(h.GetKey()), value: value})
		}
	} else {
		merged := httpReq.GetHeaders()
		fields = make([]headerField, 0, len(merged))
		for k, v := range merged {
			fields = append(fields, headerField{key: strings.ToLower(k), value: v})
		}
	}
	slices.SortStableFunc(fields, func(a, b headerField) int { return strings.Compare(a.key, b.key) })
	return fields
}

// headerValue 返回某个头的值，多个同名头用 ", " 连接。key 必须是小写。
func headerValue(fields []headerField, key string) string {
	var values []string
	for _, f := range fields {
		if f.key == key {
			values = append(values, f.value)
		}
	}
	return strings.Join(values, ", ")
}

// buildHeader 拼出请求行、Host 和其余请求头，以空行结尾。
func buildHeader(method, path, host string, headers []headerField) []byte {
	var b bytes.Buffer
	size := len(method) + len(path) + len(host) + 32
	for _, h := range headers {
		size += len(h.key) + len(h.value) + 4
	}
	b.Grow(size)

	b.WriteString(sanitizeToken(method))
	b.WriteByte(' ')
	b.WriteString(escapeRequestTarget(path))
	b.WriteString(" HTTP/1.1\r\nHost: ")
	b.WriteString(sanitizeToken(host))
	b.WriteString("\r\n")
	for _, h := range headers {
		// 伪头部（:method 等）不属于 HTTP/1.1；Host 已经单独输出。
		if h.key == "host" || !validHeaderName(h.key) {
			continue
		}
		b.WriteString(h.key)
		b.WriteString(": ")
		b.WriteString(sanitizeHeaderValue(h.value))
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

// requestBody 优先取 raw_body，没有再取 body，并截断到 limit。
func requestBody(httpReq *authv3.AttributeContext_HttpRequest, limit int) []byte {
	body := httpReq.GetRawBody()
	if len(body) == 0 {
		body = []byte(httpReq.GetBody())
	}
	if limit < 0 {
		limit = 0
	}
	if len(body) > limit {
		body = body[:limit]
	}
	return body
}

func requestScheme(candidates ...string) string {
	for _, c := range candidates {
		switch strings.ToLower(strings.TrimSpace(c)) {
		case "https":
			return "https"
		case "http":
			return "http"
		}
	}
	return "http"
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func toPort(v uint32) uint16 {
	if v > 65535 {
		return 0
	}
	return uint16(v)
}

// validRequestID 只接受字母、数字、'-' 和 '_'：请求 ID 会写进以换行分隔的 Extra 段。
func validRequestID(id string) bool {
	if id == "" || len(id) > maxRequestIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

func isSpaceOrControl(c byte) bool { return c <= 0x20 || c == 0x7f }

// validHeaderName 过滤掉伪头部和无法在 HTTP/1.1 里表示的头名。
func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; isSpaceOrControl(c) || c == ':' {
			return false
		}
	}
	return true
}

const upperHex = "0123456789ABCDEF"

// 下面的转义都按字节处理，不经过 rune 解码，所以非 UTF-8 的字节会原样保留。

func containsByte(s string, match func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		if match(s[i]) {
			return true
		}
	}
	return false
}

func replaceBytes(s string, match func(byte) bool, replacement byte) string {
	if !containsByte(s, match) {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if match(c) {
			b[i] = replacement
		}
	}
	return string(b)
}

// escapeRequestTarget 把请求目标里的空白和控制字符做百分号编码，
// 既保证请求行不被破坏，又让 detector 仍然能看到这些字节。
func escapeRequestTarget(s string) string {
	if !containsByte(s, isSpaceOrControl) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		if c := s[i]; isSpaceOrControl(c) {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0f])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// sanitizeToken 用于方法和 Host：把空白和控制字符替换成 '_'。
func sanitizeToken(s string) string {
	return replaceBytes(s, isSpaceOrControl, '_')
}

// sanitizeHeaderValue 把会破坏头部结构的 CR、LF、NUL 替换成空格。
func sanitizeHeaderValue(s string) string {
	return replaceBytes(s, isLineBreakOrNUL, ' ')
}

func isLineBreakOrNUL(c byte) bool { return c == '\r' || c == '\n' || c == 0 }
