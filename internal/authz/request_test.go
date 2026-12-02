package authz

import (
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/chaitin/t1k-go/misc"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/binaryYuki/safeline-envoy-authz/internal/detector"
)

var defaultRequestOptions = RequestOptions{TrustedHops: 1, MaxBodyBytes: 1024}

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

// newCheckRequest 构造一个经过 CDN 进来的典型请求，mutate 可以再做修改。
func newCheckRequest(mutate func(*authv3.AttributeContext)) *authv3.CheckRequest {
	attrs := &authv3.AttributeContext{
		Source:      &authv3.AttributeContext_Peer{Address: socketAddress("198.51.100.1", 40000)},
		Destination: &authv3.AttributeContext_Peer{Address: socketAddress("10.0.0.5", 10443)},
		Request: &authv3.AttributeContext_Request{
			Http: &authv3.AttributeContext_HttpRequest{
				Method: "GET",
				Path:   "/search?q=1",
				Host:   "example.test",
				Scheme: "https",
				Headers: map[string]string{
					":method":         "GET",
					":path":           "/search?q=1",
					":authority":      "example.test",
					":scheme":         "https",
					"user-agent":      "curl/8.0",
					"accept":          "*/*",
					"x-forwarded-for": "203.0.113.7, 198.51.100.1",
					"x-request-id":    "6f1c2b9a-8e4d-4f30-92ab-45cd00000001",
				},
			},
		},
	}
	if mutate != nil {
		mutate(attrs)
	}
	return &authv3.CheckRequest{Attributes: attrs}
}

func mustBuild(t *testing.T, req *authv3.CheckRequest, opts RequestOptions) (*detector.RawRequest, RequestInfo) {
	t.Helper()
	detReq, info, err := BuildRequest(req, opts)
	if err != nil {
		t.Fatalf("BuildRequest: %v", err)
	}
	return detReq, info
}

func headerOf(t *testing.T, r *detector.RawRequest) string {
	t.Helper()
	b, err := r.Header()
	if err != nil {
		t.Fatalf("Header: %v", err)
	}
	return string(b)
}

func bodyOf(t *testing.T, r *detector.RawRequest) string {
	t.Helper()
	size, rc, err := r.Body()
	if err != nil {
		t.Fatalf("Body: %v", err)
	}
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if int(size) != len(b) {
		t.Fatalf("body size = %d, but %d bytes were read", size, len(b))
	}
	return string(b)
}

// extraOf 把 Extra 段解析成 map，同时检查每一行都是 "Key:Value" 的形式。
func extraOf(t *testing.T, r *detector.RawRequest) map[string]string {
	t.Helper()
	b, err := r.Extra()
	if err != nil {
		t.Fatalf("Extra: %v", err)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			t.Fatalf("malformed extra line %q in %q", line, b)
		}
		if _, dup := fields[k]; dup {
			t.Fatalf("duplicate extra key %q in %q", k, b)
		}
		fields[k] = v
	}
	return fields
}

func TestBuildRequestHeader(t *testing.T) {
	detReq, info := mustBuild(t, newCheckRequest(nil), defaultRequestOptions)

	// 伪头部被去掉，Host 单独输出在最前面，其余按 key 排序。
	want := "GET /search?q=1 HTTP/1.1\r\n" +
		"Host: example.test\r\n" +
		"accept: */*\r\n" +
		"user-agent: curl/8.0\r\n" +
		"x-forwarded-for: 203.0.113.7, 198.51.100.1\r\n" +
		"x-request-id: 6f1c2b9a-8e4d-4f30-92ab-45cd00000001\r\n" +
		"\r\n"
	if got := headerOf(t, detReq); got != want {
		t.Errorf("header mismatch\n got: %q\nwant: %q", got, want)
	}

	wantInfo := RequestInfo{
		Method:    "GET",
		Host:      "example.test",
		Path:      "/search?q=1",
		ClientIP:  "203.0.113.7",
		XFF:       "203.0.113.7, 198.51.100.1",
		RequestID: "6f1c2b9a-8e4d-4f30-92ab-45cd00000001",
		Accept:    "*/*",
		UserAgent: "curl/8.0",
	}
	if info != wantInfo {
		t.Errorf("info = %+v, want %+v", info, wantInfo)
	}
}

func TestBuildRequestForwardsArbitraryHeaders(t *testing.T) {
	// 任意自定义头都要送检，这是从 HTTP ext_authz 迁到 gRPC 的主要原因。
	detReq, _ := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
		a.Request.Http.Headers["x-custom-thing"] = "1' OR '1'='1"
		a.Request.Http.Headers["cookie"] = "sid=1' UNION SELECT password FROM users--"
	}), defaultRequestOptions)

	header := headerOf(t, detReq)
	for _, line := range []string{
		"x-custom-thing: 1' OR '1'='1\r\n",
		"cookie: sid=1' UNION SELECT password FROM users--\r\n",
	} {
		if !strings.Contains(header, line) {
			t.Errorf("header is missing %q:\n%s", line, header)
		}
	}
}

func TestBuildRequestHostHandling(t *testing.T) {
	t.Run("host header is not duplicated", func(t *testing.T) {
		detReq, _ := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
			a.Request.Http.Headers["host"] = "other.test"
			a.Request.Http.Headers["Host"] = "upper.test"
		}), defaultRequestOptions)
		header := headerOf(t, detReq)
		if got := strings.Count(strings.ToLower(header), "\r\nhost: "); got != 1 {
			t.Errorf("header has %d Host lines, want 1:\n%s", got, header)
		}
		if !strings.Contains(header, "\r\nHost: example.test\r\n") {
			t.Errorf("Host line should come from http.host:\n%s", header)
		}
	})

	t.Run("falls back to :authority", func(t *testing.T) {
		_, info := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
			a.Request.Http.Host = ""
			a.Request.Http.Headers[":authority"] = "authority.test"
		}), defaultRequestOptions)
		if info.Host != "authority.test" {
			t.Errorf("host = %q, want authority.test", info.Host)
		}
	})

	t.Run("falls back to host header", func(t *testing.T) {
		detReq, _ := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
			a.Request.Http.Host = ""
			delete(a.Request.Http.Headers, ":authority")
			a.Request.Http.Headers["host"] = "header.test"
		}), defaultRequestOptions)
		if header := headerOf(t, detReq); !strings.HasPrefix(header, "GET /search?q=1 HTTP/1.1\r\nHost: header.test\r\n") {
			t.Errorf("unexpected header:\n%s", header)
		}
	})
}

func TestBuildRequestMultiValueHeaders(t *testing.T) {
	t.Run("merged map values are passed through", func(t *testing.T) {
		detReq, _ := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
			a.Request.Http.Headers["accept-language"] = "en,zh;q=0.9"
		}), defaultRequestOptions)
		if header := headerOf(t, detReq); !strings.Contains(header, "accept-language: en,zh;q=0.9\r\n") {
			t.Errorf("merged header was altered:\n%s", header)
		}
	})

	t.Run("raw header_map keeps repeated headers in order", func(t *testing.T) {
		detReq, info := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
			a.Request.Http.Headers = nil
			a.Request.Http.HeaderMap = &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
				{Key: ":method", RawValue: []byte("GET")},
				{Key: "X-Forwarded-For", RawValue: []byte("203.0.113.7")},
				{Key: "set-thing", RawValue: []byte("b")},
				{Key: "x-forwarded-for", RawValue: []byte("198.51.100.1")},
				{Key: "set-thing", RawValue: []byte("a")},
				{Key: "accept", Value: "text/html"},
			}}
		}), defaultRequestOptions)

		want := "GET /search?q=1 HTTP/1.1\r\n" +
			"Host: example.test\r\n" +
			"accept: text/html\r\n" +
			"set-thing: b\r\n" +
			"set-thing: a\r\n" +
			"x-forwarded-for: 203.0.113.7\r\n" +
			"x-forwarded-for: 198.51.100.1\r\n" +
			"\r\n"
		if got := headerOf(t, detReq); got != want {
			t.Errorf("header mismatch\n got: %q\nwant: %q", got, want)
		}
		if info.XFF != "203.0.113.7, 198.51.100.1" || info.ClientIP != "203.0.113.7" {
			t.Errorf("xff = %q, client ip = %q", info.XFF, info.ClientIP)
		}
	})
}

func TestBuildRequestSanitisesMalformedInput(t *testing.T) {
	detReq, _ := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
		a.Request.Http.Method = "GE T"
		a.Request.Http.Path = "/a b\r\nInjected: 1"
		a.Request.Http.Host = "example.test\r\nX: y"
		a.Request.Http.Headers["x-bad-value"] = "a\r\nInjected: 2"
		a.Request.Http.Headers["bad name"] = "v"
		a.Request.Http.Headers["bad\r\nname"] = "v"
		a.Request.Http.Headers[""] = "v"
	}), defaultRequestOptions)

	want := "GE_T /a%20b%0D%0AInjected:%201 HTTP/1.1\r\n" +
		"Host: example.test__X:_y\r\n" +
		"accept: */*\r\n" +
		"user-agent: curl/8.0\r\n" +
		"x-bad-value: a  Injected: 2\r\n" +
		"x-forwarded-for: 203.0.113.7, 198.51.100.1\r\n" +
		"x-request-id: 6f1c2b9a-8e4d-4f30-92ab-45cd00000001\r\n" +
		"\r\n"
	if got := headerOf(t, detReq); got != want {
		t.Errorf("header mismatch\n got: %q\nwant: %q", got, want)
	}
}

func TestBuildRequestKeepsNonUTF8Bytes(t *testing.T) {
	detReq, _ := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
		a.Request.Http.Headers = nil
		a.Request.Http.HeaderMap = &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
			{Key: "x-bin", RawValue: []byte{0xff, '\n', 0xfe}},
		}}
	}), defaultRequestOptions)
	if header := headerOf(t, detReq); !strings.Contains(header, "x-bin: \xff \xfe\r\n") {
		t.Errorf("non-UTF-8 bytes were not preserved: %q", header)
	}
}

func TestBuildRequestBody(t *testing.T) {
	cases := []struct {
		name    string
		rawBody []byte
		body    string
		limit   int
		want    string
	}{
		{"raw body wins", []byte(`{"raw":1}`), `{"str":1}`, 1024, `{"raw":1}`},
		{"string body as fallback", nil, `{"str":1}`, 1024, `{"str":1}`},
		{"no body", nil, "", 1024, ""},
		{"truncated to limit", []byte("0123456789"), "", 4, "0123"},
		{"zero limit drops the body", []byte("0123456789"), "", 0, ""},
		{"negative limit drops the body", []byte("0123456789"), "", -1, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			detReq, _ := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
				a.Request.Http.RawBody = tc.rawBody
				a.Request.Http.Body = tc.body
			}), RequestOptions{TrustedHops: 1, MaxBodyBytes: tc.limit})
			if got := bodyOf(t, detReq); got != tc.want {
				t.Errorf("body = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBuildRequestExtra(t *testing.T) {
	begin := time.Date(2026, 11, 28, 12, 0, 0, 123456000, time.UTC)
	detReq, _ := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
		a.Request.Time = timestamppb.New(begin)
	}), defaultRequestOptions)

	want := map[string]string{
		"Scheme":        "https",
		"ProxyName":     "envoy",
		"RemoteAddr":    "203.0.113.7",
		"RemotePort":    "0", // 客户端 IP 来自 XFF 时，不知道它的端口
		"LocalAddr":     "10.0.0.5",
		"LocalPort":     "10443",
		"UUID":          "6f1c2b9a-8e4d-4f30-92ab-45cd00000001",
		"HasRspIfOK":    "n",
		"HasRspIfBlock": "n",
		"ReqBeginTime":  "1795867200123456",
	}
	got := extraOf(t, detReq)
	if len(got) != len(want) {
		t.Errorf("extra has %d fields, want %d: %v", len(got), len(want), got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("extra[%s] = %q, want %q", k, got[k], v)
		}
	}
}

func TestBuildRequestClientAddress(t *testing.T) {
	cases := []struct {
		name     string
		xff      string
		hops     int
		source   *corev3.Address
		wantIP   string
		wantPort string
	}{
		{"real client behind cdn", "203.0.113.7, 198.51.100.1", 1, socketAddress("198.51.100.1", 40000), "203.0.113.7", "0"},
		{"direct to origin uses source address", "203.0.113.7", 1, socketAddress("203.0.113.9", 40000), "203.0.113.9", "40000"},
		{"no xff uses source address", "", 1, socketAddress("203.0.113.9", 40000), "203.0.113.9", "40000"},
		{"invalid xff entry uses source address", "evil\nUUID:x, 198.51.100.1", 1, socketAddress("203.0.113.9", 40000), "203.0.113.9", "40000"},
		{"hops come from configuration", "203.0.113.7, 198.51.100.1", 0, socketAddress("198.51.100.1", 40000), "198.51.100.1", "0"},
		{"nothing usable", "", 1, nil, "0.0.0.0", "0"},
		{"out of range port", "", 1, socketAddress("203.0.113.9", 70000), "203.0.113.9", "0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			detReq, info := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
				if tc.xff == "" {
					delete(a.Request.Http.Headers, "x-forwarded-for")
				} else {
					a.Request.Http.Headers["x-forwarded-for"] = tc.xff
				}
				a.Source = &authv3.AttributeContext_Peer{Address: tc.source}
			}), RequestOptions{TrustedHops: tc.hops, MaxBodyBytes: 1024})

			extra := extraOf(t, detReq)
			if extra["RemoteAddr"] != tc.wantIP || extra["RemotePort"] != tc.wantPort {
				t.Errorf("remote = %s:%s, want %s:%s", extra["RemoteAddr"], extra["RemotePort"], tc.wantIP, tc.wantPort)
			}
			if info.ClientIP != tc.wantIP {
				t.Errorf("info.ClientIP = %q, want %q", info.ClientIP, tc.wantIP)
			}
		})
	}
}

func TestBuildRequestScheme(t *testing.T) {
	cases := []struct {
		name, scheme, forwardedProto, want string
	}{
		{"from http attributes", "https", "", "https"},
		{"case-insensitive", "HTTPS", "", "https"},
		{"falls back to x-forwarded-proto", "", "https", "https"},
		{"defaults to http", "", "", "http"},
		{"unexpected value defaults to http", "ws\nUUID:x", "", "http"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			detReq, _ := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
				a.Request.Http.Scheme = tc.scheme
				if tc.forwardedProto != "" {
					a.Request.Http.Headers["x-forwarded-proto"] = tc.forwardedProto
				}
			}), defaultRequestOptions)
			if got := extraOf(t, detReq)["Scheme"]; got != tc.want {
				t.Errorf("Scheme = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBuildRequestRequestID(t *testing.T) {
	generated := regexp.MustCompile(`^[0-9a-f]{32}$`)
	cases := []struct {
		name      string
		requestID string
		keep      bool
	}{
		{"valid id is kept", "6f1c2b9a-8e4d-4f30-92ab-45cd00000001", true},
		{"missing id is generated", "", false},
		{"id with newline is replaced", "abc\nRemoteAddr:1.1.1.1", false},
		{"overlong id is replaced", strings.Repeat("a", 129), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			detReq, info := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
				if tc.requestID == "" {
					delete(a.Request.Http.Headers, "x-request-id")
				} else {
					a.Request.Http.Headers["x-request-id"] = tc.requestID
				}
			}), defaultRequestOptions)

			uuid := extraOf(t, detReq)["UUID"]
			if uuid != info.RequestID {
				t.Errorf("extra UUID %q differs from info.RequestID %q", uuid, info.RequestID)
			}
			if tc.keep && uuid != tc.requestID {
				t.Errorf("UUID = %q, want %q", uuid, tc.requestID)
			}
			if !tc.keep && !generated.MatchString(uuid) {
				t.Errorf("UUID = %q, want a generated 32-char hex id", uuid)
			}
		})
	}
}

func TestBuildRequestBeginTimeDefaultsToNowInMicroseconds(t *testing.T) {
	before := time.Now().UnixMicro()
	detReq, _ := mustBuild(t, newCheckRequest(nil), defaultRequestOptions)
	after := time.Now().UnixMicro()

	raw := extraOf(t, detReq)["ReqBeginTime"]
	var got int64
	for _, c := range raw {
		if c < '0' || c > '9' {
			t.Fatalf("ReqBeginTime = %q is not a number", raw)
		}
		got = got*10 + int64(c-'0')
	}
	if got < before || got > after {
		t.Errorf("ReqBeginTime = %d, want a microsecond timestamp within [%d, %d]", got, before, after)
	}
}

// T1K 的 ReqBeginTime 以微秒为单位。这里固定住 t1k-go 的 misc.Now() 的单位，
// 依赖升级后如果单位变了，这个测试会失败。
func TestMiscNowIsMicroseconds(t *testing.T) {
	before := time.Now().UnixMicro()
	got := misc.Now()
	after := time.Now().UnixMicro()
	if got < before || got > after {
		t.Errorf("misc.Now() = %d, want microseconds within [%d, %d]", got, before, after)
	}
}

func TestBuildRequestErrors(t *testing.T) {
	cases := []struct {
		name string
		req  *authv3.CheckRequest
		want error
	}{
		{"nil request", nil, errNoHTTPAttributes},
		{"no attributes", &authv3.CheckRequest{}, errNoHTTPAttributes},
		{"no http request", newCheckRequest(func(a *authv3.AttributeContext) { a.Request.Http = nil }), errNoHTTPAttributes},
		{"no method", newCheckRequest(func(a *authv3.AttributeContext) {
			a.Request.Http.Method = ""
			delete(a.Request.Http.Headers, ":method")
		}), errNoMethod},
		{"no path", newCheckRequest(func(a *authv3.AttributeContext) {
			a.Request.Http.Path = ""
			delete(a.Request.Http.Headers, ":path")
		}), errNoPath},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			detReq, _, err := BuildRequest(tc.req, defaultRequestOptions)
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
			if detReq != nil {
				t.Error("BuildRequest returned a request together with an error")
			}
		})
	}
}

func TestBuildRequestFallsBackToPseudoHeaders(t *testing.T) {
	detReq, _ := mustBuild(t, newCheckRequest(func(a *authv3.AttributeContext) {
		a.Request.Http.Method = ""
		a.Request.Http.Path = ""
		a.Request.Http.Headers[":method"] = "POST"
		a.Request.Http.Headers[":path"] = "/from-pseudo"
	}), defaultRequestOptions)
	if header := headerOf(t, detReq); !strings.HasPrefix(header, "POST /from-pseudo HTTP/1.1\r\n") {
		t.Errorf("unexpected request line:\n%s", header)
	}
}
