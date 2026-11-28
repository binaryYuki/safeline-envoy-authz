package detector

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chaitin/t1k-go/detection"
	proto "github.com/chaitin/t1k-go/t1k"
)

// detector 把 Extra 段里的 UUID（即 x-request-id）原样作为事件 ID 返回，通常带 '-'。
const testEventID = "6f1c2b9a-8e4d-4f30-92ab-45cd00000001"

// t1kMessage 是假服务器收到的一条完整 T1K 消息。
type t1kMessage struct {
	heartbeat bool
	sections  map[proto.Tag][]byte
}

func readMessage(r io.Reader) (t1kMessage, error) {
	m := t1kMessage{sections: map[proto.Tag][]byte{}}
	for first := true; ; first = false {
		sec, err := proto.ReadFullSection(r)
		if err != nil {
			return m, err
		}
		h := sec.Header()
		var buf bytes.Buffer
		if err := sec.WriteBody(&buf); err != nil {
			return m, err
		}
		if first && h.Tag.IsLast() && h.Tag.Strip() == 0 && h.Size == 0 {
			m.heartbeat = true
			return m, nil
		}
		m.sections[h.Tag.Strip()] = buf.Bytes()
		if h.Tag.IsLast() {
			return m, nil
		}
	}
}

func writeReply(w io.Writer, head byte, status, extraBody []byte) error {
	secs := []proto.Section{proto.MakeSimpleSection(proto.TAG_HEADER|proto.MASK_FIRST, []byte{head})}
	if status != nil {
		secs = append(secs, proto.MakeSimpleSection(proto.TAG_BODY, status))
	}
	if extraBody != nil {
		secs = append(secs, proto.MakeSimpleSection(proto.TAG_EXTRA_BODY, extraBody))
	}
	secs = append(secs, proto.MakeSimpleSection(proto.TAG_CONTEXT|proto.MASK_LAST, []byte("{}")))
	for _, s := range secs {
		if err := proto.WriteSection(s, w); err != nil {
			return err
		}
	}
	return nil
}

// fakeT1K 是进程内的假 detector。handle 返回 false 时关闭当前连接。
type fakeT1K struct {
	ln     net.Listener
	handle func(s *fakeT1K, c net.Conn, m t1kMessage) bool
	closed chan struct{}
	wg     sync.WaitGroup

	mu         sync.Mutex
	conns      map[net.Conn]struct{}
	accepted   int
	heartbeats int
	messages   []t1kMessage
}

func newFakeT1K(t *testing.T, handle func(s *fakeT1K, c net.Conn, m t1kMessage) bool) *fakeT1K {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &fakeT1K{
		ln:     ln,
		handle: handle,
		closed: make(chan struct{}),
		conns:  map[net.Conn]struct{}{},
	}
	s.wg.Add(1)
	go s.acceptLoop()
	t.Cleanup(s.close)
	return s
}

func (s *fakeT1K) addr() string { return s.ln.Addr().String() }

func (s *fakeT1K) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.accepted++
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go s.serve(c)
	}
}

func (s *fakeT1K) serve(c net.Conn) {
	defer s.wg.Done()
	defer func() {
		_ = c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()
	for {
		m, err := readMessage(c)
		if err != nil {
			return
		}
		s.mu.Lock()
		if m.heartbeat {
			s.heartbeats++
		} else {
			s.messages = append(s.messages, m)
		}
		s.mu.Unlock()
		if !s.handle(s, c, m) {
			return
		}
	}
}

func (s *fakeT1K) close() {
	select {
	case <-s.closed:
		return
	default:
	}
	close(s.closed)
	_ = s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *fakeT1K) stats() (accepted, heartbeats, messages int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepted, s.heartbeats, len(s.messages)
}

// handleNormal 模拟加载了策略的 detector：请求头里带 "attack" 就拦截，否则放行。
func handleNormal(_ *fakeT1K, c net.Conn, m t1kMessage) bool {
	if !m.heartbeat && bytes.Contains(m.sections[proto.TAG_HEADER], []byte("attack")) {
		return writeReply(c, '?', []byte("403"), []byte("<!-- event_id: "+testEventID+" -->")) == nil
	}
	return writeReply(c, '.', nil, nil) == nil
}

// handleHang 收到请求后一直不回复，直到服务器关闭。
func handleHang(s *fakeT1K, _ net.Conn, _ t1kMessage) bool {
	<-s.closed
	return false
}

func newTestClient(t *testing.T, addr string, mod func(*Options)) *Client {
	t.Helper()
	opts := Options{
		Addr:              addr,
		PoolSize:          4,
		Timeout:           2 * time.Second,
		HeartbeatInterval: -1,
	}
	if mod != nil {
		mod(&opts)
	}
	c, err := NewClient(opts)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

func testRequest(path string) *RawRequest {
	return NewRawRequest(
		[]byte("GET "+path+" HTTP/1.1\r\nHost: example.test\r\n\r\n"),
		[]byte("body-bytes"),
		[]byte("Scheme:http\n"),
	)
}

func TestClientDetectPassAndAttack(t *testing.T) {
	srv := newFakeT1K(t, handleNormal)
	c := newTestClient(t, srv.addr(), nil)

	res, err := c.Detect(context.Background(), testRequest("/ok"))
	if err != nil {
		t.Fatalf("Detect(pass): %v", err)
	}
	if got := Classify(res); got != VerdictPass {
		t.Fatalf("verdict = %v, want pass", got)
	}

	res, err = c.Detect(context.Background(), testRequest("/attack"))
	if err != nil {
		t.Fatalf("Detect(attack): %v", err)
	}
	if got := Classify(res); got != VerdictAttack {
		t.Fatalf("verdict = %v, want attack", got)
	}
	if got := StatusCode(res); got != 403 {
		t.Errorf("status = %d, want 403", got)
	}
	if got := EventID(res); got != testEventID {
		t.Errorf("event id = %q, want %q", got, testEventID)
	}
}

func TestClientDetectSendsAllSections(t *testing.T) {
	srv := newFakeT1K(t, handleNormal)
	c := newTestClient(t, srv.addr(), nil)

	req := testRequest("/sections")
	if _, err := c.Detect(context.Background(), req); err != nil {
		t.Fatalf("Detect: %v", err)
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.messages) != 1 {
		t.Fatalf("server got %d messages, want 1", len(srv.messages))
	}
	got := srv.messages[0].sections
	if !bytes.Equal(got[proto.TAG_HEADER], req.header) {
		t.Errorf("header section = %q, want %q", got[proto.TAG_HEADER], req.header)
	}
	if !bytes.Equal(got[proto.TAG_BODY], req.body) {
		t.Errorf("body section = %q, want %q", got[proto.TAG_BODY], req.body)
	}
	if !bytes.Equal(got[proto.TAG_EXTRA], req.extra) {
		t.Errorf("extra section = %q, want %q", got[proto.TAG_EXTRA], req.extra)
	}
	if string(got[proto.TAG_VERSION]) != "Proto:2\n" {
		t.Errorf("version section = %q", got[proto.TAG_VERSION])
	}
}

func TestClientDetectLargeBody(t *testing.T) {
	srv := newFakeT1K(t, handleNormal)
	c := newTestClient(t, srv.addr(), nil)

	body := bytes.Repeat([]byte("x"), 128<<10)
	req := NewRawRequest([]byte("POST / HTTP/1.1\r\nHost: a\r\n\r\n"), body, []byte("Scheme:http\n"))
	if _, err := c.Detect(context.Background(), req); err != nil {
		t.Fatalf("Detect: %v", err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if got := srv.messages[0].sections[proto.TAG_BODY]; !bytes.Equal(got, body) {
		t.Errorf("server received %d body bytes, want %d", len(got), len(body))
	}
}

func TestClientDetectTimeout(t *testing.T) {
	srv := newFakeT1K(t, handleHang)
	c := newTestClient(t, srv.addr(), func(o *Options) { o.Timeout = 100 * time.Millisecond })

	start := time.Now()
	_, err := c.Detect(context.Background(), testRequest("/slow"))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Detect succeeded against a hanging detector")
	}
	if !IsTimeout(err) {
		t.Errorf("IsTimeout(%v) = false, want true", err)
	}
	// t1k-go 的空包装要被剥掉，日志里才读得懂。
	if msg := err.Error(); !strings.HasPrefix(msg, "t1k request: read tcp ") {
		t.Errorf("error message = %q, want it to start with the underlying read error", msg)
	}
	if elapsed > 1500*time.Millisecond {
		t.Errorf("Detect took %s, want about 100ms", elapsed)
	}
}

func TestClientDetectWaitForConnectionCountsTowardsTimeout(t *testing.T) {
	srv := newFakeT1K(t, handleHang)
	c := newTestClient(t, srv.addr(), func(o *Options) {
		o.PoolSize = 1
		o.Timeout = 150 * time.Millisecond
	})

	const callers = 3
	errs := make(chan error, callers)
	start := time.Now()
	for i := 0; i < callers; i++ {
		go func() {
			_, err := c.Detect(context.Background(), testRequest("/slow"))
			errs <- err
		}()
	}
	for i := 0; i < callers; i++ {
		if err := <-errs; !IsTimeout(err) {
			t.Errorf("caller %d: IsTimeout(%v) = false, want true", i, err)
		}
	}
	// 三个调用共用一条连接：如果排队时间不计入超时，总耗时会是超时的三倍。
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Errorf("all callers took %s, want about 150ms", elapsed)
	}
}

func TestClientDetectDialError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	c := newTestClient(t, addr, nil)
	_, err = c.Detect(context.Background(), testRequest("/"))
	if err == nil {
		t.Fatal("Detect succeeded without a detector")
	}
	if IsTimeout(err) {
		t.Errorf("connection refused classified as timeout: %v", err)
	}
	if err := c.Ping(context.Background()); err == nil {
		t.Error("Ping succeeded without a detector")
	}
}

func TestClientReusesConnection(t *testing.T) {
	srv := newFakeT1K(t, handleNormal)
	c := newTestClient(t, srv.addr(), nil)

	for i := 0; i < 5; i++ {
		if _, err := c.Detect(context.Background(), testRequest("/ok")); err != nil {
			t.Fatalf("Detect #%d: %v", i, err)
		}
	}
	if accepted, _, messages := srv.stats(); accepted != 1 || messages != 5 {
		t.Errorf("accepted = %d, messages = %d; want 1 connection and 5 messages", accepted, messages)
	}
}

func TestClientRetriesStaleConnection(t *testing.T) {
	// 每条连接只服务一个请求，之后由服务器关闭，模拟 detector 重启后池里的旧连接。
	srv := newFakeT1K(t, func(s *fakeT1K, c net.Conn, m t1kMessage) bool {
		handleNormal(s, c, m)
		return false
	})
	c := newTestClient(t, srv.addr(), nil)

	for i := 0; i < 3; i++ {
		res, err := c.Detect(context.Background(), testRequest("/ok"))
		if err != nil {
			t.Fatalf("Detect #%d: %v", i, err)
		}
		if Classify(res) != VerdictPass {
			t.Fatalf("Detect #%d: verdict = %v, want pass", i, Classify(res))
		}
	}
	if accepted, _, _ := srv.stats(); accepted != 3 {
		t.Errorf("accepted = %d, want 3 (one fresh connection per request)", accepted)
	}
}

func TestClientLimitsConnections(t *testing.T) {
	srv := newFakeT1K(t, handleNormal)
	const poolSize = 3
	c := newTestClient(t, srv.addr(), func(o *Options) { o.PoolSize = poolSize })

	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Detect(context.Background(), testRequest("/ok")); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("Detect: %v", err)
	}
	if accepted, _, messages := srv.stats(); accepted > poolSize || messages != 40 {
		t.Errorf("accepted = %d (limit %d), messages = %d (want 40)", accepted, poolSize, messages)
	}
}

func TestClientHeartbeatKeepsIdleConnections(t *testing.T) {
	srv := newFakeT1K(t, handleNormal)
	c := newTestClient(t, srv.addr(), func(o *Options) { o.HeartbeatInterval = 20 * time.Millisecond })

	if _, err := c.Detect(context.Background(), testRequest("/ok")); err != nil {
		t.Fatalf("Detect: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, heartbeats, _ := srv.stats(); heartbeats >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no heartbeats observed within 5s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := c.Detect(context.Background(), testRequest("/ok")); err != nil {
		t.Fatalf("Detect after heartbeats: %v", err)
	}
	if accepted, _, _ := srv.stats(); accepted != 1 {
		t.Errorf("accepted = %d, want 1 (heartbeats must not open new connections)", accepted)
	}
}

func TestClientCloseIsIdempotent(t *testing.T) {
	srv := newFakeT1K(t, handleNormal)
	c := newTestClient(t, srv.addr(), func(o *Options) { o.HeartbeatInterval = 10 * time.Millisecond })
	if _, err := c.Detect(context.Background(), testRequest("/ok")); err != nil {
		t.Fatalf("Detect: %v", err)
	}
	c.Close()
	c.Close()
}

func TestNewClientValidatesOptions(t *testing.T) {
	cases := map[string]Options{
		"empty addr":   {PoolSize: 1, Timeout: time.Second},
		"zero pool":    {Addr: "127.0.0.1:1", Timeout: time.Second},
		"zero timeout": {Addr: "127.0.0.1:1", PoolSize: 1},
	}
	for name, opts := range cases {
		if c, err := NewClient(opts); err == nil {
			c.Close()
			t.Errorf("%s: NewClient succeeded, want error", name)
		}
	}
}

func TestPoolAcquireHonoursContext(t *testing.T) {
	p := newPool(1, func(context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, b) }()
		return a, nil
	})
	defer p.close()

	held, err := p.acquire(context.Background(), false)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := p.acquire(ctx, false); !IsTimeout(err) {
		t.Fatalf("acquire on exhausted pool: err = %v, want timeout", err)
	}

	p.release(held)
	again, err := p.acquire(context.Background(), false)
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	if !again.reused {
		t.Error("released connection was not reused")
	}
	p.discard(again)
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		res  *detection.Result
		want Verdict
	}{
		{"nil", nil, VerdictUnknown},
		{"pass", &detection.Result{Head: '.'}, VerdictPass},
		{"attack", &detection.Result{Head: '?'}, VerdictAttack},
		// 没有加载策略的 detector 实际返回的首字节。
		{"no policy", &detection.Result{Head: ','}, VerdictUnknown},
		{"zero", &detection.Result{}, VerdictUnknown},
	}
	for _, tc := range cases {
		if got := Classify(tc.res); got != tc.want {
			t.Errorf("%s: Classify = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestIsTimeout(t *testing.T) {
	if IsTimeout(nil) {
		t.Error("IsTimeout(nil) = true")
	}
	if !IsTimeout(context.DeadlineExceeded) {
		t.Error("IsTimeout(DeadlineExceeded) = false")
	}
	if IsTimeout(context.Canceled) {
		t.Error("IsTimeout(Canceled) = true")
	}
	if IsTimeout(io.EOF) {
		t.Error("IsTimeout(EOF) = true")
	}
}

func TestRawRequestBodyIsRepeatable(t *testing.T) {
	req := NewRawRequest([]byte("h"), []byte("payload"), []byte("e"))
	for i := 0; i < 2; i++ {
		size, rc, err := req.Body()
		if err != nil {
			t.Fatalf("Body: %v", err)
		}
		got, _ := io.ReadAll(rc)
		if size != 7 || string(got) != "payload" {
			t.Errorf("read #%d: size = %d, body = %q", i, size, got)
		}
	}
}

func TestNewRequestID(t *testing.T) {
	a, b := NewRequestID(), NewRequestID()
	if len(a) != 32 || a == b {
		t.Errorf("NewRequestID returned %q and %q", a, b)
	}
}

func TestEventID(t *testing.T) {
	cases := []struct {
		name  string
		extra string
		want  string
	}{
		{"uuid with hyphens", "<!-- event_id: 6f1c2b9a-8e4d-4f30-92ab-45cd00000001 -->", "6f1c2b9a-8e4d-4f30-92ab-45cd00000001"},
		{"generated hex id", "<!-- event_id: e1impksyjq0gl92le6odi0fnobi270cj -->", "e1impksyjq0gl92le6odi0fnobi270cj"},
		{"underscore", "<!-- event_id: req_123 -->", "req_123"},
		{"no spaces", "<!--event_id:abc-->", "abc"},
		{"surrounded by other content", "<html><!-- event_id: abc-1 --></html>\n", "abc-1"},
		{"empty", "", ""},
		{"no marker", "<html>blocked</html>", ""},
		{"empty id", "<!-- event_id:  -->", ""},
		{"disallowed characters", "<!-- event_id: a\"b -->", ""},
		{"overlong id", "<!-- event_id: " + strings.Repeat("a", 129) + " -->", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := EventID(&detection.Result{ExtraBody: []byte(tc.extra)}); got != tc.want {
				t.Errorf("EventID(%q) = %q, want %q", tc.extra, got, tc.want)
			}
		})
	}
	if got := EventID(nil); got != "" {
		t.Errorf("EventID(nil) = %q, want empty", got)
	}
}

func TestStatusCode(t *testing.T) {
	cases := map[string]int{"403": 403, "405": 405, " 405\n": 405, "": 403, "abc": 403, "4o3": 403}
	for body, want := range cases {
		if got := StatusCode(&detection.Result{Body: []byte(body)}); got != want {
			t.Errorf("StatusCode(%q) = %d, want %d", body, got, want)
		}
	}
	if got := StatusCode(nil); got != 403 {
		t.Errorf("StatusCode(nil) = %d, want 403", got)
	}
}
