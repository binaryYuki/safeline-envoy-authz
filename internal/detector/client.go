package detector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	t1k "github.com/chaitin/t1k-go"
	"github.com/chaitin/t1k-go/detection"
)

// DefaultHeartbeatInterval 与 t1k-go 自带连接池的心跳间隔一致。
const DefaultHeartbeatInterval = 20 * time.Second

var errTrailingData = errors.New("unexpected trailing data after T1K response")

// Options 是 Client 的配置。
type Options struct {
	// Addr 是 detector 的 T1K 地址（host:port）。
	Addr string
	// PoolSize 是到 detector 的最大连接数，也是并发检测的上限。
	PoolSize int
	// Timeout 是单次检测的总超时，包含等待连接、建连和读写。
	Timeout time.Duration
	// HeartbeatInterval 是空闲连接的心跳间隔；0 表示用默认值，负数表示关闭心跳。
	HeartbeatInterval time.Duration
	// Logger 为空时使用 slog.Default()。
	Logger *slog.Logger
}

// Client 通过连接池向 detector 发送 T1K 检测请求。
//
// 协议编解码复用 t1k-go 的无状态函数（t1k.DetectRequest、t1k.DoHeartbeat）；
// 连接池是自己实现的，因为 t1k-go 的 Server 在启动时就要求 detector 可连、
// 取连接会无限期阻塞，不满足 fail-open 的要求。
type Client struct {
	addr    string
	timeout time.Duration
	log     *slog.Logger
	dialer  net.Dialer
	pool    *pool

	stop      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// NewClient 创建客户端。它不会立即连接 detector：连接在第一次检测时按需建立，
// 所以 detector 不可用时服务照样能启动。
func NewClient(opts Options) (*Client, error) {
	if opts.Addr == "" {
		return nil, errors.New("detector address is empty")
	}
	if opts.PoolSize < 1 {
		return nil, fmt.Errorf("pool size must be at least 1, got %d", opts.PoolSize)
	}
	if opts.Timeout <= 0 {
		return nil, fmt.Errorf("timeout must be positive, got %s", opts.Timeout)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	c := &Client{
		addr:    opts.Addr,
		timeout: opts.Timeout,
		log:     logger,
		stop:    make(chan struct{}),
	}
	c.pool = newPool(opts.PoolSize, c.dial)

	interval := opts.HeartbeatInterval
	if interval == 0 {
		interval = DefaultHeartbeatInterval
	}
	if interval > 0 {
		c.wg.Add(1)
		go c.heartbeatLoop(interval)
	}
	return c, nil
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	return c.dialer.DialContext(ctx, "tcp", c.addr)
}

// Detect 发送一次检测请求。整个过程（等待连接、建连、读写）受 Timeout 限制。
//
// 复用的空闲连接可能已经被对端关闭（例如 detector 重启过），
// 这种情况下会在剩余时间内用新连接重试一次。
func (c *Client) Detect(ctx context.Context, req detection.Request) (*detection.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	res, reused, err := c.attempt(ctx, req, false)
	if err != nil && reused && ctx.Err() == nil && !IsTimeout(err) {
		res, _, err = c.attempt(ctx, req, true)
	}
	return res, err
}

func (c *Client) attempt(ctx context.Context, req detection.Request, fresh bool) (*detection.Result, bool, error) {
	cn, err := c.pool.acquire(ctx, fresh)
	if err != nil {
		return nil, false, err
	}
	reused := cn.reused

	res, err := c.roundTrip(ctx, cn, req)
	if err != nil {
		c.pool.discard(cn)
		return nil, reused, err
	}
	c.pool.release(cn)
	return res, reused, nil
}

func (c *Client) roundTrip(ctx context.Context, cn *conn, req detection.Request) (*detection.Result, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(c.timeout)
	}
	if err := cn.raw.SetDeadline(deadline); err != nil {
		return nil, err
	}
	res, err := t1k.DetectRequest(cn, req)
	if err != nil {
		return nil, fmt.Errorf("t1k request: %w", trimEmptyWraps(err))
	}
	if cn.r.Buffered() > 0 {
		return nil, errTrailingData
	}
	return res, nil
}

// trimEmptyWraps 去掉 t1k-go 用空消息做的层层包装，否则错误打印出来是
// ": : : read tcp ..." 这样的形式。只剥掉外层，底层错误原样保留，
// errors.Is 和 errors.As 的结果不变。
func trimEmptyWraps(err error) error {
	for strings.HasPrefix(err.Error(), ": ") {
		inner := errors.Unwrap(err)
		if inner == nil {
			break
		}
		err = inner
	}
	return err
}

// Ping 检查 detector 的 TCP 端口是否可连。
func (c *Client) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	raw, err := c.dial(ctx)
	if err != nil {
		return err
	}
	return raw.Close()
}

// Close 停止心跳并关闭空闲连接。可以重复调用。
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		close(c.stop)
		c.wg.Wait()
		c.pool.close()
	})
}

func (c *Client) heartbeatLoop(interval time.Duration) {
	defer c.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
			c.heartbeatIdle()
		}
	}
}

// heartbeatIdle 对当前空闲的每条连接各发一次心跳，失效的连接直接关掉。
// 只处理进入时已经空闲的那些连接，保证一轮一定会结束。
func (c *Client) heartbeatIdle() {
	for n := c.pool.idleLen(); n > 0; n-- {
		cn := c.pool.tryIdle()
		if cn == nil {
			return
		}
		if err := c.heartbeat(cn); err != nil {
			_ = cn.raw.Close()
			c.log.Debug("detector heartbeat failed, connection dropped", "error", err.Error())
			continue
		}
		c.pool.putIdle(cn)
	}
}

func (c *Client) heartbeat(cn *conn) error {
	if err := cn.raw.SetDeadline(time.Now().Add(c.timeout)); err != nil {
		return err
	}
	if err := t1k.DoHeartbeat(cn); err != nil {
		return trimEmptyWraps(err)
	}
	if cn.r.Buffered() > 0 {
		return errTrailingData
	}
	return nil
}
