package detector

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
)

// writeBufferSize 能装下绝大多数不带请求体的检测请求，使其一次系统调用发完。
const writeBufferSize = 16 << 10

var errPoolClosed = errors.New("detector connection pool is closed")

type dialFunc func(ctx context.Context) (net.Conn, error)

// conn 是池中的一条 T1K 长连接。
//
// 一次检测由多个 T1K section 组成，t1k-go 会对每个 section 的头和体分别调用 Write。
// 这里把写入先放进缓冲区，在读响应之前一次性刷出，减少系统调用和小包。
type conn struct {
	raw    net.Conn
	r      *bufio.Reader
	w      *bufio.Writer
	reused bool // 是否是从空闲队列里取出来的（对端可能已经把它关了）
}

func newConn(raw net.Conn) *conn {
	return &conn{
		raw: raw,
		r:   bufio.NewReader(raw),
		w:   bufio.NewWriterSize(raw, writeBufferSize),
	}
}

func (c *conn) Write(p []byte) (int, error) { return c.w.Write(p) }

func (c *conn) Read(p []byte) (int, error) {
	if c.w.Buffered() > 0 {
		if err := c.w.Flush(); err != nil {
			return 0, err
		}
	}
	return c.r.Read(p)
}

// pool 是到 detector 的连接池。
//
// slots 限制同时进行的检测数量（即并发连接数），等待名额受 ctx 控制，
// 所以取连接的等待时间计入单次检测的总超时。连接按需建立，出错的连接直接丢弃。
type pool struct {
	dial  dialFunc
	slots chan struct{}
	done  chan struct{}

	mu     sync.Mutex // 保护 closed，并让 putIdle 与 close 互斥
	closed bool
	idle   chan *conn
}

func newPool(size int, dial dialFunc) *pool {
	return &pool{
		dial:  dial,
		slots: make(chan struct{}, size),
		done:  make(chan struct{}),
		idle:  make(chan *conn, size),
	}
}

// acquire 占用一个并发名额并返回一条连接：优先复用空闲连接，没有就新建。
// fresh 为 true 时跳过空闲连接，强制新建。
// 成功后调用方必须调用 release 或 discard 恰好一次。
func (p *pool) acquire(ctx context.Context, fresh bool) (*conn, error) {
	select {
	case p.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("wait for detector connection: %w", ctx.Err())
	case <-p.done:
		return nil, errPoolClosed
	}

	if !fresh {
		if c := p.tryIdle(); c != nil {
			c.reused = true
			return c, nil
		}
	}

	raw, err := p.dial(ctx)
	if err != nil {
		<-p.slots
		return nil, fmt.Errorf("dial detector: %w", err)
	}
	return newConn(raw), nil
}

// release 把状态正常的连接放回空闲队列并归还名额。
func (p *pool) release(c *conn) {
	p.putIdle(c)
	<-p.slots
}

// discard 关闭一条出过错的连接并归还名额。
func (p *pool) discard(c *conn) {
	_ = c.raw.Close()
	<-p.slots
}

// tryIdle 非阻塞地取一条空闲连接，没有则返回 nil。
func (p *pool) tryIdle() *conn {
	select {
	case c := <-p.idle:
		return c
	default:
		return nil
	}
}

// putIdle 把连接放回空闲队列；队列已满或连接池已关闭时直接关闭连接。
func (p *pool) putIdle(c *conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		select {
		case p.idle <- c:
			return
		default:
		}
	}
	_ = c.raw.Close()
}

func (p *pool) idleLen() int { return len(p.idle) }

// close 关闭所有空闲连接；正在使用中的连接在归还时关闭。
func (p *pool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.closed = true
	close(p.done)
	for {
		select {
		case c := <-p.idle:
			_ = c.raw.Close()
		default:
			return
		}
	}
}
