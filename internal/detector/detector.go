// Package detector 封装与雷池 detector（snserver）之间的 T1K 通信：
// 结果判定、请求载体、连接池和带超时的客户端。
package detector

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/chaitin/t1k-go/detection"
)

// Detector 对一个请求做一次检测。实现必须遵守 ctx 的取消和截止时间。
type Detector interface {
	Detect(ctx context.Context, req detection.Request) (*detection.Result, error)
}

// Verdict 是对 detector 返回结果的判定。
type Verdict int

const (
	// VerdictPass 表示 detector 明确放行。
	VerdictPass Verdict = iota
	// VerdictAttack 表示 detector 明确判定为攻击。
	VerdictAttack
	// VerdictUnknown 表示 detector 返回了既非放行也非拦截的动作。
	VerdictUnknown
)

// T1K 结果首字节的取值，与 lua-resty-t1k 的 ACTION_PASSED / ACTION_BLOCKED 一致。
const (
	actionPass  byte = '.'
	actionBlock byte = '?'
)

// Classify 判定检测结果。
//
// 这里刻意不用 t1k-go 的 Result.Blocked()：它的定义是 !Passed()，而没有加载策略的
// detector 返回的首字节是 ','，会被它当成拦截。按 fail-open 原则，只有明确的 '?'
// 才算攻击，其他未知动作一律归为 VerdictUnknown 并放行。
func Classify(res *detection.Result) Verdict {
	if res == nil {
		return VerdictUnknown
	}
	switch res.Head {
	case actionPass:
		return VerdictPass
	case actionBlock:
		return VerdictAttack
	default:
		return VerdictUnknown
	}
}

// eventIDPattern 匹配 detector 在 ExtraBody 里返回的 "<!-- event_id: xxx -->"。
//
// detector 直接用 Extra 段里的 UUID 作为事件 ID，而我们传的是 x-request-id，
// 通常是带 '-' 的 UUID。t1k-go 的 Result.EventID() 只允许 [a-zA-Z0-9]，匹配不上
// 就返回空串，还会用标准库 log 打一行非结构化日志，所以这里自己解析。
// 允许的字符与 authz 里 x-request-id 的校验一致，长度上限也一样。
var eventIDPattern = regexp.MustCompile(`<!--\s*event_id:\s*([A-Za-z0-9_-]{1,128})\s*-->`)

// EventID 返回 detector 给出的事件 ID，没有则返回空串。
// 不要用 t1k-go 的 Result.EventID()，原因见 eventIDPattern。
func EventID(res *detection.Result) string {
	if res == nil || len(res.ExtraBody) == 0 {
		return ""
	}
	m := eventIDPattern.FindSubmatch(res.ExtraBody)
	if m == nil {
		return ""
	}
	return string(m[1])
}

// StatusCode 返回 detector 建议的拦截状态码，缺失或不是数字时返回 403。
// 与 t1k-go 的 Result.StatusCode() 语义相同，但解析失败时不打非结构化日志。
func StatusCode(res *detection.Result) int {
	if res == nil {
		return http.StatusForbidden
	}
	code, err := strconv.Atoi(strings.TrimSpace(string(res.Body)))
	if err != nil {
		return http.StatusForbidden
	}
	return code
}

// IsTimeout 判断一次检测失败是否由超时引起（等待连接、建连或读写超过截止时间）。
func IsTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// RawRequest 是已经序列化好的检测请求，实现 detection.Request。
// Body 每次调用都返回新的 reader，因此同一个请求可以安全地重发。
type RawRequest struct {
	header []byte
	body   []byte
	extra  []byte
}

// NewRawRequest 用序列化好的三段数据构造检测请求。调用方之后不得再修改这些切片。
func NewRawRequest(header, body, extra []byte) *RawRequest {
	return &RawRequest{header: header, body: body, extra: extra}
}

// Header 返回原始请求行、请求头和结尾的空行。
func (r *RawRequest) Header() ([]byte, error) { return r.header, nil }

// Body 返回请求体的长度和内容。
func (r *RawRequest) Body() (uint32, io.ReadCloser, error) {
	return uint32(len(r.body)), io.NopCloser(bytes.NewReader(r.body)), nil
}

// Extra 返回 T1K 的 Extra 段。
func (r *RawRequest) Extra() ([]byte, error) { return r.extra, nil }

// NewRequestID 生成一个 32 位十六进制的随机请求 ID。
func NewRequestID() string {
	var b [16]byte
	// crypto/rand.Read 不会返回错误（失败时直接终止进程）。
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
