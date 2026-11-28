package authz

import (
	"sync"
	"time"
)

// logLimiter 按类别限制日志频率：同一类别在一个时间窗口内最多放行一条，
// 防止 detector 故障时每个请求都打一条日志。
type logLimiter struct {
	interval time.Duration
	now      func() time.Time

	mu     sync.Mutex
	states map[string]*limiterState
}

type limiterState struct {
	last       time.Time
	suppressed int
}

func newLogLimiter(interval time.Duration) *logLimiter {
	return &logLimiter{
		interval: interval,
		now:      time.Now,
		states:   map[string]*limiterState{},
	}
}

// allow 报告这一类日志现在能不能输出；能输出时同时返回上次输出以来被压掉的条数。
// 类别必须是固定的少量常量，不能来自请求内容，否则 states 会无限增长。
func (l *logLimiter) allow(category string) (ok bool, suppressed int) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	st, seen := l.states[category]
	if !seen {
		l.states[category] = &limiterState{last: now}
		return true, 0
	}
	if now.Sub(st.last) < l.interval {
		st.suppressed++
		return false, 0
	}
	suppressed = st.suppressed
	st.last = now
	st.suppressed = 0
	return true, suppressed
}
