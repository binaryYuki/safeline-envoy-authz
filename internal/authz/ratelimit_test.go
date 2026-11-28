package authz

import (
	"testing"
	"time"
)

func TestLogLimiter(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := newLogLimiter(10 * time.Second)
	l.now = func() time.Time { return now }

	if ok, suppressed := l.allow("a"); !ok || suppressed != 0 {
		t.Fatalf("first call: ok = %v, suppressed = %d; want true, 0", ok, suppressed)
	}
	for i := 0; i < 3; i++ {
		now = now.Add(time.Second)
		if ok, _ := l.allow("a"); ok {
			t.Fatalf("call %d inside the window was allowed", i)
		}
	}

	// 不同类别互不影响。
	if ok, _ := l.allow("b"); !ok {
		t.Error("another category was limited by the first one")
	}

	now = now.Add(10 * time.Second)
	if ok, suppressed := l.allow("a"); !ok || suppressed != 3 {
		t.Errorf("after the window: ok = %v, suppressed = %d; want true, 3", ok, suppressed)
	}
	if ok, _ := l.allow("a"); ok {
		t.Error("second call in the new window was allowed")
	}

	now = now.Add(10 * time.Second)
	if ok, suppressed := l.allow("a"); !ok || suppressed != 1 {
		t.Errorf("suppressed counter was not reset: ok = %v, suppressed = %d; want true, 1", ok, suppressed)
	}
}
