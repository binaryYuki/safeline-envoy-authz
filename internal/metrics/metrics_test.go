package metrics

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func render(t *testing.T, m *Metrics) string {
	t.Helper()
	var sb strings.Builder
	if err := m.WritePrometheus(&sb); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	return sb.String()
}

func TestWritePrometheus(t *testing.T) {
	m := New()
	m.Observe(ResultPass, 200*time.Microsecond)
	m.Observe(ResultPass, 800*time.Microsecond)
	m.Observe(ResultDetect, 3*time.Millisecond)
	m.Observe(ResultError, 0)
	m.Observe(ResultTimeout, 2*time.Second)
	m.Observe(ResultUnknown, time.Millisecond)

	out := render(t, m)
	want := []string{
		"# TYPE safeline_authz_detections_total counter",
		"safeline_authz_detections_total 6",
		"# TYPE safeline_authz_detection_results_total counter",
		`safeline_authz_detection_results_total{result="pass"} 2`,
		`safeline_authz_detection_results_total{result="detect"} 1`,
		`safeline_authz_detection_results_total{result="error"} 1`,
		`safeline_authz_detection_results_total{result="timeout"} 1`,
		`safeline_authz_detection_results_total{result="unknown"} 1`,
		"# TYPE safeline_authz_detection_duration_seconds histogram",
		// 桶是累计值：0 和 200µs 落在第一个桶，800µs 和 1ms 落到 le=0.001。
		`safeline_authz_detection_duration_seconds_bucket{le="0.00025"} 2`,
		`safeline_authz_detection_duration_seconds_bucket{le="0.0005"} 2`,
		`safeline_authz_detection_duration_seconds_bucket{le="0.001"} 4`,
		`safeline_authz_detection_duration_seconds_bucket{le="0.005"} 5`,
		`safeline_authz_detection_duration_seconds_bucket{le="1"} 5`,
		`safeline_authz_detection_duration_seconds_bucket{le="+Inf"} 6`,
		"safeline_authz_detection_duration_seconds_sum 2.005",
		"safeline_authz_detection_duration_seconds_count 6",
	}
	for _, line := range want {
		if !strings.Contains(out, line+"\n") {
			t.Errorf("output is missing line %q\n--- output ---\n%s", line, out)
		}
	}
}

func TestEmptyMetricsExposeZeroSeries(t *testing.T) {
	out := render(t, New())
	for _, line := range []string{
		"safeline_authz_detections_total 0",
		`safeline_authz_detection_results_total{result="timeout"} 0`,
		`safeline_authz_detection_duration_seconds_bucket{le="+Inf"} 0`,
		"safeline_authz_detection_duration_seconds_sum 0",
	} {
		if !strings.Contains(out, line+"\n") {
			t.Errorf("output is missing line %q", line)
		}
	}
}

func TestObserveSanitisesInput(t *testing.T) {
	m := New()
	m.Observe(Result(99), -time.Second)
	if got := m.Count(ResultError); got != 1 {
		t.Errorf("invalid result counted as error %d times, want 1", got)
	}
	if got := m.Count(Result(99)); got != 0 {
		t.Errorf("Count(invalid) = %d, want 0", got)
	}
	if !strings.Contains(render(t, m), "safeline_authz_detection_duration_seconds_sum 0\n") {
		t.Error("negative duration was not clamped to zero")
	}
}

func TestObserveConcurrently(t *testing.T) {
	m := New()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				m.Observe(ResultPass, time.Millisecond)
			}
		}()
	}
	wg.Wait()
	if got := m.Count(ResultPass); got != 8000 {
		t.Errorf("Count(pass) = %d, want 8000", got)
	}
}

func TestResultString(t *testing.T) {
	if ResultTimeout.String() != "timeout" || Result(-1).String() != "invalid" {
		t.Errorf("unexpected names: %q, %q", ResultTimeout, Result(-1))
	}
}
