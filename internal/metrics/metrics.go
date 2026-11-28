// Package metrics 提供手写的 Prometheus 指标（计数器和直方图），不依赖第三方库。
package metrics

import (
	"bufio"
	"io"
	"strconv"
	"sync/atomic"
	"time"
)

// Result 是一次检测的结果分类。
type Result int

const (
	// ResultPass 表示 detector 放行。
	ResultPass Result = iota
	// ResultDetect 表示 detector 判定为攻击（不论是否实际拦截）。
	ResultDetect
	// ResultError 表示检测失败（连不上、协议出错、请求无法解析等）。
	ResultError
	// ResultTimeout 表示检测超时。
	ResultTimeout
	// ResultUnknown 表示 detector 返回了未知动作，通常意味着策略没有加载。
	ResultUnknown

	numResults
)

var resultNames = [numResults]string{"pass", "detect", "error", "timeout", "unknown"}

// String 返回结果在指标标签里的名字。
func (r Result) String() string {
	if r < 0 || r >= numResults {
		return "invalid"
	}
	return resultNames[r]
}

const numBuckets = 12

// bucketBounds 是耗时直方图的桶上界（秒），覆盖 250µs 到 1s。
var bucketBounds = [numBuckets]float64{0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1}

const (
	nameTotal    = "safeline_authz_detections_total"
	nameResults  = "safeline_authz_detection_results_total"
	nameDuration = "safeline_authz_detection_duration_seconds"
)

// Metrics 记录检测次数、结果分布和耗时。零值不可用，请用 New 创建；所有方法并发安全。
type Metrics struct {
	results  [numResults]atomic.Uint64
	buckets  [numBuckets + 1]atomic.Uint64 // 最后一个是 +Inf 桶；这里存的是非累计值
	sumNanos atomic.Uint64
}

// New 创建一组指标。
func New() *Metrics { return &Metrics{} }

// Observe 记录一次检测的结果和耗时。
func (m *Metrics) Observe(r Result, d time.Duration) {
	if r < 0 || r >= numResults {
		r = ResultError
	}
	if d < 0 {
		d = 0
	}
	m.results[r].Add(1)
	m.buckets[bucketIndex(d.Seconds())].Add(1)
	m.sumNanos.Add(uint64(d))
}

func bucketIndex(seconds float64) int {
	for i, bound := range bucketBounds {
		if seconds <= bound {
			return i
		}
	}
	return numBuckets
}

// Count 返回某个结果的累计次数。
func (m *Metrics) Count(r Result) uint64 {
	if r < 0 || r >= numResults {
		return 0
	}
	return m.results[r].Load()
}

// WritePrometheus 以 Prometheus 文本格式输出全部指标。
func (m *Metrics) WritePrometheus(w io.Writer) error {
	bw := bufio.NewWriter(w)

	var results [numResults]uint64
	var total uint64
	for i := range results {
		results[i] = m.results[i].Load()
		total += results[i]
	}

	writeHeader(bw, nameTotal, "counter", "Total number of detections attempted.")
	writeSample(bw, nameTotal, "", strconv.FormatUint(total, 10))

	writeHeader(bw, nameResults, "counter", "Detections by result.")
	for i, n := range results {
		writeSample(bw, nameResults, `result="`+resultNames[i]+`"`, strconv.FormatUint(n, 10))
	}

	writeHeader(bw, nameDuration, "histogram", "Time spent on a detection, including waiting for a detector connection.")
	var cumulative uint64
	for i, bound := range bucketBounds {
		cumulative += m.buckets[i].Load()
		writeSample(bw, nameDuration+"_bucket", `le="`+formatFloat(bound)+`"`, strconv.FormatUint(cumulative, 10))
	}
	cumulative += m.buckets[numBuckets].Load()
	writeSample(bw, nameDuration+"_bucket", `le="+Inf"`, strconv.FormatUint(cumulative, 10))
	writeSample(bw, nameDuration+"_sum", "", formatFloat(float64(m.sumNanos.Load())/float64(time.Second)))
	writeSample(bw, nameDuration+"_count", "", strconv.FormatUint(cumulative, 10))

	return bw.Flush()
}

// 下面的写入错误会被 bufio.Writer 记住，并在 Flush 时返回。

func writeHeader(w *bufio.Writer, name, typ, help string) {
	_, _ = w.WriteString("# HELP " + name + " " + help + "\n")
	_, _ = w.WriteString("# TYPE " + name + " " + typ + "\n")
}

func writeSample(w *bufio.Writer, name, labels, value string) {
	_, _ = w.WriteString(name)
	if labels != "" {
		_, _ = w.WriteString("{" + labels + "}")
	}
	_, _ = w.WriteString(" " + value + "\n")
}

func formatFloat(f float64) string { return strconv.FormatFloat(f, 'g', -1, 64) }
