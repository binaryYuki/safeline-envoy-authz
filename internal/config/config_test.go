package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/binaryYuki/safeline-envoy-authz/internal/authz"
)

func envFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestFromEnvDefaults(t *testing.T) {
	cfg, err := FromEnv(envFrom(nil))
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	want := Config{
		DetectorAddr:   "safeline-detector:8000",
		GRPCListen:     ":9000",
		HTTPListen:     ":8081",
		Mode:           authz.ModeMonitor,
		DetectTimeout:  500 * time.Millisecond,
		PoolSize:       32,
		XFFTrustedHops: 1,
		MaxBodyBytes:   131072,
		LogLevel:       slog.LevelInfo,

		ChallengeDifficulty: 3_000_000,
		ChallengePassTTL:    5 * time.Minute,
		ChallengeStrikes:    5,
	}
	if cfg != want {
		t.Errorf("defaults = %+v, want %+v", cfg, want)
	}
}

func TestFromEnvOverrides(t *testing.T) {
	cfg, err := FromEnv(envFrom(map[string]string{
		"DETECTOR_ADDR":    "detector.example.internal:8000",
		"GRPC_LISTEN":      "127.0.0.1:19000",
		"HTTP_LISTEN":      "[::1]:18081",
		"T1K_MODE":         "block",
		"DETECT_TIMEOUT":   "250ms",
		"POOL_SIZE":        "8",
		"XFF_TRUSTED_HOPS": "0",
		"MAX_BODY_BYTES":   "0",
		"LOG_LEVEL":        "debug",

		"CHALLENGE_SECRET":     "0123456789abcdef0123456789abcdef",
		"CHALLENGE_DIFFICULTY": "1000",
		"CHALLENGE_PASS_TTL":   "10m",
		"CHALLENGE_STRIKES":    "0",

		"CHALLENGE_STRIKES_IGNORE_PATH_PREFIX": "/__errors/",
	}))
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	want := Config{
		DetectorAddr:   "detector.example.internal:8000",
		GRPCListen:     "127.0.0.1:19000",
		HTTPListen:     "[::1]:18081",
		Mode:           authz.ModeBlock,
		DetectTimeout:  250 * time.Millisecond,
		PoolSize:       8,
		XFFTrustedHops: 0,
		MaxBodyBytes:   0,
		LogLevel:       slog.LevelDebug,

		ChallengeSecret:     "0123456789abcdef0123456789abcdef",
		ChallengeDifficulty: 1000,
		ChallengePassTTL:    10 * time.Minute,
		ChallengeStrikes:    0,

		StrikeIgnorePathPrefix: "/__errors/",
	}
	if cfg != want {
		t.Errorf("config = %+v, want %+v", cfg, want)
	}
}

func TestFromEnvRejectsInvalidValues(t *testing.T) {
	cases := map[string]string{
		"T1K_MODE":         "detect",
		"DETECT_TIMEOUT":   "fast",
		"POOL_SIZE":        "0",
		"XFF_TRUSTED_HOPS": "-1",
		"MAX_BODY_BYTES":   "lots",
		"LOG_LEVEL":        "chatty",
		"DETECTOR_ADDR":    "no-port",
		"GRPC_LISTEN":      "9000",
		"HTTP_LISTEN":      ":http-port",

		"CHALLENGE_SECRET":     "too-short",
		"CHALLENGE_DIFFICULTY": "hard",
		"CHALLENGE_PASS_TTL":   "forever",
		"CHALLENGE_STRIKES":    "many",
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := FromEnv(envFrom(map[string]string{name: value}))
			if err == nil {
				t.Fatalf("%s=%q was accepted", name, value)
			}
			if !strings.Contains(err.Error(), name) {
				t.Errorf("error %q does not name the variable %s", err, name)
			}
		})
	}
}

func TestFromEnvMoreInvalidValues(t *testing.T) {
	cases := []struct{ name, value string }{
		{"DETECT_TIMEOUT", "0s"},
		{"DETECT_TIMEOUT", "-1s"},
		{"POOL_SIZE", "100000"},
		{"POOL_SIZE", "eight"},
		{"DETECTOR_ADDR", ":8000"},
		{"DETECTOR_ADDR", "detector:99999"},
		{"CHALLENGE_DIFFICULTY", "0"},
		{"CHALLENGE_DIFFICULTY", "-5"},
		{"CHALLENGE_DIFFICULTY", "2000000000000"},
		{"CHALLENGE_PASS_TTL", "30s"},
		{"CHALLENGE_PASS_TTL", "48h"},
		{"CHALLENGE_STRIKES", "-1"},
		{"CHALLENGE_STRIKES", "100000"},
		{"CHALLENGE_STRIKES_IGNORE_PATH_PREFIX", "/"},
		{"CHALLENGE_STRIKES_IGNORE_PATH_PREFIX", "errors/"},
	}
	for _, tc := range cases {
		if _, err := FromEnv(envFrom(map[string]string{tc.name: tc.value})); err == nil {
			t.Errorf("%s=%q was accepted", tc.name, tc.value)
		}
	}
}

func TestFromEnvReportsAllErrors(t *testing.T) {
	_, err := FromEnv(envFrom(map[string]string{"T1K_MODE": "x", "POOL_SIZE": "x"}))
	if err == nil {
		t.Fatal("invalid configuration was accepted")
	}
	for _, name := range []string{"T1K_MODE", "POOL_SIZE"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error %q does not mention %s", err, name)
		}
	}
}
