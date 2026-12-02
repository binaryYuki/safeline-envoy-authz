// Package config 从环境变量读取并校验配置。
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/binaryYuki/safeline-envoy-authz/internal/authz"
	"github.com/binaryYuki/safeline-envoy-authz/internal/challenge"
)

// 各配置项的环境变量名。
const (
	EnvDetectorAddr   = "DETECTOR_ADDR"
	EnvGRPCListen     = "GRPC_LISTEN"
	EnvHTTPListen     = "HTTP_LISTEN"
	EnvMode           = "T1K_MODE"
	EnvDetectTimeout  = "DETECT_TIMEOUT"
	EnvPoolSize       = "POOL_SIZE"
	EnvXFFTrustedHops = "XFF_TRUSTED_HOPS"
	EnvMaxBodyBytes   = "MAX_BODY_BYTES"
	EnvLogLevel       = "LOG_LEVEL"

	EnvChallengeSecret     = "CHALLENGE_SECRET"
	EnvChallengeDifficulty = "CHALLENGE_DIFFICULTY"
	EnvChallengePassTTL    = "CHALLENGE_PASS_TTL"
	EnvChallengeStrikes    = "CHALLENGE_STRIKES"

	EnvStrikeIgnorePathPrefix = "CHALLENGE_STRIKES_IGNORE_PATH_PREFIX"
)

const (
	maxPoolSize     = 1024
	maxTrustedHops  = 32
	maxBodyBytesCap = 64 << 20

	maxChallengeDifficulty = 1 << 40
	minChallengePassTTL    = time.Minute
	maxChallengePassTTL    = 24 * time.Hour
	maxChallengeStrikes    = 1000
)

// Config 是服务的全部配置。
type Config struct {
	// DetectorAddr 是 detector 的 T1K 地址。
	DetectorAddr string
	// GRPCListen 是 ext_authz gRPC 的监听地址。
	GRPCListen string
	// HTTPListen 是健康检查、canary 和 metrics 的监听地址。
	HTTPListen string
	// Mode 是检测到攻击后的处理方式。
	Mode authz.Mode
	// DetectTimeout 是单次检测的总超时（含取连接）。
	DetectTimeout time.Duration
	// PoolSize 是到 detector 的最大长连接数。
	PoolSize int
	// XFFTrustedHops 与网关 ClientTrafficPolicy 的 numTrustedHops 保持一致。
	XFFTrustedHops int
	// MaxBodyBytes 是送给 detector 的请求体上限。
	MaxBodyBytes int
	// LogLevel 是日志级别。
	LogLevel slog.Level
	// ChallengeSecret 是 HashWX 验证的 HMAC 密钥，为空表示不启用验证。所有副本必须相同。
	ChallengeSecret string
	// ChallengeDifficulty 是解一次验证平均需要的哈希次数。
	ChallengeDifficulty uint64
	// ChallengePassTTL 是通过验证后免验证的时长。
	ChallengePassTTL time.Duration
	// ChallengeStrikes：同一个 IP 10 分钟内被判定为攻击这么多次以后，接下来 10 分钟
	// 它的所有请求都要先通过验证。0 表示不按 IP 统计。
	ChallengeStrikes int
	// StrikeIgnorePathPrefix：路径以它开头的攻击不计入攻击次数（网关自定义错误页的内部重定向）。
	StrikeIgnorePathPrefix string
}

// Default 返回各配置项的默认值。
func Default() Config {
	return Config{
		DetectorAddr:   "safeline-detector:8000",
		GRPCListen:     ":9000",
		HTTPListen:     ":8081",
		Mode:           authz.ModeMonitor,
		DetectTimeout:  500 * time.Millisecond,
		PoolSize:       32,
		XFFTrustedHops: 1,
		MaxBodyBytes:   131072,
		LogLevel:       slog.LevelInfo,

		ChallengeDifficulty: challenge.DefaultDifficulty,
		ChallengePassTTL:    challenge.DefaultPassTTL,
		ChallengeStrikes:    challenge.DefaultStrikes,
	}
}

// FromEnv 读取环境变量，没有设置（或为空）的用默认值。
// 所有不合法的配置项会一次性报出来。
func FromEnv(getenv func(string) string) (Config, error) {
	cfg := Default()
	var errs []error
	fail := func(name string, err error) {
		errs = append(errs, fmt.Errorf("%s: %w", name, err))
	}

	if v := getenv(EnvDetectorAddr); v != "" {
		cfg.DetectorAddr = v
	}
	if err := validateAddr(cfg.DetectorAddr, true); err != nil {
		fail(EnvDetectorAddr, err)
	}

	if v := getenv(EnvGRPCListen); v != "" {
		cfg.GRPCListen = v
	}
	if err := validateAddr(cfg.GRPCListen, false); err != nil {
		fail(EnvGRPCListen, err)
	}

	if v := getenv(EnvHTTPListen); v != "" {
		cfg.HTTPListen = v
	}
	if err := validateAddr(cfg.HTTPListen, false); err != nil {
		fail(EnvHTTPListen, err)
	}

	if v := getenv(EnvMode); v != "" {
		mode, err := authz.ParseMode(v)
		if err != nil {
			fail(EnvMode, err)
		} else {
			cfg.Mode = mode
		}
	}

	if v := getenv(EnvDetectTimeout); v != "" {
		d, err := time.ParseDuration(v)
		switch {
		case err != nil:
			fail(EnvDetectTimeout, err)
		case d <= 0:
			fail(EnvDetectTimeout, fmt.Errorf("must be positive, got %s", d))
		default:
			cfg.DetectTimeout = d
		}
	}

	if v := getenv(EnvPoolSize); v != "" {
		n, err := parseInt(v, 1, maxPoolSize)
		if err != nil {
			fail(EnvPoolSize, err)
		} else {
			cfg.PoolSize = n
		}
	}

	if v := getenv(EnvXFFTrustedHops); v != "" {
		n, err := parseInt(v, 0, maxTrustedHops)
		if err != nil {
			fail(EnvXFFTrustedHops, err)
		} else {
			cfg.XFFTrustedHops = n
		}
	}

	if v := getenv(EnvMaxBodyBytes); v != "" {
		n, err := parseInt(v, 0, maxBodyBytesCap)
		if err != nil {
			fail(EnvMaxBodyBytes, err)
		} else {
			cfg.MaxBodyBytes = n
		}
	}

	if v := getenv(EnvLogLevel); v != "" {
		var level slog.Level
		if err := level.UnmarshalText([]byte(v)); err != nil {
			fail(EnvLogLevel, err)
		} else {
			cfg.LogLevel = level
		}
	}

	if v := getenv(EnvChallengeSecret); v != "" {
		if len(v) < challenge.MinSecretLen {
			fail(EnvChallengeSecret, fmt.Errorf("must be at least %d bytes, got %d", challenge.MinSecretLen, len(v)))
		} else {
			cfg.ChallengeSecret = v
		}
	}

	if v := getenv(EnvChallengeDifficulty); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		switch {
		case err != nil:
			fail(EnvChallengeDifficulty, fmt.Errorf("%q is not an integer", v))
		case n < 1 || n > maxChallengeDifficulty:
			fail(EnvChallengeDifficulty, fmt.Errorf("must be between 1 and %d, got %d", uint64(maxChallengeDifficulty), n))
		default:
			cfg.ChallengeDifficulty = n
		}
	}

	if v := getenv(EnvChallengePassTTL); v != "" {
		d, err := time.ParseDuration(v)
		switch {
		case err != nil:
			fail(EnvChallengePassTTL, err)
		case d < minChallengePassTTL || d > maxChallengePassTTL:
			fail(EnvChallengePassTTL, fmt.Errorf("must be between %s and %s, got %s", minChallengePassTTL, maxChallengePassTTL, d))
		default:
			cfg.ChallengePassTTL = d
		}
	}

	if v := getenv(EnvStrikeIgnorePathPrefix); v != "" {
		// 太短的前缀（比如 "/"）会让所有攻击都不计数，等于悄悄关掉这个功能。
		if !strings.HasPrefix(v, "/") || len(v) < 3 {
			fail(EnvStrikeIgnorePathPrefix, fmt.Errorf("must start with \"/\" and be at least 3 characters, got %q", v))
		} else {
			cfg.StrikeIgnorePathPrefix = v
		}
	}

	if v := getenv(EnvChallengeStrikes); v != "" {
		n, err := parseInt(v, 0, maxChallengeStrikes)
		if err != nil {
			fail(EnvChallengeStrikes, err)
		} else {
			cfg.ChallengeStrikes = n
		}
	}

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
}

func parseInt(s string, lo, hi int) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not an integer", s)
	}
	if n < lo || n > hi {
		return 0, fmt.Errorf("must be between %d and %d, got %d", lo, hi, n)
	}
	return n, nil
}

// validateAddr 检查 host:port 形式的地址。监听地址允许省略 host（如 ":9000"），
// 要连接的地址不允许。
func validateAddr(addr string, requireHost bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%q is not a host:port address", addr)
	}
	if requireHost && host == "" {
		return fmt.Errorf("%q has no host", addr)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("%q has an invalid port", addr)
	}
	return nil
}
