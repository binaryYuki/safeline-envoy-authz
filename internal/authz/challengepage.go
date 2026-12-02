package authz

import (
	_ "embed"
	"encoding/base64"
	"html/template"
	"net/http"
	"strings"

	"github.com/binaryYuki/safeline-envoy-authz/internal/challenge"
)

//go:embed challengepage.html
var challengePageSource string

// challengePage 是 HashWX 验证页。求解用的 wasm 直接内嵌在页面里，不需要额外的路由。
var challengePage = template.Must(template.New("challenge").Parse(challengePageSource))

//go:embed challengeworker.js
var challengeWorkerSource string

var hashwxBase64 = base64.StdEncoding.EncodeToString(challenge.Wasm())

// challengeScript 以 JSON 形式交给页面脚本，由 html/template 负责转义。
type challengeScript struct {
	// Worker 是求解 Worker 的源码。它必须走 JSON 交给页面：直接写进模板的话，
	// html/template 会把文本里的 '<' 转义成 &lt;，Worker 就无法解析了。
	Worker     string `json:"worker"`
	Wasm       string `json:"wasm"`
	Token      string `json:"token"`
	C          string `json:"c"`
	Target     string `json:"target"`
	Difficulty uint64 `json:"difficulty"`
	NonceBits  int    `json:"nonceBits"`
	Cookie     string `json:"cookie"`
	MaxAge     int    `json:"maxAge"`
	// Reload 为 true 时，解出后写 cookie 并重新加载；为 false 时（攻击请求）只显示拦截信息。
	Reload bool   `json:"reload"`
	Method string `json:"method"`
}

type challengePageData struct {
	Blocked    bool
	Status     int
	StatusText string
	EventID    string
	Script     challengeScript
}

// blockedInfo 是攻击请求在验证完成后要显示的拦截信息。
type blockedInfo struct {
	Status  int
	EventID string
}

// renderChallenge 为这个客户端签发挑战并渲染验证页。blocked 不为空表示这是被拦截的攻击请求。
func (s *Server) renderChallenge(info RequestInfo, blocked *blockedInfo) (string, error) {
	ch, err := s.gate.Issue(info.ClientIP, info.UserAgent)
	if err != nil {
		return "", err
	}
	data := challengePageData{
		Script: challengeScript{
			Worker:     challengeWorkerSource,
			Wasm:       hashwxBase64,
			Token:      ch.Token,
			C:          ch.C,
			Target:     ch.Target,
			Difficulty: ch.Difficulty,
			NonceBits:  challenge.NonceBits,
			Cookie:     challenge.CookieName,
			MaxAge:     ch.MaxAge,
			Reload:     blocked == nil,
			Method:     info.Method,
		},
	}
	if blocked != nil {
		data.Blocked = true
		data.Status = blocked.Status
		data.StatusText = http.StatusText(blocked.Status)
		data.EventID = blocked.EventID
	}
	var b strings.Builder
	if err := challengePage.Execute(&b, data); err != nil {
		return "", err
	}
	return b.String(), nil
}
