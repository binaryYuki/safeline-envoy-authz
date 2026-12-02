package authz

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"strings"

	"github.com/binaryYuki/safeline-envoy-authz/internal/challenge"
)

//go:embed challengepage.html
var challengePageSource string

//go:embed challengeworker.js
var challengeWorkerSource string

// challengePage 是 HashWX 验证页。求解用的 wasm 和 Worker 直接内嵌在页面里，不需要额外的路由。
var challengePage = template.Must(template.New("challenge").Parse(challengePageSource))

// challengeStatic 是每个验证页都一样的数据，启动时序列化一次，渲染时原样写进页面。
type challengeStatic struct {
	// Worker 是求解 Worker 的源码。它必须作为 JSON 字符串交给页面：直接写进模板的话，
	// html/template 会把文本里的小于号转义成 HTML 实体，Worker 就无法解析了。
	Worker    string `json:"worker"`
	Wasm      string `json:"wasm"`
	Cookie    string `json:"cookie"`
	NonceBits int    `json:"nonceBits"`
}

// challengeStaticJS 可以安全地放进 <script>：encoding/json 默认把 <、>、& 和
// U+2028、U+2029 都转义成 \uXXXX，内容又全部来自本仓库。
var challengeStaticJS = mustStaticJS()

func mustStaticJS() template.JS {
	encoded, err := json.Marshal(challengeStatic{
		Worker:    challengeWorkerSource,
		Wasm:      base64.StdEncoding.EncodeToString(challenge.Wasm()),
		Cookie:    challenge.CookieName,
		NonceBits: challenge.NonceBits,
	})
	if err != nil {
		panic(err)
	}
	return template.JS(encoded)
}

// challengeScript 是每次签发都不同的数据，以 JSON 形式交给页面脚本，由 html/template 负责转义。
type challengeScript struct {
	Token      string `json:"token"`
	C          string `json:"c"`
	Target     string `json:"target"`
	Difficulty uint64 `json:"difficulty"`
	MaxAge     int    `json:"maxAge"`
	Method     string `json:"method"`
	// Reason 说明为什么要验证（reasonRate、reasonStrikes），为空时页面不显示原因。
	Reason string `json:"reason"`
}

type challengePageData struct {
	Static template.JS
	Script challengeScript
}

// renderChallenge 为这个客户端签发挑战并渲染验证页。
func (s *Server) renderChallenge(info RequestInfo, reason string) (string, error) {
	ch, err := s.gate.Issue(info.ClientIP, info.UserAgent)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(len(challengePageSource) + len(challengeStaticJS) + 512)
	err = challengePage.Execute(&b, challengePageData{
		Static: challengeStaticJS,
		Script: challengeScript{
			Token:      ch.Token,
			C:          ch.C,
			Target:     ch.Target,
			Difficulty: ch.Difficulty,
			MaxAge:     ch.MaxAge,
			Method:     info.Method,
			Reason:     reason,
		},
	})
	if err != nil {
		return "", err
	}
	return b.String(), nil
}
