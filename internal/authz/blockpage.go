package authz

import (
	_ "embed"
	"html/template"
	"net/http"
	"strings"
)

//go:embed blockpage.html
var blockPageSource string

// blockPage 是浏览器访问时返回的拦截页。event_id 来自 detector，用 html/template 转义。
var blockPage = template.Must(template.New("block").Parse(blockPageSource))

type blockPageData struct {
	Status     int
	StatusText string
	EventID    string
}

// wantsHTML 判断客户端是不是浏览器：Accept 里明确要 text/html 才返回 HTML。
// 只看 text/html，不看 */*，这样 curl 和 API 客户端仍然拿到 JSON。
func wantsHTML(accept string) bool {
	return strings.Contains(strings.ToLower(accept), "text/html")
}

func renderBlockPage(status int, eventID string) (string, error) {
	var b strings.Builder
	err := blockPage.Execute(&b, blockPageData{
		Status:     status,
		StatusText: http.StatusText(status),
		EventID:    eventID,
	})
	if err != nil {
		return "", err
	}
	return b.String(), nil
}
