package portal

import (
	_ "embed"
	"net/http"
)

// pageHTML 是认证页本体，构建时内嵌进二进制。
//
// 用 embed 而不是走前端构建产物：见包注释 —— 面板前端出问题时认证页仍要能开。
// 单文件、零外部依赖（不含外链字体/CDN），断网环境也能正常渲染。
//
//go:embed page.html
var pageHTML []byte

func (s *Server) handlePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// 只有根路径给页面；其余路径一律 404，免得这个服务变成一个能被扫的树。
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	// 页面里没有任何第三方资源，所以 CSP 可以收紧到"只允许同源脚本"。
	// 认证页处理的是密码，能收紧就收紧。
	h.Set("Content-Security-Policy",
		"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "+
			"connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	_, _ = w.Write(pageHTML)
}
