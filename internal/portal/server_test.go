package portal

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dreamstation625/FrpFireWall/internal/authgate"
	"github.com/dreamstation625/FrpFireWall/internal/config"
	"github.com/dreamstation625/FrpFireWall/internal/portrange"
	"github.com/dreamstation625/FrpFireWall/internal/store"
)

func newTestServer(t *testing.T, enabled bool) (*Server, *authgate.Gate) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	h, err := config.HashPassword("secret")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.AccessConfig{
		Enabled:       enabled,
		Mode:          config.AccessModeCode,
		CodeHash:      h,
		Ports:         portrange.Ports(8080),
		DurationHours: 24,
		FailThreshold: 5,
		BanHours:      1,
		PortalListen:  "0.0.0.0:7931",
	}
	gate := authgate.New(st, cfg, nil, nil)
	return New(gate, "127.0.0.1:0", nil), gate
}

func TestPageIsServedAndSelfContained(t *testing.T) {
	s, _ := newTestServer(t, true)
	rec := httptest.NewRecorder()
	s.handlePage(rec, httptest.NewRequest("GET", "/", nil))

	if rec.Code != 200 {
		t.Fatalf("首页应返回 200，实际 %d", rec.Code)
	}
	body := rec.Body.String()
	// 页面必须能脱网渲染：不能有任何外链资源（CDN 字体、外部脚本、外链样式）。
	for _, bad := range []string{"http://", "https://", "//cdn", "integrity="} {
		if strings.Contains(body, bad) {
			t.Errorf("认证页不应引用外部资源，发现了 %q", bad)
		}
	}
	if !strings.Contains(body, "/api/access/login") {
		t.Error("页面应调用认证接口")
	}
	// 曾经有一句固定说明（"认证状态按来源 IP 记录…"）。用户明确要求去掉：
	// 页面只保留任务必需的信息，必要说明放在文档里。
	if strings.Contains(body, "认证状态按来源 IP 记录") {
		t.Error("页面上不该再有那句固定说明")
	}
	// 认证页没有内联表单提交：form-action 'none' 已经禁掉，页面也不能写 action。
	if strings.Contains(body, "<form action") {
		t.Error("表单不应有 action 属性")
	}
}

func TestPageOnlyServesRoot(t *testing.T) {
	s, _ := newTestServer(t, true)
	rec := httptest.NewRecorder()
	s.handlePage(rec, httptest.NewRequest("GET", "/whatever", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("非根路径应 404，实际 %d", rec.Code)
	}
}

func TestPageRejectsPost(t *testing.T) {
	s, _ := newTestServer(t, true)
	rec := httptest.NewRecorder()
	s.handlePage(rec, httptest.NewRequest("POST", "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST 首页应 405，实际 %d", rec.Code)
	}
}

func TestPageSetsSecurityHeaders(t *testing.T) {
	s, _ := newTestServer(t, true)
	rec := httptest.NewRecorder()
	s.handlePage(rec, httptest.NewRequest("GET", "/", nil))
	// 认证页收密码，CSP 与 no-store 必须都在。
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("CSP 不应为空且应默认拒绝，实际 %q", csp)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("认证页不应被缓存")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("应设置 nosniff")
	}
}

func TestInfoNeverIncludesCredential(t *testing.T) {
	s, gate := newTestServer(t, true)
	rec := httptest.NewRecorder()
	s.handleInfo(rec, httptest.NewRequest("GET", "/api/access/info", nil))

	var body struct {
		OK   bool           `json:"ok"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.OK {
		t.Fatal("info 应返回 ok")
	}
	raw := rec.Body.String()
	if strings.Contains(raw, gate.Config().CodeHash) {
		t.Error("info 里不能出现凭据哈希")
	}
	if body.Data["mode"] != "code" {
		t.Errorf("应返回认证方式，实际 %v", body.Data["mode"])
	}
	if body.Data["duration_label"] != "1 天" {
		t.Errorf("有效期文案不正确: %v", body.Data["duration_label"])
	}
	// 覆盖范围由后端渲染，保证与判定逻辑一致。
	if body.Data["scope"] != "端口 8080" {
		t.Errorf("适用范围文案不正确: %v", body.Data["scope"])
	}
}

func TestLoginSucceedsAndThenStatusShowsAuthenticated(t *testing.T) {
	s, _ := newTestServer(t, true)

	body := strings.NewReader(`{"code":"secret"}`)
	req := httptest.NewRequest("POST", "/api/access/login", body)
	req.RemoteAddr = "198.51.100.7:5555"
	rec := httptest.NewRecorder()
	s.handleLogin(rec, req)
	if rec.Code != 200 {
		t.Fatalf("正确访问码应通过，实际 %d: %s", rec.Code, rec.Body.String())
	}

	// 同一个来源再查状态，应显示已认证。
	req = httptest.NewRequest("GET", "/api/access/status", nil)
	req.RemoteAddr = "198.51.100.7:6666"
	rec = httptest.NewRecorder()
	s.handleStatus(rec, req)
	if !strings.Contains(rec.Body.String(), `"authenticated":true`) {
		t.Errorf("认证后状态应为已认证，实际 %s", rec.Body.String())
	}

	// 换一个来源（不同端口也算同一 IP，这里换真正不同的地址）应仍未认证。
	req = httptest.NewRequest("GET", "/api/access/status", nil)
	req.RemoteAddr = "198.51.100.8:5555"
	rec = httptest.NewRecorder()
	s.handleStatus(rec, req)
	if strings.Contains(rec.Body.String(), `"authenticated":true`) {
		t.Error("另一个来源不应被视为已认证")
	}
}

func TestLoginRejectsWrongCode(t *testing.T) {
	s, _ := newTestServer(t, true)
	req := httptest.NewRequest("POST", "/api/access/login", strings.NewReader(`{"code":"nope"}`))
	req.RemoteAddr = "198.51.100.9:5555"
	rec := httptest.NewRecorder()
	s.handleLogin(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("错误访问码应 401，实际 %d", rec.Code)
	}
}

func TestLoginRateLimited(t *testing.T) {
	s, _ := newTestServer(t, true)
	// 桶容量是 loginBurst；连打超过它应该开始 429。
	got429 := false
	for i := 0; i < loginBurst+3; i++ {
		req := httptest.NewRequest("POST", "/api/access/login", strings.NewReader(`{"code":"x"}`))
		req.RemoteAddr = "198.51.100.10:5555"
		rec := httptest.NewRecorder()
		s.handleLogin(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Errorf("连续提交超过突发额度后应返回 429")
	}
}

func TestLoginRejectsOversizedBody(t *testing.T) {
	s, _ := newTestServer(t, true)
	big := `{"code":"` + strings.Repeat("a", 8<<10) + `"}`
	req := httptest.NewRequest("POST", "/api/access/login", strings.NewReader(big))
	req.RemoteAddr = "198.51.100.11:5555"
	rec := httptest.NewRecorder()
	s.handleLogin(rec, req)
	if rec.Code == 200 {
		t.Error("超大请求体不应被接受")
	}
}

func TestClientAddrIgnoresForwardedHeaders(t *testing.T) {
	// 这个服务直接对公网，X-Forwarded-For 可以随便伪造 —— 必须只认 TCP 对端。
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "203.0.113.5:1234"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("X-Real-IP", "1.2.3.4")
	if got := clientAddr(req).String(); got != "203.0.113.5" {
		t.Errorf("应取 TCP 对端地址，实际 %q", got)
	}
}

func TestClientAddrHandlesIPv6(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "[2001:db8::1]:443"
	if got := clientAddr(req).String(); got != "2001:db8::1" {
		t.Errorf("IPv6 解析不正确: %q", got)
	}
}

func TestInfoScopeForProtectAll(t *testing.T) {
	s, gate := newTestServer(t, true)
	cfg := gate.Config()
	cfg.ProtectAll = true
	cfg.Ports = nil
	gate.SetConfig(cfg)

	rec := httptest.NewRecorder()
	s.handleInfo(rec, httptest.NewRequest("GET", "/api/access/info", nil))
	var body struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data["scope"] != "全部隧道" {
		t.Errorf("全部隧道模式下适用范围应为「全部隧道」，实际 %v", body.Data["scope"])
	}
}

func TestInfoScopeListsProxiesToo(t *testing.T) {
	s, gate := newTestServer(t, true)
	cfg := gate.Config()
	cfg.Proxies = []string{"web"}
	gate.SetConfig(cfg)

	rec := httptest.NewRecorder()
	s.handleInfo(rec, httptest.NewRequest("GET", "/api/access/info", nil))
	var body struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	scope, _ := body.Data["scope"].(string)
	// 端口与代理名都要出现：访客看到的范围必须与判定一致（并集）。
	if !strings.Contains(scope, "8080") || !strings.Contains(scope, "web") {
		t.Errorf("适用范围应同时包含端口与代理名，实际 %q", scope)
	}
}
