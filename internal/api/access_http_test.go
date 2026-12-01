package api

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"testing"

	"github.com/dreamstation625/FrpFireWall/internal/authgate"
)

// accessHarness 在标准 harness 上挂一个真 gate。
func accessHarness(t *testing.T) (*harness, *authgate.Gate) {
	t.Helper()
	h := newHarness(t)
	gate := authgate.New(h.srv.store, h.srv.cfg.Access, h.srv.guard, nil)
	if err := gate.Load(); err != nil {
		t.Fatalf("加载会话失败: %v", err)
	}
	h.srv.SetAccessGate(gate)
	return h, gate
}

func TestAccessEndpointsRequireAuth(t *testing.T) {
	h, _ := accessHarness(t)
	// 不带 token 访问这几个接口必须被拒（它们能读配置、能踢人）。
	for _, path := range []string{"/api/v1/access", "/api/v1/access/sessions"} {
		req, err := http.NewRequest("GET", h.ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Errorf("%s 未鉴权应返回 401，实际 %d", path, res.StatusCode)
		}
	}
}

func TestAccessGetNeverLeaksHashes(t *testing.T) {
	h, gate := accessHarness(t)

	// 先设置一份凭据。
	if code, _ := h.call("PUT", "/api/v1/access/credential", map[string]any{"code": "secret1"}); code != 200 {
		t.Fatalf("设置访问码失败: %d", code)
	}

	code, r := h.call("GET", "/api/v1/access", nil)
	if code != 200 {
		t.Fatalf("读取配置失败: %d %s", code, r.Error)
	}
	// 整个响应体里不能出现 bcrypt 哈希的任何片段。
	var raw map[string]any
	if err := json.Unmarshal(r.Data, &raw); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(raw)
	for _, k := range []string{"code_hash", "user_hash", "CodeHash", "UserHash"} {
		if _, ok := raw[k]; ok {
			t.Errorf("响应里不应包含 %s", k)
		}
	}
	// 只回"有没有设置"这两件事。
	if raw["code_set"] != true {
		t.Errorf("code_set 应为 true，实际 %v", raw["code_set"])
	}
	// 哈希本身也不能以任何形式出现在文本里。
	if h := gate.Config().CodeHash; h != "" && containsStr(string(body), h) {
		t.Error("响应体里出现了凭据哈希")
	}
}

func TestUpdateAccessRejectsEnabledWithoutCredential(t *testing.T) {
	h, _ := accessHarness(t)
	code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"enabled": true,
		"ports":   []string{"8080"},
	})
	if code == 200 {
		t.Fatal("没有凭据时开启认证应被拒绝")
	}
	if r.Error == "" {
		t.Error("拒绝时应给出原因")
	}
}

func TestCredentialThenEnableThenUpdatePortsKeepsCredential(t *testing.T) {
	h, gate := accessHarness(t)

	// 1. 设访问码
	if code, r := h.call("PUT", "/api/v1/access/credential", map[string]any{"code": "secret1"}); code != 200 {
		t.Fatalf("设置访问码失败: %d %s", code, r.Error)
	}
	codeHash := gate.Config().CodeHash
	if codeHash == "" {
		t.Fatal("设置后 gate 里应有哈希")
	}

	// 2. 开启认证
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"enabled":        true,
		"mode":           "code",
		"ports":          []string{"8080"},
		"duration_hours": 168,
	}); code != 200 {
		t.Fatalf("开启认证失败: %d %s", code, r.Error)
	}

	// 3. 只改端口。凭据必须原封不动 —— 这就是"凭据单独接口"要防的那个坑：
	//    并进 PUT /access 的话，前端拿不到哈希、回传空串，这里就会被清掉。
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"ports": []string{"8080", "9000-9100"},
	}); code != 200 {
		t.Fatalf("改端口失败: %d %s", code, r.Error)
	}
	if got := gate.Config().CodeHash; got != codeHash {
		t.Error("改端口不应影响访问码哈希")
	}
	if gate.Config().Ports.String() != "8080,9000-9100" {
		t.Errorf("端口应已更新，实际 %q", gate.Config().Ports.String())
	}

	// 4. 只改有效期，也不该影响端口或凭据（部分更新的核心约定）。
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{"duration_hours": 0}); code != 200 {
		t.Fatalf("改有效期失败: %d %s", code, r.Error)
	}
	if gate.Config().Ports.String() != "8080,9000-9100" {
		t.Error("只改有效期不应动端口")
	}
	if gate.Config().DurationHours != 0 {
		t.Error("有效期应更新为 0（永久）")
	}
	if gate.Config().CodeHash != codeHash {
		t.Error("有效期改动不应影响凭据")
	}
}

func TestUpdateAccessRejectsNonPresetDuration(t *testing.T) {
	h, _ := accessHarness(t)
	if code, _ := h.call("PUT", "/api/v1/access/credential", map[string]any{"code": "secret1"}); code != 200 {
		t.Fatal("设置访问码失败")
	}
	code, r := h.call("PUT", "/api/v1/access", map[string]any{"duration_hours": 48})
	if code == 200 {
		t.Fatal("档外时长应被拒绝")
	}
	if r.Error == "" {
		t.Error("拒绝时应给出原因")
	}
}

func TestRejectShortCode(t *testing.T) {
	h, _ := accessHarness(t)
	if code, _ := h.call("PUT", "/api/v1/access/credential", map[string]any{"code": "abc"}); code == 200 {
		t.Fatal("过短的访问码应被拒绝")
	}
}

func TestClearCodeWhenEnabledIsRejected(t *testing.T) {
	h, gate := accessHarness(t)
	if code, _ := h.call("PUT", "/api/v1/access/credential", map[string]any{"code": "secret1"}); code != 200 {
		t.Fatal("设置访问码失败")
	}
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"enabled": true, "mode": "code", "ports": []string{"8080"},
	}); code != 200 {
		t.Fatalf("开启失败: %d %s", code, r.Error)
	}
	// 开着认证却清掉访问码 = 把门敞开。必须拒绝，而不是静默保存。
	if code, _ := h.call("PUT", "/api/v1/access/credential", map[string]any{"clear_code": true}); code == 200 {
		t.Fatal("开启状态下清除访问码应被拒绝")
	}
	if gate.Config().CodeHash == "" {
		t.Error("被拒之后哈希不应被清掉")
	}
}

func TestDisablingAccessRevokesAllSessions(t *testing.T) {
	h, gate := accessHarness(t)
	if code, _ := h.call("PUT", "/api/v1/access/credential", map[string]any{"code": "secret1"}); code != 200 {
		t.Fatal("设置访问码失败")
	}
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"enabled": true, "mode": "code", "ports": []string{"8080"},
	}); code != 200 {
		t.Fatalf("开启失败: %d %s", code, r.Error)
	}
	if _, err := gate.Grant(netip.MustParseAddr("198.51.100.1"), "code", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if st := gate.Stats(); st.Sessions != 1 {
		t.Fatalf("应有一个会话，实际 %d", st.Sessions)
	}

	// 关掉开关要等于"重置"：否则下次打开时，那批人还带着上一轮认证直接进来。
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{"enabled": false}); code != 200 {
		t.Fatalf("关闭失败: %d %s", code, r.Error)
	}
	if st := gate.Stats(); st.Sessions != 0 {
		t.Errorf("关闭认证后应清空会话，实际还有 %d 个", st.Sessions)
	}
}

func TestRevokeSessionsEndpoint(t *testing.T) {
	h, gate := accessHarness(t)
	if _, err := gate.Grant(netip.MustParseAddr("198.51.100.2"), "code", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := gate.Grant(netip.MustParseAddr("198.51.100.3"), "code", "", "", ""); err != nil {
		t.Fatal(err)
	}

	// 单个下线
	if code, _ := h.call("POST", "/api/v1/access/sessions/revoke", map[string]any{
		"ips": []string{"198.51.100.2"},
	}); code != 200 {
		t.Fatal("单条下线失败")
	}
	if st := gate.Stats(); st.Sessions != 1 {
		t.Fatalf("下线一个后应剩 1 个，实际 %d", st.Sessions)
	}

	// 全部下线
	code, r := h.call("POST", "/api/v1/access/sessions/revoke", map[string]any{"all": true})
	if code != 200 {
		t.Fatalf("全部下线失败: %d %s", code, r.Error)
	}
	if st := gate.Stats(); st.Sessions != 0 {
		t.Errorf("全部下线后应为 0，实际 %d", st.Sessions)
	}
}

func TestAccessSessionsList(t *testing.T) {
	h, gate := accessHarness(t)
	if _, err := gate.Grant(netip.MustParseAddr("198.51.100.4"), "user", "guest", "美国", "加州"); err != nil {
		t.Fatal(err)
	}
	code, r := h.call("GET", "/api/v1/access/sessions", nil)
	if code != 200 {
		t.Fatalf("读取会话失败: %d %s", code, r.Error)
	}
	var body struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(r.Data, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Items) != 1 {
		t.Fatalf("应列出 1 条会话，实际 %d", len(body.Items))
	}
	item := body.Items[0]
	if item["ip"] != "198.51.100.4" {
		t.Errorf("IP 不正确: %v", item["ip"])
	}
	if item["remaining"] == "" {
		t.Error("应给出剩余有效期文案")
	}
}

func TestParseAndFormatPortStrings(t *testing.T) {
	set, err := parsePortStrings([]string{"8080", "9000-9100", "443,8443"})
	if err != nil {
		t.Fatal(err)
	}
	want := "443,8080,8443,9000-9100"
	if got := set.String(); got != want {
		t.Errorf("端口解析结果 = %q，期望 %q", got, want)
	}
	// 往返：格式化后重新解析必须得到同一个集合。
	back, err := parsePortStrings(formatPortStrings(set))
	if err != nil {
		t.Fatal(err)
	}
	if back.String() != want {
		t.Errorf("往返后不一致: %q", back.String())
	}
	// 空输入不是错误，但会得到空集合（由上层决定要不要拒绝）。
	empty, err := parsePortStrings(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Errorf("空输入应得到空集合，实际 %v", empty)
	}
	// 非法值必须报错，而不是悄悄丢掉一个端口 —— 那会让"某个端口不在保护范围内"
	// 变成界面上看不出来的事。
	if _, err := parsePortStrings([]string{"abc"}); err == nil {
		t.Error("非法端口应报错")
	}
	if _, err := parsePortStrings([]string{"70000"}); err == nil {
		t.Error("越界端口应报错")
	}
}

func TestAccessPortsAreNormalizedOnSave(t *testing.T) {
	h, gate := accessHarness(t)
	if code, _ := h.call("PUT", "/api/v1/access/credential", map[string]any{"code": "secret1"}); code != 200 {
		t.Fatal("设置访问码失败")
	}
	// 重叠区间应被合并：8000-8100 与 8050-8200 合成 8000-8200。
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"enabled": true,
		"ports":   []string{"8000-8100", "8050-8200"},
	}); code != 200 {
		t.Fatalf("保存失败: %d %s", code, r.Error)
	}
	if got := gate.Config().Ports.String(); got != "8000-8200" {
		t.Errorf("重叠端口应合并，实际 %q", got)
	}
	// 归一化之后判定仍要正确。
	if !gate.RequiresAuth(8150, "") {
		t.Error("合并后的区间内端口应要求认证")
	}
}

// 供本文件内用的辅助：判断子串。
func containsStr(s, sub string) bool {
	if sub == "" {
		return false
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestAccessProtectAllRequiresNoPorts(t *testing.T) {
	h, gate := accessHarness(t)
	if code, _ := h.call("PUT", "/api/v1/access/credential", map[string]any{"code": "secret1"}); code != 200 {
		t.Fatal("设置访问码失败")
	}
	// 「全部隧道」：一个端口、一个代理名都不填也必须能开启。
	code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"enabled":     true,
		"protect_all": true,
		"ports":       []string{},
	})
	if code != 200 {
		t.Fatalf("全部隧道模式不该要求端口: %d %s", code, r.Error)
	}
	if !gate.Config().ProtectAll {
		t.Error("protect_all 应已保存")
	}
	// 任何端口、任何代理名都要认证，包括端口未知。
	if !gate.RequiresAuth(0, "") || !gate.RequiresAuth(12345, "whatever") {
		t.Error("全部隧道模式下应无条件要求认证")
	}
}

func TestAccessRejectsEmptyScopeWhenEnabled(t *testing.T) {
	h, _ := accessHarness(t)
	if code, _ := h.call("PUT", "/api/v1/access/credential", map[string]any{"code": "secret1"}); code != 200 {
		t.Fatal("设置访问码失败")
	}
	// 三类覆盖一个都没有 = 开了开关但什么都不管，必须拒绝。
	code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"enabled":     true,
		"protect_all": false,
		"ports":       []string{},
		"proxies":     []string{},
	})
	if code == 200 {
		t.Fatal("没有任何保护对象时应拒绝开启")
	}
	if r.Error == "" {
		t.Error("拒绝时应给出原因")
	}
}

func TestAccessProxiesRoundTrip(t *testing.T) {
	h, gate := accessHarness(t)
	if code, _ := h.call("PUT", "/api/v1/access/credential", map[string]any{"code": "secret1"}); code != 200 {
		t.Fatal("设置访问码失败")
	}
	code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"enabled": true,
		"ports":   []string{"8080"},
		"proxies": []string{"web", "db-admin", "web", "  "},
	})
	if code != 200 {
		t.Fatalf("保存失败: %d %s", code, r.Error)
	}
	got := gate.Config().Proxies
	// 去重、去空，保持顺序；大小写不动。
	if len(got) != 2 || got[0] != "web" || got[1] != "db-admin" {
		t.Errorf("代理名归一化不正确: %#v", got)
	}

	// 读取接口要把数组形态给前端（v-for 一个 null 会直接报错）。
	code, r = h.call("GET", "/api/v1/access", nil)
	if code != 200 {
		t.Fatal("读取失败")
	}
	var body struct {
		ProxyList []string `json:"proxy_list"`
	}
	if err := json.Unmarshal(r.Data, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.ProxyList) != 2 {
		t.Errorf("proxy_list 应有两项，实际 %#v", body.ProxyList)
	}
}

func TestAccessProtectAllAndListsPersist(t *testing.T) {
	h, gate := accessHarness(t)
	if code, _ := h.call("PUT", "/api/v1/access/credential", map[string]any{"code": "secret1"}); code != 200 {
		t.Fatal("设置访问码失败")
	}
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"enabled":     true,
		"protect_all": true,
		"proxies":     []string{"web"},
	}); code != 200 {
		t.Fatalf("保存失败: %d %s", code, r.Error)
	}
	// 落库之后再从库里读一遍（模拟重启）：两个字段都要回来，
	// 否则重启后"全部隧道"变回"只保护某几个端口"。
	stored, err := h.srv.storedConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !stored.Access.ProtectAll {
		t.Error("protect_all 未落库")
	}
	if len(stored.Access.Proxies) != 1 || stored.Access.Proxies[0] != "web" {
		t.Errorf("proxies 未落库: %#v", stored.Access.Proxies)
	}
	if !gate.Config().ProtectAll {
		t.Error("运行期配置应同步")
	}
}
