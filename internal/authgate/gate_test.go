package authgate

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/dreamstation625/FrpFireWall/internal/config"
	"github.com/dreamstation625/FrpFireWall/internal/model"
	"github.com/dreamstation625/FrpFireWall/internal/portrange"
	"github.com/dreamstation625/FrpFireWall/internal/store"
)

// newTestGate 建一个真实的 store（临时目录）与一条全局配置。
// 不 mock store：会话与凭据都要落库，这一点只有真库能验。
func newTestGate(t *testing.T, cfg config.AccessConfig) *Gate {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New(st, cfg, nil, nil)
}

func baseCfg() config.AccessConfig {
	return config.AccessConfig{
		Enabled:           true,
		PortalListen:      "0.0.0.0:7931",
		FailWindowSeconds: 600,
		FailThreshold:     3,
		BanHours:          1,
	}
}

func hashOf(t *testing.T, s string) string {
	t.Helper()
	h, err := config.HashPassword(s)
	if err != nil {
		t.Fatalf("生成哈希失败: %v", err)
	}
	return h
}

// addCred 往库里插一条凭据并让 Gate 重新加载。
func addCred(t *testing.T, g *Gate, c *model.AccessCredential) *model.AccessCredential {
	t.Helper()
	if err := g.store.SaveAccessCredential(c); err != nil {
		t.Fatalf("保存凭据失败: %v", err)
	}
	if err := g.ReloadCredentials(); err != nil {
		t.Fatalf("重载凭据失败: %v", err)
	}
	return c
}

// portSet 把若干端口/区间写成落库形态（逗号分隔的文本）。
// 用 portrange.Ports 再 String 一遍，比手写字符串更不容易写错。
func portSet(ns ...int) portrange.SetType {
	return portrange.SetType(portrange.Ports(ns...).String())
}

// upRange 造一个区间形态的端口集合，如 upRange(9000, 9100) → "9000-9100"。
func upRange(lo, hi int) portrange.SetType {
	return portrange.SetType(portrange.Set{{Lo: lo, Hi: hi}}.String())
}

// codeCred 造一条访问码凭据。
func codeCred(t *testing.T, name, code string, ports ...int) *model.AccessCredential {
	t.Helper()
	return &model.AccessCredential{
		Name: name, Type: model.CredCode, SecretHash: hashOf(t, code),
		Ports: portSet(ports...), DurationHours: 24, Enabled: true,
	}
}

func TestRequiresAuthNeedsAtLeastOneCoveringCredential(t *testing.T) {
	g := newTestGate(t, baseCfg())
	addCred(t, g, codeCred(t, "web", "secret", 8080))

	cases := []struct {
		port int
		want bool
	}{
		{8080, true},
		{8081, false},
		// 端口未知、代理名也没列 → 这条隧道不在任何凭据范围内，
		// 不要求认证。这是"按范围配"的边界，界面上要写清。
		{0, false},
		{-1, false},
	}
	for _, c := range cases {
		if got := g.RequiresAuth(c.port, ""); got != c.want {
			t.Errorf("RequiresAuth(%d) = %v，期望 %v", c.port, got, c.want)
		}
	}
}

func TestRequiresAuthIsUnionOfAllCredentials(t *testing.T) {
	g := newTestGate(t, baseCfg())
	addCred(t, g, codeCred(t, "web", "a", 8080))
	addCred(t, g, codeCred(t, "db", "b", 3306))

	// 保护范围是所有凭据范围的并集：新增一条只覆盖 3306 的凭据
	// 不该让 8080 变成"不需要认证"。
	if !g.RequiresAuth(8080, "") {
		t.Error("8080 在第一条凭据范围内，应要求认证")
	}
	if !g.RequiresAuth(3306, "") {
		t.Error("3306 在第二条凭据范围内，应要求认证")
	}
	if g.RequiresAuth(9999, "") {
		t.Error("9999 不在任何凭据范围内，不该要求认证")
	}
}

func TestRequiresAuthByProxyName(t *testing.T) {
	g := newTestGate(t, baseCfg())
	addCred(t, g, &model.AccessCredential{
		Name: "web", Type: model.CredCode, SecretHash: hashOf(t, "secret"),
		Proxies: []string{"web", "db-admin"}, DurationHours: 24, Enabled: true,
	})

	// 代理名命中即要求认证，不依赖端口 —— 随机端口 / 负载均衡组只能这样覆盖。
	if !g.RequiresAuth(0, "web") {
		t.Error("代理名命中时，端口未知也应要求认证")
	}
	if g.RequiresAuth(0, "web-10") {
		t.Error("代理名必须精确匹配，不该子串命中")
	}
	if g.RequiresAuth(0, "WEB") {
		t.Error("代理名大小写敏感")
	}
	if g.RequiresAuth(0, "") {
		t.Error("空代理名不应命中列表")
	}
}

func TestRequiresAuthFalseWhenDisabled(t *testing.T) {
	cfg := baseCfg()
	cfg.Enabled = false
	g := newTestGate(t, cfg)
	addCred(t, g, codeCred(t, "web", "secret", 8080))

	if g.RequiresAuth(8080, "") {
		t.Error("关闭总开关后不应再要求认证")
	}
}

func TestRequiresAuthFalseForDisabledCredential(t *testing.T) {
	g := newTestGate(t, baseCfg())
	c := codeCred(t, "web", "secret", 8080)
	c.Enabled = false
	addCred(t, g, c)

	// 停用的凭据不该继续参与范围判定。
	if g.RequiresAuth(8080, "") {
		t.Error("凭据停用后不该再要求认证")
	}
}

func TestAuthenticateByCode(t *testing.T) {
	g := newTestGate(t, baseCfg())
	cred := addCred(t, g, codeCred(t, "web", "secret", 8080))
	addr := netip.MustParseAddr("203.0.113.7")

	res := g.Authenticate(addr, MethodCode, "secret", "", "")
	if !res.Allow {
		t.Fatalf("正确的访问码应通过，实际被拒：%s", res.Reason)
	}
	if res.Credential == nil || res.Credential.ID != cred.ID {
		t.Fatalf("应命中「web」这条凭据")
	}
	if res.Session.ExpiresAt == nil {
		t.Fatal("有效期 24 小时应写出到期时间")
	}
	left := time.Until(*res.Session.ExpiresAt)
	if left < 23*time.Hour || left > 25*time.Hour {
		t.Errorf("剩余有效期异常: %v", left)
	}
	// 访问码模式下把凭据名记进 User 列，列表上能看出是哪个码放进来的。
	if res.Session.User != "web" {
		t.Errorf("会话应记录凭据名，实际 %q", res.Session.User)
	}

	if _, allow, _ := g.Check(addr, 8080, ""); !allow {
		t.Error("已认证的来源访问受保护端口应放行")
	}
}

func TestAuthenticateByUser(t *testing.T) {
	g := newTestGate(t, baseCfg())
	addCred(t, g, &model.AccessCredential{
		Name: "ops", Type: model.CredUser, Username: "Guest",
		SecretHash: hashOf(t, "pass123"), Ports: portSet(22),
		DurationHours: 24, Enabled: true,
	})
	addr := netip.MustParseAddr("203.0.113.11")

	if res := g.Authenticate(addr, MethodUser, "", "guest", "pass123"); !res.Allow {
		t.Fatalf("用户名大小写不同也应通过，实际：%s", res.Reason)
	}
	if res := g.Authenticate(addr, MethodUser, "", "guest", "wrong"); res.Allow {
		t.Fatal("错误密码不应通过")
	}
}

func TestAuthenticateRejectsWrongMethod(t *testing.T) {
	g := newTestGate(t, baseCfg())
	addCred(t, g, codeCred(t, "web", "secret", 8080))
	addCred(t, g, &model.AccessCredential{
		Name: "ops", Type: model.CredUser, Username: "admin",
		SecretHash: hashOf(t, "pass123"), Ports: portSet(22),
		DurationHours: 24, Enabled: true,
	})
	addr := netip.MustParseAddr("203.0.113.12")

	// 分 Tab 之后方式由页面明确指定：拿账号密码去走访问码那条路必须失败，
	// 不能"哪个字段有值就按哪种校验"（那会让错误原因没法解释）。
	if res := g.Authenticate(addr, MethodCode, "", "admin", "pass123"); res.Allow {
		t.Fatal("访问码方式下不应接受账号密码")
	}
	if res := g.Authenticate(addr, MethodUser, "secret", "", ""); res.Allow {
		t.Fatal("账号方式下不应接受访问码")
	}
}

func TestAuthenticateRejectsWhenDisabled(t *testing.T) {
	cfg := baseCfg()
	cfg.Enabled = false
	g := newTestGate(t, cfg)
	addCred(t, g, codeCred(t, "web", "secret", 8080))

	if res := g.Authenticate(netip.MustParseAddr("203.0.113.9"), MethodCode, "secret", "", ""); res.Allow {
		t.Fatal("总开关关闭时不应通过任何认证")
	}
}

func TestAuthenticateWithoutCredential(t *testing.T) {
	g := newTestGate(t, baseCfg())
	res := g.Authenticate(netip.MustParseAddr("203.0.113.13"), MethodCode, "anything", "", "")
	if res.Allow {
		t.Fatal("没有可用凭据时不应通过")
	}
	// 文案要能让访客知道该找管理员，而不是以为是自己敲错了。
	if res.Reason == "" {
		t.Error("拒绝时应给出原因")
	}
}

func TestGrantPerIPPerCredential(t *testing.T) {
	g := newTestGate(t, baseCfg())
	c1 := addCred(t, g, codeCred(t, "web", "aaa", 8080))
	c2 := addCred(t, g, codeCred(t, "db", "bbb", 3306))
	addr := netip.MustParseAddr("203.0.113.14")

	if res := g.Authenticate(addr, MethodCode, "aaa", "", ""); !res.Allow {
		t.Fatalf("第一条凭据应通过：%s", res.Reason)
	}
	// 同一 IP 用另一条凭据认证：授权可叠加，不该覆盖掉前一份，
	// 也不该因为唯一约束而失败。
	if res := g.Authenticate(addr, MethodCode, "bbb", "", ""); !res.Allow {
		t.Fatalf("第二条凭据也应通过（授权可叠加）：%s", res.Reason)
	}

	rows := g.SessionForIP(addr.String())
	if len(rows) != 2 {
		t.Fatalf("同一 IP 应有两份授权，实际 %d 份", len(rows))
	}
	ids := map[uint]bool{}
	for _, r := range rows {
		ids[r.CredID] = true
	}
	if !ids[c1.ID] || !ids[c2.ID] {
		t.Errorf("两份授权应分别对应两条凭据")
	}

	// 两份范围都要放行。
	if _, allow, _ := g.Check(addr, 8080, ""); !allow {
		t.Error("凭据一的范围应放行")
	}
	if _, allow, _ := g.Check(addr, 3306, ""); !allow {
		t.Error("凭据二的范围应放行")
	}
}

func TestOnlyCredentialScopeAllows(t *testing.T) {
	g := newTestGate(t, baseCfg())
	addCred(t, g, codeCred(t, "web", "aaa", 8080))
	addCred(t, g, codeCred(t, "db", "bbb", 3306))
	addr := netip.MustParseAddr("203.0.113.15")

	// 只过了 web 那道门，db 的范围不该跟着放行 —— 否则"按凭据分范围"
	// 这件事等于没做。
	if res := g.Authenticate(addr, MethodCode, "aaa", "", ""); !res.Allow {
		t.Fatal("认证应通过")
	}
	required, allow, reason := g.Check(addr, 3306, "")
	if !required {
		t.Error("3306 在另一条凭据范围内，应要求认证")
	}
	if allow {
		t.Error("没用那条凭据认证过，不该放行 3306")
	}
	if reason == "" {
		t.Error("拒绝时应给出原因")
	}
}

func TestDisabledCredentialRevokesItsSessions(t *testing.T) {
	g := newTestGate(t, baseCfg())
	cred := addCred(t, g, codeCred(t, "web", "secret", 8080))
	addr := netip.MustParseAddr("203.0.113.16")

	if res := g.Authenticate(addr, MethodCode, "secret", "", ""); !res.Allow {
		t.Fatal("认证应通过")
	}
	if _, allow, _ := g.Check(addr, 8080, ""); !allow {
		t.Fatal("认证后应放行")
	}

	// 停用凭据：立刻收回它开过的门。
	cred.Enabled = false
	if err := g.store.SaveAccessCredential(cred); err != nil {
		t.Fatal(err)
	}
	if err := g.ReloadCredentials(); err != nil {
		t.Fatal(err)
	}

	if len(g.SessionForIP(addr.String())) != 0 {
		t.Error("凭据停用后应撤销它的会话")
	}
	// 范围也一起收回：没有启用凭据覆盖 8080 了。
	if g.RequiresAuth(8080, "") {
		t.Error("凭据停用后不该再要求认证")
	}
}

func TestFailThresholdTriggersBanOnceAndResets(t *testing.T) {
	rec := &fakeRecorder{}
	g := newTestGate(t, baseCfg())
	g.rec = rec
	addCred(t, g, codeCred(t, "web", "secret", 8080))
	addr := netip.MustParseAddr("203.0.113.17")

	for i := 0; i < 2; i++ {
		if r := g.Authenticate(addr, MethodCode, "bad", "", ""); r.Banned {
			t.Fatalf("第 %d 次失败不应触发封禁", i+1)
		}
	}
	if rec.bans != 0 {
		t.Fatalf("未达阈值时不应请求封禁，实际 %d 次", rec.bans)
	}

	r := g.Authenticate(addr, MethodCode, "bad", "", "")
	if !r.Banned {
		t.Fatal("第 3 次失败应触发封禁")
	}
	if rec.bans != 1 {
		t.Fatalf("应请求封禁 1 次，实际 %d", rec.bans)
	}
	if rec.lastScope != model.ScopeCustom {
		t.Errorf("应按凭据端口范围封 custom，实际 %q", rec.lastScope)
	}
	if rec.lastPorts.String() != "8080" {
		t.Errorf("封禁端口应取凭据范围 8080，实际 %q", rec.lastPorts.String())
	}
	if rec.lastDur != time.Hour {
		t.Errorf("封禁时长应为 1 小时，实际 %v", rec.lastDur)
	}

	// 触发之后计数清零：否则后续每次失败都会再封一次，事件日志被刷满。
	if r := g.Authenticate(addr, MethodCode, "bad", "", ""); r.Banned {
		t.Error("封禁后计数已清零，下一次失败不应再立即触发")
	}
}

func TestBanUsesFrpScopeWhenAnyCredentialCoversAll(t *testing.T) {
	rec := &fakeRecorder{}
	g := newTestGate(t, baseCfg())
	g.rec = rec
	// 一条开了「全部隧道」的凭据 → 列不出具体端口，封禁退到 frp 端口，
	// 仍然不碰 SSH。
	addCred(t, g, &model.AccessCredential{
		Name: "all", Type: model.CredCode, SecretHash: hashOf(t, "secret"),
		ProtectAll: true, DurationHours: 24, Enabled: true,
	})
	addr := netip.MustParseAddr("203.0.113.18")

	for i := 0; i < baseCfg().FailThreshold; i++ {
		g.Authenticate(addr, MethodCode, "bad", "", "")
	}
	if rec.bans != 1 {
		t.Fatalf("应触发一次封禁，实际 %d", rec.bans)
	}
	if rec.lastScope != model.ScopeFrp {
		t.Errorf("有「全部隧道」凭据时应封 frp 范围，实际 %q", rec.lastScope)
	}
}

func TestSuccessClearsFailureCount(t *testing.T) {
	rec := &fakeRecorder{}
	g := newTestGate(t, baseCfg())
	g.rec = rec
	addCred(t, g, codeCred(t, "web", "secret", 8080))
	addr := netip.MustParseAddr("203.0.113.19")

	g.Authenticate(addr, MethodCode, "bad", "", "")
	g.Authenticate(addr, MethodCode, "bad", "", "")
	if res := g.Authenticate(addr, MethodCode, "secret", "", ""); !res.Allow {
		t.Fatalf("正确访问码应通过：%s", res.Reason)
	}
	g.Authenticate(addr, MethodCode, "bad", "", "")
	if r := g.Authenticate(addr, MethodCode, "bad", "", ""); r.Banned {
		t.Error("认证成功应清零失败计数，之后两次失败不应触发封禁")
	}
	if rec.bans != 0 {
		t.Errorf("不应有封禁请求，实际 %d 次", rec.bans)
	}
}

func TestExpiredSessionDoesNotAllow(t *testing.T) {
	g := newTestGate(t, baseCfg())
	addCred(t, g, codeCred(t, "web", "secret", 8080))
	addr := netip.MustParseAddr("203.0.113.20")

	if res := g.Authenticate(addr, MethodCode, "secret", "", ""); !res.Allow {
		t.Fatal("认证应通过")
	}
	// 直接把内存里的到期时间改到过去，模拟自然过期（不 sleep 一小时）。
	g.mu.Lock()
	past := time.Now().Add(-time.Minute)
	for _, s := range g.session {
		if s.IP == addr.String() {
			s.ExpiresAt = &past
		}
	}
	g.mu.Unlock()

	required, allow, reason := g.Check(addr, 8080, "")
	if !required {
		t.Error("8080 应该是受保护端口")
	}
	if allow {
		t.Error("过期会话不应放行")
	}
	if reason == "" {
		t.Error("拒绝时应给出原因")
	}
}

func TestPermanentDurationPerCredential(t *testing.T) {
	g := newTestGate(t, baseCfg())
	c := codeCred(t, "forever", "secret", 8080)
	c.DurationHours = 0
	addCred(t, g, c)
	addr := netip.MustParseAddr("203.0.113.21")

	res := g.Authenticate(addr, MethodCode, "secret", "", "")
	if !res.Allow {
		t.Fatal("认证应通过")
	}
	if res.Session.ExpiresAt != nil {
		t.Error("有效期 0 应表示永久，ExpiresAt 必须为 nil")
	}
	if st := g.Stats(); st.Permanent != 1 || st.Sessions != 1 || st.Sources != 1 {
		t.Errorf("统计不正确: %+v", st)
	}
	if n := g.PurgeExpired(); n != 0 {
		t.Errorf("永久会话不应被清理，实际清掉 %d 条", n)
	}
}

func TestStatsCountsSourcesNotSessions(t *testing.T) {
	g := newTestGate(t, baseCfg())
	addCred(t, g, codeCred(t, "web", "aaa", 8080))
	addCred(t, g, codeCred(t, "db", "bbb", 3306))

	// 同一个 IP 用两条凭据认证：会话 2 条，来源仍是 1 个。
	addr := netip.MustParseAddr("203.0.113.22")
	g.Authenticate(addr, MethodCode, "aaa", "", "")
	g.Authenticate(addr, MethodCode, "bbb", "", "")

	st := g.Stats()
	if st.Sessions != 2 {
		t.Errorf("会话应为 2 条，实际 %d", st.Sessions)
	}
	if st.Sources != 1 {
		t.Errorf("来源应为 1 个（同一 IP 握两份授权），实际 %d", st.Sources)
	}
	if st.Credentials != 2 {
		t.Errorf("启用凭据应为 2 条，实际 %d", st.Credentials)
	}
}

func TestPurgeExpiredRemovesRows(t *testing.T) {
	g := newTestGate(t, baseCfg())
	addCred(t, g, codeCred(t, "web", "secret", 8080))
	addr := netip.MustParseAddr("203.0.113.23")
	if res := g.Authenticate(addr, MethodCode, "secret", "", ""); !res.Allow {
		t.Fatal("认证应通过")
	}
	g.mu.Lock()
	past := time.Now().Add(-time.Minute)
	for _, s := range g.session {
		s.ExpiresAt = &past
	}
	g.mu.Unlock()

	if n := g.PurgeExpired(); n != 1 {
		t.Fatalf("应清掉 1 条过期会话，实际 %d", n)
	}
	if len(g.SessionForIP(addr.String())) != 0 {
		t.Error("清理后内存里不应还有该会话")
	}
}

func TestLoadRestoresAndDropsStale(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// 两条凭据：一条启用、一条停用。
	live := &model.AccessCredential{
		Name: "live", Type: model.CredCode, SecretHash: hashOf(t, "x"),
		Ports: portSet(8080), DurationHours: 24, Enabled: true,
	}
	dead := &model.AccessCredential{
		Name: "dead", Type: model.CredCode, SecretHash: hashOf(t, "y"),
		Ports: portSet(9090), DurationHours: 24, Enabled: false,
	}
	if err := st.SaveAccessCredential(live); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAccessCredential(dead); err != nil {
		t.Fatal(err)
	}

	future := time.Now().Add(time.Hour)
	past := time.Now().Add(-time.Hour)
	rows := []model.AccessSession{
		{IP: "198.51.100.1", CredID: live.ID, ExpiresAt: &future, Method: "code"},
		{IP: "198.51.100.2", CredID: live.ID, ExpiresAt: &past, Method: "code"},
		// 指向停用凭据的会话：那条凭据不能开门了，这条也该清掉。
		{IP: "198.51.100.3", CredID: dead.ID, ExpiresAt: &future, Method: "code"},
		{IP: "198.51.100.4", Method: "code"}, // 永久 + 旧数据（cred_id=0）
	}
	for i := range rows {
		if err := st.UpsertAccessSession(&rows[i]); err != nil {
			t.Fatal(err)
		}
	}

	g := New(st, baseCfg(), nil, nil)
	if err := g.Load(); err != nil {
		t.Fatalf("恢复失败: %v", err)
	}
	if len(g.SessionForIP("198.51.100.1")) != 1 {
		t.Error("未过期的会话应被恢复")
	}
	if len(g.SessionForIP("198.51.100.2")) != 0 {
		t.Error("已过期的会话不应被恢复")
	}
	if len(g.SessionForIP("198.51.100.3")) != 0 {
		t.Error("指向停用凭据的会话不应被恢复")
	}
	if len(g.SessionForIP("198.51.100.4")) != 1 {
		t.Error("永久会话（ExpiresAt 为 nil）应被恢复")
	}
}

func TestRevokeRemovesAllSessionsForIP(t *testing.T) {
	g := newTestGate(t, baseCfg())
	addCred(t, g, codeCred(t, "web", "aaa", 8080))
	addCred(t, g, codeCred(t, "db", "bbb", 3306))
	addr := netip.MustParseAddr("203.0.113.24")

	g.Authenticate(addr, MethodCode, "aaa", "", "")
	g.Authenticate(addr, MethodCode, "bbb", "", "")

	// 「撤销」是把这个来源赶出去，两份授权一起收回。
	if err := g.Revoke(addr.String()); err != nil {
		t.Fatal(err)
	}
	if len(g.SessionForIP(addr.String())) != 0 {
		t.Error("撤销后不应还剩任何授权")
	}
	if _, allow, _ := g.Check(addr, 8080, ""); allow {
		t.Error("解除认证后不应再放行")
	}
	// 解除不存在的 IP 不算错误（界面上可能连点两次）。
	if err := g.Revoke("198.51.100.99"); err != nil {
		t.Errorf("解除不存在的会话不应报错: %v", err)
	}
}

func TestCheckIgnoresUnprotectedPort(t *testing.T) {
	g := newTestGate(t, baseCfg())
	addCred(t, g, codeCred(t, "web", "secret", 8080))
	addr := netip.MustParseAddr("203.0.113.25")

	required, allow, _ := g.Check(addr, 9999, "")
	if required {
		t.Error("不在任何凭据范围里的端口不应要求认证")
	}
	if !allow {
		t.Error("不要求认证的端口必须放行")
	}
}

func TestPortalHintNeverEmitsWildcardHost(t *testing.T) {
	cfg := baseCfg()
	cfg.PortalListen = "0.0.0.0:7931"
	g := newTestGate(t, cfg)

	// 0.0.0.0 不是一个能打开的地址，必须换成提示占位。
	if got := g.PortalHint(); got != "http://<服务器地址>:7931" {
		t.Errorf("通配监听应渲染成占位地址，实际 %q", got)
	}

	cfg.PortalListen = "10.0.0.5:7931"
	g.SetConfig(cfg)
	if got := g.PortalHint(); got != "http://10.0.0.5:7931" {
		t.Errorf("具体监听应直接渲染，实际 %q", got)
	}
}

func TestLegacySessionOnlyWorksWithSingleCredential(t *testing.T) {
	// 升级前留下的 cred_id=0 会话：只有在启用凭据恰好一条时才认它。
	// 一旦管理员开始配第二条，老会话失效 —— 否则新建的凭据会对老会话敞开。
	g := newTestGate(t, baseCfg())
	addCred(t, g, codeCred(t, "web", "aaa", 8080))
	insertLegacySession(t, g, "203.0.113.30")

	if !g.RequiresAuth(8080, "") {
		t.Fatal("8080 在凭据范围内，应要求认证")
	}
	if _, allow, _ := g.Check(netip.MustParseAddr("203.0.113.30"), 8080, ""); !allow {
		t.Error("只有一条凭据时，旧会话应被认可")
	}

	// 加第二条凭据后，旧会话不再被认可。
	addCred(t, g, codeCred(t, "db", "bbb", 3306))
	if _, allow, _ := g.Check(netip.MustParseAddr("203.0.113.30"), 8080, ""); allow {
		t.Error("有多条凭据时，旧会话不该再被认可（否则新凭据对老会话敞开）")
	}
}

// insertLegacySession 直接往内存里塞一条 cred_id=0 的会话，模拟升级前的库状态。
func insertLegacySession(t *testing.T, g *Gate, ip string) {
	t.Helper()
	now := time.Now()
	e := now.Add(time.Hour)
	s := &model.AccessSession{IP: ip, CredID: 0, Method: "code", ExpiresAt: &e}
	if err := g.store.UpsertAccessSession(s); err != nil {
		t.Fatalf("写入旧会话失败: %v", err)
	}
	g.mu.Lock()
	g.session[sessionKey{IP: ip, CredID: 0}] = s
	g.mu.Unlock()
}

// fakeRecorder 只记录调用，不真的封禁。
type fakeRecorder struct {
	bans      int
	lastAddr  netip.Addr
	lastScope string
	lastPorts portrange.Set
	lastDur   time.Duration
	events    []*model.Event
}

func (f *fakeRecorder) BanAccess(addr netip.Addr, scope string, ports portrange.Set, reason string, dur time.Duration) error {
	f.bans++
	f.lastAddr = addr
	f.lastScope = scope
	f.lastPorts = ports
	f.lastDur = dur
	return nil
}

func (f *fakeRecorder) PushEvent(e *model.Event) { f.events = append(f.events, e) }
