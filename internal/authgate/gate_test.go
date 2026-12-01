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

// newTestGate 建一个真实的 store（临时目录）与一条 AccessConfig。
// 不 mock store：会话落库与内存两份状态必须一致，这一点只有真库能验。
func newTestGate(t *testing.T, cfg config.AccessConfig) *Gate {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New(st, cfg, nil, nil)
}

func codeCfg(t *testing.T, code string) config.AccessConfig {
	t.Helper()
	h, err := config.HashPassword(code)
	if err != nil {
		t.Fatalf("生成哈希失败: %v", err)
	}
	return config.AccessConfig{
		Enabled:           true,
		Mode:              config.AccessModeCode,
		CodeHash:          h,
		Ports:             portrange.Ports(8080),
		DurationHours:     24,
		FailWindowSeconds: 600,
		FailThreshold:     3,
		BanHours:          1,
	}
}

func TestRequiresAuthByPort(t *testing.T) {
	g := newTestGate(t, codeCfg(t, "secret"))

	cases := []struct {
		port  int
		proxy string
		want  bool
	}{
		{8080, "", true},
		{8081, "", false},
		// 端口未知且没有代理名可匹配：这一维不成立，不该要求认证。
		// 这是"按端口配"的边界，界面上要写清楚。
		{0, "", false},
		{-1, "", false},
	}
	for _, c := range cases {
		if got := g.RequiresAuth(c.port, c.proxy); got != c.want {
			t.Errorf("RequiresAuth(%d, %q) = %v，期望 %v", c.port, c.proxy, got, c.want)
		}
	}
}

func TestRequiresAuthByProxyName(t *testing.T) {
	cfg := codeCfg(t, "secret")
	cfg.Ports = nil // 只按代理名
	cfg.Proxies = []string{"web", "db-admin"}
	g := newTestGate(t, cfg)

	// 代理名命中即要求认证，**不依赖端口**：这正是随机端口 / 负载均衡组
	// 那类隧道唯一能覆盖的方式（端口学不到，永远是 0）。
	if !g.RequiresAuth(0, "web") {
		t.Error("代理名命中时，端口未知也应要求认证")
	}
	if !g.RequiresAuth(55555, "db-admin") {
		t.Error("代理名命中时，端口不在列表里也应要求认证")
	}
	// 精确匹配：web 不能顺带命中 web-10。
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

func TestRequiresAuthPortAndProxyAreUnion(t *testing.T) {
	cfg := codeCfg(t, "secret")
	cfg.Ports = portrange.Ports(8080)
	cfg.Proxies = []string{"web"}
	g := newTestGate(t, cfg)

	// 命中任一即可 —— 端口与代理名是并集，不是交集。
	if !g.RequiresAuth(8080, "other") {
		t.Error("端口命中就应要求认证")
	}
	if !g.RequiresAuth(9999, "web") {
		t.Error("代理名命中就应要求认证")
	}
	if g.RequiresAuth(9999, "other") {
		t.Error("两者都不命中时不应要求认证")
	}
}

func TestRequiresAuthProtectAllOverridesLists(t *testing.T) {
	cfg := codeCfg(t, "secret")
	cfg.Ports = nil
	cfg.Proxies = nil
	cfg.ProtectAll = true
	g := newTestGate(t, cfg)

	// 「全部隧道」打开后，任何端口、任何代理名都要认证 ——
	// 包括端口未知的那种（这一档正是为随机端口 / 负载均衡组准备的）。
	for _, c := range []struct {
		port  int
		proxy string
	}{{8080, ""}, {0, ""}, {55555, "whatever"}} {
		if !g.RequiresAuth(c.port, c.proxy) {
			t.Errorf("ProtectAll 下 RequiresAuth(%d, %q) 应为 true", c.port, c.proxy)
		}
	}
}

func TestRequiresAuthFalseWhenDisabled(t *testing.T) {
	cfg := codeCfg(t, "secret")
	cfg.Enabled = false
	cfg.ProtectAll = true
	g := newTestGate(t, cfg)

	// 开关关掉之后一律不要求认证，哪怕 ProtectAll 还开着。
	// 否则"关掉开关"会出现"有人还在被拦"的半开状态。
	if g.RequiresAuth(8080, "web") {
		t.Error("关闭总开关后不应再要求认证")
	}
}

func TestAuthenticateGrantsSessionAndPersists(t *testing.T) {
	g := newTestGate(t, codeCfg(t, "secret"))
	addr := netip.MustParseAddr("203.0.113.7")

	res := g.Authenticate(addr, "secret", "", "")
	if !res.Allow {
		t.Fatalf("正确的访问码应通过，实际被拒：%s", res.Reason)
	}
	if res.Session == nil || res.Session.IP != "203.0.113.7" {
		t.Fatalf("通过的会话不正确: %+v", res.Session)
	}
	if res.Session.ExpiresAt == nil {
		t.Fatal("有效期 24 小时应写出到期时间")
	}
	// 到期时间应落在 23~25 小时之间（避免对时钟精度做假设）。
	left := time.Until(*res.Session.ExpiresAt)
	if left < 23*time.Hour || left > 25*time.Hour {
		t.Errorf("剩余有效期异常: %v", left)
	}

	// 内存里能查到，库里也要有（重启恢复靠它）。
	if _, ok := g.Session(addr.String()); !ok {
		t.Error("内存里应有该会话")
	}
	row, err := g.store.AccessSession(addr.String())
	if err != nil {
		t.Fatalf("查库失败: %v", err)
	}
	if row == nil {
		t.Fatal("会话没有落库")
	}
	if row.Method != "code" {
		t.Errorf("认证方式应记为 code，实际 %q", row.Method)
	}

	_, allow, _ := g.Check(addr, 8080, "")
	if !allow {
		t.Error("已认证的来源访问受保护端口应放行")
	}
}

func TestAuthenticateRejectsWrongCode(t *testing.T) {
	g := newTestGate(t, codeCfg(t, "secret"))
	addr := netip.MustParseAddr("203.0.113.8")

	res := g.Authenticate(addr, "wrong", "", "")
	if res.Allow {
		t.Fatal("错误的访问码不应通过")
	}
	if res.Reason == "" {
		t.Error("拒绝时应给出原因")
	}
	if _, ok := g.Session(addr.String()); ok {
		t.Error("失败不应产生会话")
	}
}

func TestAuthenticateRejectsWhenDisabled(t *testing.T) {
	cfg := codeCfg(t, "secret")
	cfg.Enabled = false
	g := newTestGate(t, cfg)

	res := g.Authenticate(netip.MustParseAddr("203.0.113.9"), "secret", "", "")
	if res.Allow {
		t.Fatal("总开关关闭时不应通过任何认证")
	}
}

func TestModeMismatchDoesNotFallBackToCode(t *testing.T) {
	// 切成账号模式之后，遗留的访问码不能继续用 —— 否则"换方式"等于没换。
	h, err := config.HashPassword("secret")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.AccessConfig{
		Enabled:       true,
		Mode:          config.AccessModeUser,
		CodeHash:      h, // 遗留的访问码
		AccessUser:    "guest",
		UserHash:      h,
		Ports:         portrange.Ports(8080),
		FailThreshold: 3,
		BanHours:      1,
	}
	g := newTestGate(t, cfg)
	addr := netip.MustParseAddr("203.0.113.10")

	if res := g.Authenticate(addr, "secret", "", ""); res.Allow {
		t.Fatal("账号模式下只提交访问码不应通过")
	}
	if res := g.Authenticate(addr, "", "guest", "wrong"); res.Allow {
		t.Fatal("账号模式下错误密码不应通过")
	}
	if res := g.Authenticate(addr, "", "guest", "secret"); !res.Allow {
		t.Fatalf("账号模式下正确凭据应通过，实际：%s", res.Reason)
	}
}

func TestUsernameComparisonIsCaseInsensitive(t *testing.T) {
	h, _ := config.HashPassword("pass123")
	cfg := config.AccessConfig{
		Enabled:       true,
		Mode:          config.AccessModeUser,
		AccessUser:    "Guest",
		UserHash:      h,
		Ports:         portrange.Ports(8080),
		FailThreshold: 5,
	}
	g := newTestGate(t, cfg)

	res := g.Authenticate(netip.MustParseAddr("203.0.113.11"), "", "guest", "pass123")
	if !res.Allow {
		t.Fatalf("用户名大小写不同也应通过，实际：%s", res.Reason)
	}
}

func TestFailThresholdTriggersBanOnceAndResets(t *testing.T) {
	rec := &fakeRecorder{}
	g := newTestGate(t, codeCfg(t, "secret"))
	g.rec = rec
	addr := netip.MustParseAddr("203.0.113.12")

	// 阈值 3：前两次不封，第三次封。
	for i := 0; i < 2; i++ {
		if r := g.Authenticate(addr, "bad", "", ""); r.Banned {
			t.Fatalf("第 %d 次失败不应触发封禁", i+1)
		}
	}
	if rec.bans != 0 {
		t.Fatalf("未达阈值时不应请求封禁，实际 %d 次", rec.bans)
	}

	r := g.Authenticate(addr, "bad", "", "")
	if !r.Banned {
		t.Fatal("第 3 次失败应触发封禁")
	}
	if rec.bans != 1 {
		t.Fatalf("应请求封禁 1 次，实际 %d", rec.bans)
	}
	if rec.lastPorts.String() != "8080" {
		t.Errorf("封禁端口应为受保护端口 8080，实际 %q", rec.lastPorts.String())
	}
	if rec.lastScope != model.ScopeCustom {
		t.Errorf("按端口配认证时应封 custom 范围，实际 %q", rec.lastScope)
	}
	if rec.lastDur != time.Hour {
		t.Errorf("封禁时长应为 1 小时，实际 %v", rec.lastDur)
	}

	// 触发之后计数清零：否则后续每一次失败都会再封一次，事件日志会被刷满。
	if r := g.Authenticate(addr, "bad", "", ""); r.Banned {
		t.Error("封禁后计数已清零，下一次失败不应再立即触发")
	}
	if rec.bans != 1 {
		t.Errorf("封禁请求不应重复，实际 %d 次", rec.bans)
	}
}

func TestSuccessClearsFailureCount(t *testing.T) {
	rec := &fakeRecorder{}
	g := newTestGate(t, codeCfg(t, "secret"))
	g.rec = rec
	addr := netip.MustParseAddr("203.0.113.13")

	// 两次失败攒到阈值前，然后成功一次把计数清掉。
	g.Authenticate(addr, "bad", "", "")
	g.Authenticate(addr, "bad", "", "")
	if res := g.Authenticate(addr, "secret", "", ""); !res.Allow {
		t.Fatalf("正确访问码应通过：%s", res.Reason)
	}
	// 清掉之后再错两次也不该封（如果没清，这两次就正好到阈值）。
	g.Authenticate(addr, "bad", "", "")
	if r := g.Authenticate(addr, "bad", "", ""); r.Banned {
		t.Error("认证成功应清零失败计数，之后两次失败不应触发封禁")
	}
	if rec.bans != 0 {
		t.Errorf("不应有封禁请求，实际 %d 次", rec.bans)
	}
}

func TestGrantIsIdempotentByIP(t *testing.T) {
	g := newTestGate(t, codeCfg(t, "secret"))
	addr := netip.MustParseAddr("203.0.113.14")

	if r := g.Authenticate(addr, "secret", "", ""); !r.Allow {
		t.Fatal("首次认证应通过")
	}
	// 再认证一次 = 续期，不是叠一条新记录。
	if r := g.Authenticate(addr, "secret", "", ""); !r.Allow {
		t.Fatal("重复认证应通过")
	}
	rows, err := g.store.AccessSessions()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("同一 IP 应只有一条会话，实际 %d 条", len(rows))
	}
}

func TestExpiredSessionDoesNotAllow(t *testing.T) {
	cfg := codeCfg(t, "secret")
	cfg.DurationHours = 1
	g := newTestGate(t, cfg)
	addr := netip.MustParseAddr("203.0.113.15")

	if r := g.Authenticate(addr, "secret", "", ""); !r.Allow {
		t.Fatal("认证应通过")
	}
	// 直接把内存里的到期时间改到过去，模拟自然过期（不 sleep 一小时）。
	g.mu.Lock()
	past := time.Now().Add(-time.Minute)
	g.sessions[addr.String()].ExpiresAt = &past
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

func TestPermanentDuration(t *testing.T) {
	cfg := codeCfg(t, "secret")
	cfg.DurationHours = 0
	g := newTestGate(t, cfg)
	addr := netip.MustParseAddr("203.0.113.16")

	res := g.Authenticate(addr, "secret", "", "")
	if !res.Allow {
		t.Fatal("认证应通过")
	}
	if res.Session.ExpiresAt != nil {
		t.Error("有效期 0 应表示永久，ExpiresAt 必须为 nil")
	}
	if st := g.Stats(); st.Permanent != 1 || st.Sessions != 1 {
		t.Errorf("统计不正确: %+v", st)
	}
	// 永久会话不会被过期清理带走。
	if n := g.PurgeExpired(); n != 0 {
		t.Errorf("永久会话不应被清理，实际清掉 %d 条", n)
	}
}

func TestPurgeExpiredRemovesRows(t *testing.T) {
	g := newTestGate(t, codeCfg(t, "secret"))
	addr := netip.MustParseAddr("203.0.113.17")
	if r := g.Authenticate(addr, "secret", "", ""); !r.Allow {
		t.Fatal("认证应通过")
	}
	g.mu.Lock()
	past := time.Now().Add(-time.Minute)
	g.sessions[addr.String()].ExpiresAt = &past
	g.mu.Unlock()

	if n := g.PurgeExpired(); n != 1 {
		t.Fatalf("应清掉 1 条过期会话，实际 %d", n)
	}
	if _, ok := g.Session(addr.String()); ok {
		t.Error("清理后内存里不应还有该会话")
	}
	row, err := g.store.AccessSession(addr.String())
	if err != nil {
		t.Fatal(err)
	}
	if row != nil {
		t.Error("清理后库里不应还有该会话")
	}
}

func TestLoadRestoresAndDropsExpired(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	future := time.Now().Add(time.Hour)
	past := time.Now().Add(-time.Hour)
	rows := []model.AccessSession{
		{IP: "198.51.100.1", ExpiresAt: &future, Method: "code"},
		{IP: "198.51.100.2", ExpiresAt: &past, Method: "code"},
		{IP: "198.51.100.3", Method: "user", User: "guest"},
	}
	for i := range rows {
		if err := st.UpsertAccessSession(&rows[i]); err != nil {
			t.Fatal(err)
		}
	}

	g := New(st, codeCfg(t, "secret"), nil, nil)
	if err := g.Load(); err != nil {
		t.Fatalf("恢复失败: %v", err)
	}
	if _, ok := g.Session("198.51.100.1"); !ok {
		t.Error("未过期的会话应被恢复")
	}
	if _, ok := g.Session("198.51.100.2"); ok {
		t.Error("已过期的会话不应被恢复")
	}
	if _, ok := g.Session("198.51.100.3"); !ok {
		t.Error("永久会话（ExpiresAt 为 nil）应被恢复")
	}
	// 过期行顺手从库里删掉。
	if row, _ := st.AccessSession("198.51.100.2"); row != nil {
		t.Error("过期行应在 Load 时被清掉")
	}
}

func TestRevoke(t *testing.T) {
	g := newTestGate(t, codeCfg(t, "secret"))
	addr := netip.MustParseAddr("203.0.113.18")
	if r := g.Authenticate(addr, "secret", "", ""); !r.Allow {
		t.Fatal("认证应通过")
	}
	if err := g.Revoke(addr.String()); err != nil {
		t.Fatal(err)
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
	g := newTestGate(t, codeCfg(t, "secret"))
	addr := netip.MustParseAddr("203.0.113.19")

	required, allow, _ := g.Check(addr, 9999, "")
	if required {
		t.Error("不在集合里的端口不应要求认证")
	}
	if !allow {
		t.Error("不要求认证的端口必须放行")
	}
}

func TestPortalHintNeverEmitsWildcardHost(t *testing.T) {
	cfg := codeCfg(t, "secret")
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

func TestProtectAllBansFrpScope(t *testing.T) {
	// 「全部隧道」模式下列不出具体端口，封禁要落在 frp 上（只挡 frps 那条链），
	// 而不是退化成"没端口就不封"或"干脆全端口"。
	cfg := codeCfg(t, "secret")
	cfg.Ports = nil
	cfg.ProtectAll = true
	rec := &fakeRecorder{}
	g := newTestGate(t, cfg)
	g.rec = rec
	addr := netip.MustParseAddr("203.0.113.30")

	for i := 0; i < cfg.FailThreshold; i++ {
		g.Authenticate(addr, "bad", "", "")
	}
	if rec.bans != 1 {
		t.Fatalf("应触发一次封禁，实际 %d", rec.bans)
	}
	if rec.lastScope != model.ScopeFrp {
		t.Errorf("ProtectAll 下应封 frp 范围，实际 %q", rec.lastScope)
	}
	if len(rec.lastPorts) != 0 {
		t.Errorf("frp 范围不该带具体端口，实际 %v", rec.lastPorts)
	}
}
