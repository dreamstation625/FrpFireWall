package frpsplugin

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/dreamstation625/FrpFireWall/internal/authgate"
	"github.com/dreamstation625/FrpFireWall/internal/config"
	"github.com/dreamstation625/FrpFireWall/internal/guard"
	"github.com/dreamstation625/FrpFireWall/internal/model"
	"github.com/dreamstation625/FrpFireWall/internal/portrange"
	"github.com/dreamstation625/FrpFireWall/internal/store"
)

// accessServer 建一个挂了访问认证的真插件服务（真实 SQLite + 真 guard，
// 只是不下发系统防火墙规则）。
func accessServer(t *testing.T) (*Server, *store.Store, *authgate.Gate) {
	t.Helper()
	return accessServerWith(t, nil, false)
}

// accessServerWith 让用例自定义**凭据的适用范围**。
//
// mutate 作用在凭据上（不再是全局配置）：范围与有效期都属于单条凭据，
// 全局只剩开关与失败策略。
func accessServerWith(t *testing.T, mutate func(*model.AccessCredential), protectAll bool) (*Server, *store.Store, *authgate.Gate) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	p, err := st.GetPolicy()
	if err != nil {
		t.Fatal(err)
	}
	// 阈值压到 2，这样"未认证的连接不计入频控"这件事能被测出来：
	// 如果它们被计数，第 3 条连接就会因为频控被拒，而拒因文案不同。
	p.Threshold = 2
	p.WindowSeconds = 60
	p.RateLimitEnabled = false
	p.BanGranularity = "ip"
	if err = st.SavePolicy(p); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Default()
	cfg.Guard.Enabled = false
	mgr := guard.New(cfg, st, nil, nil, log)
	if err = mgr.Refresh(); err != nil {
		t.Fatal(err)
	}

	h, err := config.HashPassword("secret")
	if err != nil {
		t.Fatal(err)
	}
	acfg := config.AccessConfig{
		Enabled:           true,
		FailWindowSeconds: 600,
		FailThreshold:     3,
		BanHours:          1,
		PortalListen:      "0.0.0.0:7931",
	}
	cred := &model.AccessCredential{
		Name: "web", Type: model.CredCode, SecretHash: h,
		Ports:         portrange.SetType("8080"),
		DurationHours: 24, Enabled: true, ProtectAll: protectAll,
	}
	if mutate != nil {
		mutate(cred)
	}
	if err := st.SaveAccessCredential(cred); err != nil {
		t.Fatal(err)
	}
	gate := authgate.New(st, acfg, mgr, log)
	if err := gate.Load(); err != nil {
		t.Fatalf("加载凭据失败: %v", err)
	}

	s := New("127.0.0.1:9100", "/frps/handler", mgr, log, func() bool { return false }).WithGate(gate)
	return s, st, gate
}

func TestPluginRejectsUnauthenticatedConnOnProtectedPort(t *testing.T) {
	s, _, gate := accessServer(t)
	registerTCP(t, s, "web-a", "s1", 8080)

	r := pluginCall(t, s, opNewUserConn, portUserConn("web-a", "s1", "203.0.113.7:40000"))
	if !r.Reject {
		t.Fatal("未认证来源访问受保护端口应被拒绝")
	}
	// 拒绝文案必须告诉用户去哪里认证，否则 frpc 那边只会看到一句"被拦截"。
	if !contains(r.RejectReason, "认证") {
		t.Errorf("拒绝原因应提示认证，实际 %q", r.RejectReason)
	}
	if !contains(r.RejectReason, ":7931") {
		t.Errorf("拒绝原因应带上认证页端口，实际 %q", r.RejectReason)
	}

	// 认证之后再连同一个端口就应该放行。
	if res := gate.Authenticate(netip.MustParseAddr("203.0.113.7"), authgate.MethodCode, "secret", "", ""); !res.Allow {
		t.Fatalf("认证应通过：%s", res.Reason)
	}
	if r := pluginCall(t, s, opNewUserConn, portUserConn("web-a", "s1", "203.0.113.7:40001")); r.Reject {
		t.Fatalf("已认证来源应放行，实际被拒：%s", r.RejectReason)
	}
}

func TestPluginIgnoresPortsOutsideAccessList(t *testing.T) {
	s, _, _ := accessServer(t)
	registerTCP(t, s, "ssh", "s2", 2222)

	// 不在认证端口集合里的端口不受影响 —— 这正是"只给 Web 面板加一道门、
	// 不动 SSH"的用法。
	if r := pluginCall(t, s, opNewUserConn, portUserConn("ssh", "s2", "203.0.113.8:40000")); r.Reject {
		t.Fatalf("非受保护端口不应被认证拦截，实际：%s", r.RejectReason)
	}
}

func TestUnauthenticatedConnDoesNotConsumeRateWindow(t *testing.T) {
	s, st, _ := accessServer(t)
	registerTCP(t, s, "web-a", "s3", 8080)

	// 连续 10 条未认证连接。策略阈值是 2 —— 如果这些连接被计入频控窗口，
	// 第 3 条起就会因为"频次超限"被封，而那会让正常访客打开一个页面就被封掉。
	for i := 0; i < 10; i++ {
		r := pluginCall(t, s, opNewUserConn, portUserConn("web-a", "s3", "203.0.113.9:40000"))
		if !r.Reject {
			t.Fatal("未认证来源应始终被拒")
		}
		if contains(r.RejectReason, "封禁") || contains(r.RejectReason, "频次") {
			t.Fatalf("第 %d 条未认证连接被按频控处理了：%s", i+1, r.RejectReason)
		}
	}
	bans, err := st.ActiveBans()
	if err != nil {
		t.Fatal(err)
	}
	if len(bans) != 0 {
		t.Fatalf("未认证的连接不应触发频控封禁，实际有 %d 条封禁", len(bans))
	}
}

func TestPluginRejectsWhenBanned(t *testing.T) {
	s, _, _ := accessServer(t)
	registerTCP(t, s, "web-a", "s4", 8080)

	// 人工封禁后，连接应拿到"被封禁"的答复，而不是"去认证页"
	// —— 后者会把人引到一个他永远过不去的流程上。
	if _, err := s.mgr.BanManual("203.0.113.10", "测试封禁", "test", 0,
		"all", nil); err != nil {
		t.Fatal(err)
	}
	r := pluginCall(t, s, opNewUserConn, portUserConn("web-a", "s4", "203.0.113.10:40000"))
	if !r.Reject {
		t.Fatal("被封禁的地址应被拒绝")
	}
	if contains(r.RejectReason, "认证页") || contains(r.RejectReason, "访问认证") {
		t.Errorf("被封禁时应说明封禁，不该引导去认证页，实际 %q", r.RejectReason)
	}
	if !contains(r.RejectReason, "封禁") {
		t.Errorf("拒绝原因应说明封禁，实际 %q", r.RejectReason)
	}
}

func TestPluginWithoutGateAllowsEverything(t *testing.T) {
	// gate 为 nil 时必须完全不影响判定（功能未接入的状态）。
	s, _ := proxyRuleServer(t, false, true, false)
	registerTCP(t, s, "web-a", "s5", 8080)
	if r := pluginCall(t, s, opNewUserConn, portUserConn("web-a", "s5", "203.0.113.11:40000")); r.Reject {
		t.Fatalf("未接入访问认证时不应拦截，实际：%s", r.RejectReason)
	}
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexOf(s, sub) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// 随机端口（remotePort = 0）的隧道在 NewProxy 时学不到端口，端口维度永远是 0。
// 这类隧道只能靠代理名覆盖 —— 这正是把代理名加进来的原因。
func TestPluginProtectsRandomPortProxyByName(t *testing.T) {
	s, _, gate := accessServerWith(t, func(c *model.AccessCredential) {
		c.Ports = ""
		c.Proxies = []string{"web"}
	}, false)

	// 随机端口：remotePort 传 0，RegisterProxyPort 会标记为"未申报有效端口"。
	r := pluginCall(t, s, opNewProxy, newProxyContent{
		User: userInfo{User: "user", RunID: "rnd"}, ProxyName: "web", ProxyType: "tcp", RemotePort: 0,
	})
	if r.Reject {
		t.Fatal("注册随机端口代理不应被拦")
	}
	if got := s.mgr.ResolveProxyPort("user", "rnd", "web", "tcp"); got != 0 {
		t.Fatalf("随机端口的端口应为 0（未知），实际 %d", got)
	}

	// 未认证 → 必须被拒，尽管端口未知。
	if r := pluginCall(t, s, opNewUserConn, portUserConn("web", "rnd", "203.0.113.20:40000")); !r.Reject {
		t.Fatal("代理名命中时，端口未知也必须要求认证")
	}

	// 认证之后放行。
	if res := gate.Authenticate(netip.MustParseAddr("203.0.113.20"), authgate.MethodCode, "secret", "", ""); !res.Allow {
		t.Fatalf("认证应通过：%s", res.Reason)
	}
	if r := pluginCall(t, s, opNewUserConn, portUserConn("web", "rnd", "203.0.113.20:40001")); r.Reject {
		t.Fatalf("已认证后应放行，实际被拒：%s", r.RejectReason)
	}
}

func TestPluginProtectAllBlocksEverything(t *testing.T) {
	s, _, _ := accessServerWith(t, nil, true)

	// 两个完全不同的隧道，一个是固定端口一个是随机端口，都要认证。
	registerTCP(t, s, "web-a", "a1", 8080)
	pluginCall(t, s, opNewProxy, newProxyContent{
		User: userInfo{User: "user", RunID: "a2"}, ProxyName: "rnd", ProxyType: "tcp", RemotePort: 0,
	})

	for _, c := range []newUserConnContent{
		portUserConn("web-a", "a1", "198.51.100.30:40000"),
		portUserConn("rnd", "a2", "198.51.100.30:40001"),
	} {
		if r := pluginCall(t, s, opNewUserConn, c); !r.Reject {
			t.Errorf("全部隧道模式下 %s 应被拒", c.ProxyName)
		}
	}
}

func TestPluginPortAndProxyUnion(t *testing.T) {
	// 端口与代理名同时配：命中任一即要求认证。
	s, _, _ := accessServerWith(t, func(c *model.AccessCredential) {
		c.Ports = portrange.SetType("8080")
		c.Proxies = []string{"db"}
	}, false)

	registerTCP(t, s, "web", "u1", 8080) // 端口命中
	registerTCP(t, s, "db", "u2", 9999)  // 代理名命中

	if r := pluginCall(t, s, opNewUserConn, portUserConn("web", "u1", "198.51.100.31:40000")); !r.Reject {
		t.Error("端口命中应要求认证")
	}
	if r := pluginCall(t, s, opNewUserConn, portUserConn("db", "u2", "198.51.100.32:40000")); !r.Reject {
		t.Error("代理名命中应要求认证")
	}
	// 两者都不命中 → 不受影响。
	registerTCP(t, s, "ssh", "u3", 2222)
	if r := pluginCall(t, s, opNewUserConn, portUserConn("ssh", "u3", "198.51.100.33:40000")); r.Reject {
		t.Errorf("都不命中的隧道不该被拦：%s", r.RejectReason)
	}
}
