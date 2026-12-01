package authgate

import (
	"net/netip"
	"testing"
	"time"

	"github.com/dreamstation625/FrpFireWall/internal/model"
	"github.com/dreamstation625/FrpFireWall/internal/portrange"
	"github.com/dreamstation625/FrpFireWall/internal/store"
)

// 持有有效授权 → HasValidGrant 为 true；未授权 → false。
func TestHasValidGrant(t *testing.T) {
	g := newTestGate(t, baseCfg())
	cred := &model.AccessCredential{
		Name: "web", Type: model.CredCode, SecretHash: hashOf(t, "secret1"),
		Ports: portrange.SetType("8080"), DurationHours: 24, Enabled: true,
	}
	if err := g.store.SaveAccessCredential(cred); err != nil {
		t.Fatal(err)
	}
	if err := g.ReloadCredentials(); err != nil {
		t.Fatal(err)
	}

	addr := netip.MustParseAddr("203.0.113.9")
	if g.HasValidGrant(addr) {
		t.Error("认证之前不该有授权")
	}

	if _, err := g.Grant(addr, cred, "web", "", ""); err != nil {
		t.Fatal(err)
	}
	if !g.HasValidGrant(addr) {
		t.Error("Grant 之后应当有有效授权")
	}

	// 别的 IP 不该沾光。
	if g.HasValidGrant(netip.MustParseAddr("198.51.100.7")) {
		t.Error("另一个地址不该被算作已授权")
	}
}

// 总开关关掉时 HasValidGrant 恒为 false —— 关掉认证就不存在"授权"这回事。
func TestHasValidGrantWhenDisabled(t *testing.T) {
	cfg := baseCfg()
	cfg.Enabled = false
	g := newTestGate(t, cfg)

	if g.HasValidGrant(netip.MustParseAddr("203.0.113.9")) {
		t.Error("认证关闭时不该报告有任何授权")
	}
}

// 授权过期后不再豁免。
func TestHasValidGrantExpires(t *testing.T) {
	g := newTestGate(t, baseCfg())
	cred := &model.AccessCredential{
		Name: "short", Type: model.CredCode, SecretHash: hashOf(t, "s1"),
		Ports: portrange.SetType("8080"), DurationHours: 1, Enabled: true,
	}
	if err := g.store.SaveAccessCredential(cred); err != nil {
		t.Fatal(err)
	}
	if err := g.ReloadCredentials(); err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("203.0.113.9")
	if _, err := g.Grant(addr, cred, "short", "", ""); err != nil {
		t.Fatal(err)
	}
	if !g.HasValidGrant(addr) {
		t.Fatal("刚授权应当有效")
	}

	// 把会话的到期时间拨到过去，模拟过期。
	g.mu.Lock()
	for k, s := range g.session {
		past := time.Now().Add(-time.Minute)
		s.ExpiresAt = &past
		g.session[k] = s
	}
	g.mu.Unlock()

	if g.HasValidGrant(addr) {
		t.Error("授权过期后不该再豁免")
	}
}

// 已持有授权时，认证页反复填错也不会被封。
//
// 场景：访客已经从一个入口认证过，之后又去试另一条凭据的码（或者管理员在测试）。
// 让他被自己的失败累加封掉，等于"已经进来的人试错几次反而被踢出去"。
func TestRecordFailureSkipsBanWhenGranted(t *testing.T) {
	rec := &fakeRecorder{}
	g := New(newTestStore(t), baseCfg(), rec, nil) // FailThreshold = 3
	cred := &model.AccessCredential{
		Name: "web", Type: model.CredCode, SecretHash: hashOf(t, "secret1"),
		Ports: portrange.SetType("8080"), DurationHours: 24, Enabled: true,
	}
	if err := g.store.SaveAccessCredential(cred); err != nil {
		t.Fatal(err)
	}
	if err := g.ReloadCredentials(); err != nil {
		t.Fatal(err)
	}

	addr := netip.MustParseAddr("203.0.113.9")
	// 先让它有一个有效授权（用同一个来源）。
	if _, err := g.Grant(addr, cred, "web", "", ""); err != nil {
		t.Fatal(err)
	}

	// 连续失败，超过阈值 3 次。
	for i := 0; i < 6; i++ {
		r := g.Authenticate(addr, "code", "wrong-code", "", "")
		if r.Banned {
			t.Fatalf("第 %d 次失败就被封了，持有有效授权时不该封", i+1)
		}
	}
	if rec.bans != 0 {
		t.Errorf("持有有效授权时不该调用封禁，实际 %d 次", rec.bans)
	}
}

// 反过来：没有授权的来源，失败到达阈值就该封。
func TestRecordFailureBansWithoutGrant(t *testing.T) {
	rec := &fakeRecorder{}
	g := New(newTestStore(t), baseCfg(), rec, nil) // FailThreshold = 3
	cred := &model.AccessCredential{
		Name: "web", Type: model.CredCode, SecretHash: hashOf(t, "secret1"),
		Ports: portrange.SetType("8080"), DurationHours: 24, Enabled: true,
	}
	if err := g.store.SaveAccessCredential(cred); err != nil {
		t.Fatal(err)
	}
	if err := g.ReloadCredentials(); err != nil {
		t.Fatal(err)
	}

	addr := netip.MustParseAddr("198.51.100.7")
	var banned bool
	for i := 0; i < 4; i++ {
		if r := g.Authenticate(addr, "code", "wrong-code", "", ""); r.Banned {
			banned = true
			break
		}
	}
	if !banned {
		t.Error("未持有授权的来源连续失败，应当被封")
	}
	if rec.bans == 0 {
		t.Error("应当调用过封禁，实际 0 次")
	}
}

// newTestStore 建一个临时库。
func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}
