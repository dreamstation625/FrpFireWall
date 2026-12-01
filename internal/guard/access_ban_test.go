package guard

import (
	"net/netip"
	"testing"
	"time"

	"github.com/dreamstation625/FrpFireWall/internal/model"
	"github.com/dreamstation625/FrpFireWall/internal/portrange"
)

func TestBanAccessScopesToGivenPorts(t *testing.T) {
	m := newTestManager(t)

	err := m.BanAccess(netip.MustParseAddr("203.0.113.50"), model.ScopeCustom, portrange.Ports(8080, 9100), "访问认证失败", time.Hour)
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}

	records, err := m.store.ActiveBans()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("应有 1 条封禁，实际 %d", len(records))
	}
	r := records[0]
	// 这是这个方法存在的原因：范围必须是 custom，绝不能是 all ——
	// 否则猜错访问码的人连 SSH 一起被关在门外。
	if r.Scope != model.ScopeCustom {
		t.Errorf("范围应为 custom，实际 %q", r.Scope)
	}
	if r.Ports != "8080,9100" {
		t.Errorf("端口应为 8080,9100，实际 %q", r.Ports)
	}
	if r.Source != model.SourceManual {
		t.Errorf("来源应记为人工（底层走 BanManual），实际 %q", r.Source)
	}
	if r.ExpiresAt == nil {
		t.Fatal("有效期应为 1 小时，不该是永久")
	}
	if left := time.Until(*r.ExpiresAt); left < 50*time.Minute || left > 70*time.Minute {
		t.Errorf("剩余时长异常: %v", left)
	}
}

func TestBanAccessRefusesWithoutPorts(t *testing.T) {
	m := newTestManager(t)

	// 没有端口就表达不出"只封这几个端口"。退化成全端口与这个方法的承诺相反，
	// 所以必须报错而不是悄悄扩大范围。
	if err := m.BanAccess(netip.MustParseAddr("203.0.113.51"), model.ScopeCustom, nil, "x", time.Hour); err == nil {
		t.Fatal("缺少端口时应报错")
	}
	records, _ := m.store.ActiveBans()
	if len(records) != 0 {
		t.Fatalf("报错时不应产生任何封禁，实际 %d 条", len(records))
	}
}

func TestBanAccessIsIdempotent(t *testing.T) {
	m := newTestManager(t)
	addr := netip.MustParseAddr("203.0.113.52")

	if err := m.BanAccess(addr, model.ScopeCustom, portrange.Ports(8080), "第一次", time.Hour); err != nil {
		t.Fatal(err)
	}
	// 重复触发（同一个 IP 又被封一次）不该报"已在封禁中"这种错 ——
	// 对调用方来说那只是同一条封禁。
	if err := m.BanAccess(addr, model.ScopeCustom, portrange.Ports(8080), "第二次", time.Hour); err != nil {
		t.Fatalf("重复封禁不应报错: %v", err)
	}
	records, _ := m.store.ActiveBans()
	if len(records) != 1 {
		t.Errorf("重复封禁不应新增记录，实际 %d 条", len(records))
	}
}

func TestBanDetailIsReadOnly(t *testing.T) {
	m := newTestManager(t)
	addr := netip.MustParseAddr("203.0.113.53")

	if detail, banned := m.BanDetail(addr); banned || detail != "" {
		t.Fatal("未封禁时不应报告封禁")
	}

	if _, err := m.BanManual(addr.String(), "测试", "test", 0, model.ScopeAll, nil); err != nil {
		t.Fatal(err)
	}

	// 连问两次：这是只读查询，不能像 judge 那样把频次窗口刷上去。
	// 如果它会计数，"被封的人不断重连"就会把自己的窗口越填越满，
	// 解封之后第一次连接立刻二次被封。
	for i := 0; i < 5; i++ {
		detail, banned := m.BanDetail(addr)
		if !banned {
			t.Fatal("应报告封禁中")
		}
		if detail == "" {
			t.Error("应给出带原因的说明")
		}
	}
	if n := len(m.windows); n != 0 {
		t.Errorf("只读查询不应写入任何频次窗口，实际 %d 个", n)
	}
}

func TestBanAccessFrpScopeNeedsNoPorts(t *testing.T) {
	m := newTestManager(t)

	// 「全部隧道」模式下列不出端口，用 frp 范围（仅 frps 那条链）。
	// 它不需要端口，也不该退化成全端口 —— 猜错访问码不该让 SSH 一起被关。
	if err := m.BanAccess(netip.MustParseAddr("203.0.113.54"), model.ScopeFrp, nil,
		"访问认证失败", time.Hour); err != nil {
		t.Fatalf("frp 范围不该要求端口: %v", err)
	}
	records, err := m.store.ActiveBans()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("应有 1 条封禁，实际 %d", len(records))
	}
	if records[0].Scope != model.ScopeFrp {
		t.Errorf("范围应为 frp，实际 %q", records[0].Scope)
	}
}

func TestBanAccessRejectsAllScope(t *testing.T) {
	m := newTestManager(t)

	// 传 all 进来会被压成 custom：这个方法绝不封全端口。
	// 没有端口 → 报错而不是悄悄封整台机器。
	if err := m.BanAccess(netip.MustParseAddr("203.0.113.55"), model.ScopeAll, nil,
		"x", time.Hour); err == nil {
		t.Fatal("没有端口的 custom 应报错，不能降级为全端口")
	}
	records, _ := m.store.ActiveBans()
	if len(records) != 0 {
		t.Errorf("报错时不应产生封禁，实际 %d 条", len(records))
	}
}
