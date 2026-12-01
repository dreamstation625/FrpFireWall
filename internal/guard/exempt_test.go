package guard

import (
	"net/netip"
	"testing"

	"github.com/dreamstation625/FrpFireWall/internal/model"
)

// 持有有效访问认证授权的来源，不因**频控**被封。
func TestAuthExemptSkipsRateBan(t *testing.T) {
	m := newTestManager(t)
	addr := netip.MustParseAddr("203.0.113.9")
	m.SetAuthExempt(func(a netip.Addr) bool { return a == addr })

	m.triggerBan(addr, model.SourceAuto, "频次超限", "", "", nil, []int64{600}, "")

	if len(m.Bans()) != 0 {
		t.Errorf("持有授权时不该被封，实际封了 %d 条", len(m.Bans()))
	}
}

// 没授权的来源照封 —— 豁免不能变成"全站不封"。
func TestAuthExemptDoesNotAffectOthers(t *testing.T) {
	m := newTestManager(t)
	exempt := netip.MustParseAddr("203.0.113.9")
	m.SetAuthExempt(func(a netip.Addr) bool { return a == exempt })

	m.triggerBan(netip.MustParseAddr("198.51.100.7"), model.SourceAuto, "频次超限", "", "", nil, []int64{600}, "")

	if len(m.Bans()) != 1 {
		t.Errorf("未持有授权的来源应当照封，实际 %d 条", len(m.Bans()))
	}
}

// **关键边界**：豁免只对 SourceAuto 生效。
//
// GeoIP 名单与细分规则的「命中即拦截」是管理员明确的意图，
// 如果也被豁免，就等于"认证一次就能绕过所有地域封锁与拦截规则"，
// 那与白名单无异 —— 而白名单该由人显式加。
func TestAuthExemptDoesNotSkipGeoOrRuleBan(t *testing.T) {
	cases := []struct {
		name   string
		source string
	}{
		{"地区名单命中", model.SourceGeoIP},
		{"细分规则命中即拦截", model.SourceRule},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := newTestManager(t)
			addr := netip.MustParseAddr("203.0.113.9")
			m.SetAuthExempt(func(a netip.Addr) bool { return true })

			m.triggerBan(addr, c.source, "测试原因", "", "", nil, []int64{600}, "acl:1")

			if len(m.Bans()) != 1 {
				t.Errorf("source=%s 不该被频控豁免波及，实际封禁 %d 条", c.source, len(m.Bans()))
			}
		})
	}
}

// 未注入回调时行为与改动前一致（不豁免）。
// 这条防的是"SetAuthExempt 忘了调"导致静默全站豁免。
func TestWithoutAuthExemptBansNormally(t *testing.T) {
	m := newTestManager(t)
	m.triggerBan(netip.MustParseAddr("203.0.113.9"), model.SourceAuto, "频次超限", "", "", nil, []int64{600}, "")

	if len(m.Bans()) != 1 {
		t.Errorf("未注入豁免回调时应照封，实际 %d 条", len(m.Bans()))
	}
}

// 豁免时仍要留下痕迹，否则"这个人怎么一直没被封"在日志里查不到。
func TestAuthExemptLeavesEvent(t *testing.T) {
	m := newTestManager(t)
	addr := netip.MustParseAddr("203.0.113.9")
	m.SetAuthExempt(func(a netip.Addr) bool { return a == addr })

	m.triggerBan(addr, model.SourceAuto, "频次超限", "user1", "web", nil, []int64{600}, "")

	// 事件是异步写的，直接读队列。
	var found bool
	for i := 0; i < 8; i++ {
		select {
		case e := <-m.eventCh:
			if e.Category == model.EvtObserved &&
				e.IP == addr.String() && e.ProxyName == "web" {
				found = true
			}
		default:
			break
		}
		if found {
			break
		}
	}
	if !found {
		t.Error("豁免时应写一条事件说明原因，否则无从排查")
	}
}
