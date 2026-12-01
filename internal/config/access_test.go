package config

import (
	"strings"
	"testing"

	"github.com/dreamstation625/FrpFireWall/internal/portrange"
)

func accessWith(t *testing.T) Config {
	t.Helper()
	c := Default()
	h, err := HashPassword("secret")
	if err != nil {
		t.Fatal(err)
	}
	c.Access.Enabled = true
	c.Access.Mode = AccessModeCode
	c.Access.CodeHash = h
	c.Access.Ports = portrange.Ports(8080)
	return *c
}

func TestAccessDefaults(t *testing.T) {
	d := Default().Access
	if d.Enabled {
		t.Error("访问认证默认关闭")
	}
	if d.Mode != AccessModeCode {
		t.Errorf("默认方式应为访问码，实际 %q", d.Mode)
	}
	if d.DurationHours != 7*24 {
		t.Errorf("默认有效期应为 7 天（168 小时），实际 %d", d.DurationHours)
	}
	if d.PortalListen != DefaultAccessPortalListen {
		t.Errorf("默认认证页监听应为 %q，实际 %q", DefaultAccessPortalListen, d.PortalListen)
	}
	if d.FailThreshold != DefaultAccessFailThreshold || d.FailWindowSeconds != DefaultAccessFailWindowSeconds {
		t.Errorf("默认失败阈值不正确: %+v", d)
	}
}

func TestAccessValidConfigPasses(t *testing.T) {
	c := accessWith(t)
	if err := c.Validate(); err != nil {
		t.Fatalf("合法配置不应报错: %v", err)
	}
}

func TestAccessEnabledWithoutAnyScopeIsRejected(t *testing.T) {
	// 三类覆盖（全部 / 端口 / 代理名）一个都没有 = 开了开关但什么都不管。
	c := accessWith(t)
	c.Access.Ports = nil
	c.Access.Proxies = nil
	c.Access.ProtectAll = false
	err := c.Validate()
	if err == nil {
		t.Fatal("没有任何保护对象时应报错")
	}
	// 报错必须说清楚"为什么不行"，否则用户只会以为是自己填错了格式。
	if !strings.Contains(err.Error(), "保护对象") {
		t.Errorf("报错应说明缺什么，实际 %q", err)
	}
}

func TestAccessEnabledWithOnlyProxiesPasses(t *testing.T) {
	// 只按代理名配也要能开启：随机端口 / 负载均衡组那类隧道没有端口可填。
	c := accessWith(t)
	c.Access.Ports = nil
	c.Access.Proxies = []string{"web"}
	if err := c.Validate(); err != nil {
		t.Fatalf("只填代理名应能开启: %v", err)
	}
}

func TestAccessProtectAllNeedsNoScope(t *testing.T) {
	c := accessWith(t)
	c.Access.Ports = nil
	c.Access.Proxies = nil
	c.Access.ProtectAll = true
	if err := c.Validate(); err != nil {
		t.Fatalf("全部隧道模式不该要求列表: %v", err)
	}
}

func TestProxyNamesNormalizedButCaseKept(t *testing.T) {
	// 去空、去重、保持顺序；大小写不动（frp 的代理名区分大小写）。
	c := accessWith(t)
	c.Access.Proxies = []string{" web ", "db", "web", "", "  ", "Web"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	got := c.Access.Proxies
	want := []string{"web", "db", "Web"}
	if len(got) != len(want) {
		t.Fatalf("归一化后应为 %v，实际 %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("第 %d 项应为 %q，实际 %q", i, want[i], got[i])
		}
	}
}

func TestAccessDisabledWithoutPortsIsAllowed(t *testing.T) {
	// 关闭状态下这些都是"草稿"，不该拦人 —— 用户可能先关掉开关再整理配置。
	c := Default()
	c.Access.Enabled = false
	c.Access.Ports = nil
	c.Access.CodeHash = ""
	if err := c.Validate(); err != nil {
		t.Errorf("关闭状态下空配置不应报错: %v", err)
	}
}

func TestAccessCodeModeRequiresCode(t *testing.T) {
	c := accessWith(t)
	c.Access.CodeHash = ""
	if err := c.Validate(); err == nil {
		t.Fatal("访问码模式必须要求访问码已设置")
	}
}

func TestAccessUserModeRequiresUserAndHash(t *testing.T) {
	c := accessWith(t)
	c.Access.Mode = AccessModeUser

	if err := c.Validate(); err == nil {
		t.Fatal("账号模式缺少用户名与密码应报错")
	}

	c.Access.AccessUser = "guest"
	if err := c.Validate(); err == nil {
		t.Fatal("账号模式缺少密码哈希应报错")
	}

	h, _ := HashPassword("pass123")
	c.Access.UserHash = h
	if err := c.Validate(); err != nil {
		t.Errorf("账号模式凭据齐全应通过: %v", err)
	}
}

func TestAccessInvalidModeRejected(t *testing.T) {
	c := accessWith(t)
	c.Access.Mode = "otp"
	if err := c.Validate(); err == nil {
		t.Fatal("未知认证方式应报错")
	}
}

func TestAccessNegativeValuesRejected(t *testing.T) {
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Access.DurationHours = -1 },
		func(c *Config) { c.Access.BanHours = -1 },
	} {
		c := accessWith(t)
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Error("负数应被拒绝")
		}
	}
}

func TestAccessZeroHoursMeansPermanent(t *testing.T) {
	// 0 是合法值（永久），不能被当成"没填"而回落成默认的 168。
	c := accessWith(t)
	c.Access.DurationHours = 0
	c.Access.BanHours = 0
	if err := c.Validate(); err != nil {
		t.Fatalf("0 应表示永久且合法: %v", err)
	}
	if c.Access.DurationHours != 0 || c.Access.BanHours != 0 {
		t.Error("0 不该被归一化改掉")
	}
}

func TestAccessSettingsRoundTrip(t *testing.T) {
	c := accessWith(t)
	c.Access.DurationHours = 72
	m := c.ToSettings()
	// 凭据不进 ToSettings：它由专用接口写入，混进来会被"整体保存配置"顺手清空。
	if _, ok := m[KeyAccessCodeHash]; ok {
		t.Error("凭据哈希不应出现在 ToSettings 里")
	}
	if _, ok := m[KeyAccessUserHash]; ok {
		t.Error("凭据哈希不应出现在 ToSettings 里")
	}
	// 但 FromSettings 必须读它 —— 否则重启后凭据丢失，已经设好密码的门户
	// 会悄悄变成"谁都不用密码"。
	m[KeyAccessCodeHash] = c.Access.CodeHash
	back, err := FromSettings(m)
	if err != nil {
		t.Fatalf("还原失败: %v", err)
	}
	if back.Access.CodeHash != c.Access.CodeHash {
		t.Error("凭据哈希应被还原")
	}
	if back.Access.DurationHours != 72 {
		t.Errorf("有效期应还原成 72，实际 %d", back.Access.DurationHours)
	}
	if back.Access.Ports.String() != "8080" {
		t.Errorf("端口应还原，实际 %q", back.Access.Ports.String())
	}
	if !back.Access.Enabled {
		t.Error("开关应还原为开启")
	}
}

func TestAccessMissingKeysFallBackToDefaults(t *testing.T) {
	// 升级上来的老库里没有任何 cfg.access.* 键：必须回落成"关闭 + 默认档位"，
	// 而不是报错让进程起不来。
	back, err := FromSettings(Default().ToSettings())
	if err != nil {
		t.Fatalf("空配置应能还原: %v", err)
	}
	if back.Access.Enabled {
		t.Error("缺键时应回落为关闭")
	}
	if back.Access.DurationHours != DefaultAccessDurationHours {
		t.Errorf("缺键时应回落为默认有效期，实际 %d", back.Access.DurationHours)
	}
}
