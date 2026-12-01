package config

import (
	"strings"
	"testing"
)

func TestAccessDefaults(t *testing.T) {
	d := Default().Access
	if d.Enabled {
		t.Error("访问认证默认关闭")
	}
	if d.PortalListen != DefaultAccessPortalListen {
		t.Errorf("默认认证页监听应为 %q，实际 %q", DefaultAccessPortalListen, d.PortalListen)
	}
	if d.FailThreshold != DefaultAccessFailThreshold || d.FailWindowSeconds != DefaultAccessFailWindowSeconds {
		t.Errorf("默认失败阈值不正确: %+v", d)
	}
}

func TestAccessValidConfigPasses(t *testing.T) {
	c := Default()
	c.Access.Enabled = true
	if err := c.Validate(); err != nil {
		t.Fatalf("合法配置不应报错: %v", err)
	}
}

func TestAccessDisabledPasses(t *testing.T) {
	// 关闭状态下这些都是"草稿"，不该拦人 —— 用户可能先关掉开关再整理配置。
	c := Default()
	c.Access.Enabled = false
	if err := c.Validate(); err != nil {
		t.Errorf("关闭状态下不该报错: %v", err)
	}
}

func TestAccessNegativeValuesRejected(t *testing.T) {
	c := Default()
	c.Access.BanHours = -1
	if err := c.Validate(); err == nil {
		t.Error("负数封禁时长应被拒绝")
	}
	// 报错要能让人看懂是哪个字段。
	if err := c.Validate(); err != nil && !strings.Contains(err.Error(), "封禁") {
		t.Errorf("报错应提到封禁时长，实际 %q", err)
	}
}

func TestAccessZeroBanHoursMeansPermanent(t *testing.T) {
	// 0 是合法值（永久），不能被当成"没填"而回落成默认值。
	c := Default()
	c.Access.BanHours = 0
	if err := c.Validate(); err != nil {
		t.Fatalf("0 应表示永久且合法: %v", err)
	}
	if c.Access.BanHours != 0 {
		t.Error("0 不该被归一化改掉")
	}
}

func TestAccessSettingsRoundTrip(t *testing.T) {
	c := Default()
	c.Access.Enabled = true
	c.Access.PortalListen = "0.0.0.0:8080"
	c.Access.FailThreshold = 7
	c.Access.FailWindowSeconds = 120
	c.Access.BanHours = 3

	back, err := FromSettings(c.ToSettings())
	if err != nil {
		t.Fatalf("还原失败: %v", err)
	}
	if !back.Access.Enabled {
		t.Error("开关应还原为开启")
	}
	if back.Access.PortalListen != "0.0.0.0:8080" {
		t.Errorf("认证页监听应还原，实际 %q", back.Access.PortalListen)
	}
	if back.Access.FailThreshold != 7 {
		t.Errorf("失败阈值应还原成 7，实际 %d", back.Access.FailThreshold)
	}
	if back.Access.BanHours != 3 {
		t.Errorf("封禁时长应还原成 3，实际 %d", back.Access.BanHours)
	}
}

func TestAccessSettingsContainNoCredential(t *testing.T) {
	// 凭据不在配置里：它们在 model.AccessCredential 表。
	// 这条断言防的是"有人又把哈希塞回 settings" —— 那会让"保存配置"
	// 这条路径有机会覆盖凭据。
	m := Default().ToSettings()
	for _, k := range []string{
		"access_code_hash", "access_user_hash",
		"cfg.access.mode", "cfg.access.ports", "cfg.access.proxies",
		"cfg.access.duration_hours", "cfg.access.user",
	} {
		if _, ok := m[k]; ok {
			t.Errorf("全局配置不该再写 %q（凭据已迁到独立表）", k)
		}
	}
}

func TestAccessMissingKeysFallBackToDefaults(t *testing.T) {
	// 升级上来的老库里没有任何 cfg.access.* 键时必须回落成默认值，
	// 而不是报错让进程起不来。
	back, err := FromSettings(map[string]string{})
	if err != nil {
		t.Fatalf("空配置应能还原: %v", err)
	}
	if back.Access.Enabled {
		t.Error("缺键时应回落为关闭")
	}
	if back.Access.FailThreshold != DefaultAccessFailThreshold {
		t.Errorf("缺键时应回落为默认阈值，实际 %d", back.Access.FailThreshold)
	}
}
