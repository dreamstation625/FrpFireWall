package authgate

import (
	"fmt"
	"strings"
	"time"

	"github.com/dreamstation625/FrpFireWall/internal/model"
	"github.com/dreamstation625/FrpFireWall/internal/portrange"
)

// Preset 是一个有效期档位：小时数 + 给人看的文案。
//
// 档位定义放在 model 里（model.AccessDurationPresets），因为界面、API 校验
// 和后端存值三处都要用它，各写一份迟早会出现"界面上能选 30 天、后端只认到 7 天"。
type Preset = model.AccessDurationPreset

// DurationLabel 把小时数翻译成档位文案（"7 天"）。认不出的值按实际小时数显示。
//
// 为什么不让前端自己算：认证页、面板配置页、事件详情三处都要显示同一句文案，
// 前端算两份就会出现"事件里写 168 小时、页面上写 7 天"这种对不上的情况。
func DurationLabel(hours int) string {
	if hours <= 0 {
		return "永久"
	}
	for _, p := range model.AccessDurationPresets {
		if p.Hours == hours {
			return p.Label
		}
	}
	if hours%24 == 0 {
		return fmt.Sprintf("%d 天", hours/24)
	}
	return fmt.Sprintf("%d 小时", hours)
}

// RemainingLabel 把会话剩余有效期渲染成一句人话。
func RemainingLabel(s *model.AccessSession, now time.Time) string {
	if s == nil {
		return ""
	}
	if s.Permanent() {
		return "永久"
	}
	d := s.Remaining(now)
	switch {
	case d <= 0:
		return "已过期"
	case d >= 24*time.Hour:
		days := int(d.Hours() / 24)
		hrs := int(d.Hours()) % 24
		if hrs == 0 {
			return fmt.Sprintf("%d 天", days)
		}
		return fmt.Sprintf("%d 天 %d 小时", days, hrs)
	case d >= time.Hour:
		mins := int(d.Minutes()) % 60
		if mins == 0 {
			return fmt.Sprintf("%d 小时", int(d.Hours()))
		}
		return fmt.Sprintf("%d 小时 %d 分钟", int(d.Hours()), mins)
	default:
		return fmt.Sprintf("%d 分钟", int(d.Minutes()))
	}
}

// ScopeLabel 把「保护哪些对象」渲染成一句给访客看的话。
//
// 放在 authgate 而不是各处前端拼：这句话必须与判定逻辑一致（ProtectAll 优先、
// 端口与代理名是并集），各写一份必然分叉 —— 界面上说"只保护 8080"、
// 实际全都要求认证，这种不一致只会让人以为认证坏了。
func ScopeLabel(c *model.AccessCredential) string {
	if c == nil {
		return ""
	}
	if c.ProtectAll {
		return "全部隧道"
	}
	parts := make([]string, 0, 2)
	if len(c.Ports) > 0 {
		parts = append(parts, "端口 "+string(c.Ports))
	}
	if len(c.Proxies) > 0 {
		parts = append(parts, "代理 "+strings.Join(c.Proxies, " / "))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "、")
}

// ScopeLabelAll 把**所有启用凭据**的范围合并成一句话，用于认证页的
// "登录后能访问到什么"提示。合并而不是逐条列出：访客不关心有几种凭据，
// 只关心自己进去之后能摸到哪。
func ScopeLabelAll(creds []model.AccessCredential) string {
	all := false
	var ports portrange.Set
	proxies := make([]string, 0, 4)
	seen := make(map[string]struct{}, 4)
	for _, c := range creds {
		if !c.Enabled {
			continue
		}
		if c.ProtectAll {
			all = true
			break
		}
		ports = ports.Merge(c.Ports.Set())
		for _, p := range c.Proxies {
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			proxies = append(proxies, p)
		}
	}
	if all {
		return "全部隧道"
	}
	parts := make([]string, 0, 2)
	if len(ports) > 0 {
		parts = append(parts, "端口 "+ports.String())
	}
	if len(proxies) > 0 {
		parts = append(parts, "代理 "+strings.Join(proxies, " / "))
	}
	return strings.Join(parts, "、")
}
