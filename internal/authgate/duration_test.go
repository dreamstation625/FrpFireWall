package authgate

import (
	"testing"
	"time"

	"github.com/dreamstation625/FrpFireWall/internal/model"
)

func TestDurationLabel(t *testing.T) {
	cases := []struct {
		hours int
		want  string
	}{
		{1, "1 小时"},
		{12, "12 小时"},
		{24, "1 天"},
		{72, "3 天"},
		{168, "7 天"},
		{720, "30 天"},
		{0, "永久"},
		// 档位外的值也要能显示（库里的老值、手工改过的值）。
		{48, "2 天"},
		{5, "5 小时"},
		{-1, "永久"},
	}
	for _, c := range cases {
		if got := DurationLabel(c.hours); got != c.want {
			t.Errorf("DurationLabel(%d) = %q，期望 %q", c.hours, got, c.want)
		}
	}
}

func TestValidAccessDurationOnlyAcceptsPresets(t *testing.T) {
	for _, p := range model.AccessDurationPresets {
		if !model.ValidAccessDuration(p.Hours) {
			t.Errorf("%d 小时是预设档位，应被接受", p.Hours)
		}
	}
	// 档外值拒绝：接受任意值会让界面上出现"7 天"和"168 小时"两种说法。
	for _, h := range []int{2, 6, 48, 100, -1} {
		if model.ValidAccessDuration(h) {
			t.Errorf("%d 小时不是预设档位，应被拒绝", h)
		}
	}
}

func TestRemainingLabel(t *testing.T) {
	now := time.Now()
	hourLater := now.Add(time.Hour)
	ninetyMin := now.Add(90 * time.Minute)
	threeDays := now.Add(72 * time.Hour)
	past := now.Add(-time.Minute)

	cases := []struct {
		name string
		s    *model.AccessSession
		want string
	}{
		{"永久", &model.AccessSession{}, "永久"},
		{"已过期", &model.AccessSession{ExpiresAt: &past}, "已过期"},
		{"1 小时", &model.AccessSession{ExpiresAt: &hourLater}, "1 小时"},
		{"3 天", &model.AccessSession{ExpiresAt: &threeDays}, "3 天"},
		{"nil 会话", nil, ""},
	}
	for _, c := range cases {
		if got := RemainingLabel(c.s, now); got != c.want {
			t.Errorf("%s: RemainingLabel = %q，期望 %q", c.name, got, c.want)
		}
	}
	// 90 分钟要显示成"1 小时 30 分钟"，不能四舍五入成 1 小时或 2 小时。
	if got := RemainingLabel(&model.AccessSession{ExpiresAt: &ninetyMin}, now); got != "1 小时 29 分钟" && got != "1 小时 30 分钟" {
		t.Errorf("90 分钟渲染异常: %q", got)
	}
}
