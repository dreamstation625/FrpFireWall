package store

import (
	"testing"
	"time"

	"github.com/dreamstation625/FrpFireWall/internal/model"
)

// 候选名要包含代理端口映射表里的隧道。
//
// 用户实际踩到的：端口映射里明明显示 feiniu → 25666，添加凭据时
// 代理名下拉却是空的。原因是候选只查事件表，而事件只在"发生过判定"
// 时才写 —— 一条新建但还没人访问的隧道不在事件表里，
// 而这恰恰是最需要把它列出来的时刻（正在配保护范围）。
func TestListProxyNamesIncludesMappedProxies(t *testing.T) {
	s := openTemp(t)

	// 一条从没被访问过的隧道：只有端口映射，没有事件。
	if err := s.SaveProxyPort(&model.ProxyPortMapping{
		User: "u1", RunID: "r1", ProxyName: "feiniu", ProxyType: "tcp", Port: 25666,
	}); err != nil {
		t.Fatal(err)
	}

	names, err := s.ListProxyNames(100)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0] != "feiniu" {
		t.Errorf("应包含映射表里的 feiniu，实际 %v", names)
	}
}

// 两个来源重名时只出现一次，且映射表的名字排在前面（更新鲜）。
func TestListProxyNamesDedupesAndOrdersMappedFirst(t *testing.T) {
	s := openTemp(t)

	// 事件表里有 old-one 和 shared。
	for _, n := range []string{"old-one", "shared"} {
		if err := s.db.Create(&model.Event{
			Category: model.EvtUserConn, IP: "203.0.113.9", ProxyName: n,
			Detail: "test", Ts: time.Now(),
		}).Error; err != nil {
			t.Fatal(err)
		}
	}
	// 映射表里有 shared 和一个新的 fresh-one。
	for _, n := range []string{"shared", "fresh-one"} {
		if err := s.SaveProxyPort(&model.ProxyPortMapping{
			User: "u1", RunID: "r1", ProxyName: n, ProxyType: "tcp", Port: 8080,
		}); err != nil {
			t.Fatal(err)
		}
	}

	names, err := s.ListProxyNames(100)
	if err != nil {
		t.Fatal(err)
	}

	seen := map[string]int{}
	for _, n := range names {
		seen[n]++
	}
	if seen["shared"] != 1 {
		t.Errorf("重名应只出现一次，实际 %d 次（%v）", seen["shared"], names)
	}
	for _, want := range []string{"fresh-one", "old-one"} {
		if seen[want] != 1 {
			t.Errorf("缺少 %s，实际 %v", want, names)
		}
	}
	// 映射表的排在事件表的前面。
	if len(names) >= 2 && names[0] != "fresh-one" && names[0] != "shared" {
		t.Errorf("映射表的名字应排在前面，实际顺序 %v", names)
	}
}

// 超出 limit 时截断，不能把几十条塞给前端。
func TestListProxyNamesRespectsLimit(t *testing.T) {
	s := openTemp(t)
	for i := 0; i < 10; i++ {
		if err := s.SaveProxyPort(&model.ProxyPortMapping{
			User: "u1", RunID: "r1", ProxyName: string(rune('a' + i)), ProxyType: "tcp", Port: 8000 + i,
		}); err != nil {
			t.Fatal(err)
		}
	}
	names, err := s.ListProxyNames(3)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 3 {
		t.Errorf("应截断到 3 条，实际 %d", len(names))
	}
}
