package guard

import (
	"testing"

	"github.com/dreamstation625/FrpFireWall/internal/model"
	"github.com/dreamstation625/FrpFireWall/internal/store"
)

// 重启后不必等 frpc 重连：映射从库里恢复。
//
// 这是用户实际踩到的坑：防火墙重启 → 映射清空 → 按端口配的凭据匹配不上
// （端口返回 0）→ **受保护的端口直接放行**，直到 frpc 重连才恢复。
func TestProxyPortSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	// 第一个进程：学到端口。
	m1 := newTestManager(t)
	m1.store = st
	if err := m1.RegisterProxyPort("feiniu", "run-1", "web", "tcp", 25666, ""); err != nil {
		t.Fatal(err)
	}
	if got := m1.ResolveProxyPort("feiniu", "run-1", "web", "tcp"); got != 25666 {
		t.Fatalf("同一会话应解析到 25666，实际 %d", got)
	}

	// 模拟重启：新管理器，只有库。
	m2 := newTestManager(t)
	m2.store = st
	if got := m2.ResolveProxyPort("feiniu", "run-1", "web", "tcp"); got != 0 {
		t.Fatalf("加载前不该有映射，实际 %d", got)
	}
	n, err := m2.LoadProxyPorts()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("应恢复 1 条映射，实际 %d", n)
	}
	if got := m2.ResolveProxyPort("feiniu", "run-1", "web", "tcp"); got != 25666 {
		t.Errorf("重启后应能解析到 25666，实际 %d", got)
	}
}

// 端到端：重启后，按端口配的凭据仍然要求认证（这是用户看到"放行"的那条路径）。
func TestAccessControlWorksAfterRestart(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	m1 := newTestManager(t)
	m1.store = st
	_ = m1.RegisterProxyPort("feiniu", "run-1", "web", "tcp", 25666, "")

	// 重启后的新实例。
	m2 := newTestManager(t)
	m2.store = st
	if _, err := m2.LoadProxyPorts(); err != nil {
		t.Fatal(err)
	}

	// 凭据只按端口 25666 配，不看代理名。
	cred := model.AccessCredential{
		ID: 1, Name: "测试", Type: model.CredCode,
		Ports: "25666", Enabled: true,
	}
	port := m2.ResolveProxyPort("feiniu", "run-1", "web", "tcp")
	if !cred.Covers(port, "web") {
		t.Fatalf("重启后凭据应覆盖该端口（port=%d），否则会直接放行", port)
	}

	// 对照：端口没恢复时（port=0），仅按端口的凭据确实不覆盖 —— 这就是故障态。
	if cred.Covers(0, "web") {
		t.Error("端口未知时不该判定为覆盖；这条断言说明 Covers 的语义变了")
	}
}

// 同一代理名换 run_id（frpc 重连）时，只保留最新那条。
func TestLoadDedupesByProxyName(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	m := newTestManager(t)
	m.store = st
	_ = m.RegisterProxyPort("feiniu", "run-old", "web", "tcp", 25666, "")
	_ = m.RegisterProxyPort("feiniu", "run-new", "web", "tcp", 25666, "")

	m2 := newTestManager(t)
	m2.store = st
	n, err := m2.LoadProxyPorts()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("同一代理名应只恢复 1 条，实际 %d", n)
	}
	// 新的 run_id 能用，旧的已清掉。
	if got := m2.ResolveProxyPort("feiniu", "run-new", "web", "tcp"); got != 25666 {
		t.Errorf("新 run_id 应能解析，实际 %d", got)
	}
	if got := m2.ResolveProxyPort("feiniu", "run-old", "web", "tcp"); got != 0 {
		t.Errorf("旧 run_id 应已清掉，实际 %d", got)
	}
}

// 学不到端口的记录也要恢复：界面要显示「未知」和原因，不能悄悄消失。
func TestLoadKeepsUnknownPorts(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	m := newTestManager(t)
	m.store = st
	_ = m.RegisterProxyPort("feiniu", "run-1", "lb", "tcp", 0, "group-a")

	m2 := newTestManager(t)
	m2.store = st
	if _, err := m2.LoadProxyPorts(); err != nil {
		t.Fatal(err)
	}
	views := m2.ProxyPortMappings()
	if len(views) != 1 {
		t.Fatalf("应有 1 条记录，实际 %d", len(views))
	}
	if views[0].Problem == "" {
		t.Error("学不到端口的记录应保留原因，否则界面上只剩一个看不懂的空格")
	}
}
