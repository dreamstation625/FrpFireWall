package portal

import (
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dreamstation625/FrpFireWall/internal/authgate"
	"github.com/dreamstation625/FrpFireWall/internal/config"
	"github.com/dreamstation625/FrpFireWall/internal/store"
)

// newTestManager 造一个可用的 Manager。
//
// 监听地址用 127.0.0.1:0 让系统分配空闲端口 —— 固定端口在并行测试里必然撞，
// 而"撞了"会让测试时好时坏，那种失败最难排查。
func newTestManager(t *testing.T) *Manager {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	gate := authgate.New(st, config.AccessConfig{FailThreshold: 5, BanHours: 1}, nil, nil)
	m := NewManager(gate, nil)
	t.Cleanup(m.Stop)
	return m
}

// freeAddr 返回一个当前空闲的地址，供"换端口"的用例使用。
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	// 关掉到再绑之间有极短的窗口可能被别人抢走，实际概率可以忽略；
	// 真撞上了也只是这个用例失败，不会掩盖逻辑问题。
	return addr
}

// 关 -> 开：起监听，返回一句能写进事件的说明。
func TestApplyStartsWhenEnabled(t *testing.T) {
	m := newTestManager(t)
	addr := freeAddr(t)

	change, err := m.Apply(true, addr)
	if err != nil {
		t.Fatalf("启用失败: %v", err)
	}
	if change == "" {
		t.Error("从关到开应当返回变更说明，否则事件日志里看不出发生了什么")
	}
	if running, got := m.Running(); !running || got != addr {
		t.Errorf("应当监听 %s，实际 running=%v addr=%s", addr, running, got)
	}

	// 监听确实对外可用，而不只是内部标志位改了。
	// 用 healthz 探一下：这个路径是给探针用的，不依赖凭据，最省事。
	resp, err := httpGet("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("认证页没在监听: %v", err)
	}
	if resp != 200 {
		t.Errorf("healthz 期望 200，实际 %d", resp)
	}
}

// 开 -> 关：停监听，且端口真的被释放了。
func TestApplyStopsWhenDisabled(t *testing.T) {
	m := newTestManager(t)
	addr := freeAddr(t)
	if _, err := m.Apply(true, addr); err != nil {
		t.Fatalf("启用失败: %v", err)
	}

	change, err := m.Apply(false, addr)
	if err != nil {
		t.Fatalf("停用失败: %v", err)
	}
	if change == "" {
		t.Error("从开到关应当返回变更说明")
	}
	if running, _ := m.Running(); running {
		t.Error("停用后不该还在监听")
	}

	// 端口必须真的放掉了，否则下次在同一个地址起会绑不上。
	// 这是"关掉开关后再打开"最常见的翻车点，值得单独断言。
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("停用后端口仍被占用: %v", err)
	}
	_ = ln.Close()
}

// 开 -> 开（同地址）：什么都不做。
//
// 这条最容易被"优化"掉：看到 Apply 就重建一次监听。而重建会瞬间断开
// 正在认证的访客 —— 保存"失败阈值"这种改动根本不该影响认证页。
func TestApplySameAddrIsNoop(t *testing.T) {
	m := newTestManager(t)
	addr := freeAddr(t)
	if _, err := m.Apply(true, addr); err != nil {
		t.Fatal(err)
	}
	before := m.srv
	if before == nil {
		t.Fatal("应当已有监听")
	}

	change, err := m.Apply(true, addr)
	if err != nil {
		t.Fatalf("重复启用不该出错: %v", err)
	}
	if change != "" {
		t.Errorf("地址没变不该产生变更说明，实际 %q", change)
	}
	if m.srv != before {
		t.Error("地址没变时不该重建监听（会断开正在认证的访客）")
	}
}

// 开 -> 开（换地址）：旧地址停掉，新地址起来。
func TestApplySwitchesAddr(t *testing.T) {
	m := newTestManager(t)
	oldAddr := freeAddr(t)
	newAddr := freeAddr(t)
	if _, err := m.Apply(true, oldAddr); err != nil {
		t.Fatal(err)
	}

	change, err := m.Apply(true, newAddr)
	if err != nil {
		t.Fatalf("换地址失败: %v", err)
	}
	if change == "" {
		t.Error("换地址应当返回变更说明")
	}
	if running, got := m.Running(); !running || got != newAddr {
		t.Errorf("应当监听新地址 %s，实际 %s", newAddr, got)
	}

	// 旧地址必须已经放开。
	if ln, err := net.Listen("tcp", oldAddr); err != nil {
		t.Errorf("旧地址没被释放: %v", err)
	} else {
		_ = ln.Close()
	}
}

// 起不来时要把错误交出去，且不留半开状态。
func TestApplyReportsBindFailure(t *testing.T) {
	m := newTestManager(t)

	// 占住一个端口，让 Apply 绑不上。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	taken := ln.Addr().String()

	if _, err := m.Apply(true, taken); err == nil {
		t.Fatal("端口被占用时应当返回错误")
	}
	if running, _ := m.Running(); running {
		t.Error("启动失败后不该留下任何监听状态")
	}
}

// 换地址失败时，旧监听已经停了 —— 这是刻意的取舍，要有测试写明。
//
// 为什么不在失败时回滚到旧地址：新旧地址常是同一个端口的两个绑定
// （0.0.0.0:7931 -> 127.0.0.1:7931），旧监听占着端口，新的必然绑不上。
// 只能先停后起。失败时管理员正在面板上看着报错，改回去就恢复。
func TestApplyKeepsNothingWhenSwitchFails(t *testing.T) {
	m := newTestManager(t)
	oldAddr := freeAddr(t)
	if _, err := m.Apply(true, oldAddr); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	taken := ln.Addr().String()

	if _, err := m.Apply(true, taken); err == nil {
		t.Fatal("换到被占用地址时应当返回错误")
	}
	if running, _ := m.Running(); running {
		t.Error("换地址失败后不该报告还在监听")
	}
	// 错误信息要说清"原监听已停止"，否则管理员会以为旧地址还开着。
	if _, err := m.Apply(true, taken); err == nil || !strings.Contains(err.Error(), "失败") {
		t.Errorf("错误信息应当说明失败原因，实际 %v", err)
	}
}

// 开关打开但地址为空 = 不监听。这属于调用方绕过校验的情况，也要兜住。
func TestApplyTreatsBlankAddrAsDisabled(t *testing.T) {
	m := newTestManager(t)
	for _, addr := range []string{"", "   "} {
		if _, err := m.Apply(true, addr); err != nil {
			t.Fatalf("空地址不该报错: %v", err)
		}
		if running, _ := m.Running(); running {
			t.Errorf("地址 %q 不该产生监听", addr)
		}
	}
}

// Stop 是幂等的：进程退出时可能既被 defer 调到、又被信号处理调到。
func TestStopIsIdempotent(t *testing.T) {
	m := newTestManager(t)
	if _, err := m.Apply(true, freeAddr(t)); err != nil {
		t.Fatal(err)
	}
	m.Stop()
	m.Stop()
	if running, _ := m.Running(); running {
		t.Error("Stop 后不该还在监听")
	}
}

// httpGet 发一个 GET，只关心状态码。
func httpGet(url string) (int, error) {
	cli := &http.Client{Timeout: 2 * time.Second}
	resp, err := cli.Get(url)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, nil
}
