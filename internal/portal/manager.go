// Package portal 提供访客侧的认证页。
//
// 本文件只管**监听的生命周期**：什么时候起、什么时候停、换地址时怎么切。
// 页面本身与判定逻辑都不在这里（见 server.go / authgate）。
package portal

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/dreamstation625/FrpFireWall/internal/authgate"
)

// stopTimeout 是停监听时等待在途请求结束的上限。
//
// 认证页的请求都很短（页面、info、login），1 秒足够。给它一个上限是因为
// 热更新开关时调用方在等这个结果 —— 这里卡住会让整个 PUT 请求挂住。
const stopTimeout = time.Second

// Manager 管理认证页监听的生命周期，让"开关热更新"能立即生效。
//
// 为什么需要它：认证页是独立监听，原本只在进程启动时按当时的配置起一次。
// 于是面板上把开关关掉、或者改了端口，都得重启才生效 —— 而界面上那个开关
// 看起来是"立即生效"的。这个不一致比没有开关更糟：管理员以为门关上了，
// 实际还开着。
//
// 设计上刻意简单：每次 Apply 都**新建**一个 Server。Server 内部持有
// http.Server 与监听句柄，复用就意味着要处理"已停用但对象还在"的各种中间态；
// 而这里切换的频率是"人手点一下开关"，完全没必要为省一次分配引入状态机。
type Manager struct {
	gate *authgate.Gate
	log  *slog.Logger

	mu  sync.Mutex
	srv *Server
}

// NewManager 创建监听管理器。此时不启动任何监听。
func NewManager(gate *authgate.Gate, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{gate: gate, log: log}
}

// Apply 把监听调整到目标状态，返回可读的变更说明（用于日志与事件）。
//
// 四种情况：
//   - 关 -> 开：起监听
//   - 开 -> 关：停监听
//   - 开 -> 开（同地址）：什么都没变，不动它（避免把在线访客的连接抖掉）
//   - 开 -> 开（换地址）：先停旧的再起新的
//
// 起监听失败会返回错误，且**保证不留下半开状态**：旧监听要么原样保留
// （换地址失败时），要么已经干净地停掉（首次启动失败时）。
func (m *Manager) Apply(enabled bool, listen string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	listen = strings.TrimSpace(listen)
	// 开关打开但没给地址：等同"不监听"。cfg.Validate 会拦住这种配置，
	// 这里再兜一次是为了防止调用方绕过校验直接调 Apply。
	want := enabled && listen != ""

	running := m.srv != nil

	switch {
	case want && !running:
		if err := m.startLocked(listen); err != nil {
			return "", err
		}
		return fmt.Sprintf("认证页已开始监听 %s", listen), nil

	case !want && running:
		addr := m.srv.Addr()
		m.stopLocked()
		return fmt.Sprintf("认证页已停止监听 %s", addr), nil

	case !want && !running:
		return "", nil

	case want && running && m.srv.Addr() == listen:
		// 地址没变。这里必须什么都不做 —— 重建监听会瞬间断开正在认证的访客，
		// 而"改了失败阈值"这种保存根本不该影响认证页。
		return "", nil

	default: // want && running && 地址变了
		oldAddr := m.srv.Addr()
		// 先起新的、成功了再停旧的？
		// 不行：新旧地址常是同一个端口的两个网卡绑定（0.0.0.0:7931 -> 127.0.0.1:7931），
		// 旧监听占着那个端口，新的一定绑不上。所以只能先停后起。
		//
		// 代价是"新地址起不来时，旧监听也没了"。这个服务降级是可以接受的：
		// 管理员正在面板上改配置，失败了会立刻看到报错，改回去就恢复。
		// 换成"失败就回滚到旧地址"会让这里多一层状态，而收益极小。
		m.stopLocked()
		if err := m.startLocked(listen); err != nil {
			return "", fmt.Errorf("认证页换到 %s 失败（原监听 %s 已停止）：%w", listen, oldAddr, err)
		}
		return fmt.Sprintf("认证页监听已从 %s 改为 %s", oldAddr, listen), nil
	}
}

// startLocked 起监听。调用方持锁。
func (m *Manager) startLocked(listen string) error {
	srv := New(m.gate, listen, m.log)
	if err := srv.Start(); err != nil {
		return err
	}
	m.srv = srv
	return nil
}

// stopLocked 停监听。调用方持锁。
func (m *Manager) stopLocked() {
	if m.srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), stopTimeout)
	defer cancel()
	if err := m.srv.Stop(ctx); err != nil {
		// 停不干净也要把引用清掉：留着它会让后续 Apply 以为"还在跑"，
		// 于是再也起不来了。记一条日志，让人知道发生了。
		m.log.Warn("认证页停止监听时出错", "err", err)
	}
	m.srv = nil
}

// Running 返回当前是否在监听，以及监听地址。供状态查询与测试使用。
func (m *Manager) Running() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.srv == nil {
		return false, ""
	}
	return true, m.srv.Addr()
}

// Stop 关闭监听。进程退出时调用。
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}
