package guard

import (
	"fmt"
	"sort"

	"github.com/dreamstation625/FrpFireWall/internal/model"
)

// NewProxy 在监听成功前调用，只能学习明确的固定 TCP 端口。
// 不推断随机端口、共享 HTTP/HTTPS 端口或负载均衡组端口，也不把快照落库。
// 重启后重新学习，避免把旧会话的端口误用于新连接。
const maxProxyPortMappings = 4096

type proxyPortKey struct {
	user, runID, name string
}

// ProxyPortView 展示已申报的端口；收到同会话的新连接后才标记为已使用。
// 这不是在线代理列表：失败的注册没有成功/失败回调，可能只留下申报记录。
type ProxyPortView struct {
	User string `json:"user"`
	// RunID 不展示给用户（那是 frps 的内部会话号，每次重连都变），
	// 但落库/删库要按它定位，所以留在结构里。
	RunID     string `json:"-"`
	ProxyName string `json:"proxy_name"`
	ProxyType string `json:"proxy_type"`
	Port      int    `json:"port"`
	Observed  bool   `json:"observed"`
	Problem   string `json:"problem,omitempty"`
}

// RegisterProxyPort 只记录元数据，不参与频次统计、不新增封禁。
// 按用户、会话和代理名隔离，失败的同名抢注不能覆盖原会话的端口。
func (m *Manager) RegisterProxyPort(user, runID, name, kind string, port int, group string) error {
	if runID == "" || name == "" || len(user) > 256 || len(runID) > 256 || len(name) > 256 {
		return fmt.Errorf("代理端口映射缺少有效会话或代理名")
	}

	v := ProxyPortView{User: user, RunID: runID, ProxyName: name, ProxyType: kind}
	// remote_port 对 tcp **和 udp** 都有效（frp 的 msg.NewProxy 上就这么标注的），
	// 所以 udp 也走这条路。http / https / stcp / xtcp 等确实没有这个概念 ——
	// 它们靠域名或密钥区分，不存在"这条隧道独占一个端口"。
	switch {
	case kind != "tcp" && kind != "udp":
		v.Problem = "仅 tcp / udp 有固定远端端口"
	case group != "":
		v.Problem = "负载均衡组的实际监听端口由 frps 在组内分配"
	case port < 1 || port > 65535:
		// 客户端写 remote_port = 0 表示要随机端口，frps 会分配一个但我们看不到。
		v.Problem = "客户端未指定固定端口（随机端口）"
	default:
		v.Port = port
	}

	key := proxyPortKey{user, runID, name}
	m.mu.Lock()
	if m.proxyPortMappings == nil {
		m.proxyPortMappings = make(map[proxyPortKey]ProxyPortView)
	}
	if old, ok := m.proxyPortMappings[key]; ok {
		// NewProxy 是注册前的请求，重复注册可能失败，不能直接覆盖正在使用的值。
		// 无法确认是哪次注册生效时，退回未知端口，避免错误扩大匹配范围。
		if old.Port != v.Port || old.ProxyType != v.ProxyType || old.Problem != v.Problem {
			old.Port = 0
			old.Problem = "同一会话的代理申报发生冲突，请重新连接后学习端口"
		}
		m.proxyPortMappings[key] = old
		v = old
	} else if len(m.proxyPortMappings) >= maxProxyPortMappings {
		m.mu.Unlock()
		return fmt.Errorf("代理端口映射已达到 %d 条上限，新代理端口保持未知", maxProxyPortMappings)
	} else {
		m.proxyPortMappings[key] = v
	}
	m.mu.Unlock()

	// 落库放在锁外：写库可能耗时，而这张表在判定热路径上被读。
	return m.persistProxyPort(&v)
}

// persistProxyPort 把一条映射写进库。
//
// 必须在**释放 m.mu 之后**调用 —— 否则会和本文件的其它读写路径互等。
// 写库失败不返回给调用方：NewProxy 是注册前请求，为了"没存上"而拒绝
// 注册说不通（端口学不到顶多是按端口的规则不生效，隧道本身没理由起不来）。
func (m *Manager) persistProxyPort(v *ProxyPortView) error {
	if m.store == nil || v == nil {
		return nil
	}
	err := m.store.SaveProxyPort(&model.ProxyPortMapping{
		User:      v.User,
		RunID:     v.RunID,
		ProxyName: v.ProxyName,
		ProxyType: v.ProxyType,
		Port:      v.Port,
		Problem:   v.Problem,
		Observed:  v.Observed,
	})
	if err != nil {
		m.log.Warn("代理端口映射落库失败，重启后需重新学习", "proxy", v.ProxyName, "err", err)
		return nil
	}
	return nil
}

// LoadProxyPorts 从库里恢复映射（启动时调一次）。
//
// 这是"重启后不必等 frpc 重连"的关键：映射本来只在内存，
// 重启即清空，而清空期间按端口配的凭据一条都匹配不上。
func (m *Manager) LoadProxyPorts() (int, error) {
	if m.store == nil {
		return 0, nil
	}
	rows, err := m.store.LoadProxyPorts()
	if err != nil {
		return 0, err
	}
	// 按 user + proxy_name 去重，只留最新的一条。
	//
	// frpc 每次重连都换 run_id，同一个代理名会留下多行。全都装进内存的话，
	// 库里越积越多、内存里也是，而旧的 run_id 再也匹配不上任何连接 ——
	// 纯垃圾。判定时用的是当前连接的 run_id，所以只需要最新那条。
	type dedupKey struct{ user, name string }
	best := make(map[dedupKey]model.ProxyPortMapping, len(rows))
	for _, r := range rows {
		k := dedupKey{r.User, r.ProxyName}
		// 用自增 ID 而不是 UpdatedAt 判断谁更新：两次写入可能落在
		// 同一个时钟刻度里（Windows 约 15ms 粒度），比时间会挑错行。
		// 这是本仓库踩过的老坑，换成 ID 就没有不确定性。
		if old, ok := best[k]; !ok || r.ID > old.ID {
			best[k] = r
		}
	}

	m.mu.Lock()
	if m.proxyPortMappings == nil {
		m.proxyPortMappings = make(map[proxyPortKey]ProxyPortView)
	}
	for _, r := range best {
		m.proxyPortMappings[proxyPortKey{r.User, r.RunID, r.ProxyName}] = ProxyPortView{
			User: r.User, RunID: r.RunID, ProxyName: r.ProxyName, ProxyType: r.ProxyType,
			Port: r.Port, Problem: r.Problem, Observed: r.Observed,
		}
	}
	m.mu.Unlock()

	// 顺手把库里的重复行清掉，否则每次重启都会再读一遍这些垃圾。
	if len(best) < len(rows) {
		keep := make([]model.ProxyPortMapping, 0, len(best))
		for _, r := range best {
			keep = append(keep, r)
		}
		if err := m.store.ReplaceProxyPorts(keep); err != nil {
			m.log.Warn("清理重复的代理端口映射失败", "err", err)
		}
	}
	return len(best), nil
}

func (m *Manager) RemoveProxyPort(user, runID, name string) {
	m.mu.Lock()
	delete(m.proxyPortMappings, proxyPortKey{user, runID, name})
	m.mu.Unlock()

	if m.store != nil {
		if err := m.store.DeleteProxyPort(user, runID, name); err != nil {
			m.log.Warn("删除代理端口映射失败", "proxy", name, "err", err)
		}
	}
}

// ResolveProxyPort 只给同一会话、同类型的连接提供端口；未知时返回 0。
func (m *Manager) ResolveProxyPort(user, runID, name, kind string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := proxyPortKey{user, runID, name}
	v, ok := m.proxyPortMappings[key]
	if !ok || v.ProxyType != kind || v.Port == 0 {
		return 0
	}
	if !v.Observed {
		v.Observed = true
		m.proxyPortMappings[key] = v
	}
	return v.Port
}

func (m *Manager) ProxyPortMappings() []ProxyPortView {
	m.mu.RLock()
	out := make([]ProxyPortView, 0, len(m.proxyPortMappings))
	for _, v := range m.proxyPortMappings {
		out = append(out, v)
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].ProxyName != out[j].ProxyName {
			return out[i].ProxyName < out[j].ProxyName
		}
		if out[i].User != out[j].User {
			return out[i].User < out[j].User
		}
		return out[i].Port < out[j].Port
	})
	return out
}
