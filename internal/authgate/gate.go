// Package authgate 实现「访问认证」：访客先通过认证页证明自己知道访问码
// （或账号密码），之后一段时间内的连接才被允许打到受保护端口。
//
// 核心约束（决定了整个设计）：**认证状态只能按来源 IP 记**。
//
//	frps 的 NewUserConn 回调只给 remote_addr（来源 IP + 端口），拿不到任何
//	HTTP 头或 cookie。所以"这个人认证过"在本程序里唯一能落地的形式就是
//	"这个 IP 认证过"。浏览器 cookie 只用于让认证页免去重复输入，
//	对真实端口没有约束力 —— 客户端直接 telnet 那个端口时，frps 照样会回调，
//	而回调里能看的信息仍然只有来源 IP。
//
// 由此带来的两个必须讲清的边界（不是缺陷，是这个模型的固有代价）：
//
//  1. 同一个 NAT / 出口 IP 后面的所有人共享一次认证。想按人区分只能上真正的
//     TCP 代理层（成本与"只能挡明文 HTTP"的代价都远高于收益）。
//  2. 只能挡"连过来"这件事，挡不住对方直接扫别的端口 —— 与地区拦截同一条边界。
//
// 判定入口是 RequiresAuth + Verdict：前者回答"这个目的端口要不要认证"，
// 后者回答"这个来源现在通不通"。两者都在插件回调的同步路径上，
// 必须快；所有会阻塞的活（bcrypt、写库）都不在这条路径上。
package authgate

import (
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dreamstation625/FrpFireWall/internal/config"
	"github.com/dreamstation625/FrpFireWall/internal/model"
	"github.com/dreamstation625/FrpFireWall/internal/portrange"
	"github.com/dreamstation625/FrpFireWall/internal/store"
)

// Gate 是访问认证的运行期状态。
//
// 会话与失败计数都在内存里：判定路径每来一个连接都要查一次，走库会把它拖成
// 磁盘 IO 的速度。库里那份用于重启恢复与界面展示，内存这份是判定的权威。
type Gate struct {
	store *store.Store
	log   *slog.Logger
	// rec 是活动记录器（写事件 + 触发封禁），由 guard 提供。
	rec Recorder

	mu       sync.RWMutex
	cfg      config.AccessConfig
	sessions map[string]*model.AccessSession
	// fails 是"失败计数"，键为来源 IP。窗口在判定时才裁剪，不需要定时清。
	fails map[string]*failWindow
}

// Recorder 是 Gate 向 guard 请求副作用的最小接口。
//
// 用接口而不是直接收 *guard.Manager：authgate 单向依赖 guard 已经够别扭，
// 再接一个具体类型就彻底绑死了。测试里也只需要一个会记调用的桩。
type Recorder interface {
	// BanAccess 把某个来源封住，dur <= 0 表示永久。
	//
	// scope 只有 custom / frp 两种：**认证失败的封禁绝不封全端口**，
	// 不该把人家的 SSH 一起封掉（他只证明了自己猜不出访问码）。
	// 「全部隧道」模式下列不出具体端口，用 frp（仅 frps 那条链）。
	BanAccess(addr netip.Addr, scope string, ports portrange.Set, reason string, dur time.Duration) error
	// PushEvent 写一条事件日志。
	PushEvent(e *model.Event)
}

// New 创建 Gate。cfg 是启动时的配置快照，之后由 SetConfig 热改。
func New(st *store.Store, cfg config.AccessConfig, rec Recorder, log *slog.Logger) *Gate {
	if log == nil {
		log = slog.Default()
	}
	return &Gate{
		store:    st,
		log:      log,
		rec:      rec,
		cfg:      cfg,
		sessions: make(map[string]*model.AccessSession),
		fails:    make(map[string]*failWindow),
	}
}

// Load 从库里恢复全部会话。启动时调一次。
//
// 过期行顺手清掉：它们在判定里本来就不会命中，留着只是让界面上的列表变长。
func (g *Gate) Load() error {
	rows, err := g.store.AccessSessions()
	if err != nil {
		return fmt.Errorf("读取访问认证会话失败: %w", err)
	}
	now := time.Now()
	alive := make(map[string]*model.AccessSession, len(rows))
	expired := make([]string, 0, 8)
	for i := range rows {
		r := rows[i]
		if !r.Active(now) {
			expired = append(expired, r.IP)
			continue
		}
		cp := r
		alive[r.IP] = &cp
	}
	g.mu.Lock()
	g.sessions = alive
	g.mu.Unlock()

	if len(expired) > 0 {
		if _, err := g.store.DeleteAccessSessions(expired); err != nil {
			// 清不掉不影响判定（内存里已经剔除了），只是库会慢慢变脏。
			g.log.Warn("清理过期认证会话失败", "err", err, "count", len(expired))
		}
	}
	if len(alive) > 0 {
		g.log.Info("已恢复访问认证会话", "count", len(alive))
	}
	return nil
}

// SetConfig 热改配置。改完之后判定立即按新值执行。
//
// 只改开关/端口/有效期这类参数，不碰会话：改配置不该把已经登录的人踢下线
// （除非他自己关掉了总开关 —— 那种情况本来就不该再放行任何连接）。
func (g *Gate) SetConfig(cfg config.AccessConfig) {
	g.mu.Lock()
	g.cfg = cfg
	g.mu.Unlock()
}

// Config 返回当前配置的副本。
func (g *Gate) Config() config.AccessConfig {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.cfg
}

// Ports 返回需要认证的端口集合副本。
func (g *Gate) Ports() portrange.Set {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return append(portrange.Set(nil), g.cfg.Ports...)
}

// HasPortal 判断认证页是否可用（开关打开且配置了监听地址）。
func (g *Gate) HasPortal() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.cfg.Enabled && strings.TrimSpace(g.cfg.PortalListen) != ""
}

// PortalHint 返回给用户看的认证页地址提示。
//
// 这里给的是**监听地址**，不是可点击的 URL：0.0.0.0 不是一个能打开的地址，
// 而本程序并不知道访客是从哪个域名/公网 IP 访问过来的。所以拼成
// "<服务器地址>:7931"，由文案提示用户把"服务器地址"换成实际的。
// 猜一个域名出来只会给出一条打不开的链接。
func (g *Gate) PortalHint() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	addr := strings.TrimSpace(g.cfg.PortalListen)
	if addr == "" {
		return ""
	}
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		host := strings.Trim(addr[:i], "[]")
		port := addr[i+1:]
		if host == "0.0.0.0" || host == "" {
			return "http://<服务器地址>:" + port
		}
		return "http://" + host + ":" + port
	}
	return addr
}

// RequiresAuth 判断这次连接是否需要先认证。
//
// 三个维度是**并集**：ProtectAll（全部隧道）或端口命中或代理名命中，任一成立
// 即要求认证。分成这几个维度是为了覆盖两种不同的配置习惯 —— 有的隧道配了固定
// 端口（按端口写直观），有的端口根本列不出来（随机端口 / 负载均衡组 / UDP，
// 只能按代理名写），还有的干脆整台机器都想挡（ProtectAll）。
//
// 总开关关掉时恒为 false：关掉之后不应存在任何"半开"的状态，否则用户点了
// 保存还看到有人在被拦，只会怀疑开关没生效。
//
// port <= 0 表示端口未知。此时**端口这一维不参与判定**，但仍然可以靠代理名或
// ProtectAll 命中 —— 这正是按代理名存在的意义。反过来说：既不知道端口、代理名
// 也没列、又没开 ProtectAll 的隧道不会被要求认证，这是这套配置的边界，
// 界面上必须写出来（见 AccessConfig.Proxies 的说明）。
func (g *Gate) RequiresAuth(port int, proxy string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.cfg.Enabled {
		return false
	}
	if g.cfg.ProtectAll {
		return true
	}
	if port > 0 && g.cfg.Ports.Contains(port) {
		return true
	}
	return matchProxy(g.cfg.Proxies, proxy)
}

// matchProxy 判断代理名是否在列表里。精确匹配、大小写敏感。
//
// 不做子串匹配：`web` 命中 `web-10` 会让"只保护 web"变成"顺带保护 web-10 到
// web-99"，而那种错误在界面上完全看不出来 —— 只有实际连一下才发现被挡了。
// 也不归一化大小写：frp 的代理名是大小写敏感的标识符。
func matchProxy(list []string, proxy string) bool {
	if proxy == "" {
		// NewUserConn 一定带代理名；空串说明这条连接没有隧道身份（或调用方没传）。
		// 空串绝不去匹配列表 —— 列表里若混进空串（历史数据、导入失误），
		// 那会变成"所有隧道都要认证"。
		return false
	}
	for _, p := range list {
		if p == proxy {
			return true
		}
	}
	return false
}

// Check 判断某个来源能否访问某条隧道。allow=false 时 reason 是给用户看的原因。
//
// 返回的 (required, allow)：required 表示这条连接本来要不要认证（调用方据此
// 决定事件里写什么），allow 才是结论。分开返回是因为"因为未认证被拒"和
// "因为被封禁被拒"在排障时是两件事，而拒绝文案也完全不同。
func (g *Gate) Check(addr netip.Addr, port int, proxy string) (required bool, allow bool, reason string) {
	if !g.RequiresAuth(port, proxy) {
		return false, true, ""
	}
	addr = addr.Unmap()
	ip := addr.String()
	now := time.Now()

	g.mu.RLock()
	s := g.sessions[ip]
	enabled := g.cfg.Enabled
	g.mu.RUnlock()

	if s == nil || !s.Active(now) {
		if enabled {
			return true, false, "该服务需要先通过访问认证"
		}
		return true, true, ""
	}
	return true, true, ""
}

// ---- 失败计数 ----

// failWindow 是一个来源 IP 的失败时间戳列表，按时间升序。
type failWindow struct {
	times []time.Time
}

// add 记一次失败并返回窗口内的总次数，顺带把过期的挤出去。
//
// 只保留仍然有效的计数，而不是定时清理：失败是低频事件（人在敲密码），
// 顺手裁剪比单开一个清理协程简单，也不会漏。
func (w *failWindow) add(now time.Time, win time.Duration) int {
	cut := now.Add(-win)
	kept := w.times[:0]
	for _, t := range w.times {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	w.times = append(kept, now)
	return len(w.times)
}

// count 读窗口内的次数，不记新的一次。
func (w *failWindow) count(now time.Time, win time.Duration) int {
	cut := now.Add(-win)
	n := 0
	for _, t := range w.times {
		if t.After(cut) {
			n++
		}
	}
	return n
}

// recordFailure 记一次失败，达到阈值时封禁该来源并返回是否已封。
//
// 计数与封禁在同一把锁里完成：分开做的话，并发请求会各自读到"还差一次"，
// 于是谁都不触发封禁 —— 阈值在并发下形同虚设。
func (g *Gate) recordFailure(addr netip.Addr) (banned bool) {
	addr = addr.Unmap()
	ip := addr.String()
	now := time.Now()

	g.mu.Lock()
	cfg := g.cfg
	win := time.Duration(cfg.FailWindowSeconds) * time.Second
	if win <= 0 {
		win = time.Duration(config.DefaultAccessFailWindowSeconds) * time.Second
	}
	fw := g.fails[ip]
	if fw == nil {
		fw = &failWindow{}
		g.fails[ip] = fw
	}
	n := fw.add(now, win)
	threshold := cfg.FailThreshold
	if threshold <= 0 {
		threshold = config.DefaultAccessFailThreshold
	}
	// 阈值只触发一次：达到时清零，否则后续每一次失败都会再封一次
	// （封禁接口本身幂等，但事件日志会被刷成一串重复记录）。
	if n >= threshold {
		delete(g.fails, ip)
	}
	// 封禁范围跟着覆盖方式走：整台都保护时封 frp 端口（列不出具体端口），
	// 否则封配置里的那组端口。
	scope := model.ScopeCustom
	ports := append(portrange.Set(nil), cfg.Ports...)
	if cfg.ProtectAll {
		scope = model.ScopeFrp
		ports = nil
	}
	banHours := cfg.BanHours
	g.mu.Unlock()

	if n < threshold {
		return false
	}
	if g.rec == nil {
		return false
	}
	dur := time.Duration(banHours) * time.Hour
	reason := fmt.Sprintf("访问认证连续失败 %d 次（%d 分钟内）", n, int(win.Minutes()))
	if err := g.rec.BanAccess(addr, scope, ports, reason, dur); err != nil {
		g.log.Error("访问认证失败封禁执行失败", "ip", ip, "err", err)
		return false
	}
	g.log.Warn("访问认证失败触发封禁", "ip", ip, "fails", n, "hours", banHours)
	return true
}

// ClearFailures 清掉某个地址的失败计数。认证成功后调用。
func (g *Gate) ClearFailures(ip string) {
	g.mu.Lock()
	delete(g.fails, ip)
	g.mu.Unlock()
}

// ---- 会话管理 ----

// Grant 记录一次认证通过，并按配置的有效期落库。
//
// method 是 code / user，user 是账号模式下通过的用户名。
// 重复认证等价于续期：把到期时间往后推，而不是叠一条新记录。
func (g *Gate) Grant(addr netip.Addr, method, user, country, province string) (*model.AccessSession, error) {
	addr = addr.Unmap()
	ip := addr.String()

	g.mu.Lock()
	cfg := g.cfg
	g.mu.Unlock()

	now := time.Now()
	s := &model.AccessSession{
		IP:        ip,
		Method:    method,
		User:      user,
		Country:   country,
		Province:  province,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if cfg.DurationHours > 0 {
		e := now.Add(time.Duration(cfg.DurationHours) * time.Hour)
		s.ExpiresAt = &e
	}

	if err := g.store.UpsertAccessSession(s); err != nil {
		// 落库失败不阻止本次放行：内存那份已经够判定用了，重启才会丢。
		// 但必须报出来 —— 否则"重启后所有人都要重新认证"会变成一个谜。
		g.log.Error("写入访问认证会话失败（本次放行仍然有效，重启后会丢失）", "ip", ip, "err", err)
	}

	g.mu.Lock()
	g.sessions[ip] = s
	delete(g.fails, ip)
	g.mu.Unlock()
	return s, nil
}

// Revoke 解除某个 IP 的认证。界面上的"强制下线"与过期清理都走这里。
func (g *Gate) Revoke(ip string) error {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return fmt.Errorf("地址不能为空")
	}
	if _, err := g.store.DeleteAccessSession(ip); err != nil {
		return err
	}
	g.mu.Lock()
	delete(g.sessions, ip)
	delete(g.fails, ip)
	g.mu.Unlock()
	return nil
}

// RevokeMany 批量解除。
func (g *Gate) RevokeMany(ips []string) (int, error) {
	clean := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip = strings.TrimSpace(ip); ip != "" {
			clean = append(clean, ip)
		}
	}
	if len(clean) == 0 {
		return 0, nil
	}
	n, err := g.store.DeleteAccessSessions(clean)
	if err != nil {
		return 0, err
	}
	g.mu.Lock()
	for _, ip := range clean {
		delete(g.sessions, ip)
		delete(g.fails, ip)
	}
	g.mu.Unlock()
	return int(n), nil
}

// RevokeAll 清空全部会话。关掉认证或想"所有人重新认证"时用。
func (g *Gate) RevokeAll() (int, error) {
	g.mu.RLock()
	ips := make([]string, 0, len(g.sessions))
	for ip := range g.sessions {
		ips = append(ips, ip)
	}
	g.mu.RUnlock()
	return g.RevokeMany(ips)
}

// Session 按 IP 查一条会话（可能已过期，调用方自己看 Active）。
func (g *Gate) Session(ip string) (*model.AccessSession, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	s, ok := g.sessions[ip]
	return s, ok
}

// Sessions 返回当前全部会话的副本，按到期时间升序（永久排最后）。
func (g *Gate) Sessions() []model.AccessSession {
	g.mu.RLock()
	out := make([]model.AccessSession, 0, len(g.sessions))
	for _, s := range g.sessions {
		out = append(out, *s)
	}
	g.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.ExpiresAt == nil) != (b.ExpiresAt == nil) {
			return a.ExpiresAt != nil
		}
		if a.ExpiresAt != nil && !a.ExpiresAt.Equal(*b.ExpiresAt) {
			return a.ExpiresAt.Before(*b.ExpiresAt)
		}
		return a.IP < b.IP
	})
	return out
}

// PurgeExpired 清掉已过期的会话，返回清掉的条数。后台定时调用。
func (g *Gate) PurgeExpired() int {
	now := time.Now()
	g.mu.Lock()
	gone := make([]string, 0, 4)
	for ip, s := range g.sessions {
		if !s.Active(now) {
			gone = append(gone, ip)
			delete(g.sessions, ip)
		}
	}
	g.mu.Unlock()
	if len(gone) == 0 {
		return 0
	}
	if _, err := g.store.DeleteAccessSessions(gone); err != nil {
		g.log.Warn("清理过期认证会话失败", "err", err, "count", len(gone))
	}
	return len(gone)
}

// Stats 是给界面看的汇总。
type Stats struct {
	Enabled bool `json:"enabled"`
	// Sessions 是仍然有效的会话数。
	Sessions int `json:"sessions"`
	// Permanent 是其中永久有效的条数。
	Permanent int `json:"permanent"`
}

// Stats 汇总当前会话。
func (g *Gate) Stats() Stats {
	g.mu.RLock()
	defer g.mu.RUnlock()
	st := Stats{Enabled: g.cfg.Enabled}
	now := time.Now()
	for _, s := range g.sessions {
		if !s.Active(now) {
			continue
		}
		st.Sessions++
		if s.Permanent() {
			st.Permanent++
		}
	}
	return st
}
