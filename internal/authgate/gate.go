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
// # 多凭据模型（2026-12 起）
//
// 每条凭据（AccessCredential）**自带适用范围**，判定分两步：
//
//	① 这条连接（端口 / 代理名）命中哪些凭据的范围？
//	② 这个来源 IP 是否已通过其中任意一条？
//
// 两步都满足才放行。①②都为空表示这条隧道不在任何凭据的保护范围内，直接放行。
//
// 授权是**可叠加**的：同一 IP 通过了运维码与客户码，就同时拥有两份范围。
// 会话因此按 (IP, 凭据) 存多行，而不是一个 IP 一行。
//
// 判定入口是 RequiresAuth + Check：前者回答"要不要认证"，后者回答"现在通不通"。
// 两者都在插件回调的同步路径上，必须快；所有会阻塞的活（bcrypt、写库）
// 都不在这条路径上。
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
// 凭据、会话与失败计数都在内存里：判定路径每来一个连接都要查一次，走库会把它
// 拖成磁盘 IO 的速度。库里那份用于重启恢复与界面展示，内存这份是判定的权威。
type Gate struct {
	store *store.Store
	log   *slog.Logger
	// rec 是活动记录器（写事件 + 触发封禁），由 guard 提供。
	rec Recorder

	mu sync.RWMutex
	// cfg 只剩全局参数（开关、认证页监听、失败策略）。凭据相关的项已搬到
	// AccessCredential 上 —— 那里的范围是"每条凭据各自一份"。
	cfg     config.AccessConfig
	creds   []model.AccessCredential
	session map[sessionKey]*model.AccessSession
	// fails 是"失败计数"，键为来源 IP。窗口在判定时才裁剪，不需要定时清。
	fails map[string]*failWindow
}

// sessionKey 是会话的主键：一个来源 × 一条凭据。
type sessionKey struct {
	IP     string
	CredID uint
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

// New 创建 Gate。cfg 是启动时的配置快照，之后由 SetConfig 热改；
// 凭据由 Load 从库里读。
func New(st *store.Store, cfg config.AccessConfig, rec Recorder, log *slog.Logger) *Gate {
	if log == nil {
		log = slog.Default()
	}
	return &Gate{
		store:   st,
		log:     log,
		rec:     rec,
		cfg:     cfg,
		session: make(map[sessionKey]*model.AccessSession),
		fails:   make(map[string]*failWindow),
	}
}

// Load 从库里恢复凭据与会话。启动时调一次，凭据变更后也调一次。
//
// 过期会话顺手清掉：它们在判定里本来就不会命中，留着只是让界面上的列表变长。
// 指向已删除/停用凭据的会话也一并清掉 —— 那条凭据已经不能开门了。
func (g *Gate) Load() error {
	creds, err := g.store.AccessCredentials()
	if err != nil {
		return fmt.Errorf("读取访问凭据失败: %w", err)
	}
	rows, err := g.store.AccessSessions()
	if err != nil {
		return fmt.Errorf("读取访问认证会话失败: %w", err)
	}

	aliveCred := make(map[uint]bool, len(creds))
	for _, c := range creds {
		if c.Enabled {
			aliveCred[c.ID] = true
		}
	}

	now := time.Now()
	alive := make(map[sessionKey]*model.AccessSession, len(rows))
	gone := make([]string, 0, 8)
	for i := range rows {
		r := rows[i]
		if !r.Active(now) || (r.CredID != 0 && !aliveCred[r.CredID]) {
			gone = append(gone, r.IP)
			continue
		}
		cp := r
		alive[sessionKey{IP: r.IP, CredID: r.CredID}] = &cp
	}

	g.mu.Lock()
	g.creds = creds
	g.session = alive
	g.mu.Unlock()

	if len(gone) > 0 {
		if _, err := g.store.DeleteAccessSessions(gone); err != nil {
			// 清不掉不影响判定（内存里已经剔除了），只是库会慢慢变脏。
			g.log.Warn("清理失效认证会话失败", "err", err, "count", len(gone))
		}
	}
	if len(alive) > 0 || len(creds) > 0 {
		g.log.Info("已加载访问认证", "credentials", len(creds), "sessions", len(alive))
	}
	return nil
}

// ReloadCredentials 重新读一遍凭据，并清掉指向已失效凭据的会话。
//
// 凭据增删改之后调用。不停机、不踢掉仍然有效的人：只有那些所属凭据
// 被删/停用的会话会被撤销（那条凭据已经不能开门了）。
func (g *Gate) ReloadCredentials() error {
	creds, err := g.store.AccessCredentials()
	if err != nil {
		return err
	}
	alive := make(map[uint]bool, len(creds))
	for _, c := range creds {
		if c.Enabled {
			alive[c.ID] = true
		}
	}

	g.mu.Lock()
	g.creds = creds
	dead := make([]string, 0, 4)
	for k, s := range g.session {
		if k.CredID != 0 && !alive[k.CredID] {
			delete(g.session, k)
			dead = append(dead, s.IP)
		}
	}
	g.mu.Unlock()

	if len(dead) > 0 {
		if _, err := g.store.DeleteAccessSessions(dead); err != nil {
			g.log.Warn("清理失效认证会话失败", "err", err, "count", len(dead))
		}
	}
	return nil
}

// SetConfig 热改全局参数（开关、认证页监听、失败策略）。
//
// 只改这些，不碰凭据与会话：改配置不该把已经登录的人踢下线
// （除非他自己关掉了总开关 —— 那种情况本来就不该再放行任何连接）。
func (g *Gate) SetConfig(cfg config.AccessConfig) {
	g.mu.Lock()
	g.cfg = cfg
	g.mu.Unlock()
}

// Config 返回当前全局配置的副本。
func (g *Gate) Config() config.AccessConfig {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.cfg
}

// Credentials 返回全部凭据的副本（含哈希，仅供内部与测试使用）。
func (g *Gate) Credentials() []model.AccessCredential {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]model.AccessCredential, len(g.creds))
	copy(out, g.creds)
	return out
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

// covering 返回适用范围覆盖这条隧道的**启用**凭据。调用方持锁。
func (g *Gate) coveringLocked(port int, proxy string) []model.AccessCredential {
	out := make([]model.AccessCredential, 0, 2)
	for _, c := range g.creds {
		if !c.Enabled {
			continue
		}
		if c.Covers(port, proxy) {
			out = append(out, c)
		}
	}
	return out
}

// RequiresAuth 判断这次连接是否需要先认证。
//
// 只要有一条启用凭据的范围覆盖它，就需要认证 —— 换句话说，**保护范围是所有
// 凭据范围的并集**。这样"新增一条只覆盖 SSH 的凭据"不会影响业务隧道的既有行为。
//
// 总开关关掉时恒为 false，且没有启用凭据时也恒为 false：两种情况都不该出现
// "有人还在被拦"的半开状态，否则用户会怀疑开关没生效。
func (g *Gate) RequiresAuth(port int, proxy string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.cfg.Enabled {
		return false
	}
	return len(g.coveringLocked(port, proxy)) > 0
}

// Check 判断某个来源能否访问某条隧道。allow=false 时 reason 是给用户看的原因。
//
// 返回的 (required, allow)：required 表示这条连接本来要不要认证（调用方据此
// 决定事件里写什么），allow 才是结论。分开返回是因为"因为未认证被拒"和
// "因为被封禁被拒"在排障时是两件事，而拒绝文案也完全不同。
func (g *Gate) Check(addr netip.Addr, port int, proxy string) (required bool, allow bool, reason string) {
	addr = addr.Unmap()
	ip := addr.String()
	now := time.Now()

	g.mu.RLock()
	defer g.mu.RUnlock()

	if !g.cfg.Enabled {
		return false, true, ""
	}
	covers := g.coveringLocked(port, proxy)
	if len(covers) == 0 {
		return false, true, ""
	}

	// 命中任意一条已认证的凭据即放行（授权可叠加，这里是取并集）。
	for _, c := range covers {
		if s := g.session[sessionKey{IP: ip, CredID: c.ID}]; s != nil && s.Active(now) {
			return true, true, ""
		}
	}
	// 升级前留下的会话（CredID=0）只在那条凭据仍然是唯一一条时兜底，
	// 否则它会把"新增凭据"变成"新人直接能进"。见 legacySessionLocked 的说明。
	if g.legacySessionLocked(ip, now) {
		return true, true, ""
	}
	return true, false, "该服务需要先通过访问认证"
}

// legacySessionLocked 处理升级前留下的 CredID=0 会话。
//
// 旧版本只有一条全局凭据，会话不记凭据 ID。升级后如果直接把 CredID=0 的会话
// 当成"哪条都能用"，等于任何一条新建的凭据都对老会话敞开 —— 那是安全漏洞。
// 反过来全部作废又会让所有已认证的人掉线。
//
// 折中：只有当**启用凭据恰好只有一条**时才认这条老会话（那种情况下"唯一那条"
// 就是它当年对应的凭据）。一旦管理员开始配第二条凭据，老会话自动失效 ——
// 这时他已经在改认证配置了，重新认证一次是合理预期。
func (g *Gate) legacySessionLocked(ip string, now time.Time) bool {
	enabled := 0
	for _, c := range g.creds {
		if c.Enabled {
			enabled++
		}
	}
	if enabled != 1 {
		return false
	}
	if s := g.session[sessionKey{IP: ip, CredID: 0}]; s != nil {
		return s.Active(now)
	}
	return false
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
//
// 封禁范围取**全部启用凭据范围的并集**：猜错访问码的人不该因为"他猜的是运维码"
// 就只封 SSH，也不该因此被连带封掉整台机器。并集之外仍然不碰（见 BanAccess 的说明）。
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
	// 已持有有效授权的来源，不因"认证页填错"被封。
	//
	// 场景：访客已经认证过（授权还在有效期内），但用错了另一条凭据的码 ——
	// 或者管理员自己在测试。让他由着自己的失败累加到封禁，等于
	// "已经进来的人试错几次反而被踢出去"。
	//
	// 注意这里**不清空已有计数**：计数继续累积，只是不触发封禁。
	// 这样一旦授权过期，历史失败仍然有效，不会变成"过期后还能白试几次"。
	exempt := g.hasGrantLocked(addr, now)
	n := fw.add(now, win)
	threshold := cfg.FailThreshold
	if threshold <= 0 {
		threshold = config.DefaultAccessFailThreshold
	}
	// 只在**达到阈值那一刻**打日志：每次失败都打会把这个人的重试刷成噪音，
	// 而"他是不是被豁免了"这件事一次就够说明。
	if exempt && n >= threshold {
		delete(g.fails, ip)
		g.mu.Unlock()
		g.log.Info("认证失败已达阈值但来源持有有效授权，跳过封禁",
			"ip", ip, "fails", n)
		return false
	}
	if exempt {
		g.mu.Unlock()
		return false
	}
	// 阈值只触发一次：达到时清零，否则后续每一次失败都会再封一次
	// （封禁接口本身幂等，但事件日志会被刷成一串重复记录）。
	if n >= threshold {
		delete(g.fails, ip)
	}
	// 封禁范围：任一启用的凭据开了「全部隧道」→ 封 frp 端口（列不出具体端口）；
	// 否则取所有凭据端口范围的并集。
	scope := model.ScopeCustom
	var ports portrange.Set
	full := false
	for _, c := range g.creds {
		if !c.Enabled {
			continue
		}
		if c.ProtectAll {
			full = true
			break
		}
		ports = ports.Merge(c.Ports.Set())
	}
	if full {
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
		// custom 但没有任何端口（比如所有凭据都只按代理名配）时 BanAccess 会拒绝
		// 执行并报错。那种情况退到 frp —— 封得比"具体端口"宽一点，但仍在 frps
		// 这条链上，不会误伤 SSH。这比"不封"安全，比"全端口"克制。
		if ports == nil || len(ports) == 0 {
			if err2 := g.rec.BanAccess(addr, model.ScopeFrp, nil, reason, dur); err2 == nil {
				g.log.Warn("访问认证失败触发封禁（退化为 frp 端口：凭据未配置具体端口）",
					"ip", ip, "fails", n, "hours", banHours)
				return true
			}
		}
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

// Grant 记录一次认证通过，并按**该凭据**的有效期落库。
//
// 重复认证等价于续期：同一条 (IP, 凭据) 把到期时间往后推，而不是叠一条新记录。
// 不同凭据各留一行 —— 授权是可叠加的。
func (g *Gate) Grant(addr netip.Addr, cred *model.AccessCredential, user, country, province string) (*model.AccessSession, error) {
	addr = addr.Unmap()
	ip := addr.String()

	if cred == nil {
		return nil, fmt.Errorf("凭据为空")
	}

	now := time.Now()
	s := &model.AccessSession{
		IP:        ip,
		CredID:    cred.ID,
		Method:    cred.Type,
		User:      user,
		Country:   country,
		Province:  province,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if cred.DurationHours > 0 {
		e := now.Add(time.Duration(cred.DurationHours) * time.Hour)
		s.ExpiresAt = &e
	}

	if err := g.store.UpsertAccessSession(s); err != nil {
		// 落库失败不阻止本次放行：内存那份已经够判定用了，重启才会丢。
		// 但必须报出来 —— 否则"重启后所有人都要重新认证"会变成一个谜。
		g.log.Error("写入访问认证会话失败（本次放行仍然有效，重启后会丢失）", "ip", ip, "err", err)
	}

	g.mu.Lock()
	g.session[sessionKey{IP: ip, CredID: cred.ID}] = s
	delete(g.fails, ip)
	g.mu.Unlock()
	return s, nil
}

// Revoke 解除某个 IP 的**全部**认证（即撤销它的白名单授权）。
// 界面上叫「撤销」，与过期清理走同一条路径。
func (g *Gate) Revoke(ip string) error {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return fmt.Errorf("地址不能为空")
	}
	if _, err := g.store.DeleteAccessSession(ip); err != nil {
		return err
	}
	g.mu.Lock()
	for k := range g.session {
		if k.IP == ip {
			delete(g.session, k)
		}
	}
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
	for k := range g.session {
		for _, ip := range clean {
			if k.IP == ip {
				delete(g.session, k)
				break
			}
		}
	}
	for _, ip := range clean {
		delete(g.fails, ip)
	}
	g.mu.Unlock()
	return int(n), nil
}

// RevokeAll 清空全部会话。关掉认证或想"所有人重新认证"时用。
func (g *Gate) RevokeAll() (int, error) {
	g.mu.RLock()
	ips := make([]string, 0, len(g.session))
	for k := range g.session {
		ips = append(ips, k.IP)
	}
	g.mu.RUnlock()
	return g.RevokeMany(ips)
}

// Sessions 返回当前全部会话的副本，按到期时间升序（永久排最后）。
// hasGrantLocked 是 HasValidGrant 的内部版本。调用方持锁。
func (g *Gate) hasGrantLocked(addr netip.Addr, now time.Time) bool {
	if !g.cfg.Enabled {
		return false
	}
	ip := addr.Unmap().String()
	for _, s := range g.session {
		if s.IP == ip && s.Active(now) {
			return true
		}
	}
	return false
}

// HasValidGrant 判断这个来源当前是否持有**任意一条**有效授权。
//
// 用途单一：频控豁免。持有有效授权说明这个来源是"进来的自己人"，
// 不该因为刷得太快被当成攻击者封掉。它**不参与**是否放行的判定
// （那是 Check 的职责），也不等同于白名单 —— 黑名单、属地名单、
// 细分规则命中即拦截对它一样生效。
//
// 只读：不创建会话、不刷新时间戳、不产生事件。
func (g *Gate) HasValidGrant(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	ip := addr.String()
	now := time.Now()

	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.cfg.Enabled {
		return false
	}
	for _, s := range g.session {
		if s.IP == ip && s.Active(now) {
			return true
		}
	}
	return false
}

// Sessions 返回全部会话的副本（不含哈希）。
func (g *Gate) Sessions() []model.AccessSession {
	g.mu.RLock()
	out := make([]model.AccessSession, 0, len(g.session))
	for _, s := range g.session {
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
		if a.IP != b.IP {
			return a.IP < b.IP
		}
		return a.CredID < b.CredID
	})
	return out
}

// SessionForIP 返回某个 IP 的全部会话（同一来源可能握着多份授权）。
func (g *Gate) SessionForIP(ip string) []model.AccessSession {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]model.AccessSession, 0, 2)
	for k, s := range g.session {
		if k.IP == ip {
			out = append(out, *s)
		}
	}
	return out
}

// PurgeExpired 清掉已过期的会话，返回清掉的条数。后台定时调用。
func (g *Gate) PurgeExpired() int {
	now := time.Now()
	g.mu.Lock()
	gone := make([]string, 0, 4)
	for k, s := range g.session {
		if !s.Active(now) {
			gone = append(gone, k.IP)
			delete(g.session, k)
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
	// Credentials 是启用中的凭据数。
	Credentials int `json:"credentials"`
	// Sources 是已认证的**不同来源地址**数（同一 IP 握多份授权只算一个）。
	Sources int `json:"sources"`
	// Sessions 是会话条数（IP × 凭据）。
	Sessions int `json:"sessions"`
	// Permanent 是其中永久有效的条数。
	Permanent int `json:"permanent"`
}

// Stats 汇总当前状态。
func (g *Gate) Stats() Stats {
	g.mu.RLock()
	defer g.mu.RUnlock()
	st := Stats{Enabled: g.cfg.Enabled}
	now := time.Now()
	ips := make(map[string]struct{}, len(g.session))
	for _, c := range g.creds {
		if c.Enabled {
			st.Credentials++
		}
	}
	for k, s := range g.session {
		if !s.Active(now) {
			continue
		}
		st.Sessions++
		ips[k.IP] = struct{}{}
		if s.Permanent() {
			st.Permanent++
		}
	}
	st.Sources = len(ips)
	return st
}
