package api

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dreamstation625/FrpFireWall/internal/authgate"
	"github.com/dreamstation625/FrpFireWall/internal/config"
	"github.com/dreamstation625/FrpFireWall/internal/model"
	"github.com/dreamstation625/FrpFireWall/internal/portrange"
)

// accessView 是面板「访问认证」页顶部要的全局参数。
//
// 凭据不在这里：它们走 /access/credentials 单独列，因为一条凭据的信息量
// 远超"配置项"（名字 + 类型 + 适用范围 + 有效期 + 是否已设密码），
// 塞进同一个对象会让保存路径又变回"整体提交"，那正是旧版本的坑。
type accessView struct {
	config.AccessConfig
	// PortalHint 是给管理员看的认证页地址提示（0.0.0.0 会渲染成 <服务器地址>）。
	PortalHint string `json:"portal_hint"`
	// Stats 是会话与凭据的汇总。
	Stats authgate.Stats `json:"stats"`
	// DurationPresets 是可选的有效期档位，由后端给出，前端不自己维护一份。
	DurationPresets []model.AccessDurationPreset `json:"duration_presets"`
}

// handleGetAccess 返回全局参数。
func (s *Server) handleGetAccess(c *gin.Context) {
	if s.gate == nil {
		fail(c, 503, "访问认证模块未初始化")
		return
	}
	ok(c, s.buildAccessView())
}

func (s *Server) buildAccessView() accessView {
	return accessView{
		AccessConfig:    s.gate.Config(),
		PortalHint:      s.gate.PortalHint(),
		Stats:           s.gate.Stats(),
		DurationPresets: model.AccessDurationPresets,
	}
}

// handleUpdateAccess 保存全局参数（开关、认证页监听、失败策略）。
//
// 凭据不在这里：它们各自是一个资源，见 handleUpdateCredential。
// 分开是刻意的 —— 旧版本把凭据并进同一个 PUT，导致"改个端口"
// 就把凭据清空（前端拿不到哈希，回传空串）。
func (s *Server) handleUpdateAccess(c *gin.Context) {
	if s.gate == nil {
		fail(c, 503, "访问认证模块未初始化")
		return
	}
	// 指针接收可选字段：这是**部分更新**，前端只提交改过的项时，
	// 值类型字段会被绑定成零值 —— 一保存就把失败窗口改成 0。
	var in struct {
		Enabled           *bool   `json:"enabled"`
		PortalListen      *string `json:"portal_listen"`
		FailWindowSeconds *int    `json:"fail_window_seconds"`
		FailThreshold     *int    `json:"fail_threshold"`
		BanHours          *int    `json:"ban_hours"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "请求格式不正确："+err.Error())
		return
	}

	cur := s.gate.Config()
	if in.Enabled != nil {
		cur.Enabled = *in.Enabled
	}
	if in.PortalListen != nil {
		cur.PortalListen = strings.TrimSpace(*in.PortalListen)
	}
	if in.FailWindowSeconds != nil {
		cur.FailWindowSeconds = *in.FailWindowSeconds
	}
	if in.FailThreshold != nil {
		cur.FailThreshold = *in.FailThreshold
	}
	if in.BanHours != nil {
		cur.BanHours = *in.BanHours
	}

	if err := cur.Validate(); err != nil {
		badRequest(c, err.Error())
		return
	}
	if err := s.store.SetSettings(cur.ToSettings()); err != nil {
		serverErr(c, err)
		return
	}

	prev := s.gate.Config()

	// 认证页监听的起停必须跟着开关走。
	//
	// 顺序是刻意的：**先动监听，再改内存配置**。
	// 反过来的话，监听起不来时内存里已经是"已启用"，插件层会开始拒绝未认证
	// 连接，而访客打不开认证页 —— 所有人被挡在门外且无法自救。
	//
	// portalMgr 为 nil 表示调用方没接管监听（老路径/测试），此时退回原来的行为：
	// 配置热更、监听等重启。这里不静默假装成功，日志里会说出来。
	portalChange, err := s.applyPortal(prev, cur)
	if err != nil {
		// 监听没起成：库里的设置已经写了，要回滚，否则重启后会带着一个
		// 起不来的配置反复失败。
		if rbErr := s.store.SetSettings(prev.ToSettings()); rbErr != nil {
			s.log.Error("认证页监听失败后回滚设置也失败", "err", rbErr)
		}
		fail(c, 400, err.Error())
		return
	}

	s.gate.SetConfig(cur)

	// 关掉总开关时清掉所有会话：否则下次打开时那批人还带着上一个周期的
	// 认证直接进来，而管理员以为"关掉等于重置"。
	if prev.Enabled && !cur.Enabled {
		if n, err := s.gate.RevokeAll(); err == nil && n > 0 {
			s.log.Info("访问认证已关闭，清除全部会话", "count", n)
		}
	}

	detail := fmt.Sprintf("更新访问认证：%s", describeAccessState(cur))
	if portalChange != "" {
		detail += "；" + portalChange
	}
	_ = s.store.AddEvent(&model.Event{
		Category: model.EvtConfig,
		IP:       c.ClientIP(),
		Detail:   detail,
		Actor:    s.currentUser(c),
	})
	ok(c, s.buildAccessView())
}

// applyPortal 把认证页监听调整到 new 描述的状态，返回变更说明。
//
// 单拎出来是为了让"监听失败"这件事在一处收口：调用方要么拿到 nil 继续，
// 要么拿到 error 直接回滚，不存在"部分成功"的中间状态。
func (s *Server) applyPortal(old, next config.AccessConfig) (string, error) {
	if s.portalMgr == nil {
		// 没有 manager：只能在"开关或地址变了"时提醒一句"重启才生效"。
		// 不说的话，界面上的开关会让人以为已经立即生效了。
		if old.Enabled != next.Enabled || old.PortalListen != next.PortalListen {
			s.log.Warn("认证页监听未接入热更新，本次改动需重启生效",
				"enabled", next.Enabled, "portal_listen", next.PortalListen)
		}
		return "", nil
	}
	return s.portalMgr.Apply(next.Enabled, next.PortalListen)
}

// ---- 凭据 ----

// credentialView 是凭据在界面上的形态。**不含哈希**。
type credentialView struct {
	model.AccessCredential
	// SecretSet 表示这条凭据已经设了访问码/密码。
	SecretSet bool `json:"secret_set"`
	// ScopeLabel / DurationLabel 是直接可显示的一句话，避免前端各拼一份。
	ScopeLabel    string `json:"scope_label"`
	DurationLabel string `json:"duration_label"`
	// PortList 是 ports 的数组形态，供前端按项编辑（端口是区间，不适合塞进一格）。
	PortList []string `json:"port_list"`
	// ActiveSessions 是**凭这条凭据拿到授权、且授权仍在有效期内**的来源数。
	//
	// 它不是一个"在线连接数"：访客认证一次之后可能几天不再连，
	// 但那条授权一直有效。字段名沿用 active_sessions 是历史原因
	// （JSON 契约不便改），界面上叫「已授权」才是准确的说法。
	ActiveSessions int `json:"active_sessions"`
}

func buildCredentialView(c model.AccessCredential, activeSessions int) credentialView {
	v := credentialView{
		AccessCredential: c,
		SecretSet:        strings.TrimSpace(c.SecretHash) != "",
		ScopeLabel:       authgate.ScopeLabel(&c),
		DurationLabel:    authgate.DurationLabel(c.DurationHours),
		PortList:         formatPortStrings(c.Ports.Set()),
		ActiveSessions:   activeSessions,
	}
	// 哈希一律不出去，哪怕 json:"-" 已经挡了一层 —— 这里把内存里那份也擦掉，
	// 免得将来有人改了 tag 就把凭据漏出去。
	v.SecretHash = ""
	if v.Proxies == nil {
		v.Proxies = []string{}
	}
	return v
}

// handleListCredentials 列出全部凭据。
func (s *Server) handleListCredentials(c *gin.Context) {
	if s.gate == nil {
		fail(c, 503, "访问认证模块未初始化")
		return
	}
	creds := s.gate.Credentials()

	// 一次遍历算出每条凭据当前有多少来源在用。
	active := make(map[uint]int, len(creds))
	now := time.Now()
	for _, sess := range s.gate.Sessions() {
		if sess.Active(now) {
			active[sess.CredID]++
		}
	}

	items := make([]credentialView, 0, len(creds))
	for _, c := range creds {
		items = append(items, buildCredentialView(c, active[c.ID]))
	}
	ok(c, gin.H{"items": items})
}

// credentialInput 是新增/修改凭据的入参。
//
// 全部用指针：这是部分更新，"没传"与"传空"必须能区分 —— 否则改个名字
// 就把密码哈希写成空串。Secret 留空表示"不修改"。
type credentialInput struct {
	Name          *string   `json:"name"`
	Type          *string   `json:"type"`
	Username      *string   `json:"username"`
	Secret        *string   `json:"secret"`
	ProtectAll    *bool     `json:"protect_all"`
	Ports         *[]string `json:"ports"`
	Proxies       *[]string `json:"proxies"`
	DurationHours *int      `json:"duration_hours"`
	Enabled       *bool     `json:"enabled"`
}

// apply 把入参合到一条凭据上。create=true 时要求必填项齐全。
func (in credentialInput) apply(c *model.AccessCredential, create bool) error {
	if in.Name != nil {
		c.Name = strings.TrimSpace(*in.Name)
	}
	if in.Type != nil {
		c.Type = strings.TrimSpace(*in.Type)
	}
	if in.Username != nil {
		c.Username = strings.TrimSpace(*in.Username)
	}
	if in.ProtectAll != nil {
		c.ProtectAll = *in.ProtectAll
	}
	if in.Ports != nil {
		ports, err := parsePortStrings(*in.Ports)
		if err != nil {
			return err
		}
		// 落库形态是文本，内存形态是区间集合，转换在这一处做完。
		c.Ports = portrange.SetType(ports.String())
	}
	if in.Proxies != nil {
		c.Proxies = normalizeStrings(*in.Proxies)
	}
	if in.DurationHours != nil {
		if !model.ValidAccessDuration(*in.DurationHours) {
			return fmt.Errorf("有效期只能从预设档位里选")
		}
		c.DurationHours = *in.DurationHours
	}
	if in.Enabled != nil {
		c.Enabled = *in.Enabled
	}

	// 密码/访问码：传了才改，留空表示保持原值。
	// 这一条是整段代码里最容易写错的地方：当成"总是覆盖"的话，
	// 改个备注就会把哈希清成空串，那条凭据等于被废掉。
	if in.Secret != nil && strings.TrimSpace(*in.Secret) != "" {
		secret := *in.Secret
		if c.Type == model.CredUser {
			if len(secret) < 6 {
				return fmt.Errorf("密码至少 6 个字符")
			}
		} else if len(secret) < 4 {
			return fmt.Errorf("访问码至少 4 个字符")
		}
		h, err := config.HashPassword(secret)
		if err != nil {
			return err
		}
		c.SecretHash = h
	}

	if create {
		if c.Type != model.CredCode && c.Type != model.CredUser {
			return fmt.Errorf("凭据类型只能是访问码或账号")
		}
		if strings.TrimSpace(c.SecretHash) == "" {
			return fmt.Errorf("新建凭据必须设置访问码或密码")
		}
	}

	// 类型决定哪些字段有意义。切换类型时清掉不匹配的字段，否则会留下
	// "类型是访问码却带着用户名"这种脏数据，界面上看着很怪。
	switch c.Type {
	case model.CredCode:
		c.Username = ""
	case model.CredUser:
		if c.Username == "" {
			return fmt.Errorf("账号类型必须填写用户名")
		}
	default:
		return fmt.Errorf("凭据类型只能是访问码或账号")
	}
	return nil
}

// handleCreateCredential 新增一条凭据。
func (s *Server) handleCreateCredential(c *gin.Context) {
	if s.gate == nil {
		fail(c, 503, "访问认证模块未初始化")
		return
	}
	var in credentialInput
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "请求格式不正确："+err.Error())
		return
	}

	// Enabled 必须显式写 true：GORM 布尔列带 default:true，零值 false 会被
	// 省略、然后由数据库填成 true —— 但内存里这条对象仍是 false，
	// 直接拿去判会得出"刚建好就是停用"的结论。
	cred := &model.AccessCredential{Enabled: true}
	if err := in.apply(cred, true); err != nil {
		badRequest(c, err.Error())
		return
	}
	if err := s.store.SaveAccessCredential(cred); err != nil {
		serverErr(c, err)
		return
	}
	if err := s.gate.ReloadCredentials(); err != nil {
		s.log.Error("重载访问凭据失败", "err", err)
	}

	_ = s.store.AddEvent(&model.Event{
		Category: model.EvtAccess,
		IP:       c.ClientIP(),
		Detail:   "新增访问凭据：" + describeCredential(cred),
		Actor:    s.currentUser(c),
	})
	ok(c, buildCredentialView(*cred, 0))
}

// handleUpdateCredential 修改一条凭据。
func (s *Server) handleUpdateCredential(c *gin.Context) {
	if s.gate == nil {
		fail(c, 503, "访问认证模块未初始化")
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		badRequest(c, "凭据 ID 不合法")
		return
	}

	cred, err := s.store.AccessCredential(uint(id))
	if err != nil {
		serverErr(c, err)
		return
	}
	if cred == nil {
		fail(c, 404, "凭据不存在")
		return
	}

	var in credentialInput
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "请求格式不正确："+err.Error())
		return
	}
	if err := in.apply(cred, false); err != nil {
		badRequest(c, err.Error())
		return
	}
	if err := s.store.SaveAccessCredential(cred); err != nil {
		serverErr(c, err)
		return
	}
	if err := s.gate.ReloadCredentials(); err != nil {
		s.log.Error("重载访问凭据失败", "err", err)
	}

	_ = s.store.AddEvent(&model.Event{
		Category: model.EvtAccess,
		IP:       c.ClientIP(),
		Detail:   "修改访问凭据：" + describeCredential(cred),
		Actor:    s.currentUser(c),
	})
	ok(c, buildCredentialView(*cred, 0))
}

// handleDeleteCredential 删除一条凭据，并撤销它开过的门。
func (s *Server) handleDeleteCredential(c *gin.Context) {
	if s.gate == nil {
		fail(c, 503, "访问认证模块未初始化")
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		badRequest(c, "凭据 ID 不合法")
		return
	}

	cred, err := s.store.AccessCredential(uint(id))
	if err != nil {
		serverErr(c, err)
		return
	}
	if cred == nil {
		fail(c, 404, "凭据不存在")
		return
	}

	if _, err := s.store.DeleteAccessCredential(uint(id)); err != nil {
		serverErr(c, err)
		return
	}
	// 撤销这条凭据授予的全部会话。不做这一步的表现是"删了凭据，
	// 之前认证过的人还能继续进" —— 那是安全方向上的漏洞。
	revoked, err := s.store.DeleteAccessSessionsByCred(uint(id))
	if err != nil {
		s.log.Warn("撤销凭据对应会话失败", "cred", id, "err", err)
	}
	if err := s.gate.ReloadCredentials(); err != nil {
		s.log.Error("重载访问凭据失败", "err", err)
	}

	_ = s.store.AddEvent(&model.Event{
		Category: model.EvtAccess,
		IP:       c.ClientIP(),
		Detail:   fmt.Sprintf("删除访问凭据：%s（撤销 %d 个会话）", describeCredential(cred), revoked),
		Actor:    s.currentUser(c),
	})
	ok(c, gin.H{"removed": revoked})
}

// handleListAccessSessions 返回已认证的来源列表。
func (s *Server) handleListAccessSessions(c *gin.Context) {
	if s.gate == nil {
		fail(c, 503, "访问认证模块未初始化")
		return
	}
	rows := s.gate.Sessions()
	now := time.Now()

	// 把 cred_id 翻成凭据名，界面上才看得懂"这份授权是哪条凭据给的"。
	names := make(map[uint]string)
	for _, cr := range s.gate.Credentials() {
		names[cr.ID] = credentialName(&cr)
	}

	type item struct {
		model.AccessSession
		Remaining      string `json:"remaining"`
		CredentialName string `json:"credential_name"`
		// Country / Province 是属地展示。放在这里由后端解析，而不是让前端
		// 再发一轮查询：一屏几十条来源，逐条查属地会多打几十次接口。
		//
		// 取不到时留空字符串，前端渲染成 "—"。不写"未知"——那和"没加载库"
		// 混在一起，反而看不出是哪边的问题。
		Country  string `json:"country"`
		Province string `json:"province"`
	}
	out := make([]item, 0, len(rows))
	for _, r := range rows {
		it := item{
			AccessSession:  r,
			Remaining:      authgate.RemainingLabel(&r, now),
			CredentialName: names[r.CredID],
		}
		// 属地拿不到就让两个字段留空，绝不让它影响列表本身 ——
		// 认证状态比"这个 IP 在哪"重要得多，查属地失败不该让整页 500。
		if s.geo != nil {
			if info := s.geo.LookupString(r.IP); info != nil {
				it.Country = info.CountryName
				it.Province = info.Province
				// 城市能补上就带上：省内重名的地方多，省市一起看更有用。
				if it.Province == "" {
					it.Province = info.City
				}
			}
		}
		out = append(out, it)
	}
	ok(c, gin.H{
		"items": out,
		"stats": s.gate.Stats(),
	})
}

// handleRevokeAccessSessions 解除一批 IP 的认证，或清空全部。
func (s *Server) handleRevokeAccessSessions(c *gin.Context) {
	if s.gate == nil {
		fail(c, 503, "访问认证模块未初始化")
		return
	}
	var in struct {
		IPs []string `json:"ips"`
		// All 为 true 时清空全部（界面上是"全部撤销"）。
		All bool `json:"all"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "请求格式不正确："+err.Error())
		return
	}

	var (
		n   int
		err error
	)
	if in.All {
		n, err = s.gate.RevokeAll()
	} else {
		n, err = s.gate.RevokeMany(in.IPs)
	}
	if err != nil {
		serverErr(c, err)
		return
	}

	// 事件文案跟着界面用「撤销 / 授权」，不用「会话」：
	// 管理员在界面上看到的是"已授权的来源"，事件日志再冒出"会话"
	// 会让人以为是另一件事。
	detail := fmt.Sprintf("撤销 %d 个来源的访问授权", n)
	if in.All {
		detail = fmt.Sprintf("撤销全部来源的访问授权（%d 个）", n)
	}
	_ = s.store.AddEvent(&model.Event{
		Category: model.EvtAccess,
		IP:       c.ClientIP(),
		Detail:   detail,
		Actor:    s.currentUser(c),
	})
	ok(c, gin.H{"removed": n})
}

// ---- 文案 ----

// credentialName 是凭据的人类可读名字：优先备注名，没有就用「类型 #ID」。
func credentialName(c *model.AccessCredential) string {
	if c == nil {
		return "—"
	}
	if n := strings.TrimSpace(c.Name); n != "" {
		return n
	}
	if c.Type == model.CredUser && c.Username != "" {
		return c.Username
	}
	return "凭据 " + strconv.FormatUint(uint64(c.ID), 10)
}

// describeCredential 把一条凭据压成一句话，写进审计日志。
func describeCredential(c *model.AccessCredential) string {
	if c == nil {
		return "—"
	}
	kind := "访问码"
	if c.Type == model.CredUser {
		kind = "账号 " + c.Username
	}
	return fmt.Sprintf("%s（%s，范围 %s，有效期 %s）",
		credentialName(c), kind, authgate.ScopeLabel(c), authgate.DurationLabel(c.DurationHours))
}

// describeAccessState 把一次全局参数变更压成一句话。
func describeAccessState(cfg config.AccessConfig) string {
	if !cfg.Enabled {
		return "已关闭"
	}
	return fmt.Sprintf("已开启，认证页 %s，失败 %d 次/%d 秒封 %d 小时",
		cfg.PortalListen, cfg.FailThreshold, cfg.FailWindowSeconds, cfg.BanHours)
}

// normalizeStrings 去空、去重并保持顺序。大小写不动（代理名区分大小写）。
func normalizeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
