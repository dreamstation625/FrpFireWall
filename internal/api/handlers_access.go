package api

import (
	"fmt"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dreamstation625/FrpFireWall/internal/authgate"
	"github.com/dreamstation625/FrpFireWall/internal/config"
	"github.com/dreamstation625/FrpFireWall/internal/model"
)

// accessView 是面板「访问认证」页要的数据。
//
// 凭据只回"有没有配"，**绝不回哈希**：哈希虽然是单向的，但它就是凭据本身
// （拿到就能离线爆破），没有理由让它离开服务端。界面需要知道的只有
// "已设置 / 未设置"，据此决定是显示"修改"还是"设置"。
type accessView struct {
	config.AccessConfig
	CodeSet bool `json:"code_set"`
	UserSet bool `json:"user_set"`
	// PortalHint 是给管理员看的认证页地址提示（0.0.0.0 会渲染成 <服务器地址>）。
	PortalHint string `json:"portal_hint"`
	// Presets 是可选的时长档位，由后端给出，前端不自己维护一份。
	Presets []model.AccessDurationPreset `json:"duration_presets"`
	Stats   authgate.Stats               `json:"stats"`
	// PortList 是 ports 的数组形态，供前端按项编辑（端口是区间，不适合塞进一格）。
	PortList []string `json:"port_list"`
	// ProxyList 同上，空时给空数组而不是 null —— 前端 v-for 一个 null 会直接报错。
	ProxyList []string `json:"proxy_list"`
}

// handleGetAccess 返回访问认证配置。
func (s *Server) handleGetAccess(c *gin.Context) {
	if s.gate == nil {
		fail(c, 503, "访问认证模块未初始化")
		return
	}
	cfg := s.gate.Config()
	ok(c, s.buildAccessView(cfg))
}

func (s *Server) buildAccessView(cfg config.AccessConfig) accessView {
	v := accessView{
		AccessConfig: cfg,
		CodeSet:      strings.TrimSpace(cfg.CodeHash) != "",
		UserSet:      strings.TrimSpace(cfg.UserHash) != "",
		Presets:      model.AccessDurationPresets,
		Stats:        s.gate.Stats(),
		PortList:     formatPortStrings(cfg.Ports),
		ProxyList:    append([]string{}, cfg.Proxies...),
	}
	if s.gate != nil {
		v.PortalHint = s.gate.PortalHint()
	}
	// 哈希一律不出去，哪怕 json:"-" 已经挡了一层 —— 这里把内存里那份也擦掉，
	// 免得将来有人改了 tag 就把凭据漏出去。
	v.CodeHash = ""
	v.UserHash = ""
	// Ports 的文本形态与 PortList 重复，且文本形态在空集合时是空串、
	// 前端拿它渲染会得到"一片空白"而不是"没有端口"。统一用 PortList。
	v.Ports = nil
	return v
}

// handleUpdateAccess 保存非凭据部分（开关、端口、有效期、失败策略）。
//
// 凭据走 handleUpdateAccessCredential，原因见路由处的注释。
func (s *Server) handleUpdateAccess(c *gin.Context) {
	if s.gate == nil {
		fail(c, 503, "访问认证模块未初始化")
		return
	}
	// 用指针接收可选字段：PUT /access 是**部分更新**，前端只提交它改过的项时，
	// 值类型字段会被绑定成零值 —— 那样一保存就会把有效期改成"永久"、
	// 把端口清空。这个坑在本项目里踩过一次（见 DESIGN D24）。
	var in struct {
		Enabled           *bool     `json:"enabled"`
		Mode              *string   `json:"mode"`
		ProtectAll        *bool     `json:"protect_all"`
		Ports             *[]string `json:"ports"`
		Proxies           *[]string `json:"proxies"`
		DurationHours     *int      `json:"duration_hours"`
		FailWindowSeconds *int      `json:"fail_window_seconds"`
		FailThreshold     *int      `json:"fail_threshold"`
		BanHours          *int      `json:"ban_hours"`
		PortalListen      *string   `json:"portal_listen"`
		User              *string   `json:"user"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "请求格式不正确："+err.Error())
		return
	}

	cur := s.gate.Config()

	if in.Enabled != nil {
		cur.Enabled = *in.Enabled
	}
	if in.Mode != nil {
		cur.Mode = strings.TrimSpace(*in.Mode)
	}
	if in.ProtectAll != nil {
		cur.ProtectAll = *in.ProtectAll
	}
	if in.Ports != nil {
		ports, err := parsePortStrings(*in.Ports)
		if err != nil {
			badRequest(c, err.Error())
			return
		}
		cur.Ports = ports
	}
	if in.Proxies != nil {
		cur.Proxies = *in.Proxies
	}
	if in.DurationHours != nil {
		if !model.ValidAccessDuration(*in.DurationHours) {
			badRequest(c, "有效期只能从预设档位里选")
			return
		}
		cur.DurationHours = *in.DurationHours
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
	if in.PortalListen != nil {
		cur.PortalListen = strings.TrimSpace(*in.PortalListen)
	}
	if in.User != nil {
		cur.AccessUser = strings.TrimSpace(*in.User)
	}

	// 走与启动时同一套校验：库里读出来的值和界面上提交的值必须守同一套规矩，
	// 否则"界面能存、重启起不来"。
	if err := cur.Validate(); err != nil {
		badRequest(c, err.Error())
		return
	}

	if err := s.saveAccessConfig(cur); err != nil {
		serverErr(c, err)
		return
	}
	s.applyAccess(cur)

	_ = s.store.AddEvent(&model.Event{
		Category: model.EvtConfig,
		IP:       c.ClientIP(),
		Detail:   fmt.Sprintf("更新访问认证：%s", describeAccessState(cur)),
		Actor:    s.currentUser(c),
	})
	ok(c, s.buildAccessView(cur))
}

// handleUpdateAccessCredential 设置访问码或账号密码。
//
// 单独一个接口，理由是不让"改个端口"的保存路径有机会把凭据覆盖成空
// （见路由注释）。这里只接受明文，服务端自己算 bcrypt —— 让前端算意味着
// 哈希算法进了浏览器，而且换成本只要改后端一行。
func (s *Server) handleUpdateAccessCredential(c *gin.Context) {
	if s.gate == nil {
		fail(c, 503, "访问认证模块未初始化")
		return
	}
	var in struct {
		// Code 非空表示要设置/更换访问码。传空串 = 清除。
		Code *string `json:"code"`
		// User / Pass 用于账号模式。Pass 非空才会写哈希。
		User *string `json:"user"`
		Pass *string `json:"pass"`
		// ClearCode / ClearUser 显式清除（因为"不传"和"传空"在 JSON 里
		// 都可能是空串，光靠值分不出意图；这里要求清除必须显式点）。
		ClearCode bool `json:"clear_code"`
		ClearUser bool `json:"clear_user"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		badRequest(c, "请求格式不正确："+err.Error())
		return
	}

	cur := s.gate.Config()
	changed := make([]string, 0, 2)

	if in.ClearCode {
		cur.CodeHash = ""
		changed = append(changed, "清除访问码")
	} else if in.Code != nil {
		code := strings.TrimSpace(*in.Code)
		if code == "" {
			badRequest(c, "访问码不能为空；要清除请显式勾选清除")
			return
		}
		if len(code) < 4 {
			// 4 位是最低线而不是"够安全"的标准：访问码是共用口令，
			// 真正的防护是失败封禁。定这个下限只是为了不让"1"这种值
			// 在界面上显得像是配好了。
			badRequest(c, "访问码至少 4 个字符")
			return
		}
		h, err := config.HashPassword(code)
		if err != nil {
			serverErr(c, err)
			return
		}
		cur.CodeHash = h
		changed = append(changed, "设置访问码")
	}

	if in.ClearUser {
		cur.UserHash = ""
		changed = append(changed, "清除账号密码")
	} else if in.Pass != nil {
		pass := *in.Pass
		if pass == "" {
			badRequest(c, "密码不能为空；要清除请显式勾选清除")
			return
		}
		if len(pass) < 6 {
			badRequest(c, "密码至少 6 个字符")
			return
		}
		h, err := config.HashPassword(pass)
		if err != nil {
			serverErr(c, err)
			return
		}
		cur.UserHash = h
		changed = append(changed, "设置账号密码")
	}
	if in.User != nil {
		cur.AccessUser = strings.TrimSpace(*in.User)
		changed = append(changed, "用户名："+cur.AccessUser)
	}

	if len(changed) == 0 {
		badRequest(c, "没有要修改的凭据")
		return
	}

	// 校验放在保存前：比如"清除了访问码但开关还开着且模式是访问码"，
	// 这时必须拒绝，否则一保存就等于把认证门敞开。
	if err := cur.Validate(); err != nil {
		badRequest(c, err.Error())
		return
	}
	if err := s.saveAccessConfig(cur); err != nil {
		serverErr(c, err)
		return
	}
	s.applyAccess(cur)

	_ = s.store.AddEvent(&model.Event{
		Category: model.EvtAuth,
		IP:       c.ClientIP(),
		Detail:   "访问认证凭据变更：" + strings.Join(changed, "、"),
		Actor:    s.currentUser(c),
	})
	ok(c, s.buildAccessView(cur))
}

// saveAccessConfig 落库。凭据两项不在 ToSettings 里，单独写。
func (s *Server) saveAccessConfig(cfg config.AccessConfig) error {
	m := cfg.ToSettings()
	// 哈希是凭据，不进 ToSettings；这里显式补上，否则 SetSettings 会写空串。
	m[config.KeyAccessCodeHash] = cfg.CodeHash
	m[config.KeyAccessUserHash] = cfg.UserHash
	return s.store.SetSettings(m)
}

// applyAccess 让新配置在运行期生效。
//
// 与 config 的其它项不同，这一整段都是热生效的：端口集合、有效期、阈值、
// 开关都在判定路径上现读，不需要重启。认证页监听地址是个例外 ——
// 改监听要重开 socket，那条路仍然需要重启（界面上会提示）。
func (s *Server) applyAccess(cfg config.AccessConfig) {
	if s.gate == nil {
		return
	}
	prev := s.gate.Config()
	s.gate.SetConfig(cfg)

	// 关掉总开关时把所有会话清掉：否则下次打开时，那批人还带着上一个周期的
	// 认证直接进来，而管理员以为"关掉等于重置"。
	if prev.Enabled && !cfg.Enabled {
		if n, err := s.gate.RevokeAll(); err == nil && n > 0 {
			s.log.Info("访问认证已关闭，清除全部会话", "count", n)
		}
	}
}

// handleListAccessSessions 返回已认证的 IP 列表。
func (s *Server) handleListAccessSessions(c *gin.Context) {
	if s.gate == nil {
		fail(c, 503, "访问认证模块未初始化")
		return
	}
	rows := s.gate.Sessions()
	now := time.Now()
	type item struct {
		model.AccessSession
		Remaining string `json:"remaining"`
	}
	out := make([]item, 0, len(rows))
	for _, r := range rows {
		out = append(out, item{AccessSession: r, Remaining: authgate.RemainingLabel(&r, now)})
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
		// All 为 true 时清空全部（界面上是"全部下线"）。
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

	detail := fmt.Sprintf("解除访问认证 %d 个来源", n)
	if in.All {
		detail = fmt.Sprintf("清除全部访问认证会话（%d 个）", n)
	}
	_ = s.store.AddEvent(&model.Event{
		Category: model.EvtAccess,
		IP:       c.ClientIP(),
		Detail:   detail,
		Actor:    s.currentUser(c),
	})
	ok(c, gin.H{"removed": n})
}

// describeAccessState 把一次配置变更压成一句话，写进审计日志。
func describeAccessState(cfg config.AccessConfig) string {
	if !cfg.Enabled {
		return "已关闭"
	}
	return fmt.Sprintf("已开启，方式 %s，范围 %s，有效期 %s",
		cfg.Mode, describeAccessScope(cfg), authgate.DurationLabel(cfg.DurationHours))
}

// describeAccessScope 把「保护哪些对象」压成一句人话，写进审计日志。
func describeAccessScope(cfg config.AccessConfig) string {
	if cfg.ProtectAll {
		return "全部隧道"
	}
	parts := make([]string, 0, 2)
	if len(cfg.Ports) > 0 {
		parts = append(parts, "端口 "+cfg.Ports.String())
	}
	if len(cfg.Proxies) > 0 {
		parts = append(parts, "代理 "+strings.Join(cfg.Proxies, "/"))
	}
	if len(parts) == 0 {
		return "（未指定）"
	}
	return strings.Join(parts, " + ")
}
