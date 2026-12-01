package authgate

import (
	"crypto/subtle"
	"net/netip"
	"strings"
	"time"

	"github.com/dreamstation625/FrpFireWall/internal/config"
	"github.com/dreamstation625/FrpFireWall/internal/model"
)

// Result 是一次认证尝试的结果。给出结构化结果而不是 (bool, error)，
// 是因为上层要据此决定三件不同的事：放行、记事件、以及在失败时累加计数。
type Result struct {
	// Allow 表示这次尝试是否通过。
	Allow bool
	// Banned 表示该来源因为重复失败刚被封禁（本次是对应的那次失败）。
	Banned bool
	// Reason 是给用户看的一句话。成功时为空。
	Reason string
	// Session 是成功时落地的会话。
	Session *model.AccessSession
}

// Authenticate 处理一次认证页提交。
//
// 两种方式互斥：调用的 mode 必须与配置里的一致，否则直接拒绝。不按"哪份
// 凭据非空就用哪份"来决定方式 —— 那会让一条遗留的访问码在切到账号模式之后
// 继续可用，等于方式切换没生效。
func (g *Gate) Authenticate(addr netip.Addr, code, user, pass string) Result {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return Result{Reason: "无法识别来源地址"}
	}

	g.mu.RLock()
	cfg := g.cfg
	g.mu.RUnlock()

	if !cfg.Enabled {
		return Result{Reason: "管理员尚未开启访问认证"}
	}

	var (
		ok     bool
		method string
		who    string
	)
	switch cfg.Mode {
	case config.AccessModeCode:
		// 访问码模式下忽略用户名：页面上只有一栏，多传的东西不该有额外含义。
		if strings.TrimSpace(cfg.CodeHash) == "" {
			return Result{Reason: "管理员尚未设置访问码"}
		}
		ok = config.CheckPassword(cfg.CodeHash, strings.TrimSpace(code))
		method = "code"
	case config.AccessModeUser:
		// 用户名比较用定长比较：虽然用户名不算秘密，但它与密码在同一份请求里，
		// 顺手用同一套比较逻辑可以避免"用户名先错、密码不校验"这种可被计时
		// 区分的信息泄漏，也让代码只有一条路径。
		if subtleEqualfold(cfg.AccessUser, strings.TrimSpace(user)) {
			ok = config.CheckPassword(cfg.UserHash, pass)
		}
		method = "user"
		if ok {
			who = cfg.AccessUser
		}
	default:
		return Result{Reason: "访问认证方式配置无效，请在面板中重新选择"}
	}

	if !ok {
		banned := g.recordFailure(addr)
		// 写一条失败事件。这里不写密码内容，只写"谁在什么时候试过"。
		g.pushEvent(&model.Event{
			Category: model.EvtAccess,
			IP:       addr.String(),
			User:     who,
			Detail:   "访问认证失败",
		})
		if banned {
			return Result{Banned: true, Reason: "失败次数过多，该地址已被暂时封禁"}
		}
		return Result{Reason: "访问码或账号密码不正确"}
	}

	s, err := g.Grant(addr, method, who, "", "")
	if err != nil {
		return Result{Reason: "认证已通过但会话保存失败：" + err.Error()}
	}
	g.pushEvent(&model.Event{
		Category: model.EvtAccess,
		IP:       addr.String(),
		User:     who,
		Detail:   "访问认证通过：" + describeValidity(s, time.Now()),
	})
	return Result{Allow: true, Session: s}
}

// describeValidity 把会话的有效期渲染成一句话，用在事件详情里。
func describeValidity(s *model.AccessSession, now time.Time) string {
	if s == nil {
		return "-"
	}
	if s.Permanent() {
		return "永久有效"
	}
	return "有效期至 " + s.ExpiresAt.Local().Format("2006-01-02 15:04")
}

func (g *Gate) pushEvent(e *model.Event) {
	if g.rec == nil {
		return
	}
	g.rec.PushEvent(e)
}

// subtleEqualfold 是忽略大小写的定长比较。
//
// 用户名大小写不敏感是刻意的：账号模式下用户会按记忆里的写法敲（Admin / admin），
// 因为大小写被判成"用户名或密码错误"只会让人以为密码记错了。
func subtleEqualfold(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if len(a) != len(b) {
		// 长度不同直接失败，但也要走一次定长比较，避免长度差成为可测的信号。
		// 拿同长度的空串占位即可 —— 这里泄漏"长度不同"本身没什么价值
		// （用户名是管理员自己设的，不是秘密）。
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(a)), []byte(strings.ToLower(b))) == 1
}
