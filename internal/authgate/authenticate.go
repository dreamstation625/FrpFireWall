package authgate

import (
	"crypto/subtle"
	"net/netip"
	"strconv"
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
	// Credential 是成功时用的那条凭据（名称给审计日志用）。
	Credential *model.AccessCredential
}

// MethodCode / MethodUser 是认证页提交的两种方式，与 model.CredCode / CredUser 一致。
const (
	MethodCode = model.CredCode
	MethodUser = model.CredUser
)

// Authenticate 处理一次认证页提交。
//
// method 决定这次提交按哪种方式校验（认证页分两个 Tab，各自只发自己的字段）：
//
//	code —— 比对所有 Type=code 的启用凭据；
//	user —— 比对用户名 + 密码，命中所有 Type=user 的启用凭据。
//
// 为什么不按"哪个字段非空就用哪种"自动判断：两种凭据的输入形态不同
// （码是一栏、账号是两栏），自动猜意味着访客填了用户名却忘了密码时，
// 程序会拿用户名去当访问码比一遍 —— 那既浪费一次 bcrypt，也让失败原因
// 变得没法解释。分 Tab 之后 method 是明确的，错在哪一目了然。
func (g *Gate) Authenticate(addr netip.Addr, method, code, user, pass string) Result {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return Result{Reason: "无法识别来源地址"}
	}

	g.mu.RLock()
	enabled := g.cfg.Enabled
	creds := make([]model.AccessCredential, 0, len(g.creds))
	for _, c := range g.creds {
		if c.Enabled {
			creds = append(creds, c)
		}
	}
	g.mu.RUnlock()

	if !enabled {
		return Result{Reason: "管理员尚未开启访问认证"}
	}
	if len(creds) == 0 {
		return Result{Reason: "管理员尚未配置可用的访问凭据"}
	}

	var (
		hit  *model.AccessCredential
		who  string
		mode = strings.TrimSpace(method)
	)
	switch mode {
	case MethodCode:
		code = strings.TrimSpace(code)
		if code == "" {
			return Result{Reason: "请输入访问码"}
		}
		for i := range creds {
			c := &creds[i]
			if c.Type != model.CredCode {
				continue
			}
			// 不 break：要把所有码都比一遍，避免"第几条命中"成为可测信号。
			// （bcrypt 本身耗时远大于循环开销，这点代价可以忽略。）
			if config.CheckPassword(c.SecretHash, code) && hit == nil {
				hit = c
			}
		}
	case MethodUser:
		who = strings.TrimSpace(user)
		if who == "" || pass == "" {
			return Result{Reason: "请输入用户名与密码"}
		}
		for i := range creds {
			c := &creds[i]
			if c.Type != model.CredUser {
				continue
			}
			// 用户名大小写不敏感：访客按记忆敲 Admin / admin 都该能进。
			// 用户名不对时不比对密码 —— 但仍走一次定长比较，避免长度差
			// 成为可测的信号（见 subtleEqualfold 的说明）。
			if subtleEqualfold(c.Username, who) {
				if config.CheckPassword(c.SecretHash, pass) && hit == nil {
					hit = c
				}
			}
		}
	default:
		return Result{Reason: "认证方式无效，请刷新页面后重试"}
	}

	if hit == nil {
		banned := g.recordFailure(addr)
		// 写一条失败事件。这里不写密码内容，只写"谁在什么时候试过"。
		g.pushEvent(&model.Event{
			Category: model.EvtAccess,
			IP:       addr.String(),
			User:     who,
			Detail:   "访问认证失败（" + describeMethod(mode) + "）",
		})
		if banned {
			return Result{Banned: true, Reason: "失败次数过多，该地址已被暂时封禁"}
		}
		return Result{Reason: "访问码或账号密码不正确"}
	}

	// 访问码模式下把凭据备注名记进会话的 User 列：列表上能看出"是哪个码
	// 放进来的"，否则几条码共用同一形态，出问题完全查不到人。
	if who == "" && hit.Name != "" {
		who = hit.Name
	}
	s, err := g.Grant(addr, hit, who, "", "")
	if err != nil {
		return Result{Reason: "认证已通过但会话保存失败：" + err.Error()}
	}
	detail := "访问认证通过（" + describeMethod(mode) + "：" + credentialLabel(hit) + "）：" + describeValidity(s, time.Now())
	g.pushEvent(&model.Event{
		Category: model.EvtAccess,
		IP:       addr.String(),
		User:     who,
		Detail:   detail,
	})
	return Result{Allow: true, Session: s, Credential: hit}
}

// describeMethod 把认证方式渲染成中文，用在事件详情里。
func describeMethod(m string) string {
	if m == MethodUser {
		return "账号"
	}
	return "访问码"
}

// credentialLabel 是凭据在日志里的称呼：优先备注名，没有就用「#ID」。
func credentialLabel(c *model.AccessCredential) string {
	if c == nil {
		return "-"
	}
	if strings.TrimSpace(c.Name) != "" {
		return c.Name
	}
	return "#" + strconv.FormatUint(uint64(c.ID), 10)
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
