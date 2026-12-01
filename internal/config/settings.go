package config

import (
	"crypto/subtle"
	"strconv"
	"strings"

	"github.com/dreamstation625/FrpFireWall/internal/model"
	"github.com/dreamstation625/FrpFireWall/internal/portrange"
)

// KV 是配置持久化所需的最小接口，由 store.Store 实现。
type KV interface {
	GetSetting(key string) (string, error)
	SetSetting(key, value string) error
}

// 配置项在 settings 表里的键名。
// 加 cfg. 前缀，和 admin_password_hash 这类运行期凭据区分开。
const (
	KeyBackend        = "cfg.backend"
	KeyServerListen   = "cfg.server.listen"
	KeyTLSEnabled     = "cfg.server.tls.enabled"
	KeyTLSCertFile    = "cfg.server.tls.cert_file"
	KeyTLSKeyFile     = "cfg.server.tls.key_file"
	KeyAuthUsername   = "cfg.server.auth.username"
	KeyTokenTTLHours  = "cfg.server.auth.token_ttl_hours"
	KeyPluginListen   = "cfg.frps.plugin_listen"
	KeyPluginPath     = "cfg.frps.plugin_path"
	KeyBindPort       = "cfg.frps.bind_port"
	KeyProxyPorts     = "cfg.frps.proxy_ports"
	KeyTrustedProxies = "cfg.frps.trusted_proxies"
	KeyGuardEnabled   = "cfg.guard.enabled"
	KeyGuardDryRun    = "cfg.guard.dry_run"

	// ---- 访问认证（authgate）----
	//
	// 凭据两项（访问码、账号密码）用独立的键，不带 cfg. 前缀以外的形态差异，
	// 但**不进 ToSettings 的常规集合**：它们是凭据而不是普通配置，
	// 由专门的读写接口维护（见 handlers_access.go），避免有人调 PUT /config
	// 时顺手把哈希写成空串、把认证清掉。
	KeyAccessEnabled      = "cfg.access.enabled"
	KeyAccessPortalListen = "cfg.access.portal_listen"
	KeyAccessMode         = "cfg.access.mode"
	KeyAccessProtectAll   = "cfg.access.protect_all"
	KeyAccessPorts        = "cfg.access.ports"
	KeyAccessProxies      = "cfg.access.proxies"
	KeyAccessDuration     = "cfg.access.duration_hours"
	KeyAccessFailWindow   = "cfg.access.fail_window_seconds"
	KeyAccessFailThresh   = "cfg.access.fail_threshold"
	KeyAccessBanHours     = "cfg.access.ban_hours"
	KeyAccessUser         = "cfg.access.user"
	KeyAccessCodeHash     = "access_code_hash"
	KeyAccessUserHash     = "access_user_hash"

	KeyLogLevel       = "cfg.log.level"
	KeyLogFile        = "cfg.log.file"
	KeyUpdateEnabled  = "cfg.update.enabled"
	KeyUpdateRepo     = "cfg.update.repo"
	KeyEventRetention = "cfg.event.retention_days"

	// KeyJWTSecret 是面板 token 的签名密钥，自动生成，不对外暴露。
	KeyJWTSecret = "jwt_secret"
	// KeySetupToken 是首次设置密码用的一次性令牌，密码设置完成后立即删除。
	KeySetupToken = "setup_token"
)

// ToSettings 把配置摊平成键值对，用于写入数据库。
func (c *Config) ToSettings() map[string]string {
	return map[string]string{
		KeyBackend:            c.Backend,
		KeyServerListen:       c.Server.Listen,
		KeyTLSEnabled:         strconv.FormatBool(c.Server.TLS.Enabled),
		KeyTLSCertFile:        c.Server.TLS.CertFile,
		KeyTLSKeyFile:         c.Server.TLS.KeyFile,
		KeyAuthUsername:       c.Server.Auth.Username,
		KeyTokenTTLHours:      strconv.Itoa(c.Server.Auth.TokenTTLHours),
		KeyPluginListen:       c.Frps.PluginListen,
		KeyPluginPath:         c.Frps.PluginPath,
		KeyBindPort:           strconv.Itoa(c.Frps.BindPort),
		KeyProxyPorts:         c.Frps.ProxyPorts.String(),
		KeyTrustedProxies:     strings.Join(c.Frps.TrustedProxies, ","),
		KeyGuardEnabled:       strconv.FormatBool(c.Guard.Enabled),
		KeyGuardDryRun:        strconv.FormatBool(c.Guard.DryRun),
		KeyAccessEnabled:      strconv.FormatBool(c.Access.Enabled),
		KeyAccessPortalListen: c.Access.PortalListen,
		KeyAccessMode:         c.Access.Mode,
		KeyAccessProtectAll:   strconv.FormatBool(c.Access.ProtectAll),
		KeyAccessPorts:        c.Access.Ports.String(),
		KeyAccessProxies:      strings.Join(c.Access.Proxies, ","),
		KeyAccessDuration:     strconv.Itoa(c.Access.DurationHours),
		KeyAccessFailWindow:   strconv.Itoa(c.Access.FailWindowSeconds),
		KeyAccessFailThresh:   strconv.Itoa(c.Access.FailThreshold),
		KeyAccessBanHours:     strconv.Itoa(c.Access.BanHours),
		KeyAccessUser:         c.Access.AccessUser,
		KeyLogLevel:           c.Log.Level,
		KeyLogFile:            c.Log.File,
		KeyUpdateEnabled:      strconv.FormatBool(c.Update.Enabled),
		KeyUpdateRepo:         c.Update.Repo,
		KeyEventRetention:     strconv.Itoa(c.Event.RetentionDays),
	}
}

// FromSettings 从键值对还原配置。缺失或非法的项回落到默认值，
// 这样后续版本新增配置项时不需要写迁移脚本。
func FromSettings(m map[string]string) (*Config, error) {
	c := Default()

	if v := strings.TrimSpace(m[KeyBackend]); v != "" {
		c.Backend = v
	}
	if v := strings.TrimSpace(m[KeyServerListen]); v != "" {
		c.Server.Listen = v
	}
	c.Server.TLS.Enabled = parseBool(m[KeyTLSEnabled], c.Server.TLS.Enabled)
	c.Server.TLS.CertFile = m[KeyTLSCertFile]
	c.Server.TLS.KeyFile = m[KeyTLSKeyFile]
	if v := strings.TrimSpace(m[KeyAuthUsername]); v != "" {
		c.Server.Auth.Username = v
	}
	if v := parseInt(m[KeyTokenTTLHours], 0); v > 0 {
		c.Server.Auth.TokenTTLHours = v
	}
	if v := strings.TrimSpace(m[KeyPluginListen]); v != "" {
		c.Frps.PluginListen = v
	}
	if v := strings.TrimSpace(m[KeyPluginPath]); v != "" {
		c.Frps.PluginPath = v
	}
	if v := parseInt(m[KeyBindPort], 0); v > 0 {
		c.Frps.BindPort = v
	}
	if v := m[KeyProxyPorts]; strings.TrimSpace(v) != "" {
		// 解析不了就保持默认值。走到这一步基本只可能是库里的值被手工改坏了：
		// 经由接口保存的配置在 Validate 里已经拦过一道，会带着原因返回给界面。
		// 兜底方向取"默认端口"而不是"空集合"，空集合会让「仅 frp 端口」封禁
		// 一条规则都下发不出来。
		if ports, err := portrange.Parse(v); err == nil {
			c.Frps.ProxyPorts = ports
		}
	}
	if v := m[KeyTrustedProxies]; strings.TrimSpace(v) != "" {
		c.Frps.TrustedProxies = strings.Split(v, ",")
	}
	c.Guard.Enabled = parseBool(m[KeyGuardEnabled], c.Guard.Enabled)
	c.Guard.DryRun = parseBool(m[KeyGuardDryRun], c.Guard.DryRun)

	// 访问认证。凭据两项（访问码 / 账号密码哈希）不在 ToSettings 里，但这里
	// 必须读 —— 否则重启之后认证方式还在、凭据没了，等于把已经设好密码的
	// 门户悄悄改回"谁都不用密码"。它们只由 FromSettings 单向读取，
	// 由 handlers_access 的专用接口写入。
	c.Access.Enabled = parseBool(m[KeyAccessEnabled], c.Access.Enabled)
	if v := strings.TrimSpace(m[KeyAccessPortalListen]); v != "" {
		c.Access.PortalListen = v
	}
	if v := strings.TrimSpace(m[KeyAccessMode]); v != "" {
		c.Access.Mode = v
	}
	c.Access.ProtectAll = parseBool(m[KeyAccessProtectAll], c.Access.ProtectAll)
	if v := m[KeyAccessPorts]; strings.TrimSpace(v) != "" {
		// 解析不了保持空集合，交给 normalizeAccess 决定是否报错：
		// 开启状态下三类覆盖都没有会被拒绝（那是"以为受保护、实际没管"的陷阱），
		// 关闭状态下空集合无害。
		if ports, err := portrange.Parse(v); err == nil {
			c.Access.Ports = ports
		}
	}
	if v := m[KeyAccessProxies]; strings.TrimSpace(v) != "" {
		// 用逗号分隔存：代理名里不会出现逗号（frp 的 proxyName 不接受），
		// 而这一列人类要读（备份、手工改库），用 JSON 数组反而更难看清。
		c.Access.Proxies = strings.Split(v, ",")
	}
	if v := parseInt(m[KeyAccessDuration], -1); v >= 0 {
		c.Access.DurationHours = v
	}
	if v := parseInt(m[KeyAccessFailWindow], 0); v > 0 {
		c.Access.FailWindowSeconds = v
	}
	if v := parseInt(m[KeyAccessFailThresh], 0); v > 0 {
		c.Access.FailThreshold = v
	}
	if v := parseInt(m[KeyAccessBanHours], -1); v >= 0 {
		c.Access.BanHours = v
	}
	c.Access.AccessUser = strings.TrimSpace(m[KeyAccessUser])
	c.Access.CodeHash = strings.TrimSpace(m[KeyAccessCodeHash])
	c.Access.UserHash = strings.TrimSpace(m[KeyAccessUserHash])

	if v := strings.TrimSpace(m[KeyLogLevel]); v != "" {
		c.Log.Level = v
	}
	c.Log.File = m[KeyLogFile]
	c.Update.Enabled = parseBool(m[KeyUpdateEnabled], c.Update.Enabled)
	if v := strings.TrimSpace(m[KeyUpdateRepo]); v != "" {
		c.Update.Repo = v
	}
	// 解析失败与负数一律保持默认。这里读的是库里的值，坏值不该让进程起不来
	// （接口保存路径上的负数由 normalize 拦掉，会给用户一句能看懂的原因）。
	// 0 是合法值，含义是永久保留，所以判断条件是 >= 0 而不是 > 0。
	if v := parseInt(m[KeyEventRetention], -1); v >= 0 {
		c.Event.RetentionDays = v
	}

	if err := c.normalize(); err != nil {
		return nil, err
	}
	return c, nil
}

// EnsureJWTSecret 保证存在一个稳定的 JWT 密钥。
// 密钥放在数据库里，重启不会把已登录的用户踢下线。
func EnsureJWTSecret(kv KV) (string, error) {
	if v, err := kv.GetSetting(KeyJWTSecret); err == nil && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v), nil
	}
	s, err := randomSecret(32)
	if err != nil {
		return "", err
	}
	if err := kv.SetSetting(KeyJWTSecret, s); err != nil {
		return "", err
	}
	return s, nil
}

// EnsureSetupToken 在尚未设置面板密码时返回初始化令牌。
// 已设置密码则返回空串，表示无需初始化。
func EnsureSetupToken(kv KV) (string, error) {
	if h, err := kv.GetSetting(model.SettingPasswordHash); err == nil && h != "" {
		return "", nil
	}
	if t, err := kv.GetSetting(KeySetupToken); err == nil && strings.TrimSpace(t) != "" {
		return strings.TrimSpace(t), nil
	}
	t, err := randomSecret(16)
	if err != nil {
		return "", err
	}
	if err := kv.SetSetting(KeySetupToken, t); err != nil {
		return "", err
	}
	return t, nil
}

// SetupTokenMatches 校验初始化令牌。密码一旦设置，令牌即失效。
func SetupTokenMatches(kv KV, token string) bool {
	if h, err := kv.GetSetting(model.SettingPasswordHash); err == nil && h != "" {
		return false
	}
	want, err := kv.GetSetting(KeySetupToken)
	if err != nil || strings.TrimSpace(want) == "" {
		return false
	}
	return subtleEqual(strings.TrimSpace(want), strings.TrimSpace(token))
}

// ClearSetupToken 在密码设置完成后清除令牌。
func ClearSetupToken(kv KV) error {
	return kv.SetSetting(KeySetupToken, "")
}

// subtleEqual 定长比较，避免用耗时差把令牌逐位试出来。
func subtleEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func parseBool(v string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	}
	return def
}

func parseInt(v string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}
