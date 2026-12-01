package config

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/dreamstation625/FrpFireWall/internal/portrange"
	"github.com/dreamstation625/FrpFireWall/internal/version"
)

// Config 是运行期配置。
//
// 配置统一持久化在数据目录的 SQLite（settings 表）里，不依赖外部配置文件，
// 唯一必须从命令行给出的只有数据目录本身（否则找不到数据库）。
// 运行期可变的策略（滑窗阈值、封禁时长、黑白名单、GeoIP 国家等）另存在各自的表。
type Config struct {
	// DataDir 数据目录，存放 SQLite 与属地库文件。只读，不从配置接口修改。
	DataDir string `json:"data_dir"`

	// Backend 防火墙后端的初始偏好：auto | iptables | nftables。
	// 界面切换后端会写入 firewall_profiles 表，运行期以那张表为准。
	Backend string `json:"backend"`

	Server ServerConfig `json:"server"`
	Frps   FrpsConfig   `json:"frps"`
	Guard  GuardConfig  `json:"guard"`
	Access AccessConfig `json:"access"`
	Log    LogConfig    `json:"log"`
	Update UpdateConfig `json:"update"`
	Event  EventConfig  `json:"event"`
}

type ServerConfig struct {
	// Listen 面板监听地址。
	//
	// 默认 0.0.0.0:7930。面板是装在那台被防火墙保护的机器上的，运维多半
	// 要换台机器打开它，只绑回环等于装完就用不了 —— 一键脚本装完打不开
	// 面板，排查半天发现是监听地址，这个代价比"默认少暴露一个端口"大。
	//
	// 关掉对外访问改成 127.0.0.1:7930（或某个内网地址），但要自己解决
	// 怎么访问它，比如 SSH 隧道 ssh -L 7930:127.0.0.1:7930 root@<服务器>。
	//
	// 对外可达时，安全只剩两道：一次性初始化令牌（防别人抢先设密码）
	// 与登录防爆破。密码走的是明文 HTTP，所以务必在面板里开启 TLS。
	Listen string     `json:"listen"`
	TLS    TLSConfig  `json:"tls"`
	Auth   AuthConfig `json:"auth"`
}

type TLSConfig struct {
	// Enabled 为 true 时用 cert/key 起 HTTPS。
	// 面板对外网开放时建议开启，否则密码是明文传输。
	Enabled  bool   `json:"enabled"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

type AuthConfig struct {
	Username string `json:"username"`
	// TokenTTLHours 是登录 token 的有效期。
	TokenTTLHours int `json:"token_ttl_hours"`
}

type FrpsConfig struct {
	// PluginListen 插件服务监听地址。只允许回环，frps 与本进程同机。
	PluginListen string `json:"plugin_listen"`
	// PluginPath 是 frps httpPlugins 里配置的 path。
	PluginPath string `json:"plugin_path"`
	// BindPort 是 frps 的 bindPort，用于登录阶段的端口匹配与 frp 范围封禁。
	BindPort int `json:"bind_port"`
	// ProxyPorts 是代理对外暴露的端口，用于 NewUserConn 阶段判定的覆盖范围。
	//
	// 支持区间写法：frps 的 allowPorts 常见配置就是一整个大区间（20000-30000），
	// 逐个列举既没法填、下发出来的规则也会膨胀成上千条。
	ProxyPorts portrange.Set `json:"proxy_ports"`
	// TrustedProxies 是可信反代/CDN 回源网段（CIDR）。
	// 来自这些网段的 NewUserConn 不按 remote_addr 封禁，
	// 而是优先取 X-Forwarded-For 里的真实客户端 IP，避免封到 CDN 节点。
	TrustedProxies []string `json:"trusted_proxies"`
}

type GuardConfig struct {
	// Enabled 为 false 时本进程只做展示和插件判定，不往防火墙写任何规则。
	Enabled bool `json:"enabled"`
	// DryRun 观察模式：照常记录命中和封禁决策，但不真正下发规则。
	DryRun bool `json:"dry_run"`
}

type LogConfig struct {
	Level string `json:"level"`
	File  string `json:"file"`
}

// AccessConfig 是「访问认证」的配置：访客要先打开认证页，通过之后才能访问
// 受保护端口上的隧道。
//
// 与 Server.Auth（面板管理员登录）完全是两回事，别合并：那个决定"谁能管这台
// 机器"，这个决定"谁能用这些隧道"。两者的有效期档位、封禁力度、误封代价都不同。
type AccessConfig struct {
	// Enabled 总开关。关掉时不产生任何认证页行为，插件层也不拒绝任何连接。
	Enabled bool `json:"enabled"`

	// PortalListen 是认证页的监听地址，独立于面板。
	//
	// 单独一个端口而不是挂在面板路径下，理由是这两个入口面向的人群和暴露面
	// 完全不同：面板是管理员入口（有 JWT、有登录限速、可能只绑内网），
	// 认证页要让**所有访客**打开（必然对公网）。混在同一个监听上，"给访客
	// 开一个不需要登录的路径"这件事本身就是在削弱面板的边界。
	//
	// 默认 0.0.0.0:7931 —— 与面板的 7930 相邻，便于记忆；绑回环的话访客打不开，
	// 这个功能就等于没开。
	PortalListen string `json:"portal_listen"`

	// Mode 认证方式：code（统一访问码）| user（用户名 + 密码）。
	//
	// 两种方式互斥而不是并存：并存意味着"猜对访问码也算过"，而访问码是共用
	// 弱口令，等于把账号密码那道门绕过。想换方式就切这一项。
	Mode string `json:"mode"`

	// CodeHash 是访问码的 bcrypt 哈希，只对 Mode=code 有意义。
	//
	// 存哈希而不是明文：这份配置会随备份、导出、截图一起流出，明文的访问码
	// 等于把受保护端口直接公开。
	CodeHash string `json:"-"`

	// AccessUser / UserHash 是账号模式下的用户名与密码哈希（bcrypt）。
	// 只对 Mode=user 有意义。
	AccessUser string `json:"user"`
	UserHash   string `json:"-"`

	// ProtectAll 为 true 时，**所有**隧道都要先认证，忽略 Ports / Proxies。
	//
	// 加这个开关是因为"逐个列"在两种场景下都不好用：隧道多的时候列起来烦，
	// 而随机端口 / 负载均衡组根本列不出端口号。打开它之后判定不再依赖"学到端口"
	// 这件事，认的是"这条连接走的是本机 frps"本身。
	//
	// 与下面的列表是**互斥**关系（打开时列表被忽略），不是叠加：
	// 叠加会让界面出现"全部 + 还勾着三个"这种没法解释的状态。
	ProtectAll bool `json:"protect_all"`

	// Ports 是需要认证的目的端口集合。
	//
	// 只有落在集合里的连接会被要求先认证 —— 里面通常放 Web 面板、管理后台这类
	// 想给外人看的隧道，而 SSH / 数据库这类干脆不配代理端口、或者不放进这个集合。
	//
	// 与 Proxies 是**并集**关系：命中任一即要求认证。端口用来应对"这条隧道配了
	// 固定端口"，代理名用来应对"端口列不出来或会变"。
	Ports portrange.Set `json:"ports"`

	// Proxies 是需要认证的代理（隧道）名，精确匹配、大小写敏感。
	//
	// 为什么需要它：目的端口来自 NewProxy 回调学到的固定 remotePort，
	// 随机端口、负载均衡组、UDP 代理都学不到 —— 那类隧道按端口永远匹配不上，
	// 而代理名在 NewProxy / NewUserConn 两个回调里都有，是隧道的稳定身份。
	//
	// 精确匹配而不是子串：`web` 命中 `web-10` 会让"只保护 web"变成"顺带保护
	// web-10 到 web-99"，而那种错误在界面上完全看不出来。
	Proxies []string `json:"proxies"`

	// DurationHours 是认证通过后的有效期，单位小时。0 表示永久。
	//
	// 用小时这一种单位而不是"档位字符串"：档位是界面的事（1h/12h/1d/3d/7d/30d/
	// 永久），存成小时只有一种解释，读的时候不用再解析一遍文本。
	// 界面上的档位换算见 model.AccessDurationPresets。
	DurationHours int `json:"duration_hours"`

	// FailWindowSeconds / FailThreshold：这么多秒内失败达到这么多次，
	// 就把该来源 IP 封在受保护端口上。
	//
	// 与 Policy 的频控窗口分开配置：访问认证是**人**在手动敲密码，正常人的
	// 错误节奏和 frpc 心跳/重连的频率完全不是一回事，共用一套阈值只会两头不讨好。
	FailWindowSeconds int `json:"fail_window_seconds"`
	FailThreshold     int `json:"fail_threshold"`

	// BanHours 是认证失败封禁的时长，单位小时。0 表示永久。
	//
	// 同样独立于 Policy 的阶梯封禁：这里的第一级就该比"重复登录"重一些
	// （猜访问码是明确的攻击行为），但也不该默认永久 —— 共用出口 IP 后面
	// 可能坐着整间办公室。
	BanHours int `json:"ban_hours"`
}

// 认证方式取值。
const (
	AccessModeCode = "code"
	AccessModeUser = "user"
)

// ValidAccessMode 判断认证方式取值是否合法。
func ValidAccessMode(m string) bool { return m == AccessModeCode || m == AccessModeUser }

// 访问认证的默认值。
const (
	// DefaultAccessDurationHours 是 7 天，与界面默认档位一致。
	DefaultAccessDurationHours = 7 * 24
	// DefaultAccessFailWindowSeconds 10 分钟内失败 5 次即封禁。
	//
	// 10 分钟 / 5 次是个不误伤正常人的量：手滑输错一两次不会触发，而对着
	// 认证页暴力枚举访问码的，5 次之内必然要换 IP。
	DefaultAccessFailWindowSeconds = 600
	DefaultAccessFailThreshold     = 5
	// DefaultAccessBanHours 默认封 1 小时。够让人放弃，又不至于把共用出口的
	// 整间办公室关一整天。
	DefaultAccessBanHours = 1
	// DefaultAccessPortalListen 是认证页的默认监听地址。
	// 与面板 7930 相邻，绑定所有网卡 —— 访客要能打开它。
	DefaultAccessPortalListen = "0.0.0.0:7931"
)

// UpdateConfig 控制面板的版本更新检查。
type UpdateConfig struct {
	// Enabled 为 false 时完全不做在线检查。纯内网或不允许出网的服务器可关掉，
	// 面板仍会显示当前版本号并提供发布页链接。
	Enabled bool `json:"enabled"`
	// Repo 是用于检查发布的 GitHub 仓库，格式 owner/name。
	Repo string `json:"repo"`
}

// EventConfig 控制事件日志的留存。
type EventConfig struct {
	// RetentionDays 是事件日志的保留天数，超过这个天数的记录由后台清理。
	//
	// 0 表示永久保留，也就是关掉自动清理。这里取「一个数字的 0」而不是另加一个
	// "启用清理" 开关，是有意的：两个字段能拼出「开关开着但天数是 0」这种没有
	// 对应行为的组合，而单个数字只有一种解释。负数没有意义，保存时直接拒绝。
	RetentionDays int `json:"retention_days"`
}

// DefaultListen 是面板的默认监听地址。
//
// 抽成常量是因为它出现在两处：Default() 与 normalize() 的空值兜底。
// 两处写得不一致会出现「首次启动写 0.0.0.0，配置被清空后又变回
// 127.0.0.1」这种查起来很费劲的行为。
const DefaultListen = "0.0.0.0:7930"

// DefaultEventRetentionDays 是事件日志的默认保留天数。
//
// 抽成常量是因为它出现在两处：Default() 与从库里读不到该键时的兜底。
// 事件表只增不减，必须有个默认值顶上 —— 升级上来的老库里没有这个键。
const DefaultEventRetentionDays = 30

// Default 返回一份可用的默认配置。
func Default() *Config {
	return &Config{
		DataDir: "./data",
		Backend: "auto",
		Server: ServerConfig{
			Listen: DefaultListen,
			TLS:    TLSConfig{Enabled: false},
			Auth: AuthConfig{
				Username:      "admin",
				TokenTTLHours: 12,
			},
		},
		Frps: FrpsConfig{
			PluginListen: "127.0.0.1:9100",
			PluginPath:   "/frps/handler",
			BindPort:     7000,
			ProxyPorts:   portrange.Ports(80, 443),
		},
		Guard: GuardConfig{
			Enabled: true,
			DryRun:  false,
		},
		Access: AccessConfig{
			Enabled:           false,
			PortalListen:      DefaultAccessPortalListen,
			Mode:              AccessModeCode,
			DurationHours:     DefaultAccessDurationHours,
			FailWindowSeconds: DefaultAccessFailWindowSeconds,
			FailThreshold:     DefaultAccessFailThreshold,
			BanHours:          DefaultAccessBanHours,
		},
		Log: LogConfig{
			Level: "info",
		},
		Update: UpdateConfig{
			Enabled: true,
			Repo:    version.DefaultRepo,
		},
		Event: EventConfig{
			RetentionDays: DefaultEventRetentionDays,
		},
	}
}

func (c *Config) normalize() error {
	if c.DataDir == "" {
		c.DataDir = "./data"
	}
	c.DataDir = filepath.Clean(c.DataDir)

	if c.Server.Listen == "" {
		c.Server.Listen = DefaultListen
	}
	if c.Server.Auth.Username == "" {
		c.Server.Auth.Username = "admin"
	}
	if c.Server.Auth.TokenTTLHours <= 0 {
		c.Server.Auth.TokenTTLHours = 12
	}
	if c.Frps.PluginListen == "" {
		c.Frps.PluginListen = "127.0.0.1:9100"
	}
	if c.Frps.PluginPath == "" {
		c.Frps.PluginPath = "/frps/handler"
	}
	// 插件服务必须绑回环：它没有独立鉴权，靠"只接受本机 frps 调用"来兜底。
	if !IsLoopback(c.Frps.PluginListen) {
		return fmt.Errorf("frps 插件监听地址必须是回环地址（当前 %q），插件接口不能对外暴露", c.Frps.PluginListen)
	}
	if c.Frps.BindPort == 0 {
		c.Frps.BindPort = 7000
	}
	// 端口集合归一化：去重、合并（含相邻）、排序。
	// 合并相邻区间不只是为了好看——iptables 的 multiport 一次只认 15 个端口或区间，
	// 合并能实打实减少下发的规则条数。
	c.Frps.ProxyPorts = c.Frps.ProxyPorts.Normalize()

	// 可信回源网段写错会静默失效（拿不到真实客户端 IP 就会封到 CDN 节点），
	// 所以这里直接拒绝非法 CIDR，而不是放过。
	cleaned := make([]string, 0, len(c.Frps.TrustedProxies))
	for _, s := range c.Frps.TrustedProxies {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, err := netip.ParsePrefix(s); err != nil {
			return fmt.Errorf("可信回源网段 %q 不是合法的 CIDR", s)
		}
		cleaned = append(cleaned, s)
	}
	c.Frps.TrustedProxies = cleaned

	switch c.Backend {
	case "", "auto", "iptables", "nftables":
	default:
		return fmt.Errorf("防火墙后端只能是 auto/iptables/nftables，当前 %q", c.Backend)
	}

	if c.Server.TLS.Enabled {
		if c.Server.TLS.CertFile == "" || c.Server.TLS.KeyFile == "" {
			return fmt.Errorf("启用 HTTPS 时必须同时填写证书与私钥路径")
		}
	}

	// 负数没有可解释的行为，直接拒绝而不是静默归零：静默归零等于"顺手把自动
	// 清理关掉了"，而用户本来可能只是想填个很小的保留期（比如漏打一个数字）。
	if c.Event.RetentionDays < 0 {
		return fmt.Errorf("事件保留天数不能为负数（当前 %d）；填 0 表示永久保留、不做自动清理",
			c.Event.RetentionDays)
	}

	if c.Update.Repo == "" {
		c.Update.Repo = version.DefaultRepo
	}
	if err := validateRepoSlug(c.Update.Repo); err != nil {
		return err
	}
	return c.normalizeAccess()
}

// normalizeAccess 校验并归一「访问认证」这一段。
//
// 单独一个函数而不是继续往 normalize 里堆：这一段有跨字段约束（方式决定
// 该有哪份凭据、开关决定端口能不能空），堆在通用归一化里会和"缺了就补默认值"
// 的语义混在一起 —— 那一段的规矩是"缺失就回落"，而这里有些组合必须报错。
//
// 报错而不是静默纠正的方向是一致的：**会让防护变松的那种组合一律报错**。
// 比如"开了认证但没端口"如果静默放过，用户以为受了保护、实际一个端口都没管。
func (c *Config) normalizeAccess() error {
	a := &c.Access
	if strings.TrimSpace(a.PortalListen) == "" {
		a.PortalListen = DefaultAccessPortalListen
	}
	if a.Mode == "" {
		a.Mode = AccessModeCode
	}
	if !ValidAccessMode(a.Mode) {
		return fmt.Errorf("访问认证方式只能是 %s 或 %s，当前 %q",
			AccessModeCode, AccessModeUser, a.Mode)
	}
	if a.DurationHours < 0 {
		return fmt.Errorf("认证有效期不能为负数（当前 %d 小时）；填 0 表示永久", a.DurationHours)
	}
	if a.FailWindowSeconds <= 0 {
		a.FailWindowSeconds = DefaultAccessFailWindowSeconds
	}
	if a.FailThreshold <= 0 {
		a.FailThreshold = DefaultAccessFailThreshold
	}
	if a.BanHours < 0 {
		return fmt.Errorf("认证失败封禁时长不能为负数（当前 %d 小时）；填 0 表示永久", a.BanHours)
	}
	a.Ports = a.Ports.Normalize()
	a.Proxies = normalizeProxyNames(a.Proxies)

	if !a.Enabled {
		// 关掉时不做额外校验：用户可能先把开关关掉、再去整理凭据和端口。
		// 这时报"凭据没配"只会挡住他关掉这个功能。
		return nil
	}

	// 下面这些只在开启时才有意义 —— 关着的时候它们是"草稿"，不该拦人。
	//
	// 三种覆盖方式（全部 / 端口 / 代理名）至少要有一种：都没有等于"开了开关
	// 但一个隧道都管不住"，那是界面上看不出来的空转。
	if !a.ProtectAll && len(a.Ports) == 0 && len(a.Proxies) == 0 {
		return fmt.Errorf("开启访问认证时至少要指定一类保护对象：" +
			"选「全部隧道」，或列出需要认证的端口 / 代理名")
	}
	switch a.Mode {
	case AccessModeCode:
		if strings.TrimSpace(a.CodeHash) == "" {
			return fmt.Errorf("访问认证方式为「访问码」时必须先设置访问码")
		}
	case AccessModeUser:
		if strings.TrimSpace(a.AccessUser) == "" {
			return fmt.Errorf("访问认证方式为「用户名 + 密码」时必须填写用户名")
		}
		if strings.TrimSpace(a.UserHash) == "" {
			return fmt.Errorf("访问认证方式为「用户名 + 密码」时必须先设置密码")
		}
	}
	return nil
}

// validateRepoSlug 校验 owner/name 形态的仓库标识。
//
// 这个值会被拼进 https://api.github.com/repos/{repo}/releases，
// 必须严格限制字符集，避免用户输入把请求引到别的路径上去。
func validateRepoSlug(s string) error {
	parts := strings.Split(s, "/")
	if len(parts) != 2 {
		return fmt.Errorf("更新检查仓库 %q 应形如 owner/name", s)
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return fmt.Errorf("更新检查仓库 %q 的 owner 与 name 都不能为空", s)
		}
		for _, r := range p {
			switch {
			case r >= 'a' && r <= 'z',
				r >= 'A' && r <= 'Z',
				r >= '0' && r <= '9',
				r == '-', r == '_', r == '.':
			default:
				return fmt.Errorf("更新检查仓库 %q 含非法字符 %q", s, string(r))
			}
		}
	}
	return nil
}

// Validate 单独校验这一段。供只持有 AccessConfig 的调用方（面板的访问认证
// 接口、authgate 保存前的检查）使用 —— 那条路径上没有整个 Config。
//
// 实现是把这段塞进一份默认配置里再跑一遍通用归一化：规矩只能有一份，
// 在这里重写一遍必然出现"整体保存能过、单独保存过不了"。
func (a *AccessConfig) Validate() error {
	c := Default()
	c.Access = *a
	if err := c.normalizeAccess(); err != nil {
		return err
	}
	*a = c.Access
	return nil
}

// ToSettings 把这一段摊平成键值对。凭据两项不在其中（见 KeyAccessCodeHash 的说明）。
func (a *AccessConfig) ToSettings() map[string]string {
	c := Default()
	c.Access = *a
	return c.ToSettings()
}

// normalizeProxyNames 去空、去重并保持输入顺序。代理名的大小写**不动**：
// frp 的代理名是大小写敏感的标识符，归一化大小写会让"配了 Web"匹配不上 "web"，
// 而那是一条永远不会命中的规则（界面上照样显示已配置）。
func normalizeProxyNames(in []string) []string {
	if len(in) == 0 {
		return nil
	}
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

// Validate 供配置写入前调用，保证入库的都是可用值。
func (c *Config) Validate() error { return c.normalize() }

// IsLoopback 判断监听地址是否只绑回环。
//
// 两种用途：校验插件地址（它绝不能对外暴露），以及在启动日志里提醒
// "面板只绑回环、别的机器连不上" —— 后者是最容易把运维锁在门外的配置。
func IsLoopback(addr string) bool {
	host := addr
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		host = addr[:i]
	}
	host = strings.Trim(host, "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

// randomSecret 生成 n 位的 URL 安全随机串。
func randomSecret(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	s := base64.RawURLEncoding.EncodeToString(buf)
	if len(s) > n {
		s = s[:n]
	}
	return s, nil
}
