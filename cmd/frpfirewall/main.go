// Command frpfirewall 是运行在 frps 所在主机上的防火墙与防爆破插件。
//
// 它同时提供三个角色：
//   - frps 服务端插件（实现 Login / NewUserConn 回调，做频次与属地判定）
//   - 防火墙管理器（把封禁落到 iptables / nftables）
//   - Web 控制台（单二进制内嵌前端）
//
// 配置全部持久化在数据目录的 SQLite 里，启动时只需要给出数据目录。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/dreamstation625/FrpFireWall/internal/api"
	"github.com/dreamstation625/FrpFireWall/internal/authgate"
	"github.com/dreamstation625/FrpFireWall/internal/config"
	"github.com/dreamstation625/FrpFireWall/internal/firewall"
	"github.com/dreamstation625/FrpFireWall/internal/frpsplugin"
	"github.com/dreamstation625/FrpFireWall/internal/geoip"
	"github.com/dreamstation625/FrpFireWall/internal/guard"
	"github.com/dreamstation625/FrpFireWall/internal/model"
	"github.com/dreamstation625/FrpFireWall/internal/portal"
	"github.com/dreamstation625/FrpFireWall/internal/store"
	"github.com/dreamstation625/FrpFireWall/internal/version"
	"github.com/dreamstation625/FrpFireWall/internal/web"
)

func main() {
	var (
		dataDir = flag.String("data", "./data", "数据目录，存放 SQLite 数据库与属地库文件")
		listen  = flag.String("listen", "", "临时覆盖面板监听地址，仅本次运行有效（改错地址后用来救急）")
		showVer = flag.Bool("version", false, "打印版本后退出")
		hashPwd = flag.String("hash-password", "", "把给定明文密码转成 bcrypt 哈希后退出")
	)
	flag.Parse()

	if *showVer {
		fmt.Printf("FrpFireWall %s (commit %s, built %s)\n", version.Version, version.Commit, version.BuildTime)
		return
	}
	if *hashPwd != "" {
		h, err := config.HashPassword(*hashPwd)
		if err != nil {
			fmt.Fprintln(os.Stderr, "生成失败:", err)
			os.Exit(1)
		}
		fmt.Println(h)
		return
	}

	if err := run(*dataDir, *listen); err != nil {
		fmt.Fprintln(os.Stderr, "启动失败:", err)
		os.Exit(1)
	}
}

func run(dataDir, listenOverride string) error {
	// 数据目录必须先于一切确定：配置本身也存在这个目录的数据库里。
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("创建数据目录 %s 失败: %w", dataDir, err)
	}

	st, err := store.Open(dataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	// ---- 配置 ----
	// 全部取自数据库；后续版本新增的配置项会自动补上默认值，
	// 已存在的项保持用户当前设置不变。
	saved, err := st.AllSettings()
	if err != nil {
		return fmt.Errorf("读取配置失败: %w", err)
	}
	cfg, err := config.FromSettings(saved)
	if err != nil {
		return fmt.Errorf("配置无效: %w", err)
	}
	cfg.DataDir = dataDir

	// 这里刻意**不**把缺失的配置项按默认值补一行写进数据库。
	//
	// 写过一次，代价很实在：它会把「当时的默认值」永久钉死。面板监听地址从
	// 127.0.0.1:7930 改成 0.0.0.0:7930 之后，老机器升级上来读到的仍然是库里
	// 那行老地址，新默认值对它们完全无效 —— 升级完照样打不开面板，而这一路
	// 上没有任何地方提示过"你库里存着旧默认值"。
	//
	// 不写库才是和 FromSettings 一致的语义（它的注释就写着"缺失或非法的项
	// 回落到默认值，这样后续版本新增配置项时不需要写迁移脚本"）。用户在面板里
	// 点保存时 handleUpdateConfig 会把整份配置落库，那时写进去的才是他自己的
	// 选择，此后再改默认值就不会动到它。
	//
	// 想查当前实际用的是哪套值，看下面这行日志的 panel= 就够了。

	// 命令行覆盖不落库，只影响本次运行。
	if listenOverride != "" {
		cfg.Server.Listen = listenOverride
	}

	logger, closeLog, err := setupLogger(cfg)
	if err != nil {
		return err
	}
	defer closeLog()

	logger.Info("FrpFireWall 启动中",
		"version", version.Version,
		"data_dir", dataDir,
		"panel", cfg.Server.Listen,
		"plugin", cfg.Frps.PluginListen,
	)

	// 面板只绑回环是最容易把人困住的一种配置：别的机器一律连不上，而"改监听
	// 地址"偏偏只能在面板里做，于是变成一个自己锁自己的死结。启动时明说一句，
	// 省得去翻防火墙规则、安全组、代理。
	if config.IsLoopback(cfg.Server.Listen) {
		logger.Warn("面板只监听回环地址，其他机器无法连接",
			"addr", cfg.Server.Listen,
			"how_to_open", "在面板「系统设置 → 监听地址」里改成 0.0.0.0:7930，或用 -listen 0.0.0.0:7930 启动",
			"note", "本来就只有 SSH 隧道这一种访问方式的话，忽略本行",
		)
	}

	// ---- 面板初始化 ----
	passHash, err := st.GetSetting(model.SettingPasswordHash)
	if err != nil {
		return fmt.Errorf("读取面板凭据失败: %w", err)
	}
	setupToken, err := config.EnsureSetupToken(st)
	if err != nil {
		return fmt.Errorf("生成初始化令牌失败: %w", err)
	}

	tokenFile := filepath.Join(dataDir, "setup_token.txt")
	if setupToken != "" {
		if err := os.WriteFile(tokenFile, []byte(setupToken+"\n"), 0o600); err != nil {
			logger.Warn("初始化令牌文件写入失败", "path", tokenFile, "err", err)
		}
		fmt.Printf("\n"+
			"==================================================\n"+
			" 尚未设置面板密码，请打开面板完成初始化\n"+
			" 初始化令牌: %s\n"+
			" 令牌仅此一次有效，设置完密码后自动作废\n"+
			" 令牌同时保存在: %s\n"+
			"==================================================\n\n", setupToken, tokenFile)
		logger.Warn("面板尚未初始化，等待设置密码", "token_file", tokenFile)
	} else {
		// 初始化已完成，清掉可能残留的令牌文件
		_ = os.Remove(tokenFile)
	}

	jwtSecret, err := config.EnsureJWTSecret(st)
	if err != nil {
		return fmt.Errorf("初始化 JWT 密钥失败: %w", err)
	}

	// ---- 属地数据库 ----
	geo := geoip.New(dataDir)
	if geoStatus := geo.Status(); !geoStatus.CountryLoaded && !geoStatus.RegionLoaded {
		logger.Warn("未加载任何属地数据库，属地查询与国家封禁暂不可用",
			"data_dir", dataDir,
			"hint", "把 GeoLite2-Country.mmdb / ip2region.xdb 放到数据目录，或在控制台里上传")
	} else {
		logger.Info("属地数据库已加载",
			"maxmind", geo.Status().CountryLoaded,
			"ip2region", geo.Status().RegionLoaded,
			"suggest_update", geo.Status().SuggestUpdate)
	}

	// ---- 防火墙后端 ----
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	probeCtx, probeCancel := context.WithTimeout(ctx, 20*time.Second)
	report := firewall.Detect(probeCtx)
	probeCancel()

	// 界面上切换过的后端记录在 firewall_profiles 表，优先于配置里的初始偏好
	preferred := cfg.Backend
	if profile, err := st.GetFirewallProfile(); err == nil && profile.Preferred != "" && profile.Preferred != "auto" {
		preferred = profile.Preferred
	}
	if preferred == "auto" || preferred == "" {
		preferred = string(firewall.BackendAuto)
	}

	drv, err := firewall.New(ctx, preferred, report)
	if err != nil {
		logger.Error("没有可用的防火墙后端，网络层封禁将不可用（插件判定与面板仍可正常工作）", "err", err)
		drv = nil
	} else {
		logger.Info("防火墙后端就绪",
			"backend", drv.Name(),
			"capability", drv.Capability())
	}

	// ---- 引擎 ----
	mgr := guard.New(cfg, st, geo, drv, logger)
	if err := mgr.Start(ctx); err != nil {
		return fmt.Errorf("启动封禁引擎失败: %w", err)
	}

	// 恢复上次学到的代理端口。
	//
	// 不加载的后果很具体：映射只在内存里，重启即清空，而按端口配的访问认证
	// 凭据在端口未知时**一条都匹配不上** —— 受保护的端口会直接敞开放行，
	// 直到 frpc 重连、重新注册隧道才恢复。frpc 可能几天不重连。
	n, err := mgr.LoadProxyPorts()
	if err != nil {
		logger.Warn("恢复代理端口映射失败，按端口配置的规则要等 frpc 重连后才生效", "err", err)
	} else if n > 0 {
		logger.Info("已恢复代理端口映射", "count", n)
	}

	// ---- 访问认证 ----
	// 先把旧版「单份访问码 + 一套全局范围」搬进凭据表，再构造 Gate。
	// 顺序不能反：Gate.Load 读的是凭据表，迁移放在它后面会让首次启动
	// 看到"零条凭据"，门户直接变成"没有可用凭据"。
	if err := st.MigrateLegacyAccessCredential(); err != nil {
		// 迁移失败不该让进程起不来（最坏是管理员去界面重配一次），
		// 但必须报出来 —— 否则会表现成"升级完访问码没了"，无从查起。
		logger.Error("迁移旧版访问认证配置失败，请到面板重新配置凭据", "err", err)
	}

	// gate 依赖 guard 来写事件与触发封禁，guard 不依赖 gate —— 单向。
	gate := authgate.New(st, cfg.Access, mgr, logger)
	if err := gate.Load(); err != nil {
		// 读不到会话不该让进程起不来：最坏情况是所有人都要重新认证一次。
		logger.Warn("恢复访问认证会话失败，本次启动视为无人认证", "err", err)
	}

	// 频控豁免：持有有效授权的来源不因频控被封。
	//
	// 用回调注入而不是让 guard 直接持有 gate —— authgate 已经 import 了 guard
	// （失败封禁要调 BanAccess），反过来依赖就成环了。
	//
	// 只豁免频控。黑名单、属地名单、细分规则的「命中即拦截」对它照样生效：
	// 那些是管理员明确的意图，不该被"认证过一次"绕过。
	mgr.SetAuthExempt(gate.HasValidGrant)
	if cfg.Access.Enabled {
		creds := gate.Credentials()
		var codeN, userN int
		for _, c := range creds {
			if !c.Enabled {
				continue
			}
			switch c.Type {
			case model.CredCode:
				codeN++
			case model.CredUser:
				userN++
			}
		}
		logger.Info("访问认证已启用",
			"credentials", len(creds),
			"code", codeN,
			"user", userN,
			"portal", cfg.Access.PortalListen,
		)
		if codeN == 0 && userN == 0 {
			// 开着闸门却没有钥匙：所有受保护连接都会被拒，且访客看到的是
			// "管理员尚未配置可用的访问凭据"。这条日志是给管理员的第一线索。
			logger.Warn("访问认证已开启但没有可用的启用凭据，受保护连接将全部被拒")
		}
	} else {
		logger.Info("访问认证未启用")
	}

	// 认证页单独一个监听：它是给访客看的，必须对公网可达。
	// 开关关掉时**不监听**：一个空着的对公网端口没有存在理由。
	//
	// 走 Manager 而不是直接 New+Start，是为了让面板上的开关能**热更新**：
	// 管理员关掉开关，监听要立刻停；改了端口，要立刻换过去。
	// 以前这里只按启动时的配置起一次，于是那句"关掉时不监听"只在重启后成立 ——
	// 而界面上的开关看起来是立即生效的，这种不一致比没有开关更危险。
	portalMgr := portal.NewManager(gate, logger)
	if change, err := portalMgr.Apply(cfg.Access.Enabled, cfg.Access.PortalListen); err != nil {
		return err
	} else if change != "" {
		logger.Info(change)
	}

	// 会话过期清理：判定路径只跳过过期行，真正删库交给这个循环。
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n := gate.PurgeExpired(); n > 0 {
					logger.Info("清理过期访问认证会话", "count", n)
				}
			}
		}
	}()

	// ---- frps 插件服务 ----
	pluginSrv := frpsplugin.New(cfg.Frps.PluginListen, cfg.Frps.PluginPath, mgr, logger, func() bool {
		p, err := st.GetPolicy()
		if err != nil || p == nil {
			return true // 读不到策略时默认放行，避免把自己锁死
		}
		return p.FailMode != "close"
	}).WithGate(gate)
	if err := pluginSrv.Start(); err != nil {
		return err
	}

	// ---- HTTP 面板 ----
	srv := api.New(cfg, st, geo, mgr, drv, report, jwtSecret, cfg.Server.Auth.Username, passHash, web.FS(), logger)
	srv.SetAccessGate(gate, portalMgr)

	httpSrv := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	serveErr := make(chan error, 1)
	go func() {
		if cfg.Server.TLS.Enabled {
			logger.Info("控制台已启动（HTTPS）", "addr", cfg.Server.Listen)
			serveErr <- httpSrv.ListenAndServeTLS(cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile)
			return
		}
		logger.Warn("控制台以 HTTP 方式启动。若监听在公网地址，请开启 TLS，否则登录密码是明文传输",
			"addr", cfg.Server.Listen,
			"hint", "在面板的「系统设置」里启用 HTTPS 并填写证书路径")
		serveErr <- httpSrv.ListenAndServe()
	}()

	// ---- 等待退出信号 ----
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("HTTP 服务异常退出: %w", err)
		}
	case <-sigCtx.Done():
		logger.Info("收到退出信号，正在关闭…")
	}

	// 注意：退出时**不清理防火墙规则**。
	// 保持封禁有效比"干净退出"更重要，残留规则会在下次启动时被 reconcile 收拢。
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancelShutdown()

	_ = httpSrv.Shutdown(shutdownCtx)
	_ = pluginSrv.Stop(shutdownCtx)
	portalMgr.Stop()
	cancel()

	logger.Info("已退出")
	return nil
}

// setupLogger 按配置初始化结构化日志。
func setupLogger(cfg *config.Config) (*slog.Logger, func(), error) {
	level := slog.LevelInfo
	switch cfg.Log.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}

	var w io.Writer = os.Stdout
	closer := func() {}

	if cfg.Log.File != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.Log.File), 0o755); err != nil {
			return nil, nil, fmt.Errorf("创建日志目录失败: %w", err)
		}
		f, err := os.OpenFile(cfg.Log.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			return nil, nil, fmt.Errorf("打开日志文件失败: %w", err)
		}
		w = f
		closer = func() { _ = f.Close() }
	}

	handler := slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})
	return slog.New(handler), closer, nil
}
