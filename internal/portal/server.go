// Package portal 提供访客侧的认证页：一个独立监听的小型 HTTP 服务。
//
// 与面板完全分开（独立端口、独立路由、独立限速、无 JWT），原因见
// config.AccessConfig.PortalListen 的说明：这两类入口面向的人群与暴露面不同。
//
// 页面是**内嵌的单文件 HTML**，不依赖前端构建产物。这一点是刻意的：认证页
// 必须在本程序刚装好、前端包还没更新、甚至面板自己被改坏的时候也能打开。
// 把它挂进 SPA 就意味着"面板前端一崩，访客全都进不来"，而那时管理员可能
// 正连着 SSH 在修面板。
package portal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/dreamstation625/FrpFireWall/internal/authgate"
)

// loginRate 是认证接口的限速参数。
//
// 认证失败本身已经由 authgate 计数并封禁，这里再限一道是为了拦住"封禁之前
// 那几秒里打几千次"的量：bcrypt 校验一次约 60ms，不限速的话几个并发请求
// 就能把这台小机器的 CPU 占满，而 CPU 占满会连带拖慢 frps 的插件回调
// （同步阻塞、100ms 超时 → fail-open，等于防护全部失效）。
const (
	loginRatePerSec = 1.0
	loginBurst      = 5
)

// Server 是认证页服务。
type Server struct {
	gate *authgate.Gate
	log  *slog.Logger
	addr string
	http *http.Server

	limMu sync.Mutex
	lim   map[string]*bucket
}

// New 创建认证页服务。
func New(gate *authgate.Gate, listen string, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	return &Server{
		gate: gate,
		log:  log,
		addr: listen,
		lim:  make(map[string]*bucket),
	}
}

// Addr 返回监听地址。
func (s *Server) Addr() string { return s.addr }

// Start 启动监听（非阻塞）。监听失败会让调用方拿到错误 —— 与插件服务不同，
// 这里不能降级：认证页打不开，访客就全都进不来，必须让启动阶段就暴露出来。
func (s *Server) Start() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handlePage)
	mux.HandleFunc("/api/access/info", s.handleInfo)
	mux.HandleFunc("/api/access/login", s.handleLogin)
	mux.HandleFunc("/api/access/status", s.handleStatus)
	mux.HandleFunc("/healthz", s.handleHealth)

	s.http = &http.Server{
		Addr:              s.addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("认证页监听 %s 失败: %w", s.addr, err)
	}
	go func() {
		if err := s.http.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("认证页服务退出", "err", err)
		}
	}()
	s.log.Info("访问认证页已启动", "addr", s.addr)
	return nil
}

// Stop 关闭服务。
func (s *Server) Stop(ctx context.Context) error {
	if s.http == nil {
		return nil
	}
	return s.http.Shutdown(ctx)
}

// ---- 处理函数 ----

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "frpfirewall-portal"})
}

// InfoView 是认证页初始渲染需要的信息。**不含任何凭据**。
type InfoView struct {
	Enabled bool `json:"enabled"`
	// Mode 决定页面上渲染"访问码"还是"用户名 + 密码"两组输入。
	Mode string `json:"mode"`
	// DurationLabel 是当前配置的有效期档位文案（由用户决定，不可自选）。
	DurationLabel string `json:"duration_label"`
	// Scope 是「认证之后能访问到什么」的一句话说明（全部隧道 / 端口 + 代理名）。
	// 由后端渲染而不是前端拼：这句话要与判定逻辑完全一致，各写一份必然分叉。
	Scope string `json:"scope"`
	// FailThreshold 告诉访客"还能错几次"这件事存在，减少无意义的连续尝试。
	FailThreshold int `json:"fail_threshold"`
	// PortalName 是页面标题上的名字，取主机名。
	Hostname string `json:"hostname"`
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	cfg := s.gate.Config()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": InfoView{
		Enabled:       cfg.Enabled,
		Mode:          cfg.Mode,
		DurationLabel: authgate.DurationLabel(cfg.DurationHours),
		Scope:         authgate.ScopeLabel(cfg),
		FailThreshold: cfg.FailThreshold,
		Hostname:      hostname(),
	}})
}

// handleStatus 回答"我这个 IP 现在通不通"。认证页用它决定是否直接显示"已通过"。
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	addr := clientAddr(r)
	if s.gate == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"authenticated": false}})
		return
	}
	sess, ok := s.gate.Session(addr.String())
	if !ok || !sess.Active(time.Now()) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
			"authenticated": false,
			"ip":            addr.String(),
		}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"authenticated": true,
		"ip":            addr.String(),
		"method":        sess.Method,
		"user":          sess.User,
		"permanent":     sess.Permanent(),
		"expires_at":    sess.ExpiresAt,
		"remaining":     authgate.RemainingLabel(sess, time.Now()),
	}})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	addr := clientAddr(r)
	if s.gate == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "访问认证未启用"})
		return
	}
	if !s.allow(addr.String()) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"ok":    false,
			"error": "提交太频繁，请稍后再试",
		})
		return
	}

	var in struct {
		Code string `json:"code"`
		User string `json:"user"`
		Pass string `json:"pass"`
	}
	// 限制请求体大小：这个接口不需要大 body，一点点就够。
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	if err := dec.Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}

	res := s.gate.Authenticate(addr, in.Code, in.User, in.Pass)
	if !res.Allow {
		status := http.StatusUnauthorized
		if res.Banned {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": res.Reason})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"ip":         res.Session.IP,
		"permanent":  res.Session.Permanent(),
		"expires_at": res.Session.ExpiresAt,
		"remaining":  authgate.RemainingLabel(res.Session, time.Now()),
	}})
}

// ---- 限速 ----

type bucket struct {
	tokens float64
	last   time.Time
}

// allow 是每个来源 IP 一个令牌桶。
//
// 只认 TCP 对端地址，不看任何头：这个服务直接对公网，X-Forwarded-For 可以随便伪造。
func (s *Server) allow(ip string) bool {
	now := time.Now()
	s.limMu.Lock()
	defer s.limMu.Unlock()
	b := s.lim[ip]
	if b == nil {
		b = &bucket{tokens: loginBurst, last: now}
		s.lim[ip] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * loginRatePerSec
	if b.tokens > loginBurst {
		b.tokens = loginBurst
	}
	b.last = now
	// 表随来源数量增长。超过一定规模就整批清掉 —— 清理精度不重要，
	// 而这张表被撑爆会变成内存问题（认证页是对公网的）。
	if len(s.lim) > 10000 {
		s.lim = map[string]*bucket{ip: b}
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// ---- 辅助 ----

// clientAddr 取 TCP 对端地址。取不到时返回无效地址。
func clientAddr(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.Trim(r.RemoteAddr, "[]")
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

// hostname 取本机主机名，用于认证页标题。取不到就返回空串（页面自己不显示它）。
func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	return h
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
