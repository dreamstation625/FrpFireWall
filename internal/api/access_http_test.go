package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/dreamstation625/FrpFireWall/internal/authgate"
	"github.com/dreamstation625/FrpFireWall/internal/config"
	"github.com/dreamstation625/FrpFireWall/internal/portal"
)

// accessHarness 在标准 harness 上挂一个真 gate。
func accessHarness(t *testing.T) (*harness, *authgate.Gate) {
	t.Helper()
	h := newHarness(t)
	// 总开关默认是关的（那是产品默认值，没有浏览器会一上来就要求认证）。
	// 本文件测的是"开着之后的行为"，所以先打开它。
	acfg := h.srv.cfg.Access
	acfg.Enabled = true
	gate := authgate.New(h.srv.store, acfg, h.srv.guard, nil)
	if err := gate.Load(); err != nil {
		t.Fatalf("加载凭据失败: %v", err)
	}
	// nil：这些用例测的是配置热更，不涉及监听起停（那部分在 portal 包测）。
	// 传 nil 时 applyPortal 走"没接管监听"的分支，只记一条日志。
	h.srv.SetAccessGate(gate, nil)
	return h, gate
}

// createCred 走真实接口新建一条凭据，返回它的 ID。
func createCred(t *testing.T, h *harness, body map[string]any) uint {
	t.Helper()
	code, r := h.call("POST", "/api/v1/access/credentials", body)
	if code != 200 {
		t.Fatalf("新建凭据失败: %d %s", code, r.Error)
	}
	var v struct {
		ID uint `json:"id"`
	}
	if err := json.Unmarshal(r.Data, &v); err != nil {
		t.Fatal(err)
	}
	return v.ID
}

func TestAccessEndpointsRequireAuth(t *testing.T) {
	h, _ := accessHarness(t)
	// 不带 token 访问这几个接口必须被拒（它们能读配置、能改凭据、能踢人）。
	for _, path := range []string{"/api/v1/access", "/api/v1/access/credentials", "/api/v1/access/sessions"} {
		req, err := http.NewRequest("GET", h.ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Errorf("%s 未鉴权应返回 401，实际 %d", path, res.StatusCode)
		}
	}
}

func TestAccessGetNeverLeaksHashes(t *testing.T) {
	h, gate := accessHarness(t)
	createCred(t, h, map[string]any{
		"name": "web", "type": "code", "secret": "secret1",
		"ports": []string{"8080"}, "duration_hours": 24,
	})

	// 两个接口都不能漏哈希。
	for _, path := range []string{"/api/v1/access", "/api/v1/access/credentials"} {
		code, r := h.call("GET", path, nil)
		if code != 200 {
			t.Fatalf("%s 读取失败: %d %s", path, code, r.Error)
		}
		raw := string(r.Data)
		for _, c := range gate.Credentials() {
			if c.SecretHash != "" && strings.Contains(raw, c.SecretHash) {
				t.Errorf("%s 的响应里出现了凭据哈希", path)
			}
		}
		for _, k := range []string{"secret_hash", "SecretHash"} {
			if strings.Contains(raw, k) {
				t.Errorf("%s 的响应里出现了字段名 %s", path, k)
			}
		}
	}
}

func TestCreateCredentialBasic(t *testing.T) {
	h, gate := accessHarness(t)
	id := createCred(t, h, map[string]any{
		"name": "运维", "type": "code", "secret": "secret1",
		"ports": []string{"22"}, "duration_hours": 168,
	})
	if id == 0 {
		t.Fatal("新建后应返回 ID")
	}

	creds := gate.Credentials()
	if len(creds) != 1 {
		t.Fatalf("应有 1 条凭据，实际 %d", len(creds))
	}
	c := creds[0]
	if c.Name != "运维" || c.Type != "code" {
		t.Errorf("字段不正确: %+v", c)
	}
	// 端口要正确落库并还原成区间语义。
	if !c.Ports.Set().Contains(22) {
		t.Errorf("端口应包含 22，实际 %q", c.Ports)
	}
	if c.DurationHours != 168 {
		t.Errorf("有效期应为 168，实际 %d", c.DurationHours)
	}
	if !c.Enabled {
		t.Error("新建的凭据默认应启用")
	}
}

func TestCreateCredentialValidations(t *testing.T) {
	h, _ := accessHarness(t)

	cases := []struct {
		name string
		body map[string]any
		want string
	}{
		{"缺类型", map[string]any{"secret": "secret1"}, "类型"},
		{"缺密码", map[string]any{"type": "code"}, "访问码或密码"},
		{"访问码过短", map[string]any{"type": "code", "secret": "abc"}, "至少 4"},
		{"账号缺用户名", map[string]any{"type": "user", "secret": "pass123"}, "用户名"},
		{"密码过短", map[string]any{"type": "user", "username": "u", "secret": "123"}, "至少 6"},
		{"档外时长", map[string]any{"type": "code", "secret": "secret1", "duration_hours": 48}, "档位"},
		{"非法端口", map[string]any{"type": "code", "secret": "secret1", "ports": []string{"abc"}}, "端口"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, r := h.call("POST", "/api/v1/access/credentials", c.body)
			if code == 200 {
				t.Fatalf("应被拒绝（期望提到 %q）", c.want)
			}
			if r.Error == "" {
				t.Error("拒绝时应给出原因")
			}
		})
	}
}

func TestUpdateCredentialKeepsSecretWhenOmitted(t *testing.T) {
	h, gate := accessHarness(t)
	id := createCred(t, h, map[string]any{
		"name": "web", "type": "code", "secret": "secret1", "ports": []string{"8080"},
	})
	before := gate.Credentials()[0].SecretHash
	if before == "" {
		t.Fatal("新建后应有哈希")
	}

	// 只改备注和端口，**不传 secret**：哈希必须原封不动。
	// 这是最容易写错的一条 —— 当成"总是覆盖"就会把凭据废掉。
	code, r := h.call("PUT", "/api/v1/access/credentials/"+itoaU(id), map[string]any{
		"name": "web2", "ports": []string{"8080", "9000-9100"},
	})
	if code != 200 {
		t.Fatalf("修改失败: %d %s", code, r.Error)
	}
	c := gate.Credentials()[0]
	if c.SecretHash != before {
		t.Error("不传 secret 时不该改动哈希")
	}
	if c.Name != "web2" {
		t.Errorf("备注应已更新，实际 %q", c.Name)
	}
	if !c.Ports.Set().Contains(9100) {
		t.Errorf("端口应已更新，实际 %q", c.Ports)
	}
}

func TestUpdateCredentialCanChangeSecret(t *testing.T) {
	h, gate := accessHarness(t)
	id := createCred(t, h, map[string]any{
		"name": "web", "type": "code", "secret": "secret1", "ports": []string{"8080"},
	})
	before := gate.Credentials()[0].SecretHash

	code, r := h.call("PUT", "/api/v1/access/credentials/"+itoaU(id), map[string]any{
		"secret": "newsecret",
	})
	if code != 200 {
		t.Fatalf("改密码失败: %d %s", code, r.Error)
	}
	after := gate.Credentials()[0].SecretHash
	if after == before {
		t.Error("传了 secret 就该换掉哈希")
	}
}

func TestDeleteCredentialRevokesItsSessions(t *testing.T) {
	h, gate := accessHarness(t)
	id := createCred(t, h, map[string]any{
		"name": "web", "type": "code", "secret": "secret1", "ports": []string{"8080"},
	})

	addr := netip.MustParseAddr("198.51.100.1")
	cred := gate.Credentials()[0]
	if _, err := gate.Grant(addr, &cred, "web", "", ""); err != nil {
		t.Fatal(err)
	}
	if len(gate.SessionForIP(addr.String())) != 1 {
		t.Fatal("应有一条会话")
	}

	code, r := h.call("DELETE", "/api/v1/access/credentials/"+itoaU(id), nil)
	if code != 200 {
		t.Fatalf("删除失败: %d %s", code, r.Error)
	}
	if len(gate.Credentials()) != 0 {
		t.Error("删除后不该还有凭据")
	}
	// 删凭据必须连带撤销它开过的门 —— 否则"删了凭据，人还能进"。
	if len(gate.SessionForIP(addr.String())) != 0 {
		t.Error("删除凭据后应撤销它的会话")
	}
}

func TestDeleteMissingCredentialReturns404(t *testing.T) {
	h, _ := accessHarness(t)
	code, _ := h.call("DELETE", "/api/v1/access/credentials/9999", nil)
	if code != 404 {
		t.Errorf("删除不存在的凭据应 404，实际 %d", code)
	}
}

func TestDisabledCredentialNotListed(t *testing.T) {
	h, gate := accessHarness(t)
	id := createCred(t, h, map[string]any{
		"name": "web", "type": "code", "secret": "secret1", "ports": []string{"8080"},
	})

	// 停用后仍应出现在列表里（管理员要能看到并重新启用），
	// 但不该再参与范围判定。
	if code, r := h.call("PUT", "/api/v1/access/credentials/"+itoaU(id), map[string]any{
		"enabled": false,
	}); code != 200 {
		t.Fatalf("停用失败: %d %s", code, r.Error)
	}
	if gate.Credentials()[0].Enabled {
		t.Error("应已停用")
	}
	if gate.RequiresAuth(8080, "") {
		t.Error("停用后不该再要求认证")
	}
	// 停用后还要能通过接口重新启用。
	if code, r := h.call("PUT", "/api/v1/access/credentials/"+itoaU(id), map[string]any{
		"enabled": true,
	}); code != 200 {
		t.Fatalf("重新启用失败: %d %s", code, r.Error)
	}
	if !gate.RequiresAuth(8080, "") {
		t.Error("重新启用后应再次要求认证")
	}
}

func TestMultipleCredentialsDifferentScopes(t *testing.T) {
	h, gate := accessHarness(t)
	createCred(t, h, map[string]any{
		"name": "运维", "type": "code", "secret": "ops-code", "ports": []string{"22"},
	})
	createCred(t, h, map[string]any{
		"name": "客户", "type": "code", "secret": "cus-code", "ports": []string{"8080"},
	})

	code, r := h.call("GET", "/api/v1/access/credentials", nil)
	if code != 200 {
		t.Fatalf("读取失败: %d %s", code, r.Error)
	}
	var body struct {
		Items []struct {
			Name       string   `json:"name"`
			ScopeLabel string   `json:"scope_label"`
			PortList   []string `json:"port_list"`
		} `json:"items"`
	}
	if err := json.Unmarshal(r.Data, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Items) != 2 {
		t.Fatalf("应列出 2 条凭据，实际 %d", len(body.Items))
	}
	// 每条凭据的适用范围要各自呈现，不能混成一份。
	for _, it := range body.Items {
		if it.ScopeLabel == "" || len(it.PortList) == 0 {
			t.Errorf("凭据 %q 应带自己的范围说明", it.Name)
		}
	}

	// 两条凭据覆盖不同端口，判定要分别成立。
	if !gate.RequiresAuth(22, "") || !gate.RequiresAuth(8080, "") {
		t.Error("两条凭据的范围都应生效")
	}
}

func TestUpdateAccessKeepsCredentials(t *testing.T) {
	h, gate := accessHarness(t)
	createCred(t, h, map[string]any{
		"name": "web", "type": "code", "secret": "secret1", "ports": []string{"8080"},
	})
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"enabled": true,
	}); code != 200 {
		t.Fatalf("开启失败: %d %s", code, r.Error)
	}
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"fail_threshold": 7,
	}); code != 200 {
		t.Fatalf("改阈值失败: %d %s", code, r.Error)
	}
	// 改全局参数不该影响凭据 —— 凭据在另一张表，这条路径根本碰不到它。
	if len(gate.Credentials()) != 1 {
		t.Errorf("凭据不该被全局配置保存影响，实际 %d 条", len(gate.Credentials()))
	}
	if gate.Config().FailThreshold != 7 {
		t.Errorf("阈值应更新为 7，实际 %d", gate.Config().FailThreshold)
	}
}

func TestDisablingAccessRevokesAllSessions(t *testing.T) {
	h, gate := accessHarness(t)
	createCred(t, h, map[string]any{
		"name": "web", "type": "code", "secret": "secret1", "ports": []string{"8080"},
	})
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{"enabled": true}); code != 200 {
		t.Fatalf("开启失败: %d %s", code, r.Error)
	}

	cred := gate.Credentials()[0]
	addr := netip.MustParseAddr("198.51.100.2")
	if _, err := gate.Grant(addr, &cred, "web", "", ""); err != nil {
		t.Fatal(err)
	}
	if len(gate.SessionForIP(addr.String())) != 1 {
		t.Fatal("应有一条会话")
	}

	// 关掉开关要等于"重置"：否则下次打开时那批人还带着上一轮认证直接进来。
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{"enabled": false}); code != 200 {
		t.Fatalf("关闭失败: %d %s", code, r.Error)
	}
	if st := gate.Stats(); st.Sessions != 0 {
		t.Errorf("关闭认证后应清空会话，实际还有 %d 条", st.Sessions)
	}
}

func TestRevokeSessionsEndpoint(t *testing.T) {
	h, gate := accessHarness(t)
	createCred(t, h, map[string]any{
		"name": "web", "type": "code", "secret": "secret1", "ports": []string{"8080"},
	})
	cred := gate.Credentials()[0]
	for _, ip := range []string{"198.51.100.3", "198.51.100.4"} {
		if _, err := gate.Grant(netip.MustParseAddr(ip), &cred, "web", "", ""); err != nil {
			t.Fatal(err)
		}
	}

	// 单个撤销
	if code, r := h.call("POST", "/api/v1/access/sessions/revoke", map[string]any{
		"ips": []string{"198.51.100.3"},
	}); code != 200 {
		t.Fatalf("单条撤销失败: %d %s", code, r.Error)
	}
	if st := gate.Stats(); st.Sources != 1 {
		t.Fatalf("撤销一个后应剩 1 个来源，实际 %d", st.Sources)
	}

	// 全部撤销
	code, r := h.call("POST", "/api/v1/access/sessions/revoke", map[string]any{"all": true})
	if code != 200 {
		t.Fatalf("全部撤销失败: %d %s", code, r.Error)
	}
	if st := gate.Stats(); st.Sources != 0 {
		t.Errorf("全部撤销后应为 0，实际 %d", st.Sources)
	}
}

func TestAccessSessionsList(t *testing.T) {
	h, gate := accessHarness(t)
	createCred(t, h, map[string]any{
		"name": "运维码", "type": "code", "secret": "secret1", "ports": []string{"22"},
	})
	cred := gate.Credentials()[0]
	if _, err := gate.Grant(netip.MustParseAddr("198.51.100.5"), &cred, "运维码", "美国", "加州"); err != nil {
		t.Fatal(err)
	}

	code, r := h.call("GET", "/api/v1/access/sessions", nil)
	if code != 200 {
		t.Fatalf("读取会话失败: %d %s", code, r.Error)
	}
	var body struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(r.Data, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Items) != 1 {
		t.Fatalf("应列出 1 条会话，实际 %d", len(body.Items))
	}
	item := body.Items[0]
	if item["ip"] != "198.51.100.5" {
		t.Errorf("IP 不正确: %v", item["ip"])
	}
	if item["remaining"] == "" {
		t.Error("应给出剩余有效期文案")
	}
	// 会话要能看出是哪条凭据给的授权。
	if item["credential_name"] != "运维码" {
		t.Errorf("应带凭据名，实际 %v", item["credential_name"])
	}
}

func TestParseAndFormatPortStrings(t *testing.T) {
	set, err := parsePortStrings([]string{"8080", "9000-9100", "443,8443"})
	if err != nil {
		t.Fatal(err)
	}
	want := "443,8080,8443,9000-9100"
	if got := set.String(); got != want {
		t.Errorf("端口解析结果 = %q，期望 %q", got, want)
	}
	// 往返：格式化后重新解析必须得到同一个集合。
	back, err := parsePortStrings(formatPortStrings(set))
	if err != nil {
		t.Fatal(err)
	}
	if back.String() != want {
		t.Errorf("往返后不一致: %q", back.String())
	}
	// 空输入不是错误，但会得到空集合（由上层决定要不要拒绝）。
	empty, err := parsePortStrings(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Errorf("空输入应得到空集合，实际 %v", empty)
	}
	// 非法值必须报错，而不是悄悄丢掉一个端口 —— 那会让"某个端口不在保护范围内"
	// 变成界面上看不出来的事。
	if _, err := parsePortStrings([]string{"abc"}); err == nil {
		t.Error("非法端口应报错")
	}
	if _, err := parsePortStrings([]string{"70000"}); err == nil {
		t.Error("越界端口应报错")
	}
}

// itoaU 把 uint 转成十进制串，用于拼路径。
func itoaU(v uint) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

// 开关热更新时，认证页监听必须跟着起停。
//
// 这条测的是真实 HTTP 路径上的副作用：界面上那个开关看起来是"立即生效"的，
// 而在补 Manager 之前它只改了内存配置，监听要等重启才动 ——
// 管理员以为门关上了，实际还开着。这种不一致比没有开关更危险。
func TestUpdateAccessStartsAndStopsPortal(t *testing.T) {
	h := newHarness(t)
	acfg := h.srv.cfg.Access
	acfg.Enabled = false
	acfg.PortalListen = freeLoopbackAddr(t)
	acfg.FailThreshold = 5

	gate := authgate.New(h.srv.store, acfg, h.srv.guard, nil)
	if err := gate.Load(); err != nil {
		t.Fatal(err)
	}
	mgr := portal.NewManager(gate, nil)
	t.Cleanup(mgr.Stop)
	// 刻意传 nil 给 SetAccessGate 之外的路径：这里要走真实的 Manager。
	h.srv.SetAccessGate(gate, mgr)

	// 先确认起始状态没在监听。
	if running, _ := mgr.Running(); running {
		t.Fatal("初始状态不该在监听")
	}

	// 打开：监听应当起来。
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{"enabled": true}); code != 200 {
		t.Fatalf("开启失败: %d %s", code, r.Error)
	}
	running, addr := mgr.Running()
	if !running {
		t.Fatal("开启后认证页应当开始监听")
	}
	if addr != acfg.PortalListen {
		t.Errorf("监听地址应为 %s，实际 %s", acfg.PortalListen, addr)
	}
	if code := httpStatus(t, "http://"+addr+"/healthz"); code != 200 {
		t.Errorf("认证页应当可访问，healthz 返回 %d", code)
	}

	// 关闭：监听应当停掉，端口放开。
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{"enabled": false}); code != 200 {
		t.Fatalf("关闭失败: %d %s", code, r.Error)
	}
	if running, _ := mgr.Running(); running {
		t.Error("关闭后认证页不该还在监听")
	}
}

// 换端口要换过去，而不是"还在旧端口上"。
func TestUpdateAccessSwitchesPortalAddr(t *testing.T) {
	h := newHarness(t)
	first := freeLoopbackAddr(t)
	second := freeLoopbackAddr(t)

	acfg := h.srv.cfg.Access
	acfg.Enabled = true
	acfg.PortalListen = first
	acfg.FailThreshold = 5

	gate := authgate.New(h.srv.store, acfg, h.srv.guard, nil)
	if err := gate.Load(); err != nil {
		t.Fatal(err)
	}
	mgr := portal.NewManager(gate, nil)
	t.Cleanup(mgr.Stop)
	h.srv.SetAccessGate(gate, mgr)
	if _, err := mgr.Apply(true, first); err != nil {
		t.Fatal(err)
	}

	if code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"portal_listen": second,
	}); code != 200 {
		t.Fatalf("改端口失败: %d %s", code, r.Error)
	}
	if running, addr := mgr.Running(); !running || addr != second {
		t.Errorf("应当监听新端口 %s，实际 running=%v addr=%s", second, running, addr)
	}
}

// 监听起不来时必须报错并回滚配置，不能留下"内存已启用、监听没起"的半开状态。
func TestUpdateAccessRollsBackWhenPortalFails(t *testing.T) {
	h := newHarness(t)
	acfg := h.srv.cfg.Access
	acfg.Enabled = false
	acfg.PortalListen = freeLoopbackAddr(t)
	acfg.FailThreshold = 5

	gate := authgate.New(h.srv.store, acfg, h.srv.guard, nil)
	if err := gate.Load(); err != nil {
		t.Fatal(err)
	}
	mgr := portal.NewManager(gate, nil)
	t.Cleanup(mgr.Stop)
	h.srv.SetAccessGate(gate, mgr)

	// 占住端口，让监听起不来。
	ln, err := net.Listen("tcp", acfg.PortalListen)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	code, r := h.call("PUT", "/api/v1/access", map[string]any{"enabled": true})
	if code == 200 {
		t.Fatal("端口被占用时应当报错，而不是假装成功")
	}
	if r.Error == "" {
		t.Error("应当给出可读的错误信息")
	}

	// 内存里的开关不能被改成"已启用"：否则插件层会开始拒绝未认证连接，
	// 而访客打不开认证页 —— 所有人被挡在门外且无法自救。
	if gate.Config().Enabled {
		t.Error("监听失败后不该把总开关留在「已启用」")
	}

	// **库里也必须回滚**。只验内存是不够的：写库发生在前，监听失败在后，
	// 不撤回去的话，重启时读到的仍是一个"启用但起不来"的配置，
	// 于是每次启动都失败一次，而界面上还显示着已启用。
	//
	// 这条断言之前是缺的 —— 实现本身是对的（探针验过），但没测到就等于没保证。
	after, err := h.srv.store.AllSettings()
	if err != nil {
		t.Fatal(err)
	}
	if got := after[config.KeyAccessEnabled]; got == "true" {
		t.Errorf("库里仍留着 %s=%q，回滚没生效", config.KeyAccessEnabled, got)
	}
}

// 部分字段更新时，没传的字段要保留（这是指针接收的初衷）。
//
// 这条补的是一个具体的历史坑：值类型接收时"只改备注"的请求会把
// fail_threshold 绑成 0，一保存就把失败窗口清零。
func TestUpdateAccessKeepsUnsentFields(t *testing.T) {
	h, gate := accessHarness(t)
	createCred(t, h, map[string]any{
		"name": "web", "type": "code", "secret": "secret1", "ports": []string{"8080"},
	})
	// 先设一组明确的值。
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"fail_window_seconds": 300,
		"fail_threshold":      9,
		"ban_hours":           3,
	}); code != 200 {
		t.Fatalf("首次保存失败: %d %s", code, r.Error)
	}

	// 只改一个字段，其余不该被清零。
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"fail_threshold": 4,
	}); code != 200 {
		t.Fatalf("部分更新失败: %d %s", code, r.Error)
	}

	got := gate.Config()
	if got.FailWindowSeconds != 300 {
		t.Errorf("未提交的 fail_window_seconds 应保持 300，实际 %d", got.FailWindowSeconds)
	}
	if got.BanHours != 3 {
		t.Errorf("未提交的 ban_hours 应保持 3，实际 %d", got.BanHours)
	}
	if got.FailThreshold != 4 {
		t.Errorf("提交的 fail_threshold 应为 4，实际 %d", got.FailThreshold)
	}
}

// 非法参数的处理契约：**会让防护变松的那种组合报错，其余回落到默认值**。
//
// 这条是在读 normalizeAccess 的注释时改的：原来我以为"负阈值"该被拒绝，
// 但它的规矩是"缺失或 <=0 就回落默认值"，只有 BanHours < 0 才报错。
// 测试跟着真实契约走，不跟着我的直觉走 —— 否则会逼着实现去迁就一个错误假设。
func TestUpdateAccessNormalizesAndRejects(t *testing.T) {
	h, gate := accessHarness(t)

	// 负的失败阈值：回落默认值（5），请求成功。
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"fail_threshold": -1,
	}); code != 200 {
		t.Fatalf("负阈值应当回落而不是报错: %d %s", code, r.Error)
	}
	if got := gate.Config().FailThreshold; got != config.DefaultAccessFailThreshold {
		t.Errorf("负阈值应回落为 %d，实际 %d", config.DefaultAccessFailThreshold, got)
	}

	// 负的封禁时长：必须报错。静默放过会得到一个"负数小时"的封禁，
	// 语义上等同于立刻解封 —— 防护被悄悄关掉了。
	before := gate.Config()
	if code, r := h.call("PUT", "/api/v1/access", map[string]any{
		"ban_hours": -1,
	}); code == 200 {
		t.Error("负的封禁时长必须被拒绝")
	} else if r.Error == "" {
		t.Error("拒绝时要给出可读原因")
	}
	if gate.Config() != before {
		t.Error("被拒绝的请求不该改动任何配置")
	}
}

// freeLoopbackAddr 返回一个空闲的回环地址。
func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// httpStatus 发 GET，只返回状态码。
func httpStatus(t *testing.T, url string) int {
	t.Helper()
	cli := &http.Client{Timeout: 2 * time.Second}
	resp, err := cli.Get(url)
	if err != nil {
		return 0
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode
}

// 已认证来源要带属地。
//
// 这条补的是一个"前端有列、后端从不返回"的缺陷：界面上的「属地」列一直在，
// 渲染逻辑也在（row.country / row.province），但接口从来没给过这两个字段，
// 所以永远显示 "—"。光看前端代码完全正常，光看后端代码也正常 ——
// 只有把两边对着看才发现中间断了。
func TestListAccessSessionsIncludesGeo(t *testing.T) {
	h := newHarness(t)
	acfg := h.srv.cfg.Access
	acfg.Enabled = true
	acfg.PortalListen = freeLoopbackAddr(t)
	acfg.FailThreshold = 10

	gate := authgate.New(h.srv.store, acfg, h.srv.guard, nil)
	if err := gate.Load(); err != nil {
		t.Fatal(err)
	}
	mgr := portal.NewManager(gate, nil)
	t.Cleanup(mgr.Stop)
	h.srv.SetAccessGate(gate, mgr)

	// 造一条凭据并让某个来源通过认证。
	createCred(t, h, map[string]any{
		"name": "运维通道", "type": "code", "secret": "secret1",
		"scope": "all", "duration_hours": 168,
	})
	cred := gate.Credentials()[0]
	addr := netip.MustParseAddr("60.179.57.215")
	if _, err := gate.Grant(addr, &cred, "web", "", ""); err != nil {
		t.Fatal(err)
	}

	code, r := h.call("GET", "/api/v1/access/sessions", nil)
	if code != 200 {
		t.Fatalf("列表应 200，实际 %d %s", code, r.Error)
	}

	var body struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(r.Data, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Items) != 1 {
		t.Fatalf("应有 1 条来源，实际 %d", len(body.Items))
	}
	row := body.Items[0]

	// **关键断言：这两个键必须存在**，即使值是空字符串。
	// 键缺失会让前端拿到 undefined，与"解析不出属地"混在一起；
	// 明确给空串，前端才好区分"没这个字段（代码 bug）"和"查不到（数据问题）"。
	if _, ok := row["country"]; !ok {
		t.Error("响应里缺 country 字段 —— 前端的属地列会一直显示破折号")
	}
	if _, ok := row["province"]; !ok {
		t.Error("响应里缺 province 字段")
	}

	// 本 harness 的 geoip 是空目录（没有库文件），所以属地解析不出来。
	// 这时必须是空串而不是报错 —— 查不到属地不该让整个列表 500：
	// 认证状态比"这个 IP 在哪"重要得多。
	if got := row["country"]; got != "" {
		t.Errorf("无库文件时 country 应为空串，实际 %v", got)
	}
	if got := row["province"]; got != "" {
		t.Errorf("无库文件时 province 应为空串，实际 %v", got)
	}
}

// 内网来源的属地要显示「内网」，而不是空破折号。
//
// geoip.Lookup 对回环/内网/链路本地地址直接返回 CountryName="内网"（不查库）。
// 这条路径**不需要库文件就能测**，而它恰好是最常见的场景：
// 管理员自己在局域网里试认证，列表里应该看到「内网」而不是一片 "—"。
func TestListAccessSessionsShowsIntranetGeo(t *testing.T) {
	h := newHarness(t)
	acfg := h.srv.cfg.Access
	acfg.Enabled = true
	acfg.PortalListen = freeLoopbackAddr(t)
	acfg.FailThreshold = 10

	gate := authgate.New(h.srv.store, acfg, h.srv.guard, nil)
	if err := gate.Load(); err != nil {
		t.Fatal(err)
	}
	mgr := portal.NewManager(gate, nil)
	t.Cleanup(mgr.Stop)
	h.srv.SetAccessGate(gate, mgr)

	createCred(t, h, map[string]any{
		"name": "运维通道", "type": "code", "secret": "secret1",
		"scope": "all", "duration_hours": 168,
	})
	cred := gate.Credentials()[0]
	// 10.x 是私有地址，Lookup 会直接给「内网」。
	addr := netip.MustParseAddr("10.0.0.8")
	if _, err := gate.Grant(addr, &cred, "web", "", ""); err != nil {
		t.Fatal(err)
	}

	code, r := h.call("GET", "/api/v1/access/sessions", nil)
	if code != 200 {
		t.Fatalf("列表应 200，实际 %d", code)
	}
	var body struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(r.Data, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Items) != 1 {
		t.Fatalf("应有 1 条来源，实际 %d", len(body.Items))
	}
	if got := body.Items[0]["country"]; got != "内网" {
		t.Errorf("内网来源的 country 应为「内网」，实际 %v", got)
	}
}
