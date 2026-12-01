package store

import (
	"path/filepath"
	"testing"

	"github.com/dreamstation625/FrpFireWall/internal/model"
)

func newMigrateStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestMigrateLegacyCodeCredential(t *testing.T) {
	st := newMigrateStore(t)

	// 模拟旧版本的库：单份访问码 + 一套全局范围。
	if err := st.SetSettings(map[string]string{
		"cfg.access.mode":           "code",
		"cfg.access.ports":          "8080,9000-9100",
		"cfg.access.proxies":        "web,db",
		"cfg.access.duration_hours": "72",
		"access_code_hash":          "$2a$10$abcdefghijklmnopqrstuv",
		"cfg.access.enabled":        "true",
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.MigrateLegacyAccessCredential(); err != nil {
		t.Fatalf("迁移失败: %v", err)
	}

	creds, err := st.AccessCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 {
		t.Fatalf("应导入 1 条凭据，实际 %d 条", len(creds))
	}
	c := creds[0]
	if c.Type != model.CredCode {
		t.Errorf("类型应为访问码，实际 %q", c.Type)
	}
	if c.SecretHash != "$2a$10$abcdefghijklmnopqrstuv" {
		t.Error("哈希应原样搬过来")
	}
	if !c.Ports.Set().Contains(8080) || !c.Ports.Set().Contains(9050) {
		t.Errorf("端口范围应搬过来，实际 %q", c.Ports)
	}
	if len(c.Proxies) != 2 {
		t.Errorf("代理名应搬过来，实际 %v", c.Proxies)
	}
	if c.DurationHours != 72 {
		t.Errorf("有效期应为 72，实际 %d", c.DurationHours)
	}
	// 导入的凭据必须是启用的：否则升级完门户直接不可用。
	if !c.Enabled {
		t.Error("导入的凭据应启用")
	}
}

func TestMigrateLegacyUserCredential(t *testing.T) {
	st := newMigrateStore(t)
	if err := st.SetSettings(map[string]string{
		"cfg.access.mode":        "user",
		"cfg.access.user":        "guest",
		"access_user_hash":       "$2a$10$userhashxxxxxxxxxxxxx",
		"cfg.access.port":        "",
		"cfg.access.ports":       "22",
		"cfg.access.protect_all": "true",
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.MigrateLegacyAccessCredential(); err != nil {
		t.Fatalf("迁移失败: %v", err)
	}
	creds, _ := st.AccessCredentials()
	if len(creds) != 1 {
		t.Fatalf("应导入 1 条凭据，实际 %d 条", len(creds))
	}
	c := creds[0]
	if c.Type != model.CredUser || c.Username != "guest" {
		t.Errorf("账号信息应搬过来，实际 %+v", c)
	}
	if !c.ProtectAll {
		t.Error("「全部隧道」开关应搬过来")
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	st := newMigrateStore(t)
	if err := st.SetSettings(map[string]string{
		"cfg.access.mode":  "code",
		"access_code_hash": "$2a$10$abcdefghijklmnopqrstuv",
		"cfg.access.ports": "8080",
	}); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ {
		if err := st.MigrateLegacyAccessCredential(); err != nil {
			t.Fatalf("第 %d 次迁移失败: %v", i+1, err)
		}
	}
	creds, _ := st.AccessCredentials()
	if len(creds) != 1 {
		t.Errorf("重复调用不该重复导入，实际 %d 条", len(creds))
	}
}

func TestMigrateDoesNotTouchExistingCredentials(t *testing.T) {
	st := newMigrateStore(t)
	// 库里已经有凭据（管理员新建过），旧键就该忽略：那种情况下旧配置
	// 多半已被有意弃用，再导进来会凭空多出一条没人认识的凭据。
	if err := st.SaveAccessCredential(&model.AccessCredential{
		Name: "existing", Type: model.CredCode, SecretHash: "h", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSettings(map[string]string{
		"cfg.access.mode":  "code",
		"access_code_hash": "$2a$10$legacyhashxxxxxxxxxxxx",
		"cfg.access.ports": "8080",
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.MigrateLegacyAccessCredential(); err != nil {
		t.Fatal(err)
	}
	creds, _ := st.AccessCredentials()
	if len(creds) != 1 || creds[0].Name != "existing" {
		t.Errorf("不该动已有凭据，实际 %+v", creds)
	}
}

func TestMigrateEmptyLegacyConfigIsNoop(t *testing.T) {
	// 全新安装：没有任何旧键，迁移应静默通过并把标记写上
	// （不写标记的话每次启动都会重跑一遍空迁移）。
	st := newMigrateStore(t)
	if err := st.MigrateLegacyAccessCredential(); err != nil {
		t.Fatalf("空配置迁移应成功: %v", err)
	}
	creds, _ := st.AccessCredentials()
	if len(creds) != 0 {
		t.Errorf("空配置不该凭空造凭据，实际 %d 条", len(creds))
	}
	all, _ := st.AllSettings()
	if all["migrated.access_credentials"] != "migrated" {
		t.Error("应写下迁移标记")
	}
}

func TestMigrateReattachesLegacySessions(t *testing.T) {
	st := newMigrateStore(t)
	// 升级前的会话没有 cred_id。迁移只导入一条凭据时，把它们改挂过去，
	// 这样升级不会让已认证的人全部掉线。
	if err := st.SetSettings(map[string]string{
		"cfg.access.mode":  "code",
		"access_code_hash": "$2a$10$abcdefghijklmnopqrstuv",
		"cfg.access.ports": "8080",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAccessSession(&model.AccessSession{
		IP: "198.51.100.1", CredID: 0, Method: "code",
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.MigrateLegacyAccessCredential(); err != nil {
		t.Fatal(err)
	}

	creds, _ := st.AccessCredentials()
	if len(creds) != 1 {
		t.Fatalf("应导入 1 条凭据，实际 %d", len(creds))
	}
	rows, err := st.AccessSessionsByIP("198.51.100.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("应仍有一条会话，实际 %d", len(rows))
	}
	if rows[0].CredID != creds[0].ID {
		t.Errorf("旧会话应改挂到导入的凭据上，实际 cred_id=%d（期望 %d）",
			rows[0].CredID, creds[0].ID)
	}
}

func TestSessionsUniquePerIPAndCredential(t *testing.T) {
	st := newMigrateStore(t)
	c1 := &model.AccessCredential{Name: "a", Type: model.CredCode, SecretHash: "h1", Enabled: true}
	c2 := &model.AccessCredential{Name: "b", Type: model.CredCode, SecretHash: "h2", Enabled: true}
	if err := st.SaveAccessCredential(c1); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAccessCredential(c2); err != nil {
		t.Fatal(err)
	}

	// 同一 IP 的两条凭据各留一行 —— 这是"授权可叠加"的存储基础。
	for _, cid := range []uint{c1.ID, c2.ID} {
		if err := st.UpsertAccessSession(&model.AccessSession{
			IP: "198.51.100.2", CredID: cid, Method: "code",
		}); err != nil {
			t.Fatalf("写入会话失败（cred=%d）：%v", cid, err)
		}
	}
	rows, _ := st.AccessSessionsByIP("198.51.100.2")
	if len(rows) != 2 {
		t.Fatalf("同一 IP 应有两行（不同凭据），实际 %d", len(rows))
	}

	// 同一 (IP, 凭据) 再写一次是续期，不新增行。
	if err := st.UpsertAccessSession(&model.AccessSession{
		IP: "198.51.100.2", CredID: c1.ID, Method: "code",
	}); err != nil {
		t.Fatal(err)
	}
	rows, _ = st.AccessSessionsByIP("198.51.100.2")
	if len(rows) != 2 {
		t.Errorf("同 IP 同凭据应是续期，实际变成 %d 行", len(rows))
	}
}

func TestDeleteSessionsByCred(t *testing.T) {
	st := newMigrateStore(t)
	c1 := &model.AccessCredential{Name: "a", Type: model.CredCode, SecretHash: "h1", Enabled: true}
	c2 := &model.AccessCredential{Name: "b", Type: model.CredCode, SecretHash: "h2", Enabled: true}
	if err := st.SaveAccessCredential(c1); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAccessCredential(c2); err != nil {
		t.Fatal(err)
	}
	for _, cid := range []uint{c1.ID, c2.ID} {
		if err := st.UpsertAccessSession(&model.AccessSession{
			IP: "198.51.100.3", CredID: cid, Method: "code",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 删 c1 只撤销它那一份，c2 的授权保留。
	if _, err := st.DeleteAccessSessionsByCred(c1.ID); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.AccessSessionsByIP("198.51.100.3")
	if len(rows) != 1 {
		t.Fatalf("应只剩一条会话，实际 %d", len(rows))
	}
	if rows[0].CredID != c2.ID {
		t.Error("保留的应是 c2 的会话")
	}
}
