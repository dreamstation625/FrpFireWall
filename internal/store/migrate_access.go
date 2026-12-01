package store

import (
	"fmt"
	"strings"

	"github.com/dreamstation625/FrpFireWall/internal/model"
	"github.com/dreamstation625/FrpFireWall/internal/portrange"
)

// 旧单凭据模型留在 settings 表里的键名。
//
// 这里刻意**重复写一遍字面量**而不是引 config 包：store 是更底层的一层，
// 反过来依赖 config 会形成循环，而且这些键在迁移之后就没有写入方了 ——
// 它们只属于"历史",不该被当成现役常量继续引用。
const (
	legacyKeyMode       = "cfg.access.mode"
	legacyKeyProtectAll = "cfg.access.protect_all"
	legacyKeyPorts      = "cfg.access.ports"
	legacyKeyProxies    = "cfg.access.proxies"
	legacyKeyDuration   = "cfg.access.duration_hours"
	legacyKeyUser       = "cfg.access.user"
	legacyKeyCodeHash   = "access_code_hash"
	legacyKeyUserHash   = "access_user_hash"

	// legacyImportedFlag 记录"已经迁移过"，避免每次启动重复导入。
	// 不能靠"凭据表为空"来判断：管理员可能真的把凭据全删了，
	// 那种情况下再拿旧键重建一遍，等于删不掉。
	legacyImportedFlag = "migrated.access_credentials"
)

// MigrateLegacyAccessCredential 把旧版「单份访问码 / 单个账号 + 一套全局范围」
// 升级成凭据表里的一条（最多两条）记录。
//
// 为什么必须做：升级上来的库里访问码哈希、账号密码、适用范围都躺在 settings
// 表里。新代码只读凭据表 —— 不做迁移的话，表现是"升级完门户说没有可用凭据"，
// 而管理员并不知道要去哪里重新配。
//
// 幂等：靠 settings 里的一个标记位，只跑一次。标记写成功才算迁移完成，
// 半路失败下次启动会重来（插入用 ID 自增，重复的旧数据不会造成唯一约束冲突，
// 因为凭据表上没有唯一索引，最坏情况是多一条同名凭据）。
func (s *Store) MigrateLegacyAccessCredential() error {
	all, err := s.AllSettings()
	if err != nil {
		return err
	}
	if strings.TrimSpace(all[legacyImportedFlag]) == "migrated" {
		return nil
	}

	// 已经有人建过凭据（比如手动加过），就不动旧键：那种情况下旧配置
	// 很可能已经被有意弃用，再导进来会凭空多出一条没人认识的凭据。
	existing, err := s.AccessCredentials()
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		return s.SetSettings(map[string]string{legacyImportedFlag: "migrated"})
	}

	mode := strings.TrimSpace(all[legacyKeyMode])
	if mode == "" {
		mode = model.CredCode
	}

	// 适用范围三项原样搬过去。解析失败就当空 —— 空范围意味着这条凭据
	// 管不到任何隧道，比"解析错一半、管了不该管的端口"安全。
	protectAll := strings.TrimSpace(all[legacyKeyProtectAll]) == "true"
	var ports portrange.Set
	if v := strings.TrimSpace(all[legacyKeyPorts]); v != "" {
		if p, err := portrange.Parse(v); err == nil {
			ports = p
		}
	}
	var proxies []string
	if v := strings.TrimSpace(all[legacyKeyProxies]); v != "" {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				proxies = append(proxies, p)
			}
		}
	}
	duration := 0
	if v := strings.TrimSpace(all[legacyKeyDuration]); v != "" {
		// 解析失败当 0（永久）。宁可给"永久"，也不要因为一个坏值让
		// 已认证的人全部掉线 —— 管理员随时能在界面上改短。
		if n, err := parseIntLoose(v); err == nil && n >= 0 {
			duration = n
		}
	}

	created := 0
	switch mode {
	case model.CredCode:
		if h := strings.TrimSpace(all[legacyKeyCodeHash]); h != "" {
			c := &model.AccessCredential{
				Name: "访问码（升级导入）", Type: model.CredCode,
				SecretHash: h, ProtectAll: protectAll, Ports: portrange.SetType(ports.String()), Proxies: proxies,
				DurationHours: duration, Enabled: true,
			}
			if err := s.SaveAccessCredential(c); err != nil {
				return fmt.Errorf("导入旧访问码失败: %w", err)
			}
			created++
		}
	case model.CredUser:
		if h := strings.TrimSpace(all[legacyKeyUserHash]); h != "" {
			c := &model.AccessCredential{
				Name: "账号（升级导入）", Type: model.CredUser,
				Username: strings.TrimSpace(all[legacyKeyUser]), SecretHash: h,
				ProtectAll: protectAll, Ports: portrange.SetType(ports.String()), Proxies: proxies,
				DurationHours: duration, Enabled: true,
			}
			if err := s.SaveAccessCredential(c); err != nil {
				return fmt.Errorf("导入旧账号失败: %w", err)
			}
			created++
		}
	}

	// 旧会话（cred_id=0）现在有了对应的凭据，把它们改挂过去，
	// 这样升级不会让已认证的人全部掉线。只在那条凭据是"唯一"的迁移
	// （只导入了一条）时做 —— 两条都导入时无法判断老会话属于谁，
	// 留给 authgate 的 legacySessionLocked 去兜底。
	if created == 1 {
		creds, err := s.AccessCredentials()
		if err == nil && len(creds) == 1 {
			if err := s.db.Model(&model.AccessSession{}).
				Where("cred_id = 0").
				Update("cred_id", creds[0].ID).Error; err != nil {
				// 失败不阻断迁移：这些会话会在 authgate 里按"无凭据"处理，
				// 最坏结果是那批人重新认证一次。
				return fmt.Errorf("旧会话改挂新凭据失败: %w", err)
			}
		}
	}

	return s.SetSettings(map[string]string{legacyImportedFlag: "migrated"})
}

// parseIntLoose 是给迁移用的宽松整数解析。
//
// 不复用 config 的 parseInt：那个函数对失败返回默认值，而迁移这里需要
// 区分"没写"与"写坏了"。
func parseIntLoose(s string) (int, error) {
	n := 0
	neg := false
	for i, r := range s {
		if i == 0 && (r == '-' || r == '+') {
			neg = r == '-'
			continue
		}
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("不是整数: %q", s)
		}
		n = n*10 + int(r-'0')
	}
	if neg {
		n = -n
	}
	return n, nil
}
