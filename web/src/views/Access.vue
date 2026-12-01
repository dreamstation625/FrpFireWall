<template>
  <div v-loading="loading">
    <!-- 状态总览：三两秒看清"现在是什么状态"，不用去读下面的表单 -->
    <div class="overview">
      <div class="ov-status" :class="{ on: form.enabled }">
        <span class="ov-dot" />
        <div class="ov-text">
          <div class="ov-title">{{ form.enabled ? '认证已开启' : '认证已关闭' }}</div>
          <div class="ov-sub">
            {{ form.enabled ? `${stats.credentials} 条凭据生效中` : '受保护连接不会被拦截' }}
          </div>
        </div>
      </div>

      <div class="ov-metrics">
        <div class="ov-metric">
          <div class="ov-num">{{ stats.sources }}</div>
          <div class="ov-label">已授权来源</div>
        </div>
        <div class="ov-divider" />
        <div class="ov-metric">
          <div class="ov-num">{{ enabledCount }}<span class="ov-dim">/{{ credentials.length }}</span></div>
          <div class="ov-label">启用凭据</div>
        </div>
        <div class="ov-divider" />
        <div class="ov-metric">
          <div class="ov-num">{{ stats.permanent }}</div>
          <div class="ov-label">永久授权</div>
        </div>
      </div>
    </div>

    <!-- 全局参数 -->
    <div class="page-card panel">
      <div class="panel-head">
        <span class="section-title">认证设置</span>
        <el-button :loading="loading" @click="load">刷新</el-button>
      </div>

      <!-- 表单结构照其它页的约定：单位用 .unit 紧贴控件，说明用 .hint 独立成行。
           不把说明塞在控件同一行（那种写法在窄屏会被挤成两截，且每一行的
           右边界都不一样）。 -->
      <el-form label-width="96px" label-position="left">
        <el-form-item label="启用">
          <el-switch v-model="form.enabled" />
          <span class="unit">关闭时不监听认证页，也不拒绝连接</span>
        </el-form-item>

        <el-form-item label="认证页地址">
          <el-input v-model="form.portal_listen" class="w-220" />
          <span class="unit">访客访问 {{ access?.portal_hint || '—' }}</span>
          <div class="hint">
            保存后立即生效：关闭开关会停掉这个监听，改地址会先停旧的再起新的。
          </div>
        </el-form-item>

        <el-form-item label="失败封禁">
          <div class="rule-line">
            <span class="rule-group">
              <span class="rule-text">在</span>
              <el-input-number
                v-model="form.fail_window_seconds"
                :min="30"
                :max="86400"
                :step="60"
                controls-position="right"
                class="w-110"
              />
              <span class="rule-text">秒内失败</span>
            </span>
            <span class="rule-group">
              <el-input-number
                v-model="form.fail_threshold"
                :min="2"
                :max="100"
                controls-position="right"
                class="w-90"
              />
              <span class="rule-text">次，封禁</span>
            </span>
            <span class="rule-group">
              <el-input-number
                v-model="form.ban_hours"
                :min="0"
                :max="8760"
                controls-position="right"
                class="w-100"
              />
              <span class="rule-text">小时</span>
            </span>
          </div>
          <div class="hint">
            填 0 表示永久。封禁只落在受保护端口上，不会连带封掉 SSH 等其它服务。
          </div>
        </el-form-item>

        <el-form-item>
          <!-- 没有改动时禁用是刻意的（没东西可存），但空着的按钮容易被当成坏了。
               用 tooltip 说清"为什么点不了"，比让它一直可点、点了没反应更好。 -->
          <el-tooltip
            :content="dirty ? '保存这些设置' : '还没有改动'"
            placement="top"
            :show-after="300"
          >
            <span class="save-wrap">
              <el-button type="primary" :loading="saving" :disabled="!dirty" @click="save">
                保存
              </el-button>
            </span>
          </el-tooltip>
          <el-button v-if="dirty" @click="reset">还原</el-button>
        </el-form-item>
      </el-form>
    </div>

    <!-- 凭据 -->
    <div class="page-card panel mt">
      <div class="panel-head">
        <span class="section-title">
          凭据
          <el-tag size="small" style="margin-left: 8px">{{ enabledCount }} / {{ credentials.length }}</el-tag>
        </span>
        <el-button type="primary" @click="openCreate">新增凭据</el-button>
      </div>

      <el-alert
        v-if="form.enabled && enabledCount === 0"
        type="warning"
        :closable="false"
        show-icon
        class="mb-12"
      >
        已开启认证但没有启用的凭据，受保护连接会被全部拒绝。
      </el-alert>

      <!-- 空状态单独画：默认的一行灰字在空表里显得像加载失败，
           而"还没有凭据"恰恰是最需要给出下一步动作的状态。 -->
      <div v-if="!credentials.length" class="empty-state">
        <div class="empty-icon">
          <span />
          <span />
          <span />
        </div>
        <div class="empty-title">还没有凭据</div>
        <div class="empty-sub">
          {{
            form.enabled
              ? '认证已开启但没有任何凭据，受保护连接会被全部拒绝。先建一条让访客能进门。'
              : '认证当前是关闭的，还没到必须配凭据的时候。也可以先建好，等开启时立刻可用。'
          }}
        </div>
        <el-button :type="form.enabled ? 'primary' : 'default'" @click="openCreate">
          新建第一条凭据
        </el-button>
      </div>

      <div v-else class="table-scroll">
      <el-table :data="credentials" size="small" row-key="id" class="cred-table">
        <el-table-column label="名称" width="160">
          <template #default="{ row }">
            <div class="cred-name">
              <span class="cred-dot" :class="{ off: !row.enabled }" />
              <span class="cred-title" :class="{ muted: !row.enabled }">
                {{ row.name || '未命名' }}
              </span>
              <el-tag v-if="!row.enabled" size="small" type="info" effect="plain">停用</el-tag>
            </div>
          </template>
        </el-table-column>

        <el-table-column label="类型" width="76">
          <template #default="{ row }">
            <span class="type-chip" :class="row.type">
              {{ row.type === 'user' ? '账号' : '访问码' }}
            </span>
          </template>
        </el-table-column>

        <el-table-column label="身份" width="120">
          <template #default="{ row }">
            <span v-if="row.type === 'user' && row.username" class="mono">{{ row.username }}</span>
            <span v-else class="dash">—</span>
          </template>
        </el-table-column>

        <el-table-column label="适用范围" min-width="260">
          <template #default="{ row }">
            <div class="scope-cell">
              <template v-if="row.protect_all">
                <span class="scope-chip all">全部隧道</span>
              </template>
              <template v-else>
                <span v-for="p in row.port_list" :key="'p' + p" class="scope-chip port">
                  {{ p }}
                </span>
                <span v-for="n in row.proxies" :key="'n' + n" class="scope-chip proxy">
                  {{ n }}
                </span>
              </template>
              <span v-if="!row.protect_all && !row.port_list?.length && !row.proxies?.length" class="dash">
                —
              </span>
            </div>
          </template>
        </el-table-column>

        <el-table-column prop="duration_label" label="有效期" width="90" />

        <!-- 这一列本来叫「在线」，容易让人以为是在线连接数。
             实际含义是"有多少个来源凭这条凭据通过了认证、且授权还在有效期内"，
             也就是这条凭据的白名单里现在有几个 IP。 -->
        <el-table-column label="已授权" width="78" align="right">
          <template #default="{ row }">
            <span :class="['online-num', { zero: !row.active_sessions }]">
              {{ row.active_sessions }}
            </span>
          </template>
        </el-table-column>

        <!-- 操作列。
             三个文字按钮需要约 148px（el-button 默认左右各 8px padding），
             而原来的列宽只有 126px —— 最左边的「编辑」被裁掉了，
             用户只看到「停用 删除」。
             改成图标按钮后每个只要 28px，三个加起来不到 100px，
             同时给标签加 title 与 aria-label（图标按钮必须有无障碍名）。 -->
        <el-table-column label="" width="118" align="right">
          <template #default="{ row }">
            <div class="row-actions">
              <el-tooltip content="编辑" placement="top" :show-after="400">
                <el-button
                  class="icon-btn"
                  link
                  type="primary"
                  aria-label="编辑"
                  @click="openEdit(row)"
                >
                  <el-icon><Edit /></el-icon>
                </el-button>
              </el-tooltip>
              <el-tooltip :content="row.enabled ? '停用' : '启用'" placement="top" :show-after="400">
                <el-button
                  class="icon-btn"
                  link
                  :type="row.enabled ? 'info' : 'success'"
                  :aria-label="row.enabled ? '停用' : '启用'"
                  @click="toggleEnabled(row)"
                >
                  <el-icon><SwitchButton /></el-icon>
                </el-button>
              </el-tooltip>
              <el-tooltip content="删除" placement="top" :show-after="400">
                <el-button
                  class="icon-btn"
                  link
                  type="danger"
                  aria-label="删除"
                  @click="removeCredential(row)"
                >
                  <el-icon><Delete /></el-icon>
                </el-button>
              </el-tooltip>
            </div>
          </template>
        </el-table-column>
      </el-table>
      </div>
    </div>

    <!-- 已授权来源（白名单条目） -->
    <div class="page-card panel mt">
      <div class="panel-head">
        <span class="section-title">
          已授权来源
          <el-tag size="small" type="info" style="margin-left: 8px">{{ stats.sources }}</el-tag>
        </span>
        <div class="head-actions">
          <el-button :disabled="!sessions.length" @click="revokeAll">全部撤销</el-button>
          <el-button :loading="loadingSessions" @click="loadSessions">刷新</el-button>
        </div>
      </div>

      <!-- 说明这批 IP 在防火墙侧有豁免。不写出来的话，管理员只会看到
           "某个 IP 的频控统计一直是 0"却不知道为什么 —— 豁免是个隐形行为，
           必须显式告知，否则出问题无从排查。 -->
      <div v-if="sessions.length" class="exempt-note">
        <span class="exempt-dot" />
        这些来源在授权有效期内不会被频控封禁；黑名单、属地名单与拦截规则对它们仍然生效。
      </div>

      <div v-if="!sessions.length" class="empty-state compact">
        <div class="empty-title">还没有已授权的来源</div>
      </div>

      <div v-else class="table-scroll">
      <el-table :data="sessions" size="small" row-key="id" class="session-table">
        <el-table-column label="来源 IP" width="170">
          <template #default="{ row }">
            <span class="mono ip-cell">{{ row.ip }}</span>
          </template>
        </el-table-column>

        <el-table-column label="凭据" min-width="150">
          <template #default="{ row }">
            <span v-if="row.credential_name">{{ row.credential_name }}</span>
            <span v-else class="dash">—</span>
          </template>
        </el-table-column>

        <el-table-column label="方式" width="76">
          <template #default="{ row }">
            <span class="type-chip" :class="row.method === 'user' ? 'user' : 'code'">
              {{ row.method === 'user' ? '账号' : '访问码' }}
            </span>
          </template>
        </el-table-column>

        <!-- 属地固定 160px：内容最多"中国 内蒙古"这种，弹性列会让它撑到
             300px 以上而凭据名反而被挤。 -->
        <el-table-column label="属地" width="160">
          <template #default="{ row }">
            <span v-if="row.country || row.province">
              {{ [row.country, row.province].filter(Boolean).join(' ') }}
            </span>
            <span v-else class="dash">—</span>
          </template>
        </el-table-column>

        <el-table-column label="剩余" width="110">
          <template #default="{ row }">
            <span v-if="row.permanent" class="perm-chip">永久</span>
            <span v-else class="remain">{{ row.remaining }}</span>
          </template>
        </el-table-column>

        <el-table-column label="认证时间" width="150">
          <template #default="{ row }">
            <span class="ts">{{ fmtTime(row.created_at) }}</span>
          </template>
        </el-table-column>

        <el-table-column label="" width="72" align="right">
          <template #default="{ row }">
            <el-button link type="danger" @click="revokeOne(row.ip)">撤销</el-button>
          </template>
        </el-table-column>
      </el-table>
      </div>
    </div>

    <!-- 凭据编辑对话框 -->
    <el-dialog
      v-model="dlg.open"
      :title="dlg.id ? '编辑凭据' : '新增凭据'"
      width="520px"
      destroy-on-close
    >
      <el-form label-width="96px" label-position="left">
        <el-form-item label="类型">
          <el-radio-group v-model="dlg.type" :disabled="!!dlg.id">
            <el-radio-button value="code">访问码</el-radio-button>
            <el-radio-button value="user">账号</el-radio-button>
          </el-radio-group>
        </el-form-item>

        <el-form-item label="名称">
          <el-input v-model="dlg.name" placeholder="如：运维、客户A" />
        </el-form-item>

        <el-form-item v-if="dlg.type === 'user'" label="用户名">
          <el-input v-model="dlg.username" placeholder="访客登录用的用户名" />
        </el-form-item>

        <el-form-item :label="dlg.type === 'user' ? '密码' : '访问码'">
          <el-input
            v-model="dlg.secret"
            type="password"
            show-password
                        autocomplete="new-password"
            :placeholder="dlg.secretSet ? '已设置，留空则不修改' : dlg.type === 'user' ? '至少 6 个字符' : '至少 4 个字符'"
          />
        </el-form-item>

        <el-form-item label="适用范围">
          <el-radio-group v-model="dlg.scope">
            <el-radio-button value="all">全部隧道</el-radio-button>
            <el-radio-button value="some">指定</el-radio-button>
          </el-radio-group>
        </el-form-item>

        <template v-if="dlg.scope === 'some'">
          <el-form-item label="端口" :error="dlg.portError">
            <div class="tag-row">
              <el-tag
                v-for="(p, i) in dlg.ports"
                :key="'p' + p + i"
                closable
                                @close="dlg.ports.splice(i, 1)"
              >
                {{ p }}
              </el-tag>
              <el-input
                v-model="dlg.portDraft"
                                class="w-200"
                placeholder="8080 或 9000-9100"
                @keyup.enter="addPort"
              />
              <el-button @click="addPort">添加</el-button>
            </div>
          </el-form-item>

          <el-form-item label="代理名">
            <div class="tag-row">
              <el-tag
                v-for="(n, i) in dlg.proxies"
                :key="'n' + n + i"
                closable
                                type="warning"
                @close="dlg.proxies.splice(i, 1)"
              >
                {{ n }}
              </el-tag>
              <!-- 候选项必须显式渲染成 el-option。
                   只有 allow-create 而没有 option 时，下拉里永远是空的 ——
                   表现成"代理名不会加载"，用户只能手填，还以为后端没返回。 -->
              <el-select
                v-model="dlg.proxyDraft"
                class="w-200"
                filterable
                allow-create
                default-first-option
                clearable
                placeholder="隧道名，可手填"
                @change="onProxyPicked"
              >
                <el-option
                  v-for="n in proxyOptions"
                  :key="n"
                  :label="n"
                  :value="n"
                />
              </el-select>
            </div>
          </el-form-item>
        </template>

        <el-form-item label="有效期">
          <el-select v-model="dlg.duration_hours" class="w-200">
            <el-option v-for="p in presets" :key="p.key" :label="p.label" :value="p.hours" />
          </el-select>
        </el-form-item>

        <el-form-item label="启用">
          <el-switch v-model="dlg.enabled" />
        </el-form-item>
      </el-form>

      <template #footer>
        <el-button @click="dlg.open = false">取消</el-button>
        <el-button type="primary" :loading="dlg.saving" @click="submit">
          保存
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Delete, Edit, SwitchButton } from '@element-plus/icons-vue'
import api from '@/api'

interface Preset {
  hours: number
  label: string
  key: string
}

interface AccessView {
  enabled: boolean
  portal_listen: string
  portal_hint: string
  fail_window_seconds: number
  fail_threshold: number
  ban_hours: number
  duration_presets: Preset[]
  stats: { enabled: boolean; credentials: number; sources: number; sessions: number; permanent: number }
}

interface CredentialRow {
  id: number
  name: string
  type: 'code' | 'user'
  username: string
  protect_all: boolean
  ports: string
  port_list: string[]
  proxies: string[]
  duration_hours: number
  enabled: boolean
  secret_set: boolean
  scope_label: string
  duration_label: string
  active_sessions: number
}

interface SessionRow {
  id: number
  ip: string
  cred_id: number
  credential_name: string
  method: string
  user: string
  country: string
  province: string
  remaining: string
  permanent: boolean
  created_at: string
  expires_at: string | null
}

const loading = ref(false)
const saving = ref(false)
const loadingSessions = ref(false)

const access = ref<AccessView | null>(null)
const credentials = ref<CredentialRow[]>([])
const sessions = ref<SessionRow[]>([])
const stats = reactive({ credentials: 0, sources: 0, sessions: 0, permanent: 0 })
const proxyList = ref<string[]>([])

// 下拉里排除已经加进 chip 的名字 —— 重复选了也只会被 onProxyPicked 忽略，
// 但让它出现在列表里会让人以为"再点一次会加第二个"。
const proxyOptions = computed(() =>
  proxyList.value.filter((n) => n && !dlg.proxies.includes(n))
)

// form 只放全局参数。凭据相关的都进了对话框 —— 那是"每条一份"的东西。
const form = reactive({
  enabled: false,
  portal_listen: '0.0.0.0:7931',
  fail_window_seconds: 600,
  fail_threshold: 5,
  ban_hours: 1,
})

const presets = computed<Preset[]>(() => access.value?.duration_presets || [])
const enabledCount = computed(() => credentials.value.filter((c) => c.enabled).length)

// dirty 逐字段比较：不用 JSON.stringify，那个会把字段顺序算进结果。
const dirty = computed(() => {
  const a = access.value
  if (!a) return false
  return (
    form.enabled !== a.enabled ||
    form.portal_listen !== a.portal_listen ||
    form.fail_window_seconds !== a.fail_window_seconds ||
    form.fail_threshold !== a.fail_threshold ||
    form.ban_hours !== a.ban_hours
  )
})

// ---- 全局参数 ----

function applyAccess(v: AccessView) {
  access.value = v
  form.enabled = v.enabled
  form.portal_listen = v.portal_listen
  form.fail_window_seconds = v.fail_window_seconds
  form.fail_threshold = v.fail_threshold
  form.ban_hours = v.ban_hours
  Object.assign(stats, v.stats || {})
}

async function load() {
  loading.value = true
  try {
    const v: any = await api.getAccess()
    applyAccess(v)
  } catch {
    /* 拦截器已提示 */
  } finally {
    loading.value = false
  }
}

function reset() {
  if (access.value) applyAccess(access.value)
}

async function save() {
  saving.value = true
  try {
    const v: any = await api.updateAccess({
      enabled: form.enabled,
      portal_listen: form.portal_listen,
      fail_window_seconds: form.fail_window_seconds,
      fail_threshold: form.fail_threshold,
      ban_hours: form.ban_hours,
    })
    applyAccess(v)
    ElMessage.success('已保存')
    await loadSessions()
  } catch {
    /* 拦截器已提示 */
  } finally {
    saving.value = false
  }
}

// ---- 凭据 ----

async function loadCredentials() {
  try {
    const r: any = await api.listCredentials()
    credentials.value = r.items || []
  } catch {
    /* 拦截器已提示 */
  }
}

const dlg = reactive({
  open: false,
  id: 0,
  saving: false,
  type: 'code' as 'code' | 'user',
  name: '',
  username: '',
  secret: '',
  secretSet: false,
  scope: 'some' as 'all' | 'some',
  ports: [] as string[],
  portDraft: '',
  portError: '',
  proxies: [] as string[],
  proxyDraft: '',
  duration_hours: 168,
  enabled: true,
})

function resetDialog() {
  dlg.id = 0
  dlg.saving = false
  dlg.type = 'code'
  dlg.name = ''
  dlg.username = ''
  dlg.secret = ''
  dlg.secretSet = false
  dlg.scope = 'some'
  dlg.ports = []
  dlg.portDraft = ''
  dlg.portError = ''
  dlg.proxies = []
  dlg.proxyDraft = ''
  dlg.duration_hours = 168
  dlg.enabled = true
}

function openCreate() {
  resetDialog()
  // 每次打开都刷一次候选：页面加载时拉的那份可能已经过了很久，
  // 期间新建的隧道不在里面，而"配保护范围"正是最需要它的时刻。
  // 不 await —— 候选拉不到不该挡住对话框打开。
  void loadProxyOptions()
  dlg.open = true
}

function openEdit(row: CredentialRow) {
  resetDialog()
  dlg.id = row.id
  dlg.type = row.type
  dlg.name = row.name
  dlg.username = row.username
  dlg.secretSet = row.secret_set
  dlg.scope = row.protect_all ? 'all' : 'some'
  dlg.ports = [...(row.port_list || [])]
  dlg.proxies = [...(row.proxies || [])]
  dlg.duration_hours = row.duration_hours
  dlg.enabled = row.enabled
  void loadProxyOptions()
  dlg.open = true
}

function addPort() {
  const v = dlg.portDraft.trim()
  if (!v) return
  // 只在本地做粗筛，真实校验交给后端 —— 前端写一套端口语法解析，
  // 迟早会和后端的 portrange 规则对不上。
  if (!/^[\d,;\-\s]+$/.test(v)) {
    dlg.portError = '端口只允许数字、逗号与区间连字符'
    return
  }
  dlg.portError = ''
  for (const p of v.split(/[,;]/).map((x) => x.trim()).filter(Boolean)) {
    if (!dlg.ports.includes(p)) dlg.ports.push(p)
  }
  dlg.portDraft = ''
}

function onProxyPicked(v: string) {
  const name = String(v || '').trim()
  dlg.proxyDraft = ''
  if (!name) return
  if (!dlg.proxies.includes(name)) dlg.proxies.push(name)
}

async function submit() {
  dlg.portError = ''
  if (dlg.portDraft.trim()) addPort()
  if (dlg.scope === 'some' && dlg.ports.length === 0 && dlg.proxies.length === 0) {
    dlg.portError = '至少填一个端口或代理名，或改成「全部隧道」'
    return
  }

  const body: Record<string, unknown> = {
    name: dlg.name,
    type: dlg.type,
    protect_all: dlg.scope === 'all',
    ports: dlg.ports,
    proxies: dlg.proxies,
    duration_hours: dlg.duration_hours,
    enabled: dlg.enabled,
  }
  if (dlg.type === 'user') body.username = dlg.username
  // 只在填了的时候发 secret：留空表示不修改（后端按指针区分）。
  if (dlg.secret.trim()) body.secret = dlg.secret

  dlg.saving = true
  try {
    if (dlg.id) {
      await api.updateCredential(dlg.id, body)
    } else {
      await api.createCredential(body)
    }
    dlg.open = false
    ElMessage.success('已保存')
    await Promise.all([loadCredentials(), load()])
  } catch {
    /* 拦截器已提示 */
  } finally {
    dlg.saving = false
  }
}

async function toggleEnabled(row: CredentialRow) {
  try {
    await api.updateCredential(row.id, { enabled: !row.enabled })
    ElMessage.success(row.enabled ? '已停用' : '已启用')
    await loadCredentials()
  } catch {
    /* 拦截器已提示 */
  }
}

async function removeCredential(row: CredentialRow) {
  try {
    await ElMessageBox.confirm(
      `删除「${row.name || '凭据 ' + row.id}」？用它认证过的来源会一并失去授权。`,
      '删除凭据',
      { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' }
    )
  } catch {
    return
  }
  try {
    await api.deleteCredential(row.id)
    ElMessage.success('已删除')
    await Promise.all([loadCredentials(), load(), loadSessions()])
  } catch {
    /* 拦截器已提示 */
  }
}

// 代理名候选来自事件表。它不是全集：新建但没连过的隧道、被保留期清掉的
// 都不在，所以不能当白名单 —— 手填的值同样有效。
async function loadProxyOptions() {
  try {
    const r: any = await api.proxyNames(200)
    proxyList.value = Array.isArray(r) ? r : r?.items || []
  } catch {
    /* 拉不到候选不影响手填 */
  }
}

// ---- 会话 ----

async function loadSessions() {
  loadingSessions.value = true
  try {
    const r: any = await api.accessSessions()
    sessions.value = r.items || []
    Object.assign(stats, r.stats || {})
  } catch {
    /* 拦截器已提示 */
  } finally {
    loadingSessions.value = false
  }
}

async function revokeOne(ip: string) {
  try {
    await api.revokeAccessSessions({ ips: [ip] })
    ElMessage.success('已撤销 ' + ip + ' 的授权')
    await loadSessions()
  } catch {
    /* 拦截器已提示 */
  }
}

async function revokeAll() {
  try {
    await ElMessageBox.confirm(
      '撤销后所有来源都需要重新在认证页验证一次，确定继续？',
      '全部撤销',
      {
        type: 'warning',
        confirmButtonText: '全部撤销',
        cancelButtonText: '取消',
      }
    )
  } catch {
    return
  }
  try {
    const r: any = await api.revokeAccessSessions({ all: true })
    ElMessage.success(`已清除 ${r.removed} 份授权`)
    await loadSessions()
  } catch {
    /* 拦截器已提示 */
  }
}

function fmtTime(s: string) {
  if (!s) return '—'
  const d = new Date(s)
  if (Number.isNaN(d.getTime())) return s
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`
}

onMounted(async () => {
  await load()
  await Promise.all([loadCredentials(), loadSessions(), loadProxyOptions()])
})
</script>

<style scoped>
/* .panel / .panel-head / .section-title / .hint / .unit 已提到 styles/main.css。
   这里只放本页特有的东西。 */

/* ============================================================================
   状态总览
   ----------------------------------------------------------------------------
   三个数字 + 一个状态灯，让"现在是什么状况"在拿到页面的一秒内成立，
   而不必去读下面的表单。
   ========================================================================= */

.overview {
  display: flex;
  align-items: stretch;
  justify-content: space-between;
  gap: var(--sp-5);
  flex-wrap: wrap;
  padding: var(--sp-5) var(--sp-7);
  margin-bottom: var(--sp-5);
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: var(--r-lg);
  box-shadow: var(--sh-xs);
}

.ov-status {
  display: flex;
  align-items: center;
  gap: var(--sp-4);
  min-width: 200px;
}

/* 状态灯：关掉时是灰环，开启时是绿点 + 向外扩散的柔光。
   光晕用 animation 而不是静态阴影 —— 它在表达"正在生效"，是状态本身，
   不是装饰（所以 prefers-reduced-motion 下会自动停掉）。 */
/* 状态灯：开启时是"实心绿点 + 外环"，关闭时是空心环。
   用形状而不只是颜色区分，色弱用户也能分辨。 */
.ov-dot {
  position: relative;
  width: 9px;
  height: 9px;
  border-radius: var(--r-full);
  background: transparent;
  box-shadow: inset 0 0 0 1.5px var(--c-gray-300);
  flex: none;
  transition: background-color var(--dur-base) var(--ease-out),
    box-shadow var(--dur-base) var(--ease-out);
}

.overview .ov-status.on .ov-dot {
  background: var(--c-success-600);
  box-shadow: inset 0 0 0 1.5px var(--c-success-600);
}

.overview .ov-status.on .ov-dot::after {
  content: '';
  position: absolute;
  inset: -4px;
  border-radius: var(--r-full);
  background: var(--c-success-600);
  opacity: 0.18;
  animation: ovPulse 2.4s var(--ease-out) infinite;
}

@keyframes ovPulse {
  0% {
    transform: scale(0.7);
    opacity: 0.22;
  }
  70% {
    transform: scale(1.5);
    opacity: 0;
  }
  100% {
    opacity: 0;
  }
}

.ov-text {
  min-width: 0;
}

.ov-title {
  font-size: var(--fs-base);
  font-weight: 600;
  line-height: 1.3;
  letter-spacing: -0.01em;
}

.ov-sub {
  font-size: var(--fs-xs);
  color: var(--text-tertiary);
  margin-top: 2px;
}

.ov-metrics {
  display: flex;
  align-items: center;
  gap: var(--sp-6);
}

.ov-metric {
  text-align: right;
  min-width: 56px;
}

.ov-num {
  font-size: var(--fs-lg);
  font-weight: 600;
  line-height: 1.1;
  letter-spacing: -0.02em;
  font-variant-numeric: tabular-nums;
}

/* "/总数" 这种次要数字压小压淡，主语仍是前面那个。 */
.ov-dim {
  font-size: var(--fs-sm);
  font-weight: 400;
  color: var(--text-tertiary);
}

.ov-label {
  font-size: var(--fs-xs);
  color: var(--text-tertiary);
  margin-top: var(--sp-1);
  white-space: nowrap;
}

.ov-divider {
  width: 1px;
  height: 28px;
  background: var(--border-subtle);
}

/* ============================================================================
   表单控件宽度
   ----------------------------------------------------------------------------
   这一页控件类型多（input / select / number），不给定宽会出现"每行右边界
   都不一样"的参差感。
   ========================================================================= */

.w-90 {
  width: 90px;
}

.w-100 {
  width: 100px;
}

/* 封禁规则读起来应该像一句话："在 [600] 秒内失败 [5] 次，封禁 [1] 小时"。
   用 flex + 8px 间距让数字框与文字处在同一条基线上。 */
.rule-line {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  flex-wrap: wrap;
  /* 占满整行：否则外层 el-form-item__content 的 gap 会在它前面再加一段空隙，
     表现成"在"字被推离左边距。 */
  width: 100%;
}

.rule-text {
  font-size: var(--fs-base);
  color: var(--text-secondary);
  white-space: nowrap;
}

/* 「数字 + 紧跟的单位」必须整体换行。
   不分组时窄屏会在任意位置断行，出现"5 / 次，封禁 / 1"这种读不通的排法。 */
.rule-group {
  display: inline-flex;
  align-items: center;
  gap: var(--sp-2);
  white-space: nowrap;
}

.w-110 {
  width: 110px;
}
.w-120 {
  width: 120px;
}
.w-200 {
  width: 200px;
}
.w-220 {
  width: 220px;
}

/* ============================================================================
   凭据表
   ========================================================================= */

.cred-name {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  min-width: 0;
}

/* 启用状态用一个 5px 的点表达，比一整颗 tag 安静得多 ——
   它只是"这一条是活的"，不需要一个彩色标签来喊。 */
.cred-dot {
  width: 5px;
  height: 5px;
  border-radius: var(--r-full);
  background: var(--c-success-600);
  flex: none;
}

.cred-dot.off {
  background: var(--c-gray-300);
}

.cred-title {
  font-weight: 500;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cred-title.muted {
  color: var(--text-tertiary);
}

/* 用 inline-flex 而不是 inline-block：inline-block 在 td 里按基线对齐，
   和同一行里的「—」「7 天」这类文字会错开几个像素 ——
   截图里"方式"列的标签看着比别列高一点就是这个原因。
   显式设 vertical-align: middle 让它在行内与相邻文字居中对齐。 */
.type-chip {
  display: inline-flex;
  align-items: center;
  vertical-align: middle;
  padding: 1px 7px;
  border-radius: var(--r-sm);
  font-size: var(--fs-xs);
  font-weight: 500;
  line-height: 1.6;
  border: 1px solid transparent;
}

.type-chip.code {
  color: var(--c-brand-700);
  background: var(--c-brand-50);
  border-color: var(--c-brand-100);
}

.type-chip.user {
  color: var(--c-warning-600);
  background: var(--c-warning-50);
  border-color: var(--c-warning-200);
}

/* 适用范围：端口与代理名各自一种颜色的 chip。
   用颜色区分"这是端口还是隧道名"比加前缀文字省地方，也更好扫。 */
.scope-cell {
  display: flex;
  flex-wrap: wrap;
  gap: var(--sp-2);
  align-items: center;
}

.scope-chip {
  display: inline-block;
  padding: 0 6px;
  border-radius: var(--r-sm);
  font-size: var(--fs-xs);
  font-family: var(--font-mono);
  line-height: 1.7;
  border: 1px solid var(--border-default);
  background: var(--bg-subtle);
  color: var(--text-secondary);
}

/* 端口用中性灰（它是"标识符"），代理名用琥珀（它是"隧道身份"），
   全部隧道用品牌蓝。三种颜色对应三种语义，扫一眼能分。 */
.scope-chip.port {
  color: var(--text-secondary);
  background: var(--bg-subtle);
  border-color: var(--border-default);
}

.scope-chip.proxy {
  font-family: var(--font-sans);
  color: var(--c-warning-600);
  background: var(--c-warning-50);
  border-color: var(--c-warning-200);
}

.scope-chip.all {
  font-family: var(--font-sans);
  color: var(--c-brand-700);
  background: var(--c-brand-50);
  border-color: var(--c-brand-100);
}

.online-num {
  font-variant-numeric: tabular-nums;
  font-weight: 500;
}

.online-num.zero {
  color: var(--c-gray-300);
  font-weight: 400;
}

/* disabled 的按钮不接收鼠标事件，tooltip 会失效。
   外面包一层 span 承接 hover 即可。 */
.save-wrap {
  display: inline-flex;
}

/* 豁免说明条：中性色，不用告警色 —— 这是"知会"不是"问题"。 */
.exempt-note {
  display: flex;
  align-items: flex-start;
  gap: var(--sp-2);
  margin-bottom: var(--sp-4);
  padding: var(--sp-2) var(--sp-3);
  border-radius: var(--r-sm);
  background: var(--bg-subtle);
  color: var(--text-secondary);
  font-size: var(--fs-xs);
  line-height: 1.6;
}

.exempt-dot {
  flex: none;
  width: 5px;
  height: 5px;
  margin-top: 7px;
  border-radius: var(--r-full);
  background: var(--c-brand-500);
}

.row-actions {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  /* 4px：2px 时三个图标几乎连成一片，误点率会高；
     再大又会让它们在窄列里散开。 */
  gap: 4px;
  white-space: nowrap;
  padding-right: var(--sp-1);
}

/* 图标按钮：等宽等高，去掉 el-button 默认的 8px 横向 padding。
   统一 28×28 是因为鼠标点击目标最小建议 24px，28 在窄列里也放得下三个。 */
.row-actions .icon-btn {
  width: 28px;
  height: 28px;
  padding: 0;
  margin: 0;
  border-radius: var(--r-sm);
  font-size: 15px;
  transition: background-color var(--dur-fast) var(--ease-out),
    color var(--dur-fast) var(--ease-out);
}

.row-actions .icon-btn:hover {
  background: var(--bg-subtle);
}

/* 图标与按钮同层居中：el-button 内部是 flex，图标自带行高会让它在某些
   字体下偏上，显式居中。 */
.row-actions .icon-btn :deep(.el-icon) {
  margin: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

/* 凭据表的名称列固定宽度，避免长名字把类型列挤走。 */
.cred-table :deep(.cell) {
  line-height: 1.5;
}

/* 表格宽度上限。
   Element 的表格恒为 100% 宽，弹性列会把剩余空间全部吃掉 —— 内容都很短时
   就表现成一列 400px 的空白。给表格一个上限，超出部分留白在右侧，
   比"列被拉长"更耐看（数据密集时仍可横向填充，因为上限足够宽）。 */
/* 表格不再强行填满整卡：所有列固定宽度、总宽小于容器时，右下角会留白。
   这比"把某一列拉成 500px 空白"好得多 —— 后者看起来像内容丢了。 */
.cred-table,
.session-table {
  max-width: 100%;
}

/* 表格与卡片左右边界已经天然对齐（实测表头文字与 .section-title 同一 x），
   所以不再补 padding —— 加了反而让首列比标题多缩进 8px。 */

.head-actions {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
}

/* ============================================================================
   来源表
   ========================================================================= */

.ip-cell {
  font-size: 13px;
  letter-spacing: -0.02em;
}

.dash {
  color: var(--c-gray-300);
}

.remain {
  font-variant-numeric: tabular-nums;
  color: var(--text-secondary);
}

.perm-chip {
  display: inline-block;
  padding: 1px 7px;
  border-radius: var(--r-sm);
  font-size: var(--fs-xs);
  color: var(--c-brand-700);
  background: var(--c-brand-50);
  border: 1px solid var(--c-brand-100);
}

.ts {
  color: var(--text-tertiary);
  font-variant-numeric: tabular-nums;
}

/* ============================================================================
   空状态
   ========================================================================= */

.empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: var(--sp-3);
  padding: var(--sp-9) var(--sp-5);
  text-align: center;
}

.empty-state.compact {
  padding: var(--sp-8) var(--sp-5);
}

/* 图标用三条横线示意"列表"，纯 CSS 不上图 —— 这一页不该为装饰引入资源。 */
.empty-icon {
  display: flex;
  flex-direction: column;
  gap: 4px;
  width: 34px;
  padding: 9px 8px;
  border: 1px solid var(--border-default);
  border-radius: var(--r-md);
  background: var(--bg-subtle);
  margin-bottom: var(--sp-1);
}

.empty-icon span {
  height: 2px;
  border-radius: 1px;
  background: var(--c-gray-300);
}

.empty-icon span:nth-child(2) {
  width: 70%;
}

.empty-icon span:nth-child(3) {
  width: 45%;
}

.empty-title {
  font-size: var(--fs-base);
  font-weight: 500;
  color: var(--text-secondary);
}

.empty-sub {
  font-size: var(--fs-sm);
  color: var(--text-tertiary);
  line-height: 1.7;
  max-width: 340px;
  margin-bottom: var(--sp-2);
}

/* ============================================================================
   对话框
   ========================================================================= */

.tag-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--sp-2);
  width: 100%;
}

.mb-12 {
  margin-bottom: var(--sp-4);
}

/* 表单项间距：默认 22px 在这页显得很松（字段少、每行都短）。 */
:deep(.el-form-item) {
  margin-bottom: var(--sp-5);
}

/* 对话框里再紧一档。 */
:deep(.el-dialog .el-form-item) {
  margin-bottom: var(--sp-4);
}

/* 列表项首次出现时轻微上浮 + 淡入。
   只在挂载时跑一次（不是每次数据更新），所以用 animation 而不是 transition。 */
@keyframes rowIn {
  from {
    opacity: 0;
    transform: translateY(-3px);
  }
  to {
    opacity: 1;
    transform: none;
  }
}

:deep(.el-table__row) {
  animation: rowIn var(--dur-slow) var(--ease-out) both;
}

/* 逐行错开 18ms：形成"数据从上面落下来"的顺序感，而不是整块闪一下。 */
:deep(.el-table__row:nth-child(1)) {
  animation-delay: 0ms;
}
:deep(.el-table__row:nth-child(2)) {
  animation-delay: 18ms;
}
:deep(.el-table__row:nth-child(3)) {
  animation-delay: 36ms;
}
:deep(.el-table__row:nth-child(4)) {
  animation-delay: 54ms;
}
:deep(.el-table__row:nth-child(n + 5)) {
  animation-delay: 70ms;
}

/* ============================================================================
   响应式
   ----------------------------------------------------------------------------
   断点按"内容开始放不下"取，不套用设备宽度。这一页真正的临界点是：
   ① 总览条的四项在 720px 以下要换行；
   ② 表单的"标签 + 控件 + 说明"在 640px 以下要改成标签在上。
   ========================================================================= */

@media (max-width: 860px) {
  .overview {
    flex-direction: column;
    align-items: flex-start;
    gap: var(--sp-4);
  }

  .ov-metrics {
    width: 100%;
    justify-content: space-between;
    gap: var(--sp-4);
  }

  .ov-metric {
    text-align: left;
  }
}

@media (max-width: 720px) {
  /* 表单标签压到上方、控件满行这两条已经在 styles/main.css 的全局断点里了，
     这里不再重复 —— 两处都写，改一处忘另一处就会打架。 */

  /* 只让显式标了宽度类的控件满行。
     不要写成"所有 el-input / el-select 都 100%" —— 那会把封禁行里的
     数字框也拉满，"在 [600] 秒内失败 [5] 次" 就被拆成五行了。 */
  .w-90,
  .w-100,
  .w-110,
  .w-120,
  .w-200,
  .w-220 {
    width: 100%;
  }

  /* 封禁规则行：窄屏下让每个"数字 + 单位"自成一组、组间换行。
     用 flex-wrap + 数字框固定宽度，比让它俩各占整行更紧凑可读。 */
  .rule-line {
    width: 100%;
    gap: var(--sp-2);
  }

  .rule-line :deep(.el-input-number) {
    width: 88px;
    flex: none;
  }

  .rule-text {
    font-size: var(--fs-sm);
  }

  /* 总览条在窄屏堆成两行，数字靠左对齐。 */
  .overview {
    flex-direction: column;
    align-items: flex-start;
    gap: var(--sp-4);
  }

  .ov-metrics {
    width: 100%;
    justify-content: space-between;
  }

  .ov-metric {
    text-align: left;
  }

  .ov-divider {
    display: none;
  }

  /* 卡片内边距在窄屏收一档，把宽度让给内容。 */
  .page-card.panel {
    padding: var(--sp-5) var(--sp-4);
  }

  .overview {
    padding: var(--sp-4) var(--sp-4);
  }

  /* 卡片之间间距收一档：窄屏纵向空间宝贵，20px 会让三张卡显得散。 */
  .mt {
    margin-top: var(--sp-4);
  }

  /* 窄屏表格：强制按列的声明宽度排布，超出部分横向滚动。
     Element 在容器变窄时会把 min-width 列压到很小（实测整表只剩 264px），
     结果不是"滚动"而是"所有列挤成一团"。这里给表格一个最小宽度，
     让它保持可读的列宽、由外层滚动。 */
  .table-scroll {
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;
    /* 滚动条不压住最后一行。 */
    padding-bottom: 2px;
  }

  .cred-table,
  .session-table {
    min-width: 760px;
  }
}
</style>
