<template>
  <div v-loading="loading">
    <!-- 全局参数 -->
    <div class="page-card panel">
      <div class="panel-head">
        <div class="head-title">
          <span class="section-title">访问认证</span>
          <el-tag v-if="form.enabled" type="success" size="small">已启用</el-tag>
          <el-tag v-else size="small" type="info">已关闭</el-tag>
        </div>
        <div class="head-actions">
          <el-button size="small" :loading="loading" @click="load">刷新</el-button>
        </div>
      </div>

      <el-form label-width="110px" label-position="left" class="narrow-form">
        <el-form-item label="启用">
          <el-switch v-model="form.enabled" />
          <span class="hint">关闭时不监听认证页，也不拒绝连接</span>
        </el-form-item>

        <el-form-item label="认证页地址">
          <el-input v-model="form.portal_listen" size="small" class="w-220" />
          <span class="hint">访客访问 {{ access?.portal_hint || '—' }}；改这里需重启</span>
        </el-form-item>

        <el-form-item label="失败封禁">
          <div class="inline-row">
            <el-input-number
              v-model="form.fail_window_seconds"
              :min="30"
              :max="86400"
              :step="60"
              size="small"
              controls-position="right"
              class="w-120"
            />
            <span class="hint">秒内失败</span>
            <el-input-number
              v-model="form.fail_threshold"
              :min="2"
              :max="100"
              size="small"
              controls-position="right"
              class="w-100"
            />
            <span class="hint">次，封</span>
            <el-input-number
              v-model="form.ban_hours"
              :min="0"
              :max="8760"
              size="small"
              controls-position="right"
              class="w-110"
            />
            <span class="hint">小时（0 = 永久）</span>
          </div>
        </el-form-item>

        <el-form-item>
          <el-button type="primary" size="small" :loading="saving" :disabled="!dirty" @click="save">
            保存
          </el-button>
          <el-button v-if="dirty" size="small" @click="reset">还原</el-button>
          <span v-if="dirty" class="hint">有未保存的改动</span>
        </el-form-item>
      </el-form>
    </div>

    <!-- 凭据 -->
    <div class="page-card panel mt">
      <div class="panel-head">
        <div class="head-title">
          <span class="section-title">凭据</span>
          <span class="hint">共 {{ credentials.length }} 条，启用 {{ enabledCount }} 条</span>
        </div>
        <el-button type="primary" size="small" @click="openCreate">新增凭据</el-button>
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

      <el-table :data="credentials" size="small" border empty-text="还没有凭据">
        <el-table-column label="名称" min-width="130">
          <template #default="{ row }">
            {{ row.name || '—' }}
            <el-tag v-if="!row.enabled" size="small" type="info">停用</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="类型" width="90">
          <template #default="{ row }">
            <el-tag size="small" :type="row.type === 'user' ? 'warning' : ''" effect="plain">
              {{ row.type === 'user' ? '账号' : '访问码' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="username" label="用户名" width="110">
          <template #default="{ row }">{{ row.username || '—' }}</template>
        </el-table-column>
        <el-table-column prop="scope_label" label="适用范围" min-width="200" show-overflow-tooltip>
          <template #default="{ row }">{{ row.scope_label || '—' }}</template>
        </el-table-column>
        <el-table-column prop="duration_label" label="有效期" width="90" />
        <el-table-column label="在线" width="70">
          <template #default="{ row }">{{ row.active_sessions }}</template>
        </el-table-column>
        <el-table-column label="操作" width="160" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="openEdit(row)">编辑</el-button>
            <el-button link size="small" @click="toggleEnabled(row)">
              {{ row.enabled ? '停用' : '启用' }}
            </el-button>
            <el-button link type="danger" size="small" @click="removeCredential(row)">
              删除
            </el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- 已认证来源 -->
    <div class="page-card panel mt">
      <div class="panel-head">
        <div class="head-title">
          <span class="section-title">已认证来源</span>
          <span class="hint">{{ stats.sources }} 个来源 / {{ stats.sessions }} 份授权</span>
        </div>
        <div class="head-actions">
          <el-button size="small" :disabled="!sessions.length" @click="revokeAll">全部下线</el-button>
          <el-button size="small" :loading="loadingSessions" @click="loadSessions">刷新</el-button>
        </div>
      </div>

      <el-table :data="sessions" size="small" border empty-text="还没有来源通过认证">
        <el-table-column prop="ip" label="来源 IP" min-width="140">
          <template #default="{ row }"><span class="mono">{{ row.ip }}</span></template>
        </el-table-column>
        <el-table-column prop="credential_name" label="凭据" min-width="120">
          <template #default="{ row }">{{ row.credential_name || '—' }}</template>
        </el-table-column>
        <el-table-column label="方式" width="80">
          <template #default="{ row }">{{ row.method === 'user' ? '账号' : '访问码' }}</template>
        </el-table-column>
        <el-table-column label="属地" min-width="130">
          <template #default="{ row }">
            {{ [row.country, row.province].filter(Boolean).join(' ') || '—' }}
          </template>
        </el-table-column>
        <el-table-column label="剩余" width="110">
          <template #default="{ row }">
            <el-tag v-if="row.permanent" size="small" type="info">永久</el-tag>
            <span v-else>{{ row.remaining }}</span>
          </template>
        </el-table-column>
        <el-table-column label="认证时间" width="160">
          <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="80" fixed="right">
          <template #default="{ row }">
            <el-button link type="danger" size="small" @click="revokeOne(row.ip)">下线</el-button>
          </template>
        </el-table-column>
      </el-table>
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
          <el-input v-model="dlg.name" size="small" placeholder="如：运维、客户A" />
        </el-form-item>

        <el-form-item v-if="dlg.type === 'user'" label="用户名">
          <el-input v-model="dlg.username" size="small" placeholder="访客登录用的用户名" />
        </el-form-item>

        <el-form-item :label="dlg.type === 'user' ? '密码' : '访问码'">
          <el-input
            v-model="dlg.secret"
            type="password"
            show-password
            size="small"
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
                size="small"
                @close="dlg.ports.splice(i, 1)"
              >
                {{ p }}
              </el-tag>
              <el-input
                v-model="dlg.portDraft"
                size="small"
                class="w-200"
                placeholder="8080 或 9000-9100"
                @keyup.enter="addPort"
              />
              <el-button size="small" @click="addPort">添加</el-button>
            </div>
          </el-form-item>

          <el-form-item label="代理名">
            <div class="tag-row">
              <el-tag
                v-for="(n, i) in dlg.proxies"
                :key="'n' + n + i"
                closable
                size="small"
                type="warning"
                @close="dlg.proxies.splice(i, 1)"
              >
                {{ n }}
              </el-tag>
              <el-select
                v-model="dlg.proxyDraft"
                size="small"
                class="w-200"
                filterable
                allow-create
                default-first-option
                clearable
                placeholder="隧道名，可手填"
                @change="onProxyPicked"
              />
            </div>
          </el-form-item>
        </template>

        <el-form-item label="有效期">
          <el-select v-model="dlg.duration_hours" size="small" class="w-200">
            <el-option v-for="p in presets" :key="p.key" :label="p.label" :value="p.hours" />
          </el-select>
        </el-form-item>

        <el-form-item label="启用">
          <el-switch v-model="dlg.enabled" />
        </el-form-item>
      </el-form>

      <template #footer>
        <el-button size="small" @click="dlg.open = false">取消</el-button>
        <el-button type="primary" size="small" :loading="dlg.saving" @click="submit">
          保存
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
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
const proxyOptions = ref<string[]>([])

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
      `删除「${row.name || '凭据 ' + row.id}」？用它认证过的来源会一并下线。`,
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
    proxyOptions.value = Array.isArray(r) ? r : r?.items || []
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
    ElMessage.success('已下线 ' + ip)
    await loadSessions()
  } catch {
    /* 拦截器已提示 */
  }
}

async function revokeAll() {
  try {
    await ElMessageBox.confirm('清空后所有来源都需要重新认证，确定继续？', '全部下线', {
      type: 'warning',
      confirmButtonText: '全部下线',
      cancelButtonText: '取消',
    })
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
.head-title {
  display: flex;
  align-items: center;
  gap: 8px;
}

.head-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

/* 表单控件统一宽度：这一页的控件类型太多（input / select / number），
   不给定宽会出现"每行右边界都不一样"的参差感。 */
.w-100 {
  width: 100px;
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

.tag-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  width: 100%;
}

.inline-row {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.hint {
  font-size: 12px;
  color: #8a919f;
  margin-left: 8px;
  line-height: 1.6;
}

.mt {
  margin-top: 14px;
}

.mb-12 {
  margin-bottom: 12px;
}

/* 表单项之间收紧一点：默认 22px 的间距在这页显得很松。 */
.narrow-form :deep(.el-form-item) {
  margin-bottom: 14px;
}
</style>
