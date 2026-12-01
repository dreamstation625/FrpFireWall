<template>
  <div v-loading="loading">
    <!-- 总开关与状态 -->
    <div class="page-card panel">
      <div class="panel-head">
        <span class="section-title">访问认证</span>
        <div class="head-actions">
          <el-tag v-if="form.enabled" type="success" size="small">已启用</el-tag>
          <el-tag v-else size="small" type="info">已关闭</el-tag>
          <el-button size="small" :loading="loading" @click="load">刷新</el-button>
        </div>
      </div>

      <div class="hint" style="margin-bottom: 14px">
        为受保护端口再加一道门：访客先用浏览器打开认证页，通过之后该来源 IP 才能访问这些端口。
        未认证的连接由 frps 插件直接拒绝，到不了后端服务。
      </div>

      <el-form label-width="150px" label-position="left">
        <el-form-item label="启用">
          <el-switch v-model="form.enabled" />
          <span class="hint" style="margin-left: 10px">
            关闭时不监听认证页，也不拒绝任何连接
          </span>
        </el-form-item>

        <el-form-item label="认证方式">
          <el-radio-group v-model="form.mode" :disabled="!form.enabled">
            <el-radio-button value="code">统一访问码</el-radio-button>
            <el-radio-button value="user">用户名 + 密码</el-radio-button>
          </el-radio-group>
        </el-form-item>

        <el-form-item label="保护范围">
          <div style="width: 100%">
            <el-radio-group v-model="scopeMode" :disabled="!form.enabled">
              <el-radio-button value="all">全部隧道</el-radio-button>
              <el-radio-button value="some">指定隧道</el-radio-button>
            </el-radio-group>
            <div class="hint" style="margin-top: 8px">
              <template v-if="scopeMode === 'all'">
                本机所有隧道都要先认证，包括随机端口、负载均衡组这些列不出端口的。
                一次认证对全部端口与代理生效。
              </template>
              <template v-else>
                下面按端口和代理名列，命中任一即要求认证（两者是并集，不是交集）。
              </template>
            </div>
          </div>
        </el-form-item>

        <template v-if="scopeMode === 'some'">
          <el-form-item label="需要认证的端口" :error="portError">
            <div style="width: 100%">
              <div class="tag-row">
                <el-tag
                  v-for="(p, i) in portList"
                  :key="'p' + p + i"
                  closable
                  size="small"
                  @close="removePort(i)"
                >
                  {{ p }}
                </el-tag>
                <el-input
                  v-model="portDraft"
                  size="small"
                  class="tag-input"
                  placeholder="端口或区间，如 8080、9000-9100"
                  @keyup.enter="addPort"
                />
                <el-button size="small" @click="addPort">添加</el-button>
              </div>
              <div class="hint" style="margin-top: 6px">
                目的端口落在这些值上的连接要求认证。适合给配了固定端口的隧道加门。
              </div>
            </div>
          </el-form-item>

          <el-form-item label="需要认证的代理名" :error="proxyError">
            <div style="width: 100%">
              <div class="tag-row">
                <el-tag
                  v-for="(n, i) in proxyList"
                  :key="'n' + n + i"
                  closable
                  size="small"
                  type="warning"
                  @close="removeProxy(i)"
                >
                  {{ n }}
                </el-tag>
                <el-select
                  v-model="proxyDraft"
                  size="small"
                  class="tag-input"
                  filterable
                  allow-create
                  default-first-option
                  clearable
                  placeholder="代理（隧道）名，可手填"
                  @change="onProxyPicked"
                >
                  <el-option v-for="n in proxyOptions" :key="n" :label="n" :value="n" />
                </el-select>
              </div>
              <div class="hint" style="margin-top: 6px">
                精确匹配、区分大小写。随机端口与负载均衡组学不到端口，
                只能在这里用代理名覆盖。候选项来自最近的事件记录，不一定是全集，可直接手填。
              </div>
            </div>
          </el-form-item>
        </template>

        <el-form-item label="认证有效期">
          <el-select v-model="form.duration_hours" style="width: 200px" :disabled="!form.enabled">
            <el-option
              v-for="p in presets"
              :key="p.key"
              :label="p.label"
              :value="p.hours"
            />
          </el-select>
          <span class="hint" style="margin-left: 10px">
            管理员统一设定，访客不能自己选
          </span>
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
              style="width: 130px"
            />
            <span class="hint">秒内失败</span>
            <el-input-number
              v-model="form.fail_threshold"
              :min="2"
              :max="100"
              size="small"
              controls-position="right"
              style="width: 110px"
            />
            <span class="hint">次，封禁</span>
            <el-input-number
              v-model="form.ban_hours"
              :min="0"
              :max="8760"
              size="small"
              controls-position="right"
              style="width: 120px"
            />
            <span class="hint">小时（0 = 永久）</span>
          </div>
          <div class="hint" style="margin-top: 6px">
            封禁只作用于上面这组端口，不会连带封掉 SSH 等其它服务。
            与「频控策略」的窗口独立：这里统计的是人在认证页上敲错的节奏。
          </div>
        </el-form-item>

        <el-form-item label="认证页地址">
          <el-input v-model="form.portal_listen" size="small" style="width: 220px" />
          <span class="hint" style="margin-left: 10px">
            改这里需要重启服务；访客访问 <span class="mono">{{ access?.portal_hint }}</span>
          </span>
        </el-form-item>

        <el-form-item>
          <el-button type="primary" :loading="saving" :disabled="!dirty" @click="save">
            保存
          </el-button>
          <el-button v-if="dirty" @click="reset">还原</el-button>
          <span v-if="dirty" class="hint" style="margin-left: 10px">有未保存的改动</span>
        </el-form-item>
      </el-form>
    </div>

    <!-- 凭据 -->
    <div class="page-card panel mt">
      <div class="panel-head">
        <span class="section-title">凭据</span>
      </div>

      <el-alert
        v-if="form.enabled && !credentialReady"
        type="warning"
        :closable="false"
        show-icon
        style="margin-bottom: 14px"
      >
        <template #title>当前方式缺凭据，认证页无法通过任何人</template>
        <div style="font-size: 12.5px">
          {{ form.mode === 'code' ? '还没有设置访问码。' : '还没有设置用户名或密码。' }}
        </div>
      </el-alert>

      <el-form label-width="150px" label-position="left">
        <template v-if="form.mode === 'code'">
          <el-form-item label="访问码">
            <el-input
              v-model="cred.code"
              type="password"
              show-password
              size="small"
              style="width: 260px"
              :placeholder="access?.code_set ? '已设置，留空则不修改' : '至少 4 个字符'"
              autocomplete="new-password"
            />
            <el-checkbox v-if="access?.code_set" v-model="cred.clearCode" style="margin-left: 12px">
              清除
            </el-checkbox>
          </el-form-item>
        </template>

        <template v-else>
          <el-form-item label="用户名">
            <el-input
              v-model="cred.user"
              size="small"
              style="width: 260px"
              placeholder="访客登录用的用户名"
            />
          </el-form-item>
          <el-form-item label="密码">
            <el-input
              v-model="cred.pass"
              type="password"
              show-password
              size="small"
              style="width: 260px"
              :placeholder="access?.user_set ? '已设置，留空则不修改' : '至少 6 个字符'"
              autocomplete="new-password"
            />
            <el-checkbox v-if="access?.user_set" v-model="cred.clearUser" style="margin-left: 12px">
              清除
            </el-checkbox>
          </el-form-item>
        </template>

        <el-form-item>
          <el-button :loading="savingCred" :disabled="!credDirty" @click="saveCred">
            保存凭据
          </el-button>
          <span class="hint" style="margin-left: 10px">
            只存 bcrypt 哈希，保存后无法再读回明文
          </span>
        </el-form-item>
      </el-form>
    </div>

    <!-- 已认证来源 -->
    <div class="page-card panel mt">
      <div class="panel-head">
        <span class="section-title">已认证来源</span>
        <div class="head-actions">
          <span class="hint" style="margin-right: 10px">
            共 {{ stats.sessions }} 个，其中永久 {{ stats.permanent }} 个
          </span>
          <el-button size="small" :disabled="!sessions.length" @click="revokeAll">
            全部下线
          </el-button>
          <el-button size="small" :loading="loadingSessions" @click="loadSessions">刷新</el-button>
        </div>
      </div>

      <el-table
        :data="sessions"
        size="small"
        border
        empty-text="还没有任何来源通过认证"
      >
        <el-table-column prop="ip" label="来源 IP" min-width="150">
          <template #default="{ row }"><span class="mono">{{ row.ip }}</span></template>
        </el-table-column>
        <el-table-column label="方式" width="90">
          <template #default="{ row }">
            {{ row.method === 'user' ? '账号' : '访问码' }}
          </template>
        </el-table-column>
        <el-table-column prop="user" label="账号" min-width="110">
          <template #default="{ row }">{{ row.user || '—' }}</template>
        </el-table-column>
        <el-table-column label="属地" min-width="150">
          <template #default="{ row }">{{ [row.country, row.province].filter(Boolean).join(' ') || '—' }}</template>
        </el-table-column>
        <el-table-column label="剩余" width="130">
          <template #default="{ row }">
            <el-tag v-if="row.permanent" size="small" type="info">永久</el-tag>
            <span v-else>{{ row.remaining }}</span>
          </template>
        </el-table-column>
        <el-table-column label="认证时间" width="165">
          <template #default="{ row }">{{ fmtTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="90" fixed="right">
          <template #default="{ row }">
            <el-button link type="danger" size="small" @click="revokeOne(row.ip)">下线</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>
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
  mode: string
  portal_listen: string
  portal_hint: string
  protect_all: boolean
  port_list: string[]
  proxy_list: string[]
  duration_hours: number
  fail_window_seconds: number
  fail_threshold: number
  ban_hours: number
  user: string
  code_set: boolean
  user_set: boolean
  duration_presets: Preset[]
  stats: { enabled: boolean; sessions: number; permanent: number }
}

interface SessionRow {
  id: number
  ip: string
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
const savingCred = ref(false)
const loadingSessions = ref(false)

const access = ref<AccessView | null>(null)
const sessions = ref<SessionRow[]>([])
const stats = reactive({ sessions: 0, permanent: 0 })

// form 是本页可编辑的那部分。与 access 分开保存，才能算"有没有改动"。
const form = reactive({
  enabled: false,
  mode: 'code',
  duration_hours: 168,
  fail_window_seconds: 600,
  fail_threshold: 5,
  ban_hours: 1,
  portal_listen: '0.0.0.0:7931',
})

const portList = ref<string[]>([])
const portDraft = ref('')
const portError = ref('')

// 代理名列表与它的候选（候选来自事件表，**不是全集** —— 新建的隧道、
// 被保留期清掉的都不在里面，所以下拉必须 allow-create）。
const proxyList = ref<string[]>([])
const proxyDraft = ref('')
const proxyError = ref('')
const proxyOptions = ref<string[]>([])

// scopeMode 是 protect_all 的界面形态。用两档而不是"全部 + 列表仍在"：
// 叠加态没法解释（全部打开时列表到底算不算数？），而判定里也确实是互斥的。
const scopeMode = ref<'all' | 'some'>('some')

const cred = reactive({
  code: '',
  user: '',
  pass: '',
  clearCode: false,
  clearUser: false,
})

const presets = computed<Preset[]>(() => access.value?.duration_presets || [])

const credentialReady = computed(() => {
  if (!access.value) return true
  return form.mode === 'code' ? access.value.code_set : access.value.user_set && !!form.user
})

// dirty 与 access 逐字段比较：不用 JSON.stringify，那个会把字段顺序算进结果，
// 后端换个字段顺序就会一直显示"有改动"。
const dirty = computed(() => {
  const a = access.value
  if (!a) return false
  return (
    form.enabled !== a.enabled ||
    form.mode !== a.mode ||
    form.duration_hours !== a.duration_hours ||
    form.fail_window_seconds !== a.fail_window_seconds ||
    form.fail_threshold !== a.fail_threshold ||
    form.ban_hours !== a.ban_hours ||
    form.portal_listen !== a.portal_listen ||
    (scopeMode.value === 'all') !== !!a.protect_all ||
    portList.value.join(',') !== (a.port_list || []).join(',') ||
    proxyList.value.join(',') !== (a.proxy_list || []).join(',')
  )
})

const credDirty = computed(() => {
  if (cred.clearCode || cred.clearUser) return true
  if (form.mode === 'code') return !!cred.code.trim()
  return !!cred.pass || !!cred.user
})

function applyView(v: AccessView) {
  access.value = v
  form.enabled = v.enabled
  form.mode = v.mode || 'code'
  form.duration_hours = v.duration_hours
  form.fail_window_seconds = v.fail_window_seconds
  form.fail_threshold = v.fail_threshold
  form.ban_hours = v.ban_hours
  form.portal_listen = v.portal_listen
  scopeMode.value = v.protect_all ? 'all' : 'some'
  portList.value = [...(v.port_list || [])]
  proxyList.value = [...(v.proxy_list || [])]
  proxyDraft.value = ''
  proxyError.value = '' 
  cred.code = ''
  cred.pass = ''
  cred.user = v.user || ''
  cred.clearCode = false
  cred.clearUser = false
  stats.sessions = v.stats?.sessions || 0
  stats.permanent = v.stats?.permanent || 0
}

async function load() {
  loading.value = true
  try {
    const v: any = await api.getAccess()
    applyView(v)
  } catch {
    /* 拦截器已提示 */
  } finally {
    loading.value = false
  }
}

async function loadSessions() {
  loadingSessions.value = true
  try {
    const r: any = await api.accessSessions()
    sessions.value = r.items || []
    stats.sessions = r.stats?.sessions || 0
    stats.permanent = r.stats?.permanent || 0
  } catch {
    /* 拦截器已提示 */
  } finally {
    loadingSessions.value = false
  }
}

function addPort() {
  const v = portDraft.value.trim()
  if (!v) return
  // 只在本地做"看起来像端口"的粗筛，真实校验交给后端 ——
  // 前端写一套端口语法解析，迟早会和后端的 portrange 规则对不上。
  if (!/^[\d,;\-\s]+$/.test(v)) {
    portError.value = '端口只允许数字、逗号与区间连字符'
    return
  }
  portError.value = ''
  for (const p of v.split(/[,;]/).map((x) => x.trim()).filter(Boolean)) {
    if (!portList.value.includes(p)) portList.value.push(p)
  }
  portDraft.value = ''
}

function removePort(i: number) {
  portList.value.splice(i, 1)
}

// 代理名走 select 的 change：选中（含 allow-create 手填）即入列表，然后把草稿清空。
function onProxyPicked(v: string) {
  const name = String(v || '').trim()
  proxyDraft.value = ''
  if (!name) return
  proxyError.value = ''
  if (!proxyList.value.includes(name)) proxyList.value.push(name)
}

function removeProxy(i: number) {
  proxyList.value.splice(i, 1)
}

// 候选来自事件表。它不是全集：新建但没连过的隧道、被保留期清掉的都不在，
// 所以不能把它当白名单用 —— 手填的值同样有效，这里只负责少打字。
async function loadProxyOptions() {
  try {
    const r: any = await api.proxyNames(200)
    proxyOptions.value = Array.isArray(r) ? r : r?.items || []
  } catch {
    /* 拉不到候选不影响手填 */
  }
}

function reset() {
  if (access.value) applyView(access.value)
}

async function save() {
  portError.value = ''
  proxyError.value = ''
  if (portDraft.value.trim()) addPort()
  if (form.enabled && scopeMode.value === 'some') {
    // 三类覆盖一个都没有 = 开了开关但什么都不管，后端也会拒；这里先拦一道，
    // 免得用户等到请求回来才看到红字。
    if (portList.value.length === 0 && proxyList.value.length === 0) {
      portError.value = '至少填一个端口或代理名，或改成「全部隧道」'
      return
    }
  }
  saving.value = true
  try {
    const v: any = await api.updateAccess({
      enabled: form.enabled,
      mode: form.mode,
      protect_all: scopeMode.value === 'all',
      ports: portList.value,
      proxies: proxyList.value,
      duration_hours: form.duration_hours,
      fail_window_seconds: form.fail_window_seconds,
      fail_threshold: form.fail_threshold,
      ban_hours: form.ban_hours,
      portal_listen: form.portal_listen,
      user: cred.user,
    })
    applyView(v)
    ElMessage.success('已保存')
    await loadSessions()
  } catch {
    /* 拦截器已提示 */
  } finally {
    saving.value = false
  }
}

async function saveCred() {
  const body: Record<string, unknown> = {}
  if (cred.clearCode) body.clear_code = true
  else if (cred.code.trim()) body.code = cred.code.trim()
  if (cred.clearUser) body.clear_user = true
  else if (cred.pass) body.pass = cred.pass
  if (form.mode === 'user' && cred.user !== access.value?.user) body.user = cred.user

  savingCred.value = true
  try {
    const v: any = await api.updateAccessCredential(body)
    applyView(v)
    ElMessage.success('凭据已更新')
  } catch {
    /* 拦截器已提示 */
  } finally {
    savingCred.value = false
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
    await ElMessageBox.confirm(
      '清空后所有访客都需要重新认证，确定继续？',
      '全部下线',
      { type: 'warning', confirmButtonText: '全部下线', cancelButtonText: '取消' }
    )
  } catch {
    return
  }
  try {
    const r: any = await api.revokeAccessSessions({ all: true })
    ElMessage.success(`已清除 ${r.removed} 个会话`)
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
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

onMounted(async () => {
  await load()
  await Promise.all([loadSessions(), loadProxyOptions()])
})
</script>

<style scoped>
.tag-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.tag-input {
  width: 280px;
}

.inline-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.mt {
  margin-top: 16px;
}

.head-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
</style>
