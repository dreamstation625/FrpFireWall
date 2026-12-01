<template>
  <el-container class="layout">
    <!-- 窄屏时侧栏变成覆盖式抽屉：212px 的固定侧栏在 600px 视口下会吃掉
         三分之一宽度，内容区被压到只剩两列表格。 -->
    <div v-if="navOpen" class="nav-mask" @click="navOpen = false" />
    <el-aside
      :class="['aside', { 'is-open': navOpen }]"
      :width="'212px'"
    >
      <div class="brand">
        <div class="brand-name">FrpFireWall</div>
        <div class="brand-sub">frps 服务端防火墙</div>
      </div>

      <el-menu
        :default-active="activeMenu"
        router
        class="menu"
        data-guide="nav-menu"
        @select="onMenuSelect"
      >
        <el-menu-item v-for="m in menuItems" :key="m.path" :index="m.path">
          <el-icon><component :is="m.icon" /></el-icon>
          <span>{{ m.title }}</span>
        </el-menu-item>
      </el-menu>

      <div class="aside-footer">
        <div class="ver-entry" title="查看版本与检查更新" @click="updateVisible = true">
          <span class="hint">{{ versionText || '版本未知' }}</span>
          <el-tag v-if="updateAvailable" type="danger" size="small" effect="light">
            有新版本
          </el-tag>
        </div>
      </div>
    </el-aside>

    <el-container>
      <el-header class="header">
        <el-button
          class="nav-toggle"
          :icon="Menu"
          text
          size="small"
          aria-label="打开导航"
          @click="navOpen = !navOpen"
        />
        <div class="badges">
          <el-tag class="badge-backend" :type="backendTag.type" size="small" effect="light">
            后端：{{ backendTag.text }}
          </el-tag>
          <el-tag class="badge-geo" :type="geoTag.type" size="small" effect="light">
            属地库：{{ geoTag.text }}
          </el-tag>
          <el-tag class="badge-bans" :type="bansTag.type" size="small" effect="light">
            活跃封禁：{{ bansTag.text }}
          </el-tag>
          <el-tag v-if="sys.info?.guard?.dry_run" type="warning" size="small" effect="light">
            观察模式
          </el-tag>
          <el-tag v-if="sys.info?.guard?.last_sync_err" type="danger" size="small" effect="light">
            规则同步异常
          </el-tag>
          <el-tag
            v-if="updateAvailable"
            class="up-badge"
            type="danger"
            size="small"
            effect="light"
            @click="updateVisible = true"
          >
            新版本 {{ updateInfo?.latest }}
          </el-tag>
        </div>

        <div class="spacer" />

        <el-button :icon="Refresh" text size="small" @click="reload">刷新</el-button>

        <!-- 教学引导的唯一入口：初始化完成后会自动开一次，之后从这里重开 -->
        <el-button
          data-guide="guide-entry"
          :icon="QuestionFilled"
          text
          size="small"
          @click="startGuide"
        >
          引导
        </el-button>

        <el-dropdown @command="onUserCommand">
          <span class="user">
            <el-icon><UserFilled /></el-icon>
            {{ auth.username || 'admin' }}
            <el-icon><ArrowDown /></el-icon>
          </span>
          <template #dropdown>
            <el-dropdown-menu>
              <el-dropdown-item command="guide">教学引导</el-dropdown-item>
              <el-dropdown-item command="password">修改密码</el-dropdown-item>
              <el-dropdown-item command="logout" divided>退出登录</el-dropdown-item>
            </el-dropdown-menu>
          </template>
        </el-dropdown>
      </el-header>

      <el-main class="main">
        <router-view v-slot="{ Component }">
          <component :is="Component" />
        </router-view>
      </el-main>
    </el-container>

    <el-dialog v-model="pwdVisible" title="修改密码" width="420px">
      <el-form label-width="80px">
        <el-form-item label="原密码">
          <el-input v-model="pwdForm.old" type="password" show-password />
        </el-form-item>
        <el-form-item label="新密码">
          <el-input v-model="pwdForm.next" type="password" show-password placeholder="至少 8 位" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="pwdVisible = false">取消</el-button>
        <el-button type="primary" :loading="pwdLoading" @click="submitPassword">确定</el-button>
      </template>
    </el-dialog>

    <GuideTour v-model="guideVisible" :steps="guideSteps" @finish="markGuideDone" />

    <UpdateDialog
      v-model="updateVisible"
      :version="sys.info?.version"
      :commit="sys.info?.commit"
      :build-time="sys.info?.build_time"
      :is-prerelease="sys.info?.is_prerelease"
      @checked="onUpdateChecked"
    />
  </el-container>
</template>

<script setup lang="ts">
import { computed, nextTick, onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  ArrowDown,
  Menu,
  QuestionFilled,
  Refresh,
  UserFilled,
} from '@element-plus/icons-vue'
import api from '@/api'
import GuideTour from '@/components/GuideTour.vue'
import UpdateDialog from '@/components/UpdateDialog.vue'
import { useAuthStore } from '@/stores/auth'
import { useSystemStore } from '@/stores/system'
import {
  consumeGuidePending,
  guideSteps,
  markGuideDone,
} from '@/utils/guide'

const route = useRoute()

// 侧栏抽屉。只在窄屏生效（宽屏 CSS 忽略 is-open，侧栏恒在）。
const navOpen = ref(false)

// 窄屏下点菜单要收起抽屉，否则点完还挡着内容。
function onMenuSelect() {
  navOpen.value = false
}

// 路由变化也收一次：浏览器前进/后退时抽屉不该还开着。
watch(
  () => route.fullPath,
  () => {
    navOpen.value = false
  }
)
const router = useRouter()
const auth = useAuthStore()
const sys = useSystemStore()

const activeMenu = computed(() => route.path)

const menuItems = computed(() => {
  const root = router.options.routes.find((r) => r.path === '/')
  return (root?.children || []).map((c: any) => ({
    path: '/' + c.path,
    title: c.meta?.title || c.path,
    icon: c.meta?.icon || Menu,
  }))
})

const backendTag = computed(() => {
  const backend = sys.info?.guard?.backend
  if (!backend) return { type: 'info' as const, text: '未就绪' }
  return { type: 'success' as const, text: backend }
})

const geoTag = computed(() => {
  const g = sys.info?.geoip
  if (!g) return { type: 'info' as const, text: '未知' }
  // 只是"建议更新"，不是数据失效 —— 标签也别写成"已过期"，
  // 那会让管理员以为属地判定已经不可信。
  if (g.suggest_update) return { type: 'warning' as const, text: '建议更新' }
  if (g.country_loaded || g.region_loaded) return { type: 'success' as const, text: '已加载' }
  return { type: 'info' as const, text: '未加载' }
})

const bansTag = computed(() => {
  const n = sys.info?.guard?.active_bans ?? 0
  return { type: n > 0 ? ('danger' as const) : ('info' as const), text: String(n) }
})

const versionText = computed(() => {
  const v = sys.info?.version
  return v ? `版本 ${v}` : ''
})

// ---- 版本更新 ----
// 每个浏览器会话只自动检查一次；服务端另有 1 小时缓存，
// 所以打开多少次面板都不会真的打很多次 GitHub。
const UPDATE_CHECKED_KEY = 'frpfirewall_update_checked'

const updateVisible = ref(false)
const updateInfo = ref<any>(null)

const updateAvailable = computed(() => !!updateInfo.value?.has_update)

function applyUpdate(res: any) {
  if (!res) return
  updateInfo.value = res
}

function onUpdateChecked(hasUpdate: boolean) {
  // 对话框里手动查完，把结论同步到顶栏徽标
  if (hasUpdate && !updateInfo.value?.has_update) {
    updateInfo.value = { ...(updateInfo.value || {}), has_update: true }
  } else if (!hasUpdate) {
    updateInfo.value = null
  }
}

async function autoCheckUpdate() {
  // 先吃服务端已有的缓存结论，能立刻出徽标
  const cached = sys.info?.update
  if (cached?.checked && cached?.result) {
    applyUpdate(cached.result)
    return
  }
  if (sys.info?.update?.enabled === false) return
  if (sessionStorage.getItem(UPDATE_CHECKED_KEY) === '1') return

  sessionStorage.setItem(UPDATE_CHECKED_KEY, '1')
  try {
    const r: any = await api.checkUpdate(false)
    if (r?.enabled !== false) applyUpdate(r?.result)
  } catch {
    // 离线 / 被墙时静默失败，不能因为检查更新失败就打扰用户
  }
}

async function reload() {
  await sys.load()
  ElMessage.success('已刷新')
}

// ---- 修改密码 ----
const pwdVisible = ref(false)
const pwdLoading = ref(false)
const pwdForm = reactive({ old: '', next: '' })

// ---- 教学引导 ----
const guideVisible = ref(false)

function startGuide() {
  guideVisible.value = true
}

function onUserCommand(cmd: string) {
  if (cmd === 'guide') {
    startGuide()
    return
  }
  if (cmd === 'password') {
    pwdForm.old = ''
    pwdForm.next = ''
    pwdVisible.value = true
    return
  }
  if (cmd === 'logout') {
    ElMessageBox.confirm('确定要退出登录吗？', '提示', { type: 'warning' })
      .then(() => {
        auth.logout()
        router.push('/login')
      })
      .catch(() => {})
  }
}

async function submitPassword() {
  if (!pwdForm.old || !pwdForm.next) {
    ElMessage.warning('请填写完整')
    return
  }
  pwdLoading.value = true
  try {
    await api.changePassword(pwdForm.old, pwdForm.next)
    pwdVisible.value = false
    ElMessage.success('密码已更新，请重新登录')
    auth.logout()
    router.push('/login')
  } finally {
    pwdLoading.value = false
  }
}

onMounted(async () => {
  await sys.load()
  autoCheckUpdate()
  // 初始化完成（setup 页打的标记）后自动走一遍引导。放在 sys.load 之后：
  // 引导会切路由，页面数据在手才不会讲一半卡住。
  if (consumeGuidePending()) {
    await nextTick()
    startGuide()
  }
})
</script>

<style scoped>
.layout {
  height: 100vh;
}

.aside {
  background: var(--bg-surface);
  border-right: 1px solid var(--border-subtle);
  display: flex;
  flex-direction: column;
}

.brand {
  padding: 18px 20px 14px;
}

.brand-name {
  font-size: 17px;
  font-weight: 500;
  letter-spacing: 0.3px;
}

.brand-sub {
  font-size: 12px;
  color: var(--text-tertiary);
  margin-top: 4px;
}

.menu {
  border-right: none;
  flex: 1;
  overflow-y: auto;
}

.aside-footer {
  padding: 12px 20px;
  border-top: 1px solid #f0f2f5;
}

.ver-entry {
  display: flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  user-select: none;
}

.ver-entry:hover .hint {
  color: #1f6feb;
}

.up-badge {
  cursor: pointer;
}

.header {
  background: var(--bg-surface);
  border-bottom: 1px solid var(--border-subtle);
  display: flex;
  align-items: center;
  gap: 12px;
  height: 56px;
}

.badges {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  flex-wrap: wrap;
  min-width: 0;
}

/* 汉堡按钮只在窄屏出现：宽屏侧栏常驻，不存在"打开导航"这个动作。 */
.nav-toggle {
  display: none;
  flex: none;
}

/* 遮罩：抽屉打开时盖住内容区。默认不渲染（v-if 控制），
   所以这里只定义样式，不用管"宽屏下不该出现"的问题。 */
.nav-mask {
  position: fixed;
  inset: 0;
  z-index: 1900;
  background: rgba(20, 28, 44, 0.32);
  animation: maskIn var(--dur-base) var(--ease-out);
}

@keyframes maskIn {
  from {
    opacity: 0;
  }
  to {
    opacity: 1;
  }
}

/* ============================================================================
   响应式：侧栏变抽屉
   ----------------------------------------------------------------------------
   212px 的固定侧栏在 600px 视口下吃掉三分之一宽度，表格被压到只剩两列可见。
   窄屏改成覆盖式抽屉：默认移出屏幕，点汉堡滑入。
   ========================================================================= */

@media (max-width: 900px) {
  .nav-toggle {
    display: inline-flex;
  }

  .aside {
    position: fixed;
    top: 0;
    left: 0;
    bottom: 0;
    z-index: 2000;
    /* 收起时整体左移，用 transform 而不是 display —— 才能有滑动动画。
       100% 而不是 -212px：侧栏宽度由属性决定，写死数值会和它脱钩。 */
    transform: translateX(-100%);
    transition: transform var(--dur-slow) var(--ease-out);
    box-shadow: var(--sh-lg);
    will-change: transform;
  }

  .aside.is-open {
    transform: none;
  }

  /* 抽屉盖住顶栏时，顶栏不该还能被点到。 */
  .header {
    /* 内容多时允许横向收缩，而不是把右侧按钮挤出屏幕。 */
    overflow: hidden;
  }

  .main {
    padding: var(--sp-4) var(--sp-3);
  }
}

/* 极窄：顶栏三个标签会挤成两行，把顶栏撑高。
   只保留"后端"（它决定防火墙行为，最需要随时可见），
   属地库与活跃封禁在概览页也能看到，不必在顶栏重复。
   用语义类名而不是 nth-child —— 以后往 badges 里插新标签，
   nth-child 会默默错位到别的元素上。 */
@media (max-width: 640px) {
  .badge-geo,
  .badge-bans {
    display: none;
  }

  /* 顶栏不再换行：内容超出时由 badges 自己收缩，而不是整体撑高。 */
  .badges {
    flex-wrap: nowrap;
    overflow: hidden;
  }

  .header {
    gap: var(--sp-2);
    height: 52px;
  }
}

.spacer {
  flex: 1;
}

.user {
  display: flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
  font-size: 13px;
  color: #1f2329;
  outline: none;
}

.main {
  background: var(--bg-canvas);
  padding: var(--sp-5);
  overflow-y: auto;
}
</style>
