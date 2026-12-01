# 🚀 版本与发布

[← 项目首页](../README.md) · [文档中心](README.md) · [开发与编译](DEVELOPMENT.md)

发布路径分两条：

- **预发布**：在 `dev` 上打 `-pre` tag → 自动生成 Pre-release。
- **正式版**：`dev` 合并进 `main`，`VERSION` 的正式号提高 → 自动生成 Release。

**一个版本号只对应一个 Release。** 重复推同一个 tag、或重复合并同一个 `VERSION`，
发布闸门都会跳过。

面板只负责检查更新，实际升级使用[安装脚本](../README.md#升级与卸载)。

- [分支约定](#分支约定)
- [版本号格式](#版本号格式)
- [检查更新（面板侧）](#检查更新面板侧)
- [CI 分级](#ci-分级)
- [预发布流程](#预发布流程)
- [正式发版流程](#正式发版流程)
- [发布附件与验收](#发布附件与验收)
- [发布闸门](#发布闸门)

## 分支约定

| 分支 | 用途 | 能否直接推送 | 发布 |
| --- | --- | --- | --- |
| `dev` | 日常开发、功能集成 | 是 | 手动推 `-pre` tag |
| `main` | 只接收 dev 的合并 | 建议只通过 PR / 合并 | 合并后 `VERSION` 正式号提高即自动发 |

两个分支跑同一套 CI 检查。`dev` 上不达标的东西不该有机会进 `main`。

tag 归属由工作流强制校验，不能绕过：

| tag 形态 | 必须打在 | 否则 |
| --- | --- | --- |
| `vX.Y.Z-pre.NN` | `dev` 分支的提交 | 报错「tag 不属于 dev」，全部任务终止 |
| `vX.Y.Z` | `main` 分支的提交 | 报错「tag 不属于 main」，全部任务终止 |

判断方式写在 `scripts/release-detect-version.sh` 里，用
`git merge-base --is-ancestor <tag 提交> <分支>`：**tag 指向的提交必须已经在那个分支上**。

反过来的写法（分支顶点是 tag 提交的祖先）会把「从 `dev` 分出去但还没合回来」的
功能分支也算成 `dev`，而那样的 tag 指向的代码根本没进过 `dev`，预发布就失去意义了。
所以功能分支要先合回 `dev`，再在 `dev` 上打 tag。`dev` 分支不存在时同样报错，不会静默放行。

这套规则有独立回归（`testdata/test-release-branch.sh`），覆盖未合回的分支、从 `main`
分出的分支、号段不符、远端 tag 冲突等边界。

## 版本号格式

| 形态 | 含义 | 示例 |
| --- | --- | --- |
| `x.y.z` | 正式版 | `0.0.1` |
| `x.y.z-pre.NN` | 预发布版 | `0.0.1-pre.01` |

预发布序号从 `01` 起，**至少两位**；超过 `99` 可继续使用 `100`。
`-dev` / `-rc` / `-alpha` / `-beta` 等后缀不属于项目支持的版本格式。
同一号段内正式版大于预发布版：`0.0.1 > 0.0.1-pre.99`。

`VERSION` 里写的是**目标正式版的号段**，`dev` 期间可以带 `-pre` 后缀：

| `VERSION` | `dev` 上打 tag | 合并进 `main` 后实际发布 |
| --- | --- | --- |
| `0.0.4-pre.03` | `v0.0.4-pre.03` | `0.0.4`（后缀丢弃） |
| `0.0.4` | `v0.0.4-pre.NN`（tag 与 `VERSION` 同号段即可） | `0.0.4` |

工作流只比**号段**（点号前的三段），不比完整字符串。所以 `dev` 期间先把 `VERSION`
定到下一个正式号，打若干 `-pre` tag 验证，合并后自动转正，中间不用再改 `VERSION`。

构建从 `VERSION` 读取待注入版本，但发布前需要同步四个文件：

| 文件 | 用途 |
| --- | --- |
| `VERSION` | Makefile 构建与 CI 版本校验的版本来源 |
| `internal/version/version.go` | 裸 `go build` 使用的默认版本 |
| `web/package.json` | 前端包版本 |
| `web/package-lock.json` | 锁文件版本（两处字段） |

使用 `scripts/version-bump.sh` 一次同步。后端测试会核对默认版本与 `VERSION`，漏改会导致 CI 失败。

## 检查更新（面板侧）

点击侧边栏底部版本号可打开版本信息对话框；发现新版本时顶栏显示红标。

| 当前版本 | 可提示的更新 |
| --- | --- |
| 正式版 | 更高的正式版 |
| 预发布版 | 更高预发布版或正式版；同号段正式版优先 |

例如 `0.0.1-pre.03 → 0.0.1` 会提示更新，正式版用户不会被引到 `-pre`。

检查通过 GitHub Releases API 完成，**只读，不下载或替换二进制**。
成功结果缓存一小时，失败结果缓存十分钟；无法访问 API 时对话框显示错误。
内网部署可在 **系统设置** 关闭检查更新。

## CI 分级

工作流为 `.github/workflows/ci.yml`，支持 `main` / `dev` 推送、面向这两个分支的 PR 与手动触发。

| 范围 | 检查内容 |
| --- | --- |
| 日常提交 | `VERSION` 格式、`go mod tidy` 一致性、`go vet`、全量单元测试 |
| `web/` 发生变化 | 日常检查 + 平台专用依赖检查、`npm ci`、前端构建与产物检查 |
| `VERSION` 发生变化 | 上述前后端检查 + 安装 / 版本 / 发布说明 / 发布分支脚本回归、Go 编译检查 |
| Actions 工作流发生变化 | 完整检查，含前端构建、四类脚本回归与 Go 编译 |
| `scripts/` 或脚本测试发生变化 | 日常检查 + 安装、版本同步、发布说明和发布分支脚本回归 |
| 无可靠比较基准 / 手动触发 | 按前端和版本均有变化处理，运行完整检查 |

`changes` job 比较提交范围，其他 job 根据结果决定是否运行。
前端在改动时就构建；修改工作流时运行完整检查，修改脚本时运行相关回归，避免问题留到打 tag 后才发现。

> [!NOTE]
> `main` / `dev` 的完整 CI 和 Release 工作流并非完全相同：安装 / 版本 / 发布说明脚本回归在两个分支都运行；
> Release 负责重新检查后端、构建前端、交叉编译、验证版本注入与发布附件，并且**额外校验 tag 归属分支**。
> 因此打 tag 前应先等该分支 CI 通过。

## 预发布流程

在 `dev` 上完成功能后，把 `VERSION` 提到下一个正式号段（可带 `-pre`），提交，然后打 tag。

```bash
# 1. 把 VERSION 同步到目标号段，例如下一个正式版是 0.0.4
FW_VERSION=0.0.4-pre.01
bash scripts/version-bump.sh "$FW_VERSION"

# 2. 提交到 dev
git add VERSION internal/version/version.go web/package.json web/package-lock.json
git commit -m "chore: 版本升至 $FW_VERSION"
git push origin dev

# 3. 等 dev 的 CI 通过后打 tag
git tag "v$FW_VERSION"
git push origin "v$FW_VERSION"
```

tag 必须带 `v` 前缀，去掉前缀后必须与 `VERSION` **同号段**，且该提交必须属于 `dev`。
Release 会标记为 **Pre-release**，不成为 latest，正式版用户不会被引到 `-pre`。

后续迭代只递增序号（`-pre.02`、`-pre.03`…），`VERSION` 随之同步。序号不要求连续。

> [!TIP]
> `VERSION` 已经写成 `0.0.4` 时，仍可继续打 `v0.0.4-pre.NN` 验证 —— 工作流只比号段。
> 这样 `dev` 上不必为了再测一轮而把 `VERSION` 改回去。

## 正式发版流程

**不需要手动打 tag。** 把 `dev` 合并进 `main` 就行：

```bash
# 1. 确认 VERSION 是目标正式号段（0.0.4 或 0.0.4-pre.NN 都可以）
cat VERSION

# 2. 合并
git switch main
git pull --ff-only
git merge --no-ff dev
git push origin main
```

`push` 触发 `release.yml`，它读到 `VERSION=0.0.4-pre.03` 时取号段 `0.0.4`，
按正式版发布，并在合并提交上创建 `v0.0.4` 这个 tag 与 Release。

三种情况会让它**什么都不做**（工作流显示成功，但不产生 Release）：

| 情况 | 原因 |
| --- | --- |
| `VERSION` 的号段没有提高（例如合并了一个只改代码的 `dev`） | 闸门判定未提升 |
| 该号段已经发过 Release | 一个版本号只对应一个 Release |

还有一种情况会在构建前失败：`VERSION` 提高了、确实要发布，但远端已有同名 tag
且指向别的提交 —— 说明有人手打过 tag，或 `VERSION` 被改回了旧号，需要人工确认。

这个检查**只在「确实要发布」时才做**。原因很实际：`main` 上大多数推送都是
`VERSION` 没变的日常合并，此时 `vX.Y.Z` 必然是上次发布留下的旧 tag，指向旧提交
是常态。若在确定版本号那一步就报错，每次不合版本的推送都会红。

`release.yml` 随后执行：

```text
确定版本号（tag 或 VERSION）→ 校验 tag 归属分支 → 比较已发布最高版本
       → 后端检查与前端构建并行 → Linux amd64 / arm64 并行编译
       → 汇总附件、验证脚本和校验和 → 创建 Release
```

Release 标题只显示版本标签，例如 **`v0.0.1`**，不附加项目名。
说明最多列出六条变更摘要，提供完整变更链接、固定版本的安装 / 升级命令与文档入口；
离线安装、卸载和镜像设置见项目首页，排障见排障指南；校验值统一放在 `sha256sums.txt`。

前端只构建一次，通过短期 Actions 附件提供给两种架构；二进制附件关闭压缩以减少打包耗时。
版本闸门不通过时，后续检查、编译和发布任务全部跳过；只有发布任务拥有仓库写权限。
Go 版本来自 `go.mod`，Node.js 使用 22 系列（本地需 ≥ 22.12.0），环境准备见[开发指南](DEVELOPMENT.md#环境)。

## 发布附件与验收

| 附件 | 作用 |
| --- | --- |
| `frpfirewall-linux-amd64` | x86-64 Linux 二进制，内嵌前端 |
| `frpfirewall-linux-arm64` | ARM64 Linux 二进制，内嵌前端 |
| `install.sh` | 在线 / 离线安装、更新、状态与卸载 |
| `frpfirewall-panic.sh` | 清理本程序受管规则的救援脚本 |
| `frpfirewall.service` | systemd 服务单元 |
| `sha256sums.txt` | 上述五个附件的 SHA-256 校验和 |

下载对应附件与校验和后，在下载目录验证：

```bash
sha256sum -c sha256sums.txt --ignore-missing
./frpfirewall-linux-amd64 -version
```

二进制若没有执行权限，先 `chmod +x frpfirewall-linux-amd64`；ARM64 机器换用对应文件。
`--ignore-missing` 只校验已下载附件，完整验收应下载全部五个文件并逐一比对。
版本打印不启动服务，不能替代真实 Linux 上的[防火墙验收](DEVELOPMENT.md#测试)。

发完后核对版本、架构、附件与 Pre-release / latest 标记。
仓库维护约定是 Actions 记录保留最近 10 条；如需清理，只删除已完成的运行记录，保留进行中的任务与所需故障证据。

## 发布闸门

候选版本必须**严格高于所有已发布 Release 中的最高版本**，才进入构建与发布。
未提升时打印 notice 并跳过，工作流仍可显示成功，应检查是否实际创建了新 Release。

**这也是一条去重规则，不只是「防降级」**：比较基准来自已发布 Release 列表，
所以同一个版本号发布过一次之后，再推同名 tag 或再合并同一份 `VERSION` 都不会
产生第二个 Release。`0.0.4-pre.01` 与 `0.0.4` 是两个不同版本号，各有一个 Release。

| 场景 | 结果 |
| --- | --- |
| 重复推送已经发布的同名 tag | 跳过 |
| 推送比已发布最高版本更旧的版本 | 跳过 |
| 正式版已发布，再推同号段 `-pre` | 跳过 |
| `main` 推送但 `VERSION` 号段未提高 | 跳过 |
| 构建 / 发布失败，尚未创建 Release，重跑原 tag | 最高已发布版本仍低于候选时正常发布 |
| `main` 推送、`VERSION` 提高、但已有同名 tag 指向别的提交 | 报错中止（不静默覆盖） |

比较基准是 **Release 列表**，不是已有 git tag，因此失败发布不会仅因 tag 已存在就永远被挡住。
若期间发布了更高版本，重跑旧 tag 仍会被跳过；无法获取比较基准时工作流失败，不盲目发布。

闸门程序在 `tools/versioncmp`，复用 `internal/version` 的比较逻辑，和面板检查更新保持一致。
失败后优先查看 Actions 的具体步骤与日志，修正后按版本规则重试；不要靠删除已发布 tag 来触发重跑。

### 冲突检查的落点

「同名 tag 指向别的提交」这条判定有两处讲究，都在工作流里体现：

| 讲究 | 为什么 |
| --- | --- |
| **只在确定要发布时才判** | `main` 上大量「`VERSION` 没变」的推送本来就会遇到上次留下的 tag，那时它指向旧提交是**常态**。提前报错会让每次不合版本的推送都变红。 |
| **判在 `publish` job、判完立刻建 Release** | 原先放在 `prepare`，中间隔着 `checks` / `frontend` / `build` 三个 job。一旦判据本身出错（比如没拉到 tag 导致误判），代价是白跑一遍完整构建才发现问题是「tag 冲突」。 |

判定实现在 `scripts/release-check-tag.sh`，输入是 `VERSION` 与上游算出的 `tag_state`：

| `tag_state` | 含义 | 结果 |
| --- | --- | --- |
| `absent` | 远端没有这个 tag | 放行，发布时按本次提交创建 |
| `same` | 已存在且就在本次提交上 | 放行，直接复用 |
| `conflict` | 已存在但指向别的提交 | **报错中止** |
| 其它值 | 链路异常 | **报错中止**（不认识的状态不盲目发布） |

`tag_state` 由 `scripts/release-detect-version.sh` 算出，靠本地 git tag 判断，
所以工作流的 checkout 显式加了 `fetch-tags: true`。`clone` 默认是 `--no-tags`，
`fetch-depth: 0` 只管历史深度、**不会**把 tag 带下来；脚本里虽有一条针对单个 tag 的
兜底 fetch，但它写的是 `|| true`（网络抖动时静默留下 `absent`），正常路径不该依赖它。

这段判定的回归在 `testdata/test-release-branch.sh`，覆盖 `absent` / `same` 放行、
`conflict` 拒绝、未知状态拒绝、缺输入报错五种情形 —— 都是跑真实脚本，不是复制逻辑。
