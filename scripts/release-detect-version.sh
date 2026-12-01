#!/usr/bin/env bash
#
# release-detect-version.sh —— 发布工作流的第一步：确定「这次要发什么版本」。
#
# 为什么单独成脚本：
#   这段判定有十来条分支（tag / main 推送、pre / 正式、tag 归属哪个分支、
#   tag 与 VERSION 是否同号段、远端 tag 是否冲突），而它的错法都是「安静地
#   发错版本」或者「安静地不发」。写成 yml 里的内联 run 就没法脱离 Actions
#   验证，所以抽出来，由 testdata/test-release-branch.sh 直接跑真实实现。
#
# 输入（环境变量，Actions 里直接来自 github context）：
#   REF_TYPE   tag 或 branch
#   REF_NAME   tag 名（v0.0.4-pre.01）或分支名（main / dev）
#   SHA        本次提交
#
# 输出（stdout，key=value，可直接重定向到 $GITHUB_OUTPUT）：
#   version       要发布的规范版本号
#   prerelease    true / false
#   source        tag / main
#   release_args  gh release create 的位置参数：--verify-tag 或 --target <sha>
#   built_at      UTC 构建时间
#
# 判定规则（详见 docs/RELEASE.md 的「发布闸门」）：
#
#   tag 触发   版本号来自 **tag 名**，必须与 VERSION 同号段。
#              -pre 只能在 dev，正式版只能在 main。
#   main 推送  版本号来自 **VERSION**（纯 x.y.z）。
#              VERSION 停在旧号段时由闸门跳过，不在这里判。
#
# 注意「预发布与否」只看 tag 形态，**不看 VERSION 里有没有 -pre 后缀**：
# VERSION 始终写纯号段（0.0.4），dev 上打 v0.0.4-pre.02 就是预发布，
# 合并进 main 就是 0.0.4 正式版。所以下面不再有「丢弃 -pre 尾巴」这回事 ——
# 仍然做一次截断，是为了容忍历史遗留的带后缀写法，不让它直接报错。
#
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

REF_TYPE="${REF_TYPE:?缺少环境变量 REF_TYPE（tag / branch）}"
REF_NAME="${REF_NAME:?缺少环境变量 REF_NAME}"
SHA="${SHA:?缺少环境变量 SHA}"

# 与 scripts/version-bump.sh、internal/version、install.sh 同源。
ver_re='^[0-9]+\.[0-9]+\.[0-9]+(-pre\.[0-9]{2,})?$'

# 失败一律走 GitHub 注解：一眼能看出是「tag 不属于 dev」还是别的。
fail() {
  printf '::error title=%s::%s\n' "$1" "$2" >&2
  exit 1
}

# 判断某个分支的历史里是否已包含本次提交。
#
# 用 `merge-base --is-ancestor <sha> <branch>`：语义是「这个提交是分支顶点的
# 祖先」，也就是**它已经在那个分支上了**。注意不是反过来 —— 反过来
# （分支顶点是提交的祖先）会把「从 dev 分出去但还没合回来的功能分支」
# 也算成 dev，那样的 tag 指向的代码根本没进过 dev，预发布就失去意义了。
# 所以功能分支要先合回 dev 再打 tag。
branch_contains_sha() {
  local branch="$1"
  if ! git rev-parse --verify --quiet "refs/remotes/origin/$branch" >/dev/null; then
    # checkout 带 fetch-depth: 0 时通常会拉全分支；没拉到就补一次。
    if ! git fetch --no-tags origin "$branch:refs/remotes/origin/$branch" 2>/dev/null; then
      return 1
    fi
    git rev-parse --verify --quiet "refs/remotes/origin/$branch" >/dev/null || return 1
  fi
  git merge-base --is-ancestor "$SHA" "refs/remotes/origin/$branch"
}

file_version="$(tr -d ' \t\r\n' < VERSION)"
printf '%s' "$file_version" | grep -Eq "$ver_re" \
  || fail "VERSION 格式非法" "必须是 x.y.z 形态（如 0.0.4），不带 -pre 后缀；预发布序号由 tag 决定，当前为「$file_version」"

# 取号段。正常情况 VERSION 就是纯 x.y.z，这里原样返回；
# 带后缀的老写法（0.0.4-pre.03）截断成 0.0.4 —— 兼容用，不是鼓励这么写。
file_core="${file_version%%-*}"

if [ "$REF_TYPE" = "tag" ]; then
  version="${REF_NAME#v}"
  printf '%s' "$version" | grep -Eq "$ver_re" \
    || fail "tag 格式非法" "$REF_NAME 不是 v 加合法版本号（0.0.4 或 0.0.4-pre.01）"

  # 只比号段、不比完整字符串：VERSION 在 dev 期间写着 0.0.4-pre.03，
  # 打 v0.0.4 的 tag 也该放行 —— 那是「用这个号段转正」的意图。
  tag_core="${version%%-*}"
  [ "$tag_core" = "$file_core" ] \
    || fail "tag 与 VERSION 不同号段" "tag 是 $tag_core，VERSION 是 $file_version。打 tag 前先把 VERSION 改成同一号段。"

  if [[ "$version" == *-pre.* ]]; then
    prerelease=true
    base=dev
    what=预发布
  else
    prerelease=false
    base=main
    what=正式版
  fi

  if ! branch_contains_sha "$base"; then
    fail "tag 不属于 $base" "$what tag $REF_NAME 必须打在 $base 分支已包含的提交上。若这是从 $base 分出的功能分支，先合回 $base 再打 tag；$base 分支本身不存在时也报这个错。"
  fi

  source=tag
  # tag 已经存在，发布时让 gh 校验它
  release_args="--verify-tag"
  note="tag $REF_NAME，$base 分支"
else
  # main 推送：版本号就是 VERSION 的号段。预发布与否由 source 决定，
  # 与 VERSION 的写法无关 —— 这正是「dev 的 VERSION 不用带 -pre」的支点。
  version="$file_core"
  prerelease=false
  source=main
  # tag 留给 gh release create 在合并提交上创建
  release_args="--target $SHA"
  note="main 合并，VERSION $file_version → 正式号段 $version"
fi

# ---- 同名 tag 的三种状态 ----
#
# 这里只做「记录」，不在这里报错。原因：main 上绝大多数推送都是「VERSION 没变」
# 的正常情况，此时 v{version} 一定是上次发布留下的、指向旧提交的 tag —— 那是
# 常态而非常态错误，当成冲突会让每次不合版本的推送都红。是否真的冲突，要等
# 闸门判定「确实要发布」之后才有意义，那一步由工作流里的「检查 tag 冲突」负责。
#
#   absent    远端没有这个 tag，按 --target 创建
#   same      已存在且就在本次提交上，直接复用
#   conflict  已存在但指向别的提交，可能有人手打过 tag 或 VERSION 被改回旧号
tag_state=absent
if ! git rev-parse --verify --quiet "refs/tags/v${version}" >/dev/null; then
  # 补一次针对这个 tag 的 fetch。clone / checkout 默认是 --no-tags（fetch-depth: 0
  # 只管历史深度，**不会**把 tag 带下来），所以本地很可能看不到它 —— 那种情况下
  # 下面的判断会把 conflict 误判成 absent。
  #
  # 工作流的 checkout 已经加了 fetch-tags: true，正常路径走不到这里；这段是给
  # 「直接跑脚本调试」「别的调用方忘了 fetch-tags」留的兜底。
  # `|| true` 是有意的：拉不到就按 absent 处理，让发布阶段的 --verify-tag 去报错 ——
  # 在这一步失败会把「网络抖了一下」变成「发布失败」，而增量预检本来就不该有副作用。
  git fetch --no-tags origin "+refs/tags/v${version}:refs/tags/v${version}" 2>/dev/null || true
fi
if git rev-parse --verify --quiet "refs/tags/v${version}" >/dev/null; then
  if [ "$(git rev-list -n1 "v${version}")" = "$SHA" ]; then
    tag_state=same
    release_args="--verify-tag"
    note="$note（复用已存在于本次提交的 tag）"
  else
    tag_state=conflict
    # 冲突时不用 --target：它必然失败。这里只记录状态，报错由工作流决定 ——
    # 见文件顶部的说明：闸门判定「要发布」之后，冲突才是真问题。
    release_args="--verify-tag"
  fi
fi

printf 'version=%s\n' "$version"
printf 'prerelease=%s\n' "$prerelease"
printf 'source=%s\n' "$source"
printf 'release_args=%s\n' "$release_args"
printf 'tag_state=%s\n' "$tag_state"
printf 'built_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "| 项目 | 值 |"
    echo "|---|---|"
    echo "| 触发 | $REF_TYPE $REF_NAME |"
    echo "| 待发布版本 | \`$version\` |"
    echo "| 预发布 | \`$prerelease\` |"
    echo "| 同名 tag | \`$tag_state\` |"
    echo "| 说明 | $note |"
  } >> "$GITHUB_STEP_SUMMARY"
fi