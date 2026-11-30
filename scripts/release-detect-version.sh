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
# 判定规则（详见 docs/DESIGN.md 的「发布闸门」）：
#
#   tag 触发   版本号来自 tag，必须与 VERSION 同号段。
#              -pre 只能在 dev，正式版只能在 main。
#   main 推送  版本号来自 VERSION 的正式号段，-pre 后缀被丢弃。
#              VERSION 停在旧号段时由下发步骤的闸门跳过，不在这里判。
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
  || fail "VERSION 格式非法" "必须是 0.0.4 或 0.0.4-pre.01 形态，当前为「$file_version」"

# VERSION 记的是「目标正式版的号段」，dev 期间可以带 -pre 尾巴。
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
  # main 推送：只认正式号段。-pre 尾巴丢掉，所以 dev 上写着 0.0.4-pre.03
  # 的 VERSION 合并进来，发的就是 0.0.4。
  version="$file_core"
  prerelease=false
  source=main
  # tag 由 gh release create 在合并提交上创建
  release_args="--target $SHA"
  note="main 合并，VERSION $file_version → 正式号段 $version"

  # 远端已有同名 tag 时不能再 --target 建。指向本次提交就直接复用；
  # 指向别处则中止 —— 说明有人手打过 tag，或 VERSION 被改回了旧号，
  # 两种都得人工确认，静默覆盖会让「谁打的这个 tag」永远查不出来。
  #
  # 先补一次该 tag 的 fetch：checkout 的 fetch-depth: 0 通常会带上 tag，
  # 但 tags 是否被拉取受 fetch-tags 影响，本地看不到就等于「远端没有」，
  # 会误走 --target 然后在发布阶段才失败（白跑一遍构建）。
  if ! git rev-parse --verify --quiet "refs/tags/v${version}" >/dev/null; then
    git fetch --no-tags origin "+refs/tags/v${version}:refs/tags/v${version}" 2>/dev/null || true
  fi
  if git rev-parse --verify --quiet "refs/tags/v${version}" >/dev/null; then
    existing="$(git rev-list -n1 "v${version}")"
    if [ "$existing" != "$SHA" ]; then
      fail "tag 已存在且指向其他提交" "v${version} 指向 ${existing:0:7}，本次提交是 ${SHA:0:7}。请删除该 tag 或提高 VERSION。"
    fi
    release_args="--verify-tag"
    note="$note（复用已存在于本次提交的 tag）"
  fi
fi

printf 'version=%s\n' "$version"
printf 'prerelease=%s\n' "$prerelease"
printf 'source=%s\n' "$source"
printf 'release_args=%s\n' "$release_args"
printf 'built_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "| 项目 | 值 |"
    echo "|---|---|"
    echo "| 触发 | $REF_TYPE $REF_NAME |"
    echo "| 待发布版本 | \`$version\` |"
    echo "| 预发布 | \`$prerelease\` |"
    echo "| 说明 | $note |"
  } >> "$GITHUB_STEP_SUMMARY"
fi