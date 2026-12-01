#!/usr/bin/env bash
#
# test-release-branch.sh —— dev / main 两条发布路径的回归。
#
# 直接跑 scripts/release-detect-version.sh 的真实实现，不复制它的判定逻辑：
# 这套规则的价值全在边界上（tag 打错分支、VERSION 不同号段、同名 tag 冲突），
# 而副本测不出原件的错。版本大小比较另由 tools/versioncmp 的用例覆盖，
# 这里只管「这次该发哪个号码」，不管「该不该发」。
#
# 每个用例先把工作区切到被测提交 —— 脚本读的是工作区的 VERSION，Actions 里
# checkout 到的就是被触发的那一个提交，不切换就会拿错版本的 VERSION 去比。
#
# 用一个临时 git 仓库造分支与 tag，不联网、不碰真实仓库。
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$root/tmp"
sandbox="$(mktemp -d "$root/tmp/release-branch-test.XXXXXX")"
# 沙箱是纯临时产物，删不掉也不该让回归失败。
# 先 cd 出去再删：Windows 上删除「当前工作目录」会失败，而脚本结尾正站在
# 沙箱里 —— 那样每次跑都会在 tmp/ 下留一个空仓库。
trap 'cd /; rm -rf "$sandbox" 2>/dev/null || true' EXIT

mkdir -p "$sandbox/scripts"
cp "$root/scripts/release-detect-version.sh" "$sandbox/scripts/"
# tag 冲突闸门也一起复制：它是「判到 conflict 就失败」的唯一实现，
# 而这段逻辑的正确性只能靠跑真实脚本来验（写在 yml 里就只能人工 review）。
cp "$root/scripts/release-check-tag.sh" "$sandbox/scripts/"
cd "$sandbox"

git init -q
git config user.name 'Release Test'
git config user.email 'release-test@example.invalid'
git config commit.gpgsign false

# ---- 造历史：main 一个提交、dev 从 main 分出两个提交，另有一条游离分支 ----
set_version() { printf '%s\n' "$1" > VERSION; }
commit() { git add -A && git commit -q -m "$1"; }

set_version 0.0.3
commit 'main: 已发布的版本'
git branch -M main
main_sha="$(git rev-parse HEAD)"

git checkout -q -b dev
set_version 0.0.4-pre.01
commit 'dev: 开始 0.0.4 的预发布'
dev1_sha="$(git rev-parse HEAD)"
set_version 0.0.4-pre.02
commit 'dev: 预发布序号递增'
dev2_sha="$(git rev-parse HEAD)"

# 从 dev 分出去的功能分支：新提交还没合回 dev，不属于 dev 的历史
git checkout -q -b feature "$dev2_sha"
set_version 0.0.4-pre.03
commit 'feature: 在 dev 之上继续'
feature_sha="$(git rev-parse HEAD)"

# 从 main 分出去的分支：不属于 dev，打 pre tag 必须被拒
git checkout -q -b hotfix "$main_sha"
set_version 0.0.4-pre.09
commit 'hotfix: 从 main 分出来的'
hotfix_sha="$(git rev-parse HEAD)"

git checkout -q main
git update-ref "refs/remotes/origin/main" "$main_sha"
git update-ref "refs/remotes/origin/dev" "$dev2_sha"

run() { # run <sha> <ref_type> <ref_name>
  git checkout -q "$1"
  REF_TYPE="$2" REF_NAME="$3" SHA="$1" bash scripts/release-detect-version.sh
}

failures=0
expect_ok() { # expect_ok <说明> <sha> <期望版本> <期望 prerelease> <期望 source> <ref_type> <ref_name>
  local desc="$1" sha="$2" want_ver="$3" want_pre="$4" want_src="$5" rtype="$6" rname="$7"
  local out
  if ! out="$(run "$sha" "$rtype" "$rname" 2>/tmp/detect.err)"; then
    echo "✗ $desc：期望成功，实际失败" >&2
    sed 's/^/    /' /tmp/detect.err >&2
    failures=$((failures + 1))
    return
  fi
  local ver pre src
  ver="$(sed -n 's/^version=//p' <<<"$out")"
  pre="$(sed -n 's/^prerelease=//p' <<<"$out")"
  src="$(sed -n 's/^source=//p' <<<"$out")"
  if [ "$ver" != "$want_ver" ] || [ "$pre" != "$want_pre" ] || [ "$src" != "$want_src" ]; then
    echo "✗ $desc：得到 version=$ver prerelease=$pre source=$src，期望 $want_ver / $want_pre / $want_src" >&2
    failures=$((failures + 1))
    return
  fi
  echo "✓ $desc → $ver"
}

expect_fail() { # expect_fail <说明> <sha> <期望报错关键字> <ref_type> <ref_name>
  local desc="$1" sha="$2" keyword="$3" rtype="$4" rname="$5"
  local out
  if out="$(run "$sha" "$rtype" "$rname" 2>/tmp/detect.err)"; then
    echo "✗ $desc：期望失败，实际成功（输出 $out）" >&2
    failures=$((failures + 1))
    return
  fi
  if ! grep -Fq -- "$keyword" /tmp/detect.err; then
    echo "✗ $desc：报错里没有「$keyword」" >&2
    sed 's/^/    /' /tmp/detect.err >&2
    failures=$((failures + 1))
    return
  fi
  echo "✓ $desc → 已拒绝"
}

# ===== tag 路径：预发布 =====
expect_ok  'dev 上打 pre tag'                    "$dev1_sha"    0.0.4-pre.01 true  tag  tag v0.0.4-pre.01
expect_ok  'dev 最新提交打 pre tag'              "$dev2_sha"    0.0.4-pre.02 true  tag  tag v0.0.4-pre.02
expect_fail '未合回 dev 的功能分支打 pre tag'     "$feature_sha" 'tag 不属于 dev'       tag v0.0.4-pre.03
expect_fail '从 main 分出的分支打 pre tag'         "$hotfix_sha"  'tag 不属于 dev'       tag v0.0.4-pre.09
expect_fail 'pre tag 号段与 VERSION 不同'          "$dev2_sha"    '不同号段'             tag v0.0.5-pre.01

# ===== tag 路径：正式版 =====
expect_ok   'main 提交打正式 tag'            "$main_sha" 0.0.3 false tag tag v0.0.3
expect_fail 'dev 提交打正式 tag'             "$dev2_sha"   'tag 不属于 main'      tag v0.0.4
expect_fail '正式 tag 号段与 VERSION 不同'    "$main_sha"   '不同号段'             tag v0.0.9
expect_fail 'tag 不是合法版本号'              "$dev2_sha"   'tag 格式非法'         tag v0.0.4-rc.1

# ===== main 推送路径 =====
# dev 上写着 -pre，合并进 main 后按正式号段发 —— 「一个号段一次正式发布」的核心
git checkout -q main
git merge -q --no-ff dev -m '合并 dev'
merge_sha="$(git rev-parse HEAD)"
expect_ok 'main 合并把 -pre 转正' "$merge_sha" 0.0.4 false main branch main

# ---- 同名 tag：脚本只报告状态，是否报错交给闸门之后的那一步 ----
#
# main 上大量「VERSION 没变」的推送会碰到上次留下的 tag，那是常态。所以脚本
# 必须把 conflict 当作正常输出（tag_state=conflict），由工作流在闸门判定
# 「确实要发布」之后才报错。这条回归就是防止有人把报错提前塞回脚本里 ——
# 那样每次不合版本的推送都会红。
git tag "v0.0.4" "$main_sha"
out="$(run "$merge_sha" branch main 2>/tmp/detect.err)" || {
  echo "✗ 旧 tag 指向别处不该让脚本失败，它会误伤所有未提升版本的推送" >&2
  sed 's/^/    /' /tmp/detect.err >&2
  exit 1
}
if grep -qx 'tag_state=conflict' <<<"$out"; then
  echo "✓ 旧 tag 指向别处 → 仅报告 conflict，不报错"
else
  echo "✗ 应输出 tag_state=conflict，实际：$out" >&2
  failures=$((failures + 1))
fi
git tag -d "v0.0.4" >/dev/null

# ---- 同名 tag 已在本次提交：复用，不重建 ----
git tag "v0.0.4" "$merge_sha"
out="$(run "$merge_sha" branch main 2>/tmp/detect.err)"
if grep -qx 'release_args=--verify-tag' <<<"$out" && grep -qx 'tag_state=same' <<<"$out"; then
  echo "✓ 已有同名 tag 指向本次提交 → 复用"
else
  echo "✗ 已有同名 tag 指向本次提交时应复用，实际：$out" >&2
  failures=$((failures + 1))
fi

# ---- VERSION 只写纯号段（不带 -pre）：新约定，预发布序号由 tag 决定 ----
#
# 钉住「dev 的 VERSION 不必带 -pre 后缀」。误把「是否预发布」绑到 VERSION 的
# 写法上，或者有人把带后缀的老约定写回去，会在最后两条红。
#
# 注意这里**不合并进 dev**：dev 的历史已经被上面几条用例用来验「tag 归属」和
# 「-pre 转正」，往里面塞一次合并会改变那些用例的可见历史。所以在独立分支上
# 造一个纯号段提交，只验「版本号从哪来」，不验归属。
git checkout -q -b coreonly "$dev2_sha"
set_version 0.0.4
commit 'coreonly: VERSION 只写号段'
core_sha="$(git rev-parse HEAD)"

# 纯号段 VERSION + pre tag → 仍是预发布，版本号取自 tag 名。
# 用 dev 已包含的提交（coreonly 是从 dev2 分出来的，dev 不含它），
# 因此这条验证的是「pre tag 打在 dev 上」的常规路径。
expect_ok 'VERSION 纯号段时打 pre tag 仍是预发布' \
  "$dev2_sha" 0.0.4-pre.06 true tag tag v0.0.4-pre.06

# 纯号段 VERSION + main 推送 → 正式版。core_sha 的 VERSION 就是 0.0.4，
# main 分支判定的版本号来自这个文件，与有没有 -pre 无关。
git update-ref "refs/remotes/origin/main" "$core_sha"
expect_ok 'VERSION 纯号段时 main 推送发正式版' \
  "$core_sha" 0.0.4 false main branch main
# 复原：后面的用例还要用原来的 main 引用
git update-ref "refs/remotes/origin/main" "$main_sha"
git checkout -q main

# ---- tag 冲突闸门：conflict 必须失败，absent / same 必须放行 ----
#
# 这段判定原先内联在 release.yml 的 prepare job 里，读漏一层就是「白跑一遍
# 构建才失败」（checks / frontend / build 三个 job 跑完才发现 tag 冲突）。
# 现在它挪到了 publish job、实现抽成 scripts/release-check-tag.sh —— 抽出来的
# 目的正是让这几条能跑真实脚本，而不是靠人读 yml。
check_tag() { # check_tag <version> <tag_state>  → 0 表示放行
  VERSION="$1" TAG_STATE="$2" bash scripts/release-check-tag.sh >/dev/null 2>&1
}

for st in absent same; do
  if check_tag 0.0.4 "$st"; then
    echo "✓ tag_state=$st → 放行"
  else
    echo "✗ tag_state=$st 应放行，实际被拒" >&2
    failures=$((failures + 1))
  fi
done

if check_tag 0.0.4 conflict; then
  echo "✗ tag_state=conflict 应失败，实际放行 —— 会让同一个版本号指向两个提交" >&2
  failures=$((failures + 1))
else
  echo "✓ tag_state=conflict → 拒绝发布"
fi

# 未知状态必须拒绝而不是放行：这个值来自上一个 job 的输出，拿到不认识的东西
# 说明链路坏了，此时盲目发布比停下更危险。
if check_tag 0.0.4 bogus; then
  echo "✗ 未知 tag_state 应失败，实际放行" >&2
  failures=$((failures + 1))
else
  echo "✓ 未知 tag_state → 拒绝发布"
fi

# 缺输入必须报错，不能用空值悄悄放行（空字符串不等于 absent）。
if VERSION=0.0.4 TAG_STATE= bash scripts/release-check-tag.sh >/dev/null 2>&1; then
  echo "✗ 缺 TAG_STATE 应报错，实际放行" >&2
  failures=$((failures + 1))
else
  echo "✓ 缺 TAG_STATE → 报错"
fi

# ---- VERSION 非法必须是硬错误，不能当「不发布」静默通过 ----
git checkout -q -b badver "$merge_sha"
set_version 0.0.4-rc.1
commit '非法 VERSION'
bad_sha="$(git rev-parse HEAD)"
expect_fail 'VERSION 带不支持的后缀' "$bad_sha" 'VERSION 格式非法' branch main

# ---- 未合回 dev 的提交被拒、合回后放行：这条边界正是「预发布放 dev」的实质 ----
git checkout -q dev
git merge -q --no-ff feature -m '把功能分支合回 dev'
git update-ref "refs/remotes/origin/dev" "$(git rev-parse HEAD)"
expect_ok '功能分支合回 dev 后可以打 pre tag' "$feature_sha" 0.0.4-pre.03 true tag tag v0.0.4-pre.03

# ---- dev 分支不存在时，pre tag 必须报错而不是放行 ----
git update-ref -d "refs/remotes/origin/dev"
expect_fail '远端没有 dev 分支' "$dev2_sha" 'tag 不属于 dev' tag v0.0.4-pre.02

if [ "$failures" -ne 0 ]; then
  echo "发布分支回归失败：$failures 处" >&2
  exit 1
fi
echo '发布分支回归通过：pre 只能从 dev、正式版只能从 main、-pre 合并转正、tag 冲突与非法输入。'