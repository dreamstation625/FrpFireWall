#!/usr/bin/env bash
#
# release-check-tag.sh —— 发布前的 tag 冲突闸门。
#
# 为什么单独成脚本、而不是写在 release.yml 的内联 run 里：
#   这段判定只有两个分支（conflict 就失败、否则放行），但它的**位置**很关键 ——
#   必须在「确定要发布」之后、在建 Release 之前。写进 yml 就只能靠人读 yml
#   确认，而这条链上有三个 job，读漏一层就是「白跑一遍构建才失败」或者
#   「每次都红」。抽出来之后 testdata/test-release-branch.sh 能直接跑真实实现。
#
# 输入（环境变量）：
#   VERSION    待发布的版本号（0.0.4 / 0.0.4-pre.01）
#   TAG_STATE  脚本 release-detect-version.sh 的输出：
#                absent    远端没有这个 tag，按 --target 创建
#                same      已存在且就在本次提交上，直接复用
#                conflict  已存在但指向别的提交
#
# 为什么只有 conflict 才算失败：
#   main 上大量「VERSION 没变」的推送会遇到上次留下的 tag，那时 tag 指向旧
#   提交是**常态**。调用方（工作流的 publish job）已经用「本版本确实要发布」
#   作为前置条件，能把冲突判成错误的只剩「同一个版本号要指向两个提交」这一种。
#
# 未知的 TAG_STATE 按失败处理，不放行：这个值来自上一个 job 的输出，
# 拿到一个不认识的东西说明链路本身坏了，此时宁可停下也不要盲目发布。
set -euo pipefail

VERSION="${VERSION:?缺少环境变量 VERSION}"
TAG_STATE="${TAG_STATE:?缺少环境变量 TAG_STATE}"

echo "待发布版本: v${VERSION}"
echo "tag_state: ${TAG_STATE}"

case "$TAG_STATE" in
  absent)
    echo "远端无同名 tag，将在发布时按本次提交创建"
    ;;
  same)
    echo "同名 tag 已指向本次提交，直接复用"
    ;;
  conflict)
    printf '::error title=tag 已存在且指向其他提交::v%s 已存在但不在本次提交上。若要发布这个版本，请先删除该 tag；否则请提高 VERSION。\n' "$VERSION" >&2
    exit 1
    ;;
  *)
    printf '::error title=未知的 tag 状态::tag_state=%s 不是 absent/same/conflict，无法判断是否可以安全发布。\n' "$TAG_STATE" >&2
    exit 1
    ;;
esac
