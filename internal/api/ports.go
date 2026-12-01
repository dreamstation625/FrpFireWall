package api

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/dreamstation625/FrpFireWall/internal/portrange"
)

// parsePortStrings 把前端提交的端口列表（字符串数组）解析成端口集合。
//
// 前端用数组而不是逗号串：端口列表里允许区间（"9000-9100"）与逗号分隔，
// 再让用户手写一整串时，"多打一个空格"和"漏一个逗号"看起来完全一样，
// 而这个值错了的表现是"某个端口悄悄不在保护范围内"。
// 数组里每一项仍按端口表达式解析，所以 "80,443" 在一格里也认。
func parsePortStrings(items []string) (portrange.Set, error) {
	out := portrange.Set{}
	for _, raw := range items {
		for _, piece := range strings.Split(raw, ",") {
			piece = strings.TrimSpace(piece)
			if piece == "" {
				continue
			}
			set, err := portrange.Parse(piece)
			if err != nil {
				return nil, fmt.Errorf("端口 %q 格式不正确：写单个端口（8080）或区间（9000-9100）", piece)
			}
			out = out.Merge(set)
		}
	}
	return out.Normalize(), nil
}

// formatPortStrings 把端口集合渲染成前端用的字符串数组（每个区间一项）。
//
// 与 parsePortStrings 互为逆：导出成 "80"、"9000-9100" 这样的项，
// 而不是把整串塞进一格。
func formatPortStrings(s portrange.Set) []string {
	if len(s) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(s))
	for _, r := range s {
		if r.Lo == r.Hi {
			out = append(out, strconv.Itoa(r.Lo))
			continue
		}
		out = append(out, strconv.Itoa(r.Lo)+"-"+strconv.Itoa(r.Hi))
	}
	return out
}
