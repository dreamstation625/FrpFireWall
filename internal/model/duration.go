package model

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const MaxDurationSeconds = int64(math.MaxInt64 / int64(time.Second))

func ParseDurationSteps(s string) ([]int64, error) {
	var out []int64
	for _, tok := range strings.Split(s, ",") {
		v, err := strconv.ParseInt(strings.TrimSpace(tok), 10, 64)
		if err != nil || v < 0 || v > MaxDurationSeconds {
			return nil, fmt.Errorf("封禁时长需为 0 ~ %d 秒的整数（0 表示永久）", MaxDurationSeconds)
		}
		out = append(out, v)
	}
	return out, nil
}

// SafeSeconds 对历史配置做饱和计算，防止正数溢出后变成永久封禁。
func SafeSeconds(sec int64) time.Duration {
	if sec <= 0 {
		return 0
	}
	if sec > MaxDurationSeconds {
		sec = MaxDurationSeconds
	}
	return time.Duration(sec) * time.Second
}

func SafeHours(hours int) time.Duration {
	if hours <= 0 {
		return 0
	}
	if int64(hours) > MaxDurationSeconds/3600 {
		return SafeSeconds(MaxDurationSeconds)
	}
	return SafeSeconds(int64(hours) * 3600)
}

// AccessDurationPreset 是「访问认证」有效期的一个预设档位。
//
// 档位在 model 里定义而不是各端各写一份：认证页、面板配置页、API 校验
// 三处都要回答"哪些时长可以选"，分开写必然出现"界面能选、后端不认"。
//
// 0 小时 = 永久。用 0 而不是 -1 之类的哨兵值，与其他配置项（事件保留天数
// 填 0 表示永久）保持一致 —— 同一个界面里两种"永久"的写法会让人反复确认。
type AccessDurationPreset struct {
	Hours int    `json:"hours"`
	Label string `json:"label"`
	// Key 是前端表单里的短标识（1h/12h/1d...），仅用于展示与日志。
	Key string `json:"key"`
}

// AccessDurationPresets 是界面上可选的档位，顺序即展示顺序。
var AccessDurationPresets = []AccessDurationPreset{
	{Hours: 1, Label: "1 小时", Key: "1h"},
	{Hours: 12, Label: "12 小时", Key: "12h"},
	{Hours: 24, Label: "1 天", Key: "1d"},
	{Hours: 72, Label: "3 天", Key: "3d"},
	{Hours: 168, Label: "7 天", Key: "7d"},
	{Hours: 720, Label: "30 天", Key: "30d"},
	{Hours: 0, Label: "永久", Key: "forever"},
}

// ValidAccessDuration 判断小时数是否落在允许的档位上。
//
// 只认档位而不接受任意小时数：这个值由管理员在面板里选，选不出档外之值；
// 接受任意值只会在界面上造出"7 天"和"168 小时"两种说法共存的局面。
func ValidAccessDuration(hours int) bool {
	for _, p := range AccessDurationPresets {
		if p.Hours == hours {
			return true
		}
	}
	return false
}
