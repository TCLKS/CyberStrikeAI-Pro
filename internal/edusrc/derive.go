package edusrc

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Option 是下拉选项（分类/等级）。
type Option struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// CategoryOptions 返回 eduSRC 漏洞分类下拉选项（与 /add/ 页面一致）。
func CategoryOptions() []Option {
	return []Option{
		{Value: "1", Label: "SQL注入"},
		{Value: "2", Label: "文件上传"},
		{Value: "3", Label: "代码执行"},
		{Value: "4", Label: "命令执行"},
		{Value: "5", Label: "XSS"},
		{Value: "6", Label: "CSRF"},
		{Value: "7", Label: "SSRF"},
		{Value: "8", Label: "点击劫持"},
		{Value: "9", Label: "弱口令"},
		{Value: "10", Label: "敏感信息泄露"},
		{Value: "13", Label: "其他漏洞"},
		{Value: "14", Label: "任意文件读取"},
		{Value: "15", Label: "任意文件下载"},
		{Value: "16", Label: "未授权访问"},
		{Value: "17", Label: "逻辑缺陷"},
		{Value: "18", Label: "疑似被黑/存在后门"},
		{Value: "19", Label: "AI漏洞"},
	}
}

// LevelOptions 返回 eduSRC 危害等级下拉选项。
func LevelOptions() []Option {
	return []Option{
		{Value: "low", Label: "低危"},
		{Value: "medium", Label: "中危"},
		{Value: "high", Label: "高危"},
		{Value: "grave", Label: "严重"},
	}
}

// CategoryLabel 返回分类 ID 对应的中文名称。
func CategoryLabel(value string) string {
	for _, o := range CategoryOptions() {
		if o.Value == value {
			return o.Label
		}
	}
	return ""
}

// LevelLabel 返回等级值对应的中文名称。
func LevelLabel(value string) string {
	for _, o := range LevelOptions() {
		if o.Value == value {
			return o.Label
		}
	}
	return ""
}

// MapCategory 根据漏洞类型、标题与报告内容推断 eduSRC 漏洞分类 ID。
func MapCategory(vulnType, title, content string) string {
	raw := strings.ToLower(strings.TrimSpace(vulnType) + " " + strings.TrimSpace(title) + " " + firstN(content, 4000))
	type rule struct {
		keywords []string
		value    string
	}
	rules := []rule{
		{[]string{"sql注入", "sql injection", "sqli"}, "1"},
		{[]string{"任意文件读取", "任意文件读", "file read", "lfi", "path traversal", "目录遍历", "路径穿越"}, "14"},
		{[]string{"任意文件下载", "file download"}, "15"},
		{[]string{"文件上传", "upload", "webshell"}, "2"},
		{[]string{"命令执行", "rce", "command execution", "远程命令"}, "4"},
		{[]string{"代码执行", "code execution", "eval"}, "3"},
		{[]string{"xss", "跨站脚本"}, "5"},
		{[]string{"csrf", "跨站请求伪造"}, "6"},
		{[]string{"ssrf", "服务端请求伪造"}, "7"},
		{[]string{"点击劫持", "clickjacking"}, "8"},
		{[]string{"弱口令", "weak password", "默认口令", "默认密码"}, "9"},
		{[]string{"未授权访问", "未授权", "unauthorized"}, "16"},
		{[]string{"敏感信息泄露", "信息泄露", "information disclosure", "信息泄漏", "泄露"}, "10"},
		{[]string{"逻辑缺陷", "逻辑漏洞", "业务逻辑", "logic"}, "17"},
		{[]string{"后门", "被黑", "backdoor"}, "18"},
		{[]string{"ai漏洞", "prompt injection", "提示词注入"}, "19"},
	}
	for _, r := range rules {
		for _, kw := range r.keywords {
			if strings.Contains(raw, kw) {
				return r.value
			}
		}
	}
	return "13"
}

// MapLevel 将漏洞严重等级映射为 eduSRC 危害等级。
func MapLevel(severity string) string {
	s := strings.ToLower(strings.TrimSpace(severity))
	switch {
	case strings.Contains(s, "critical"), strings.Contains(s, "grave"), strings.Contains(s, "严重"), s == "p0":
		return "grave"
	case strings.Contains(s, "high"), strings.Contains(s, "高"), s == "p1":
		return "high"
	case strings.Contains(s, "medium"), strings.Contains(s, "中"), s == "p2":
		return "medium"
	case strings.Contains(s, "low"), strings.Contains(s, "低"), strings.Contains(s, "info"), strings.Contains(s, "提示"):
		return "low"
	default:
		return "medium"
	}
}

var urlExtractRe = regexp.MustCompile(`https?://[^\s<>"'()\[\]{}，。；、]+`)

// ExtractURLs 从若干文本中提取去重后的 URL，并规范 RFC1738 允许之外的空白/尾部标点。
func ExtractURLs(texts ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, text := range texts {
		matches := urlExtractRe.FindAllString(text, 400)
		for _, m := range matches {
			u := strings.TrimSpace(m)
			u = strings.TrimRight(u, ".,;:!?，。；：！？")
			if u == "" || len(u) > 2048 {
				continue
			}
			if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
				continue
			}
			if seen[u] {
				continue
			}
			seen[u] = true
			out = append(out, u)
			if len(out) >= 40 {
				return out
			}
		}
	}
	return out
}

// DeriveTitle 清理标题并限制长度（eduSRC 标题最多 256 字符）。
func DeriveTitle(s string) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if utf8.RuneCountInString(s) > 200 {
		r := []rune(s)
		s = string(r[:200])
	}
	return s
}

func firstN(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut]
}

// ExtractCredentialsHint 从报告正文的常见写法中尝试识别受影响系统账号/密码。
func ExtractCredentialsHint(content string) (username, password string) {
	lines := strings.Split(content, "\n")
	userKeys := []string{"账号：", "账号:", "用户名：", "用户名:", "username:", "username：", "账户：", "账户:"}
	passKeys := []string{"密码：", "密码:", "password:", "password：", "口令：", "口令:"}
	for _, line := range lines {
		trimmed := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "-*•> "))
		if strings.Contains(trimmed, "http://") || strings.Contains(trimmed, "https://") {
			continue
		}
		if username == "" {
			for _, k := range userKeys {
				if idx := strings.Index(strings.ToLower(trimmed), strings.ToLower(k)); idx >= 0 {
					val := strings.TrimSpace(trimmed[idx+len(k):])
					if i := strings.IndexAny(val, " \t，,；;（("); i >= 0 {
						val = val[:i]
					}
					val = strings.Trim(val, "`'\"")
					if val != "" && len(val) <= 64 && !strings.ContainsAny(val, "<>") {
						username = val
					}
					break
				}
			}
		}
		if password == "" {
			for _, k := range passKeys {
				if idx := strings.Index(strings.ToLower(trimmed), strings.ToLower(k)); idx >= 0 {
					val := strings.TrimSpace(trimmed[idx+len(k):])
					if i := strings.IndexAny(val, " \t，,；;（("); i >= 0 {
						val = val[:i]
					}
					val = strings.Trim(val, "`'\"")
					if val != "" && len(val) <= 64 && !strings.ContainsAny(val, "<>") {
						password = val
					}
					break
				}
			}
		}
		if username != "" && password != "" {
			break
		}
	}
	return username, password
}
