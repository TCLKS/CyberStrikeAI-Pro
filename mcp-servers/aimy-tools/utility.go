package main

import (
	"archive/zip"
	"bytes"
	"context"
	"debug/elf"
	"debug/pe"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func envTruthy(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func kaliEnabled() bool     { return envTruthy("AIMY_TOOLS_ENABLE_KALI") }
func kaliExecEnabled() bool { return kaliEnabled() && envTruthy("AIMY_TOOLS_ENABLE_KALI_EXEC") }

func kaliDisabledPayload(tool string) map[string]any {
	return map[string]any{
		"success":  false,
		"disabled": true,
		"tool":     tool,
		"error":    "Kali 工具执行未启用：请显式设置环境变量 AIMY_TOOLS_ENABLE_KALI=1（任意命令执行另需 AIMY_TOOLS_ENABLE_KALI_EXEC=1）",
	}
}

var kaliKnownTools = []string{"nmap", "sqlmap", "tshark", "tcpdump", "ffuf", "gobuster", "nuclei", "nikto", "hydra", "whatweb", "wpscan", "msfconsole"}

func kaliToolPresence() map[string]bool {
	out := map[string]bool{}
	for _, name := range kaliKnownTools {
		_, err := exec.LookPath(name)
		out[name] = err == nil
	}
	return out
}

func runKaliCommand(ctx context.Context, exe string, argv []string, timeout time.Duration) (map[string]any, error) {
	path, err := exec.LookPath(exe)
	if err != nil {
		return map[string]any{
			"success": false, "exit_code": -1, "stdout": "", "stderr": "",
			"error": "工具未找到: " + exe,
		}, nil
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, path, argv...)
	stdout := &boundedBuffer{limit: 300 << 10}
	stderr := &boundedBuffer{limit: 32 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()
	exitCode := 0
	success := runErr == nil
	errMsg := ""
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
		if cctx.Err() == context.DeadlineExceeded {
			errMsg = "timeout"
		} else {
			errMsg = sanitizePreview(runErr.Error(), 200)
		}
	}
	return map[string]any{
		"success":   success,
		"exit_code": exitCode,
		"stdout":    stdout.String(),
		"stderr":    stderr.String(),
		"timed_out": cctx.Err() == context.DeadlineExceeded,
		"error":     errMsg,
	}, nil
}

func kaliTimeout(args callArgs, def int) time.Duration {
	sec := def
	if args.has("kali_timeout") {
		sec = int(args.intv("kali_timeout", int64(def)))
	}
	return time.Duration(clampInt(sec, 5, 300)) * time.Second
}

var kaliParamRe = regexp.MustCompile(`^[A-Za-z0-9_.\[\]][A-Za-z0-9_.\-\[\]]{0,63}$`)
var kaliDbmsRe = regexp.MustCompile(`^[A-Za-z0-9_.+][A-Za-z0-9 _.+-]{0,39}$`)
var kaliPathRe = regexp.MustCompile(`^[A-Za-z0-9_./\\:][A-Za-z0-9_./\\:-]{0,299}$`)
var kaliExtRe = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9,._-]{0,119}$`)
var kaliTargetRe = regexp.MustCompile(`^[A-Za-z0-9_.:\[\]][A-Za-z0-9_.:\[\]-]{0,252}$`)
var kaliModuleRe = regexp.MustCompile(`^[A-Za-z0-9_/.][A-Za-z0-9_/.-]{0,139}$`)
var kaliTokenRe = regexp.MustCompile(`^[A-Za-z0-9_.@][A-Za-z0-9_.@-]{0,79}$`)

func kaliURLArg(c callArgs) (string, error) {
	raw, err := c.reqStr("url")
	if err != nil {
		return "", err
	}
	u, err := validateHTTPURL(raw)
	if err != nil {
		return "", invalidArgs("无效的 URL")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func kaliSqlmapRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("sqlmap"), nil
	}
	rawURL, err := kaliURLArg(args)
	if err != nil {
		return nil, err
	}
	param := strings.TrimSpace(args.str("param", "id"))
	if param == "" {
		param = "id"
	}
	if !kaliParamRe.MatchString(param) {
		return nil, invalidArgs("param 含非法字符")
	}
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	target := rawURL + sep + param + "=1"
	argv := []string{"-u", target, "--batch", "--time-sec=3", "--level=3", "--risk=2", "--random-agent", "--flush-session"}
	dbms := strings.TrimSpace(args.str("dbms", ""))
	if dbms != "" {
		if !kaliDbmsRe.MatchString(dbms) {
			return nil, invalidArgs("dbms 含非法字符")
		}
		argv = append(argv, "--dbms="+dbms)
	}
	if args.boolv("dump") {
		argv = append(argv, "--dump-all", "--threads=4")
	}
	out, err := runKaliCommand(ctx, "sqlmap", argv, kaliTimeout(args, 300))
	if err != nil {
		return nil, err
	}
	stdout := fmt.Sprint(out["stdout"])
	lower := strings.ToLower(stdout)
	lower = strings.ReplaceAll(lower, "[info] ", "")
	vulnerable := strings.Contains(stdout, "is vulnerable") || strings.Contains(stdout, "got a refresh") || strings.Contains(stdout, "Parameter:") && strings.Contains(stdout, "Type:")
	if strings.Contains(lower, "all tested parameters") && strings.Contains(lower, "not injectable") {
		vulnerable = false
	}
	dbmsFound := ""
	reTech := regexp.MustCompile(`(?i)web application technology:\s*(.+?)(?:\n|$)`)
	if m := reTech.FindStringSubmatch(stdout); len(m) > 1 {
		dbmsFound = strings.TrimSpace(m[1])
	}
	technique := ""
	reType := regexp.MustCompile(`(?i)Type:\s*(.+?)(?:\n|$)`)
	if m := reType.FindStringSubmatch(stdout); len(m) > 1 {
		technique = strings.TrimSpace(m[1])
	}
	injected := ""
	injectionType := ""
	reParam := regexp.MustCompile(`Parameter:\s*(\w+)\s+\((.+?)\)`)
	if m := reParam.FindStringSubmatch(stdout); len(m) > 2 {
		injected = m[1]
		injectionType = m[2]
	}
	rawOut := stdout
	if len(rawOut) > 4000 {
		rawOut = rawOut[len(rawOut)-4000:]
	}
	return map[string]any{
		"vulnerable":     vulnerable,
		"tool":           "sqlmap",
		"dbms":           dbmsFound,
		"technique":      technique,
		"injected_param": injected,
		"injection_type": injectionType,
		"error":          nilIfEmpty(fmt.Sprint(out["error"])),
		"stdout":         stdout,
		"stderr":         fmt.Sprint(out["stderr"]),
		"raw_output":     rawOut,
		"exit_code":      out["exit_code"],
	}, nil
}

func nilIfEmpty(s string) any {
	if s == "" || s == "<nil>" {
		return nil
	}
	return s
}

func kaliNmapRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("nmap"), nil
	}
	targetRaw := ""
	if args.has("target") {
		targetRaw = args.str("target", "")
	} else if args.has("url") {
		targetRaw = args.str("url", "")
	}
	target := cleanHostInput(targetRaw)
	if target == "" || !kaliTargetRe.MatchString(target) {
		return nil, invalidArgs("无效的 target")
	}
	fast := args.boolv("fast")
	if !args.has("fast") && !args.boolv("full") {
		fast = true
	}
	argv := []string{"-T4", "--open", "-oG", "-"}
	if args.boolv("full") {
		argv = []string{"-sV", "-sC", "-T4", "--open", "-oG", "-"}
		ports := strings.TrimSpace(args.str("ports", "21,22,80,443,3306,6379,8080,8443,9200,27017"))
		parsed, perr := parsePortSpec(ports)
		if perr != nil || len(parsed) == 0 {
			return nil, invalidArgs("ports 格式无效")
		}
		argv = append(argv, "-p", joinPorts(parsed))
	} else if p := strings.TrimSpace(args.str("ports", "")); p != "" {
		parsed, perr := parsePortSpec(p)
		if perr != nil || len(parsed) == 0 {
			return nil, invalidArgs("ports 格式无效")
		}
		argv = append(argv, "-p", joinPorts(parsed))
	} else if fast {
		argv = append(argv, "-F")
	}
	argv = append(argv, target)
	out, err := runKaliCommand(ctx, "nmap", argv, kaliTimeout(args, 300))
	if err != nil {
		return nil, err
	}
	stdout := fmt.Sprint(out["stdout"])
	ports := []map[string]any{}
	rePort := regexp.MustCompile(`(\d+)/(open\|filtered|open|closed|filtered)/(tcp|udp)`)
	for _, line := range strings.Split(stdout, "\n") {
		if !strings.Contains(line, "/open/") && !strings.Contains(line, "/open|") {
			continue
		}
		fields := strings.Fields(line)
		for _, field := range fields {
			if m := rePort.FindStringSubmatch(field); len(m) >= 4 {
				portNum, _ := strconv.Atoi(m[1])
				ports = append(ports, map[string]any{"port": portNum, "state": m[2], "protocol": m[3]})
			}
		}
	}
	return map[string]any{
		"success":    out["success"],
		"tool":       "nmap",
		"target":     target,
		"ports":      ports,
		"port_count": len(ports),
		"stdout":     stdout,
		"stderr":     fmt.Sprint(out["stderr"]),
		"exit_code":  out["exit_code"],
		"error":      nilIfEmpty(fmt.Sprint(out["error"])),
	}, nil
}

func joinPorts(ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(p))
	}
	return strings.Join(parts, ",")
}

func kaliFfufRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("ffuf"), nil
	}
	rawURL, err := kaliURLArg(args)
	if err != nil {
		return nil, err
	}
	target := rawURL
	if !strings.Contains(target, "FUZZ") {
		target = strings.TrimRight(target, "/") + "/FUZZ"
	}
	wordlist := strings.TrimSpace(args.str("wordlist", "/usr/share/wordlists/dirb/common.txt"))
	if !kaliPathRe.MatchString(wordlist) {
		return nil, invalidArgs("wordlist 路径含非法字符")
	}
	threads := clampInt(int(args.intv("threads", 50)), 1, 200)
	argv := []string{"-u", target, "-w", wordlist, "-mc", "200,204,301,302,401,403", "-t", strconv.Itoa(threads), "-noninteractive", "-s"}
	if ext := strings.TrimSpace(args.str("extensions", "")); ext != "" {
		if !kaliExtRe.MatchString(ext) {
			return nil, invalidArgs("extensions 含非法字符")
		}
		argv = append(argv, "-e", ext)
	}
	out, err := runKaliCommand(ctx, "ffuf", argv, kaliTimeout(args, 300))
	if err != nil {
		return nil, err
	}
	stdout := fmt.Sprint(out["stdout"])
	results := []string{}
	for _, line := range strings.Split(stdout, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "Status:") || strings.Contains(trimmed, "[Status:") {
			results = append(results, sanitizePreview(trimmed, 300))
		}
	}
	return map[string]any{
		"success": out["success"], "tool": "ffuf", "url": target,
		"results": results, "found": len(results), "stdout": stdout,
		"stderr": fmt.Sprint(out["stderr"]), "exit_code": out["exit_code"],
		"error": nilIfEmpty(fmt.Sprint(out["error"])),
	}, nil
}

func kaliGobusterRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("gobuster"), nil
	}
	rawURL, err := kaliURLArg(args)
	if err != nil {
		return nil, err
	}
	wordlist := strings.TrimSpace(args.str("wordlist", "/usr/share/wordlists/dirb/common.txt"))
	if !kaliPathRe.MatchString(wordlist) {
		return nil, invalidArgs("wordlist 路径含非法字符")
	}
	ext := strings.TrimSpace(args.str("extensions", "php,txt,zip,bak,html"))
	if !kaliExtRe.MatchString(ext) {
		return nil, invalidArgs("extensions 含非法字符")
	}
	threads := clampInt(int(args.intv("threads", 30)), 1, 200)
	argv := []string{"dir", "-u", rawURL, "-w", wordlist, "-t", strconv.Itoa(threads), "-q", "--no-error"}
	if ext != "" {
		argv = append(argv, "-x", ext)
	}
	out, err := runKaliCommand(ctx, "gobuster", argv, kaliTimeout(args, 300))
	if err != nil {
		return nil, err
	}
	stdout := fmt.Sprint(out["stdout"])
	results := []string{}
	for _, line := range strings.Split(stdout, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "===============================================================") {
			results = append(results, sanitizePreview(trimmed, 300))
		}
		if len(results) >= 500 {
			break
		}
	}
	return map[string]any{
		"success": out["success"], "tool": "gobuster", "url": rawURL,
		"results": results, "found": len(results), "stdout": stdout,
		"stderr": fmt.Sprint(out["stderr"]), "exit_code": out["exit_code"],
		"error": nilIfEmpty(fmt.Sprint(out["error"])),
	}, nil
}

func kaliNucleiRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("nuclei"), nil
	}
	rawURL, err := kaliURLArg(args)
	if err != nil {
		return nil, err
	}
	sev := strings.TrimSpace(args.str("severity", "medium,high,critical"))
	allowed := map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true, "unknown": true}
	parts := []string{}
	for _, s := range strings.Split(strings.ToLower(sev), ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !allowed[s] {
			return nil, invalidArgs("severity 含无效值（允许 info,low,medium,high,critical,unknown）")
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		parts = []string{"medium", "high", "critical"}
	}
	argv := []string{"-u", rawURL, "-severity", strings.Join(parts, ","), "-silent", "-no-color"}
	out, err := runKaliCommand(ctx, "nuclei", argv, kaliTimeout(args, 300))
	if err != nil {
		return nil, err
	}
	stdout := fmt.Sprint(out["stdout"])
	lines := []string{}
	for _, l := range strings.Split(stdout, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			lines = append(lines, sanitizePreview(t, 400))
		}
		if len(lines) >= 500 {
			break
		}
	}
	return map[string]any{
		"success": out["success"], "tool": "nuclei", "url": rawURL,
		"findings": lines, "findings_count": len(lines), "stdout": stdout,
		"stderr": fmt.Sprint(out["stderr"]), "exit_code": out["exit_code"],
		"error": nilIfEmpty(fmt.Sprint(out["error"])),
	}, nil
}

func kaliNiktoRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("nikto"), nil
	}
	rawURL, err := kaliURLArg(args)
	if err != nil {
		return nil, err
	}
	maxTime := clampInt(int(args.intv("max_time", 60)), 5, 600)
	argv := []string{"-h", rawURL, "-maxtime", strconv.Itoa(maxTime) + "s", "-nointeractive", "-ask", "no"}
	out, err := runKaliCommand(ctx, "nikto", argv, kaliTimeout(args, 300))
	if err != nil {
		return nil, err
	}
	stdout := fmt.Sprint(out["stdout"])
	findings := []string{}
	for _, l := range strings.Split(stdout, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "+ ") {
			findings = append(findings, sanitizePreview(t, 300))
		}
		if len(findings) >= 500 {
			break
		}
	}
	return map[string]any{
		"success": out["success"], "tool": "nikto", "url": rawURL,
		"findings": findings, "findings_count": len(findings), "stdout": stdout,
		"stderr": fmt.Sprint(out["stderr"]), "exit_code": out["exit_code"],
		"error": nilIfEmpty(fmt.Sprint(out["error"])),
	}, nil
}

func kaliHydraRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("hydra"), nil
	}
	targetRaw, err := args.reqStr("target")
	if err != nil {
		return nil, err
	}
	target := cleanHostInput(targetRaw)
	if target == "" || !kaliTargetRe.MatchString(target) {
		return nil, invalidArgs("无效的 target")
	}
	service := strings.ToLower(strings.TrimSpace(args.str("service", "ssh")))
	sevices := map[string]bool{"ssh": true, "ftp": true, "http-get": true, "http-post-form": true, "rdp": true, "smb": true, "vnc": true, "mysql": true, "postgres": true, "mssql": true, "pop3": true, "imap": true, "telnet": true}
	if !sevices[service] {
		return nil, invalidArgs("service 不支持（ssh/ftp/http-get/http-post-form/rdp/smb/vnc/mysql/postgres/mssql/pop3/imap/telnet）")
	}
	user := strings.TrimSpace(args.str("user", ""))
	if user == "" || !kaliTokenRe.MatchString(user) {
		return nil, invalidArgs("hydra 需要合法的 user")
	}
	threads := clampInt(int(args.intv("threads", 4)), 1, 64)
	port := int(args.intv("port", 0))
	if port < 0 || port > 65535 {
		return nil, invalidArgs("port 必须在 0-65535 之间")
	}
	argv := []string{"-t", strconv.Itoa(threads), "-f", "-l", user, "-P", "/usr/share/wordlists/rockyou.txt"}
	if port > 0 {
		argv = append(argv, "-s", strconv.Itoa(port))
	}
	argv = append(argv, target, service)
	out, err := runKaliCommand(ctx, "hydra", argv, kaliTimeout(args, 300))
	if err != nil {
		return nil, err
	}
	stdout := fmt.Sprint(out["stdout"])
	found := strings.Contains(stdout, "host:") && strings.Contains(stdout, "password:")
	return map[string]any{
		"success": out["success"], "tool": "hydra", "target": target, "service": service,
		"credentials_found": found, "stdout": stdout, "stderr": fmt.Sprint(out["stderr"]),
		"exit_code": out["exit_code"], "error": nilIfEmpty(fmt.Sprint(out["error"])),
	}, nil
}

func kaliWhatwebRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("whatweb"), nil
	}
	targetRaw := args.str("target", args.str("url", ""))
	raw := strings.TrimSpace(targetRaw)
	if raw == "" {
		return nil, invalidArgs("需要 target")
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		u, err := validateHTTPURL(raw)
		if err != nil {
			return nil, invalidArgs("无效的 URL")
		}
		raw = strings.TrimRight(u.String(), "/")
	} else {
		raw = cleanHostInput(raw)
		if raw == "" || !kaliTargetRe.MatchString(raw) {
			return nil, invalidArgs("无效的 target")
		}
	}
	argv := []string{"--no-errors", "--color=never", "-a", "3", raw}
	out, err := runKaliCommand(ctx, "whatweb", argv, kaliTimeout(args, 120))
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"success": out["success"], "tool": "whatweb", "target": raw,
		"stdout": fmt.Sprint(out["stdout"]), "stderr": fmt.Sprint(out["stderr"]),
		"exit_code": out["exit_code"], "error": nilIfEmpty(fmt.Sprint(out["error"])),
	}, nil
}

func kaliWpscanRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("wpscan"), nil
	}
	rawURL, err := kaliURLArg(args)
	if err != nil {
		return nil, err
	}
	enable := true
	if args.has("enumerate") {
		enable = args.boolv("enumerate")
	}
	argv := []string{"--url", rawURL, "--no-banner", "--random-user-agent", "--disable-tls-checks"}
	if enable {
		argv = append(argv, "--enumerate", "vp,vt,u")
	}
	out, err := runKaliCommand(ctx, "wpscan", argv, kaliTimeout(args, 300))
	if err != nil {
		return nil, err
	}
	stdout := fmt.Sprint(out["stdout"])
	return map[string]any{
		"success": out["success"], "tool": "wpscan", "url": rawURL,
		"vulnerable": strings.Contains(stdout, "[!]") || strings.Contains(stdout, "Vulnerability"),
		"stdout":     stdout, "stderr": fmt.Sprint(out["stderr"]),
		"exit_code": out["exit_code"], "error": nilIfEmpty(fmt.Sprint(out["error"])),
	}, nil
}

func kaliMsfconsoleRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("msfconsole"), nil
	}
	targetRaw, err := args.reqStr("target")
	if err != nil {
		return nil, err
	}
	target := cleanHostInput(targetRaw)
	if target == "" || !kaliTargetRe.MatchString(target) {
		return nil, invalidArgs("无效的 target")
	}
	module := strings.TrimSpace(args.str("module", ""))
	if module == "" || !kaliModuleRe.MatchString(module) {
		return nil, invalidArgs("msfconsole 需要合法的 module（如 exploit/unix/ftp/vsftpd_234_backdoor）")
	}
	rport := int(args.intv("rport", 80))
	lport := int(args.intv("lport", 4444))
	if rport < 1 || rport > 65535 || lport < 1 || lport > 65535 {
		return nil, invalidArgs("rport/lport 必须在 1-65535 之间")
	}
	payload := strings.TrimSpace(args.str("payload", ""))
	if payload != "" && !kaliModuleRe.MatchString(payload) {
		return nil, invalidArgs("payload 含非法字符")
	}
	lhost := strings.TrimSpace(args.str("lhost", ""))
	if lhost != "" && !kaliTargetRe.MatchString(lhost) {
		return nil, invalidArgs("lhost 含非法字符")
	}
	parts := []string{
		"use " + module,
		"set RHOSTS " + target,
		"set RPORT " + strconv.Itoa(rport),
	}
	if args.boolv("ssl") {
		parts = append(parts, "set SSL true")
	}
	if payload != "" {
		parts = append(parts, "set PAYLOAD "+payload)
	}
	if lhost != "" {
		parts = append(parts, "set LHOST "+lhost)
		parts = append(parts, "set LPORT "+strconv.Itoa(lport))
	}
	parts = append(parts, "run", "exit -y")
	argv := []string{"-q", "-x", strings.Join(parts, "; ")}
	out, err := runKaliCommand(ctx, "msfconsole", argv, kaliTimeout(args, 300))
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"success": out["success"], "tool": "msfconsole", "target": target, "module": module,
		"stdout": fmt.Sprint(out["stdout"]), "stderr": fmt.Sprint(out["stderr"]),
		"exit_code": out["exit_code"], "error": nilIfEmpty(fmt.Sprint(out["error"])),
	}, nil
}

func kaliAutoexploitRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("autoexploit"), nil
	}
	rawURL, err := kaliURLArg(args)
	if err != nil {
		return nil, err
	}
	vulnType := strings.ToLower(strings.TrimSpace(args.str("vuln_type", "")))
	switch vulnType {
	case "sqli":
		sub := cloneCallArgs(args)
		sub["url"] = rawURL
		res, rerr := kaliSqlmapRun(ctx, sub)
		if rerr != nil {
			return nil, rerr
		}
		if m, ok := res.(map[string]any); ok {
			m["tool_used"] = "sqlmap"
		}
		return res, nil
	case "http":
		sub := cloneCallArgs(args)
		sub["url"] = rawURL
		res, rerr := kaliNiktoRun(ctx, sub)
		if rerr != nil {
			return nil, rerr
		}
		if m, ok := res.(map[string]any); ok {
			m["tool_used"] = "nikto"
		}
		return res, nil
	case "wordpress":
		sub := cloneCallArgs(args)
		sub["url"] = rawURL
		res, rerr := kaliWpscanRun(ctx, sub)
		if rerr != nil {
			return nil, rerr
		}
		if m, ok := res.(map[string]any); ok {
			m["tool_used"] = "wpscan"
		}
		return res, nil
	case "service":
		sub := cloneCallArgs(args)
		sub["target"] = cleanHostInput(rawURL)
		sub["full"] = true
		res, rerr := kaliNmapRun(ctx, sub)
		if rerr != nil {
			return nil, rerr
		}
		if m, ok := res.(map[string]any); ok {
			m["tool_used"] = "nmap"
		}
		return res, nil
	case "cmdi", "xss", "lfi", "ssrf":
		sub := cloneCallArgs(args)
		sub["url"] = rawURL
		res, rerr := kaliNucleiRun(ctx, sub)
		if rerr != nil {
			return nil, rerr
		}
		if m, ok := res.(map[string]any); ok {
			m["tool_used"] = "nuclei"
			m["vuln_type"] = vulnType
		}
		return res, nil
	default:
		return nil, invalidArgs("vuln_type 必须是 sqli/cmdi/xss/lfi/ssrf/http/service/wordpress 之一")
	}
}

func kaliConnectRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("connect"), nil
	}
	return map[string]any{
		"success": true, "enabled": true, "local": true, "remote_configured": false,
		"exec_enabled": kaliExecEnabled(),
		"tools":        kaliToolPresence(),
	}, nil
}

func kaliListToolsRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("list-tools"), nil
	}
	presence := kaliToolPresence()
	available := []string{}
	for _, n := range kaliKnownTools {
		if presence[n] {
			available = append(available, n)
		}
	}
	return map[string]any{"success": true, "tools": presence, "available": available, "count": len(available)}, nil
}

func kaliExecRun(ctx context.Context, args callArgs) (any, error) {
	if !kaliEnabled() {
		return kaliDisabledPayload("exec"), nil
	}
	if !kaliExecEnabled() {
		return map[string]any{
			"success": false, "disabled": true, "tool": "exec",
			"error": "任意命令执行默认关闭：需同时设置 AIMY_TOOLS_ENABLE_KALI=1 与 AIMY_TOOLS_ENABLE_KALI_EXEC=1",
		}, nil
	}
	cmdStr, err := args.reqStr("cmd")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cmdStr) == "" {
		return nil, invalidArgs("cmd 不能为空")
	}
	if len(cmdStr) > 2000 || strings.ContainsAny(cmdStr, "\x00\r\n") {
		return nil, invalidArgs("cmd 过长或包含控制字符")
	}
	timeout := kaliTimeout(args, 120)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(cctx, "cmd", "/C", cmdStr)
	} else {
		cmd = exec.CommandContext(cctx, "/bin/sh", "-c", cmdStr)
	}
	stdout := &boundedBuffer{limit: 300 << 10}
	stderr := &boundedBuffer{limit: 32 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()
	exitCode := 0
	success := runErr == nil
	errMsg := ""
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
		if cctx.Err() == context.DeadlineExceeded {
			errMsg = "timeout"
		} else {
			errMsg = sanitizePreview(runErr.Error(), 200)
		}
	}
	return map[string]any{
		"success": success, "exit_code": exitCode,
		"stdout": stdout.String(), "stderr": stderr.String(),
		"timed_out": cctx.Err() == context.DeadlineExceeded, "error": nilIfEmpty(errMsg),
	}, nil
}

func kaliContainerRun(ctx context.Context, args callArgs) (any, error) {
	sub, err := args.reqStr("subcommand")
	if err != nil {
		return nil, err
	}
	sub = strings.ToLower(strings.TrimSpace(sub))
	subArgs := cloneCallArgs(args)
	delete(subArgs, "subcommand")
	switch sub {
	case "exec":
		return kaliExecRun(ctx, subArgs)
	case "connect":
		return kaliConnectRun(ctx, subArgs)
	case "list-tools", "list_tools":
		return kaliListToolsRun(ctx, subArgs)
	case "sqlmap":
		return kaliSqlmapRun(ctx, subArgs)
	case "nmap":
		return kaliNmapRun(ctx, subArgs)
	case "ffuf":
		return kaliFfufRun(ctx, subArgs)
	case "gobuster":
		return kaliGobusterRun(ctx, subArgs)
	case "nuclei":
		return kaliNucleiRun(ctx, subArgs)
	case "nikto":
		return kaliNiktoRun(ctx, subArgs)
	case "hydra":
		return kaliHydraRun(ctx, subArgs)
	case "whatweb":
		return kaliWhatwebRun(ctx, subArgs)
	case "wpscan":
		return kaliWpscanRun(ctx, subArgs)
	case "msfconsole":
		return kaliMsfconsoleRun(ctx, subArgs)
	case "autoexploit":
		return kaliAutoexploitRun(ctx, subArgs)
	default:
		return nil, invalidArgs("未知 kali 子命令: " + sanitizePreview(sub, 40))
	}
}

// --- code audit -------------------------------------------------------------

type auditRule struct {
	id       string
	severity string
	cwe      string
	rec      string
	patterns []*regexp.Regexp
}

type auditLang struct {
	name  string
	rules []auditRule
}

func mustPatterns(pats ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(pats))
	for _, p := range pats {
		out = append(out, regexp.MustCompile(p))
	}
	return out
}

var codeAuditLangs map[string]auditLang

func init() {
	codeAuditLangs = map[string]auditLang{
		".php": {name: "PHP", rules: []auditRule{
			{"SQL_INJECTION", "critical", "CWE-89", "Use prepared statements (PDO) instead of string concatenation", mustPatterns(
				`(?:mysql|mysqli|pgsql|sqlite|oci)_query\s*\(\s*\$`,
				`\$.*->query\s*\(\s*\$`,
				`SELECT\s+.*\s+FROM\s+.*\$\s*\{?\s*`,
				`WHERE\s+.*=\s*\$_\s*(?:GET|POST|REQUEST|SERVER)`,
				`pg_query\s*\(\s*\$`,
			)},
			{"COMMAND_INJECTION", "critical", "CWE-78", "Avoid shell functions with user input; use escapeshellarg() if unavoidable", mustPatterns(
				`shell_exec\s*\(\s*\$`, `\bexec\s*\(\s*\$`, `\bsystem\s*\(\s*\$`, `passthru\s*\(\s*\$`,
				`popen\s*\(\s*\$`, "`\\s*\\$", `\beval\s*\(\s*\$`, `\bassert\s*\(\s*\$`,
			)},
			{"FILE_OPERATION", "high", "CWE-98", "Validate and sanitize file paths; avoid direct user input in file operations", mustPatterns(
				`include\s*\(\s*\$`, `require\s*\(\s*\$`, `include_once\s*\(\s*\$`, `require_once\s*\(\s*\$`,
				`fopen\s*\(\s*\$`, `file_get_contents\s*\(\s*\$`, `unlink\s*\(\s*\$`, `file_put_contents\s*\(\s*\$`,
			)},
			{"XSS", "high", "CWE-79", "Use htmlspecialchars() with ENT_QUOTES for all output", mustPatterns(
				`echo\s+\$_\s*(?:GET|POST|REQUEST|SERVER)`, `print\s+\$_\s*(?:GET|POST|REQUEST|SERVER)`,
				`echo\s+\$[a-zA-Z_][a-zA-Z0-9_]*\s*(?:\?|\.|;|$)`,
			)},
			{"DESERIALIZATION", "critical", "CWE-502", "Use json_decode() instead of unserialize() for untrusted data", mustPatterns(
				`unserialize\s*\(\s*\$`,
			)},
			{"SSRF", "high", "CWE-918", "Validate URLs against allowlist; block internal IP ranges", mustPatterns(
				`curl_exec\s*\(\s*\$`, `file_get_contents\s*\(\s*\$`, `fsockopen\s*\(\s*\$`,
			)},
		}},
		".java": {name: "Java", rules: []auditRule{
			{"SQL_INJECTION", "critical", "CWE-89", "Use prepared statements (PreparedStatement) with parameterized queries", mustPatterns(
				`Statement\s+\w+\s*=\s*.*\+`, `createStatement\s*\(\s*\)\s*.*execute`,
				`\.exec(?:ute)?Query\s*\(\s*"[^"]*\+\s*\w`, `@Query\s*\(\s*value\s*=\s*"[^"]*:\s*\)`,
			)},
			{"COMMAND_INJECTION", "critical", "CWE-78", "Avoid Runtime.exec() with user input; use ProcessBuilder with safe args", mustPatterns(
				`Runtime\.getRuntime\(\)\.exec\s*\(`, `ProcessBuilder\s*\([^)]*\$?\w*\s*\+`,
			)},
			{"DESERIALIZATION", "critical", "CWE-502", "Validate serialized data; use safe deserialization libraries", mustPatterns(
				`ObjectInputStream\s*`, `readObject\s*\(`, `XMLDecoder\s*\(`, `SnakeYAML.*load\s*\(`, `Jackson.*enableDefaultTyping`,
			)},
			{"XXE", "high", "CWE-611", "Disable external entity processing", mustPatterns(
				`DocumentBuilderFactory\.newInstance\s*\(`, `SAXParser`, `SAXReader`, `XMLReader`, `javax\.xml\.parsers`,
			)},
			{"PATH_TRAVERSAL", "high", "CWE-22", "Canonicalize and validate paths; block '..' sequences", mustPatterns(
				`new\s+File\s*\(\s*\$?\w*\s*\+`, `getAbsolutePath\s*\(`, `getCanonicalPath\s*\(`,
			)},
		}},
		".py": {name: "Python", rules: []auditRule{
			{"COMMAND_INJECTION", "critical", "CWE-78", "Use subprocess.run() with shell=False and argument lists", mustPatterns(
				`os\.system\s*\(`, `os\.popen\s*\(`, `subprocess\.call\s*\(.*shell=True`,
				`subprocess\.Popen\s*\(.*shell=True`, `\beval\s*\(`, `\bexec\s*\(`, `__import__\s*\(`, `pickle\.loads?\s*\(`,
			)},
			{"SQL_INJECTION", "critical", "CWE-89", "Use parameterized queries", mustPatterns(
				`execute\s*\(\s*f["']`, `execute\s*\(\s*["'][^"']*%[sd]`, `\.format\s*\(.*\)\s*.*execute`, `cursor\.execute\s*\(\s*["'][^"']*\+`,
			)},
			{"SSRF", "high", "CWE-918", "Validate URLs; block access to internal IP ranges", mustPatterns(
				`requests\.(?:get|post|put|patch)\s*\(\s*\w`, `urllib.*request.*urlopen\s*\(`, `httpx\.(?:get|post)\s*\(`,
			)},
			{"PATH_TRAVERSAL", "high", "CWE-22", "Use os.path.realpath() and validate resolved paths", mustPatterns(
				`open\s*\(\s*\w+\s*\+`, `open\s*\(\s*f["']`,
			)},
		}},
		".js": {name: "JavaScript/Node", rules: []auditRule{
			{"COMMAND_INJECTION", "critical", "CWE-78", "Use execFile() instead of exec(); avoid shell: true", mustPatterns(
				`exec\s*\(\s*`+"`", `execSync\s*\(\s*`+"`", `spawn\s*\(\s*.*shell:\s*true`, `\beval\s*\(`, `Function\s*\(`,
			)},
			{"SQL_INJECTION", "critical", "CWE-89", "Use parameterized queries with ? placeholders", mustPatterns(
				`\.query\s*\(\s*`+"`", `\.query\s*\(\s*["'][^"']*\+`,
			)},
			{"SSRF", "high", "CWE-918", "Validate URLs against allowlist", mustPatterns(
				`axios\.(?:get|post)\s*\(`, `fetch\s*\(\s*\w`, `request\s*\(\s*\{.*uri|url`, `got\s*\(`,
			)},
			{"PROTOTYPE_POLLUTION", "high", "CWE-1321", "Use Object.create(null) or Object.freeze() on prototypes", mustPatterns(
				`merge\s*\(\s*\{`, `assign\s*\(\s*\{\s*,\s*\w`, `clone\s*\(\s*\w`, `\["__proto__"\]`, `\["constructor"\]`,
			)},
		}},
		".cs": {name: "C#", rules: []auditRule{
			{"SQL_INJECTION", "critical", "CWE-89", "Use parameterized SQL (SqlCommand with Parameters.Add)", mustPatterns(
				`\.Query\s*<\s*>\s*\(\s*\$?\w+\s*\+`, `SqlCommand\s*\([^)]*\+`, `\.ExecuteQuery\s*\([^)]*\+`, `\.FromSqlRaw\s*\(`,
			)},
			{"DESERIALIZATION", "critical", "CWE-502", "Use Newtonsoft.Json with SerializationBinder or System.Text.Json", mustPatterns(
				`BinaryFormatter\.Deserialize`, `SoapFormatter\.Deserialize`, `JavaScriptSerializer\.Deserialize`, `TypeNameHandling\.(?:All|Auto|Objects|Arrays)`,
			)},
			{"XXE", "high", "CWE-611", "Set XmlReaderSettings.DtdProcessing = DtdProcessing.Prohibit", mustPatterns(
				`XmlDocument\s*\(`, `XPathDocument\s*\(`, `XmlReader\.Create`,
			)},
			{"PATH_TRAVERSAL", "high", "CWE-22", "Use Path.GetFullPath() and verify it is within allowed directory", mustPatterns(
				`File\.ReadAllText\s*\([^)]*\+`, `File\.WriteAllText\s*\([^)]*\+`, `Path\.Combine\s*\([^)]*\+\s*\w`,
			)},
		}},
		".jsp": {name: "JSP", rules: []auditRule{
			{"EXPRESSION_LANGUAGE", "high", "CWE-917", "Use JSTL escape functions (fn:escapeXml) for user-controlled values in EL", mustPatterns(
				`\$\{param`, `\$\{request`, `\$\{session`, `\$\{cookie`, `\$\{header`,
			)},
		}},
	}
}

func codeAuditRun(ctx context.Context, args callArgs) (any, error) {
	rawPath, err := args.reqStr("path")
	if err != nil {
		return nil, err
	}
	resolved, err := resolveSafePath(rawPath)
	if err != nil {
		return nil, err
	}
	threads := clampInt(int(args.intv("threads", 4)), 1, 32)
	type auditFile struct {
		display string
		abs     string
	}
	files := []auditFile{}
	info, statErr := os.Stat(resolved)
	if statErr != nil {
		return nil, invalidArgs("路径不存在: " + sanitizePreview(rawPath, 120))
	}
	if info.IsDir() {
		_ = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if d.IsDir() {
				name := d.Name()
				if p != resolved && (name == "node_modules" || name == "vendor" || name == ".git" || name == "__pycache__") {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if _, ok := codeAuditLangs[ext]; !ok {
				return nil
			}
			if len(files) >= 5000 {
				return filepath.SkipAll
			}
			rel, rerr := filepath.Rel(resolved, p)
			if rerr != nil {
				rel = d.Name()
			}
			files = append(files, auditFile{display: filepath.ToSlash(filepath.Join(rawPath, rel)), abs: p})
			return nil
		})
	} else {
		ext := strings.ToLower(filepath.Ext(resolved))
		if _, ok := codeAuditLangs[ext]; ok {
			files = append(files, auditFile{display: filepath.ToSlash(rawPath), abs: resolved})
		}
	}
	type finding struct {
		File     string `json:"file"`
		Line     int    `json:"line"`
		Severity string `json:"severity"`
		Rule     string `json:"rule"`
		Snippet  string `json:"snippet"`
		CWE      string `json:"cwe"`
		Rec      string `json:"rec"`
	}
	findings := []finding{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	jobs := make(chan auditFile)
	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				ext := strings.ToLower(filepath.Ext(f.abs))
				lang := codeAuditLangs[ext]
				data, rerr := readSafeFile(f.abs, 2<<20)
				if rerr != nil {
					continue
				}
				lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
				local := []finding{}
				for _, rule := range lang.rules {
					for _, pat := range rule.patterns {
						for idx, line := range lines {
							if pat.MatchString(line) {
								local = append(local, finding{
									File: f.display, Line: idx + 1, Severity: rule.severity,
									Rule: rule.id, Snippet: sanitizePreview(strings.TrimSpace(line), 150),
									CWE: rule.cwe, Rec: rule.rec,
								})
								break
							}
						}
					}
				}
				if len(local) > 0 {
					mu.Lock()
					findings = append(findings, local...)
					mu.Unlock()
				}
			}
		}()
	}
	for _, f := range files {
		if ctx.Err() != nil {
			break
		}
		jobs <- f
	}
	close(jobs)
	wg.Wait()
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].Rule != findings[j].Rule {
			return findings[i].Rule < findings[j].Rule
		}
		return findings[i].Snippet < findings[j].Snippet
	})
	bySeverity := map[string]int{}
	byType := map[string]int{}
	for _, f := range findings {
		bySeverity[f.Severity]++
		byType[f.Rule]++
	}
	return map[string]any{
		"files_scanned":  len(files),
		"total_findings": len(findings),
		"by_severity":    bySeverity,
		"by_type":        byType,
		"findings":       findings,
	}, nil
}

// --- binary analysis --------------------------------------------------------

var dangerousImports = map[string][]string{
	"kernel32.dll": {"CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx", "SetWindowsHookEx", "CreateToolhelp32Snapshot", "OpenProcess", "ReadProcessMemory", "QueueUserAPC", "NtUnmapViewOfSection"},
	"ntdll.dll":    {"NtCreateThreadEx", "NtQueryInformationProcess", "NtOpenProcess", "NtAllocateVirtualMemory"},
	"ws2_32.dll":   {"socket", "connect", "send", "recv", "WSAStartup"},
	"wininet.dll":  {"InternetOpen", "InternetConnect", "HttpOpenRequest", "InternetReadFile"},
	"urlmon.dll":   {"URLDownloadToFile", "URLDownloadToCacheFile"},
	"advapi32.dll": {"CreateService", "StartService", "OpenSCManager", "RegSetValueEx", "CryptAcquireContext"},
	"libc.so":      {"system", "execve", "popen", "fork", "ptrace"},
	"libcrypto.so": {"RSA_private_decrypt", "EVP_DecryptFinal"},
}

var suspiciousStringPatterns = []struct {
	re    *regexp.Regexp
	label string
}{
	{regexp.MustCompile(`http[s]?://\d+\.\d+\.\d+\.\d+`), "hardcoded_ip_url"},
	{regexp.MustCompile(`(?:cmd|powershell|bash|sh)\s+-[ec]`), "shell_command"},
	{regexp.MustCompile(`(?:SELECT|INSERT|UPDATE|DELETE)\s+`), "sql_query"},
	{regexp.MustCompile(`AAAA(?:A{62}|.{60})`), "base64_shellcode"},
	{regexp.MustCompile(`(?:www\.|http://|https://)[a-z0-9.-]+\.(?:ru|cn|tk|ml|ga|cf)`), "suspicious_domain"},
	{regexp.MustCompile(`['"](?:admin|root|toor|backup)['"]\s*[:=]`), "credential_pattern"},
	{regexp.MustCompile(`\\\\[\w.]+\\[a-zA-Z]`), "unc_path"},
	{regexp.MustCompile(`\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+`), "ip_port"},
}

var knownPackers = []string{"UPX", "ASPACK", "MPRESS", "THEMIDA", "VMProtect", "Enigma", "Armadillo", "Obsidium", "EXECryptor", "ASProtect"}

func byteEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	entropy := 0.0
	total := float64(len(data))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

var asciiStringRe = regexp.MustCompile(`[\x20-\x7e]{6,}`)

func binaryStrings(data []byte) []struct {
	text   string
	offset int
} {
	matches := asciiStringRe.FindAllIndex(data, 60000)
	out := make([]struct {
		text   string
		offset int
	}, 0, len(matches))
	for _, m := range matches {
		s := string(data[m[0]:m[1]])
		if len(s) > 200 {
			s = s[:200]
		}
		out = append(out, struct {
			text   string
			offset int
		}{s, m[0]})
	}
	return out
}

func analyzeBinaryBytes(display string, data []byte) map[string]any {
	lower := bytes.ToLower(data)
	stringsFound := []map[string]any{}
	for _, s := range binaryStrings(data) {
		for _, pat := range suspiciousStringPatterns {
			if pat.re.MatchString(s.text) {
				stringsFound = append(stringsFound, map[string]any{"label": pat.label, "text": sanitizePreview(s.text, 100)})
				break
			}
		}
		if len(stringsFound) >= 50 {
			break
		}
	}
	suspiciousImports := []string{}
	packed := false
	packerName := ""
	for packer := range map[string]bool{"": true} {
		_ = packer
	}
	for _, packer := range knownPackers {
		if bytes.Contains(lower, []byte(strings.ToLower(packer))) {
			packed = true
			packerName = packer
			break
		}
	}
	formatType := ""
	arch := ""
	osType := ""
	protections := map[string]any{}
	sections := []map[string]any{}
	isPE := len(data) >= 2 && data[0] == 'M' && data[1] == 'Z'
	isELF := len(data) >= 4 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F'
	if isPE {
		formatType = "PE"
		osType = "Windows"
		if pf, err := pe.NewFile(bytes.NewReader(data)); err == nil {
			defer pf.Close()
			switch pf.Machine {
			case pe.IMAGE_FILE_MACHINE_I386:
				arch = "x86"
			case pe.IMAGE_FILE_MACHINE_AMD64:
				arch = "x64"
			case pe.IMAGE_FILE_MACHINE_ARM, pe.IMAGE_FILE_MACHINE_ARMNT:
				arch = "ARM"
			case pe.IMAGE_FILE_MACHINE_ARM64:
				arch = "ARM64"
			default:
				arch = "unknown"
			}
			fh := pf.FileHeader
			protections["dll"] = fh.Characteristics&pe.IMAGE_FILE_DLL != 0
			protections["system"] = fh.Characteristics&pe.IMAGE_FILE_SYSTEM != 0
			protections["relocs_stripped"] = fh.Characteristics&pe.IMAGE_FILE_RELOCS_STRIPPED != 0
			protections["executable"] = fh.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE != 0
			protections["large_address"] = fh.Characteristics&pe.IMAGE_FILE_LARGE_ADDRESS_AWARE != 0
			protections["aslr"] = fh.Characteristics&pe.IMAGE_FILE_RELOCS_STRIPPED == 0
			if oh, ok := pf.OptionalHeader.(*pe.OptionalHeader64); ok {
				protections["nx"] = oh.DllCharacteristics&pe.IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0
				protections["size_of_headers"] = oh.SizeOfHeaders
				protections["image_size"] = oh.SizeOfImage
			} else if oh, ok := pf.OptionalHeader.(*pe.OptionalHeader32); ok {
				protections["nx"] = oh.DllCharacteristics&pe.IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0
				protections["size_of_headers"] = oh.SizeOfHeaders
				protections["image_size"] = oh.SizeOfImage
			}
			for _, sec := range pf.Sections {
				sections = append(sections, map[string]any{
					"name": strings.TrimRight(sec.Name, "\x00"), "virtual_size": sec.VirtualSize,
					"virtual_address": fmt.Sprintf("0x%x", sec.VirtualAddress), "raw_size": sec.Size,
					"raw_offset": fmt.Sprintf("0x%x", sec.Offset),
					"executable": sec.Characteristics&0x20000000 != 0,
					"writable":   sec.Characteristics&0x80000000 != 0,
				})
			}
		}
		for dllName, apis := range dangerousImports {
			if strings.HasSuffix(dllName, ".so") {
				continue
			}
			if !bytes.Contains(lower, []byte(dllName)) {
				continue
			}
			for _, api := range apis {
				if bytes.Contains(lower, []byte(strings.ToLower(api))) {
					suspiciousImports = append(suspiciousImports, dllName+"!"+api)
				}
			}
		}
	} else if isELF {
		formatType = "ELF"
		if ef, err := elf.NewFile(bytes.NewReader(data)); err == nil {
			defer ef.Close()
			switch ef.Machine {
			case elf.EM_386:
				arch = "x86"
			case elf.EM_X86_64:
				arch = "x64"
			case elf.EM_ARM:
				arch = "ARM"
			case elf.EM_AARCH64:
				arch = "ARM64"
			default:
				arch = "unknown"
			}
			osType = ef.OSABI.String()
			nx := false
			for _, prog := range ef.Progs {
				if prog.Type == elf.PT_LOAD && prog.Flags&elf.PF_X != 0 {
					continue
				}
				if prog.Type == elf.PT_LOAD {
					nx = prog.Flags&elf.PF_W != 0
					break
				}
			}
			protections["nx"] = nx
			protections["relro"] = "NONE"
			if bytes.Contains(data, []byte("__rela_iplt")) {
				protections["relro"] = "FULL"
			} else if bytes.Contains(data, []byte("__rela")) {
				protections["relro"] = "PARTIAL"
			}
			protections["canary"] = bytes.Contains(data, []byte("__stack_chk_fail"))
			if idx := bytes.Index(data, []byte("GCC: (")); idx >= 0 {
				end := idx + 7 + 32
				if end > len(data) {
					end = len(data)
				}
				compiler := strings.ToValidUTF8(string(data[idx+6:end]), "?")
				protections["compiler"] = strings.TrimSpace(compiler)
			}
			for _, sec := range ef.Sections {
				sections = append(sections, map[string]any{
					"name": sec.Name, "virtual_size": sec.Size, "virtual_address": fmt.Sprintf("0x%x", sec.Addr),
					"raw_size": sec.FileSize, "raw_offset": fmt.Sprintf("0x%x", sec.Offset),
					"executable": sec.Flags&elf.SHF_EXECINSTR != 0,
					"writable":   sec.Flags&elf.SHF_WRITE != 0,
				})
			}
		}
		for dllName, apis := range dangerousImports {
			if !strings.HasSuffix(dllName, ".so") {
				continue
			}
			base := strings.TrimSuffix(dllName, ".so")
			if !bytes.Contains(lower, []byte(base)) {
				continue
			}
			for _, api := range apis {
				if bytes.Contains(data, []byte(api)) || bytes.Contains(lower, []byte(api)) {
					suspiciousImports = append(suspiciousImports, dllName+"!"+api)
				}
			}
		}
	} else {
		formatType = "Unknown"
	}
	if packed && packerName != "" {
		protections["packer"] = packerName
	}
	sort.Strings(suspiciousImports)
	if suspiciousImports == nil {
		suspiciousImports = []string{}
	}
	if stringsFound == nil {
		stringsFound = []map[string]any{}
	}
	if sections == nil {
		sections = []map[string]any{}
	}
	entropy := byteEntropy(data)
	if formatType == "ELF" && entropy > 7.5 {
		packed = true
	}
	importsOut := suspiciousImports
	if len(importsOut) > 10 {
		importsOut = importsOut[:10]
	}
	return map[string]any{
		"filepath":           display,
		"size":               len(data),
		"arch":               arch,
		"format":             formatType,
		"os":                 osType,
		"protections":        protections,
		"suspicious_imports": importsOut,
		"string_count":       len(stringsFound),
		"strings_found":      stringsFound,
		"sections":           sections,
		"packed":             packed,
		"entropy":            math.Round(entropy*100) / 100,
	}
}

func binaryScanRun(ctx context.Context, args callArgs) (any, error) {
	rawPath, err := args.reqStr("path")
	if err != nil {
		return nil, err
	}
	resolved, err := resolveSafePath(rawPath)
	if err != nil {
		return nil, err
	}
	info, statErr := os.Stat(resolved)
	if statErr != nil {
		return nil, invalidArgs("路径不存在: " + sanitizePreview(rawPath, 120))
	}
	binExts := map[string]bool{".exe": true, ".dll": true, ".sys": true, ".elf": true, ".bin": true, ".so": true, ".o": true}
	type binFile struct{ display, abs string }
	files := []binFile{}
	if info.IsDir() {
		_ = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil || ctx.Err() != nil {
				return nil
			}
			if d.IsDir() {
				n := d.Name()
				if p != resolved && (n == "node_modules" || n == ".git" || n == "__pycache__") {
					return filepath.SkipDir
				}
				return nil
			}
			if binExts[strings.ToLower(filepath.Ext(d.Name()))] {
				if len(files) >= 2000 {
					return filepath.SkipAll
				}
				rel, rerr := filepath.Rel(resolved, p)
				if rerr != nil {
					rel = d.Name()
				}
				files = append(files, binFile{display: filepath.ToSlash(filepath.Join(rawPath, rel)), abs: p})
			}
			return nil
		})
	} else {
		files = append(files, binFile{display: filepath.ToSlash(rawPath), abs: resolved})
	}
	threads := clampInt(int(args.intv("threads", 4)), 1, 32)
	results := []map[string]any{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	jobs := make(chan binFile)
	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				data, rerr := readSafeFile(f.abs, 4<<20)
				if rerr != nil || len(data) < 16 {
					continue
				}
				isMZ := data[0] == 'M' && data[1] == 'Z'
				isELF := data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F'
				if !isMZ && !isELF {
					ext := strings.ToLower(filepath.Ext(f.abs))
					if ext != ".exe" && ext != ".dll" && ext != ".sys" && ext != ".bin" {
						continue
					}
				}
				r := analyzeBinaryBytes(f.display, data)
				mu.Lock()
				results = append(results, r)
				mu.Unlock()
			}
		}()
	}
	for _, f := range files {
		if ctx.Err() != nil {
			break
		}
		jobs <- f
	}
	close(jobs)
	wg.Wait()
	sort.SliceStable(results, func(i, j int) bool { return fmt.Sprint(results[i]["filepath"]) < fmt.Sprint(results[j]["filepath"]) })
	suspicious := []map[string]any{}
	packedCount, importCount, highEntropy := 0, 0, 0
	for _, r := range results {
		if b, _ := r["packed"].(bool); b {
			packedCount++
		}
		if imps, ok := r["suspicious_imports"].([]string); ok && len(imps) > 0 {
			importCount++
		}
		if e, ok := r["entropy"].(float64); ok && e > 7.0 {
			highEntropy++
		}
		if p, _ := r["packed"].(bool); p || func() bool {
			imps, ok := r["suspicious_imports"].([]string)
			return ok && len(imps) > 0
		}() {
			suspicious = append(suspicious, r)
		}
	}
	if len(suspicious) > 10 {
		suspicious = suspicious[:10]
	}
	return map[string]any{
		"files_scanned":     len(files),
		"binaries_analyzed": len(results),
		"suspicious_count":  len(suspicious),
		"binaries":          results,
		"suspicious":        suspicious,
		"summary": map[string]any{
			"packed": packedCount, "has_suspicious_imports": importCount, "high_entropy": highEntropy,
		},
	}, nil
}

// --- mobile scan ------------------------------------------------------------

type mobileFinding struct {
	Category       string `json:"category"`
	Severity       string `json:"severity"`
	Title          string `json:"title"`
	Description    string `json:"description"`
	Recommendation string `json:"recommendation"`
	CWE            string `json:"cwe,omitempty"`
}

func mobileBySeverity(findings []mobileFinding) map[string]int {
	out := map[string]int{}
	for _, f := range findings {
		out[f.Severity]++
	}
	return out
}

func scanAndroidZip(resolved, display string) map[string]any {
	zr, err := zip.OpenReader(resolved)
	if err != nil {
		return map[string]any{"error": "Invalid APK file", "findings": []mobileFinding{}, "apk_path": display, "total_findings": 0}
	}
	defer zr.Close()
	manifest := ""
	dexCount := 0
	resourceCount := 0
	resources := []string{}
	for i, f := range zr.File {
		if i >= 50000 {
			break
		}
		name := f.Name
		if name == "AndroidManifest.xml" {
			if rc, rerr := f.Open(); rerr == nil {
				data, _ := io.ReadAll(io.LimitReader(rc, 2<<20))
				_ = rc.Close()
				manifest = string(data)
			}
		} else if strings.HasSuffix(name, ".dex") {
			dexCount++
		} else if strings.HasPrefix(name, "res/") {
			resourceCount++
			if len(resources) < 5000 {
				resources = append(resources, name)
			}
		}
	}
	findings := []mobileFinding{}
	add := func(cat, sev, title, desc, rec, cwe string) {
		findings = append(findings, mobileFinding{Category: cat, Severity: sev, Title: title, Description: desc, Recommendation: rec, CWE: cwe})
	}
	if strings.TrimSpace(manifest) == "" {
		add("manifest", "medium", "AndroidManifest.xml not readable", "Could not decode AndroidManifest.xml; may be binary encoded", "Use apktool to decode the manifest", "")
	} else {
		if strings.Contains(manifest, `android:allowBackup="true"`) || strings.Contains(manifest, "allowBackup=true") {
			add("backup", "high", "Backup Allowed", "android:allowBackup=true allows full app data backup via ADB", "Set android:allowBackup=false in AndroidManifest.xml", "CWE-312")
		}
		if strings.Contains(manifest, `android:debuggable="true"`) {
			add("debug", "high", "Debuggable App", "App is debuggable; debugger can attach and inspect runtime", "Remove android:debuggable or set to false for release builds", "CWE-489")
		}
		if n := strings.Count(manifest, `android:exported="true"`); n > 0 {
			add("components", "medium", fmt.Sprintf("%d Exported Components", n), "Components with exported=true can be launched by any app", "Set exported=false or implement proper permission checks", "CWE-926")
		}
		if strings.Contains(manifest, "http://") && !strings.Contains(manifest, "https://") {
			add("network", "critical", "Plain HTTP Usage", "App uses HTTP without HTTPS; all traffic is unencrypted", "Use HTTPS for all network communications", "CWE-319")
		}
		if strings.Contains(manifest, `android:usesCleartextTraffic="true"`) {
			add("network", "critical", "Cleartext Traffic Allowed", "usesCleartextTraffic=true allows unencrypted HTTP traffic", "Set android:usesCleartextTraffic=false", "CWE-319")
		}
		if strings.Contains(manifest, "setJavaScriptEnabled") {
			add("webview", "medium", "JavaScript Enabled in WebView", "WebView with JavaScript enabled may be vulnerable to XSS", "Disable JavaScript unless absolutely necessary; sanitize input", "CWE-79")
		}
		dangerous := []string{"READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "GET_TASKS", "SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE"}
		found := []string{}
		for _, perm := range dangerous {
			if strings.Contains(manifest, "android.permission."+perm+`"`) {
				found = append(found, perm)
			}
		}
		if len(found) > 0 {
			shown := found
			if len(shown) > 5 {
				shown = shown[:5]
			}
			add("permissions", "medium", "Dangerous Permissions: "+strings.Join(shown, ", "), fmt.Sprintf("App requests %d dangerous permissions", len(found)), "Review each permission; use runtime permission model", "CWE-250")
		}
		hasNS := false
		for _, rn := range resources {
			if strings.Contains(rn, "network_security") {
				hasNS = true
				break
			}
		}
		if !hasNS && !strings.Contains(manifest, "android:networkSecurityConfig") {
			add("network", "info", "No Network Security Config", "No network_security_config.xml found; default allows all CAs", "Add network_security_config.xml with certificate pinning", "CWE-295")
		}
	}
	if dexCount > 3 {
		add("obfuscation", "info", fmt.Sprintf("Multi-Dex App (%d .dex files)", dexCount), "Multiple DEX files may indicate code obfuscation/packing", "Verify with dex2jar or jadx", "")
	}
	bySev := map[string]any{}
	for k, v := range mobileBySeverity(findings) {
		bySev[k] = v
	}
	return map[string]any{
		"apk_path": display, "total_findings": len(findings), "by_severity": bySev,
		"findings": findings, "dex_count": dexCount, "resource_count": resourceCount,
	}
}

func scanIOSZip(resolved, display string) map[string]any {
	zr, err := zip.OpenReader(resolved)
	if err != nil {
		return map[string]any{"error": "Invalid IPA file", "findings": []mobileFinding{}, "ipa_path": display, "total_findings": 0}
	}
	defer zr.Close()
	plist := ""
	frameworks := []string{}
	seen := map[string]bool{}
	for i, f := range zr.File {
		if i >= 50000 {
			break
		}
		name := f.Name
		if strings.HasSuffix(name, ".plist") && strings.Contains(name, "Info") {
			if rc, rerr := f.Open(); rerr == nil {
				data, _ := io.ReadAll(io.LimitReader(rc, 2<<20))
				_ = rc.Close()
				plist = string(data)
			}
		}
		if strings.HasPrefix(name, "Payload/") && strings.Contains(name, "/Frameworks/") {
			parts := strings.Split(name, "/")
			fn := parts[len(parts)-1]
			if fn != "" && !seen[fn] && len(frameworks) < 500 {
				seen[fn] = true
				frameworks = append(frameworks, fn)
			}
		}
	}
	findings := []mobileFinding{}
	add := func(cat, sev, title, desc, rec, cwe string) {
		findings = append(findings, mobileFinding{Category: cat, Severity: sev, Title: title, Description: desc, Recommendation: rec, CWE: cwe})
	}
	if strings.Contains(plist, "NSAppTransportSecurity") && strings.Contains(plist, "NSAllowsArbitraryLoads") {
		idx := strings.Index(plist, "NSAllowsArbitraryLoads")
		segment := plist[idx:]
		if len(segment) > 80 {
			segment = segment[:80]
		}
		if strings.Contains(segment, "true") {
			add("network", "critical", "ATS Disabled (NSAllowsArbitraryLoads=true)", "App Transport Security bypassed; allows HTTP connections", "Remove NSAllowsArbitraryLoads or set specific exception domains", "CWE-319")
		}
	}
	if !strings.Contains(plist, "NSFileProtection") {
		add("data_storage", "high", "No File Protection", "NSFileProtection not configured; app data may be accessible on locked device", "Set NSFileProtection to NSFileProtectionComplete", "CWE-312")
	}
	for _, fw := range frameworks {
		for _, d := range []string{"JSPatch", "ReactNativeDev", "FLEX", "Cycript", "SSLKillSwitch"} {
			if strings.Contains(strings.ToLower(fw), strings.ToLower(d)) {
				add("framework", "high", d+" Detected", d+" framework found; may indicate jailbreak detection bypass or debug tools", "Remove debug frameworks from release builds", "")
			}
		}
	}
	hasUIWebView := strings.Contains(plist, "UIWebView")
	if !hasUIWebView {
		for _, fw := range frameworks {
			if strings.Contains(fw, "UIWebView") {
				hasUIWebView = true
				break
			}
		}
	}
	if hasUIWebView {
		add("webview", "high", "UIWebView Usage", "UIWebView is deprecated and lacks WKWebView security features", "Migrate from UIWebView to WKWebView", "CWE-79")
	}
	bySev := map[string]any{}
	for k, v := range mobileBySeverity(findings) {
		bySev[k] = v
	}
	return map[string]any{
		"ipa_path": display, "total_findings": len(findings), "by_severity": bySev,
		"findings": findings, "framework_count": len(frameworks),
	}
}

func mobileScanRun(ctx context.Context, args callArgs) (any, error) {
	rawPath, err := args.reqStr("path")
	if err != nil {
		return nil, err
	}
	resolved, err := resolveSafePath(rawPath)
	if err != nil {
		return nil, err
	}
	lower := strings.ToLower(rawPath)
	if strings.HasSuffix(lower, ".apk") || strings.HasSuffix(lower, ".ipa") {
		info, serr := os.Stat(resolved)
		if serr != nil {
			label := "APK"
			if strings.HasSuffix(lower, ".ipa") {
				label = "IPA"
			}
			return map[string]any{"error": label + " not found: " + rawPath, "findings": []mobileFinding{}}, nil
		}
		if info.IsDir() || info.Size() > 512<<20 {
			return map[string]any{"error": "APK/IPA 文件无效或超过 512 MiB 上限", "findings": []mobileFinding{}}, nil
		}
		if strings.HasSuffix(lower, ".apk") {
			return scanAndroidZip(resolved, rawPath), nil
		}
		return scanIOSZip(resolved, rawPath), nil
	}
	return map[string]any{"error": "Unsupported format: " + lower + " (use .apk or .ipa)", "findings": []mobileFinding{}}, nil
}

// --- doctor / list / manifest ----------------------------------------------

func doctorRun(ctx context.Context, args callArgs) (any, error) {
	presence := map[string]any{}
	for _, name := range []string{"nmap", "sqlmap", "tshark", "tcpdump", "ffuf", "nuclei", "nikto"} {
		_, err := exec.LookPath(name)
		presence[name] = err == nil
	}
	root := fileRoot()
	writable := false
	if f, err := os.CreateTemp(root, ".aimy_write_probe*"); err == nil {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
		writable = true
	}
	oobDomain := strings.TrimSpace(os.Getenv("AIMY_OOB_DOMAIN")) != ""
	oobCallback := strings.TrimSpace(os.Getenv("AIMY_OOB_CALLBACK_URL")) != ""
	oob := oobDomain || oobCallback
	packetCapture := false
	if b, ok := presence["tshark"].(bool); ok && b {
		packetCapture = true
	}
	if b, ok := presence["tcpdump"].(bool); ok && b {
		packetCapture = true
	}
	caps := map[string]any{
		"web_validation": true, "mcp_server": true, "browser_verification": false,
		"kali_execution": kaliEnabled(), "oob_testing": oob, "packet_capture": packetCapture,
		"session_persistence": writable, "report_export": writable,
	}
	warnings := []string{}
	if !kaliEnabled() {
		warnings = append(warnings, "Kali 未启用（设置 AIMY_TOOLS_ENABLE_KALI=1 后启用受控 Kali 工具）")
	}
	if !oob {
		warnings = append(warnings, "未配置 OOB 回调（AIMY_OOB_DOMAIN / AIMY_OOB_CALLBACK_URL）")
	}
	if !packetCapture {
		warnings = append(warnings, "未找到 tcpdump/tshark，capture 将仅支持 proxy 模式")
	}
	if !writable {
		warnings = append(warnings, "文件根目录不可写: "+root)
	}
	return map[string]any{
		"ready":   true,
		"version": serverVer,
		"runtime": map[string]any{"go": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH},
		"platform": map[string]any{
			"system": runtime.GOOS, "release": "", "machine": runtime.GOARCH,
		},
		"dependencies": map[string]any{
			"required": map[string]bool{"go-runtime": true, "net/http": true, "mime/multipart": true},
			"optional": map[string]bool{"kali": kaliEnabled(), "tcpdump": presence["tcpdump"].(bool), "tshark": presence["tshark"].(bool)},
		},
		"external_tools": presence,
		"kali": map[string]any{
			"available": kaliEnabled(), "enabled": kaliEnabled(),
			"local": kaliEnabled(), "remote_configured": false, "exec_enabled": kaliExecEnabled(),
		},
		"oob": map[string]any{
			"domain_configured": oobDomain, "callback_configured": oobCallback,
		},
		"paths":        map[string]any{"file_root": root, "writable": writable},
		"capabilities": caps,
		"warnings":     warnings,
		"tools_count":  len(tools()),
	}, nil
}

func listRun(ctx context.Context, args callArgs) (any, error) {
	out := map[string]any{}
	for _, t := range tools() {
		out[t.name] = t.description
	}
	return out, nil
}

func manifestRun(ctx context.Context, args callArgs) (any, error) {
	commands := []map[string]any{}
	nested := []map[string]any{}
	paramsFor := func(t toolDef) []map[string]any {
		params := []map[string]any{}
		for _, a := range t.args {
			p := map[string]any{
				"name": a.name, "type": a.kind, "required": a.required, "description": a.desc,
			}
			if len(a.enum) > 0 {
				p["choices"] = append([]string{}, a.enum...)
			}
			if a.minimum != nil {
				p["minimum"] = *a.minimum
			}
			if a.maximum != nil {
				p["maximum"] = *a.maximum
			}
			params = append(params, p)
		}
		return params
	}
	for _, t := range tools() {
		if strings.HasPrefix(t.name, "kali-") {
			nested = append(nested, map[string]any{
				"name": t.name, "description": t.description, "parameters": paramsFor(t),
				"parent": "kali", "kali_command": strings.TrimPrefix(t.name, "kali-"),
			})
			continue
		}
		commands = append(commands, map[string]any{
			"name": t.name, "description": t.description, "parameters": paramsFor(t),
		})
	}
	sort.SliceStable(commands, func(i, j int) bool { return fmt.Sprint(commands[i]["name"]) < fmt.Sprint(commands[j]["name"]) })
	sort.SliceStable(nested, func(i, j int) bool { return fmt.Sprint(nested[i]["name"]) < fmt.Sprint(nested[j]["name"]) })
	return map[string]any{
		"schema_version":    1,
		"project":           "aimy-skill",
		"global_parameters": []map[string]any{},
		"commands":          commands,
		"nested_commands":   nested,
		"tool_count":        len(commands),
		"nested_count":      len(nested),
	}, nil
}

// --- tool registration ------------------------------------------------------

func utilityTools() []toolDef {
	kaliUnionArgs := []argSpec{
		enumArg("subcommand", "Kali 子命令", true, "exec", "connect", "list-tools", "sqlmap", "nmap", "ffuf", "gobuster", "nuclei", "nikto", "hydra", "whatweb", "wpscan", "msfconsole", "autoexploit"),
		optStr("url", "目标 URL（http/https）"),
		optStr("target", "目标主机/IP/URL"),
		optStr("param", "注入参数名"),
		optStr("dbms", "数据库类型"),
		boolArg("dump", "sqlmap 导出数据"),
		optStr("ports", "端口列表/范围"),
		boolArg("full", "全面扫描"),
		boolArg("fast", "快速扫描"),
		optStr("wordlist", "字典路径"),
		optStr("extensions", "扩展名列表"),
		intArg("threads", "线程数", false, 1, 200),
		optStr("severity", "nuclei 严重级别 CSV"),
		intArg("max_time", "nikto 最大时长（秒）", false, 5, 600),
		optStr("service", "hydra 服务类型"),
		optStr("user", "用户名"),
		intArg("port", "端口", false, 0, 65535),
		optStr("module", "MSF 模块"),
		intArg("rport", "目标端口", false, 1, 65535),
		boolArg("ssl", "使用 SSL"),
		optStr("payload", "MSF payload"),
		optStr("lhost", "监听地址"),
		intArg("lport", "监听端口", false, 1, 65535),
		enumArg("vuln_type", "自动利用漏洞类型", false, "sqli", "cmdi", "xss", "lfi", "ssrf", "http", "service", "wordpress"),
		optStr("cmd", "Kali 上执行的命令（exec；需额外开启 AIMY_TOOLS_ENABLE_KALI_EXEC=1）"),
		intArg("kali_timeout", "Kali 命令超时秒数", false, 5, 300),
	}
	return []toolDef{
		localTool("doctor", "环境与能力自检（离线，不访问目标）", nil, true, true, doctorRun),
		localTool("list", "列出所有可用工具及说明", nil, true, true, listRun),
		localTool("manifest", "输出机器可读的命令/参数清单（Claude/Agent 集成）", nil, true, true, manifestRun),
		localTool("code-audit", "源代码审计（静态规则分析 PHP/Java/Python/JS/C#/JSP）", []argSpec{
			strArg("path", "源码目录或文件路径（受 AIMY_TOOLS_FILE_ROOT 限制）", true),
			intArg("threads", "并发线程数（默认 4）", false, 1, 32),
		}, true, true, codeAuditRun),
		localTool("binary-scan", "二进制文件分析（PE/ELF：导入表、字符串、加壳、熵）", []argSpec{
			strArg("path", "文件或目录路径（受 AIMY_TOOLS_FILE_ROOT 限制）", true),
			intArg("threads", "并发线程数（默认 4）", false, 1, 32),
		}, true, true, binaryScanRun),
		localTool("mobile-scan", "移动应用安全扫描（APK/IPA）", []argSpec{
			strArg("path", "APK 或 IPA 文件路径（受 AIMY_TOOLS_FILE_ROOT 限制）", true),
		}, true, true, mobileScanRun),
		localTool("kali", "Kali 工具容器（需设置 AIMY_TOOLS_ENABLE_KALI=1；任意命令另需 AIMY_TOOLS_ENABLE_KALI_EXEC=1）", kaliUnionArgs, false, false, kaliContainerRun),
		localTool("kali-exec", "在 Kali 本机执行命令（默认禁用，需同时设置 AIMY_TOOLS_ENABLE_KALI=1 与 AIMY_TOOLS_ENABLE_KALI_EXEC=1）", []argSpec{
			strArg("cmd", "要执行的命令", true),
			intArg("kali_timeout", "超时秒数（默认 120）", false, 5, 300),
		}, false, false, kaliExecRun),
		localTool("kali-connect", "测试 Kali 连接并检测可用工具", nil, true, true, kaliConnectRun),
		localTool("kali-list-tools", "列出 Kali 上可用的工具", nil, true, true, kaliListToolsRun),
		localTool("kali-sqlmap", "sqlmap SQL 注入检测与利用", []argSpec{
			strArg("url", "目标 URL", true), optStr("param", "注入参数名（默认 id）"),
			optStr("dbms", "数据库类型"), boolArg("dump", "导出数据"),
			intArg("kali_timeout", "超时秒数", false, 5, 300),
		}, false, false, kaliSqlmapRun),
		localTool("kali-nmap", "nmap 端口扫描", []argSpec{
			strArg("target", "目标主机/IP", true), optStr("ports", "端口列表/范围"),
			boolArg("full", "全面扫描 (-sV -sC)"), boolArg("fast", "快速扫描"),
			intArg("kali_timeout", "超时秒数", false, 5, 300),
		}, false, false, kaliNmapRun),
		localTool("kali-ffuf", "ffuf 目录/文件枚举", []argSpec{
			strArg("url", "目标 URL", true), optStr("wordlist", "字典路径"),
			optStr("extensions", "扩展名列表"), intArg("threads", "线程数", false, 1, 200),
			intArg("kali_timeout", "超时秒数", false, 5, 300),
		}, false, false, kaliFfufRun),
		localTool("kali-gobuster", "gobuster 目录爆破", []argSpec{
			strArg("url", "目标 URL", true), optStr("wordlist", "字典路径"),
			optStr("extensions", "扩展名列表（默认 php,txt,zip,bak,html）"),
			intArg("threads", "线程数", false, 1, 200),
			intArg("kali_timeout", "超时秒数", false, 5, 300),
		}, false, false, kaliGobusterRun),
		localTool("kali-nuclei", "nuclei 漏洞模板扫描", []argSpec{
			strArg("url", "目标 URL", true), optStr("severity", "严重级别 CSV（默认 medium,high,critical）"),
			intArg("kali_timeout", "超时秒数", false, 5, 300),
		}, false, false, kaliNucleiRun),
		localTool("kali-nikto", "nikto Web 服务器扫描", []argSpec{
			strArg("url", "目标 URL", true),
			intArg("max_time", "最大时长秒数（默认 60）", false, 5, 600),
			intArg("kali_timeout", "超时秒数", false, 5, 300),
		}, false, false, kaliNiktoRun),
		localTool("kali-hydra", "hydra 暴力破解", []argSpec{
			strArg("target", "目标主机/IP", true), optStr("service", "服务类型（默认 ssh）"),
			optStr("user", "用户名"), intArg("threads", "线程数", false, 1, 64),
			intArg("port", "端口（0=默认）", false, 0, 65535),
			intArg("kali_timeout", "超时秒数", false, 5, 300),
		}, false, false, kaliHydraRun),
		localTool("kali-whatweb", "whatweb 指纹识别", []argSpec{
			strArg("target", "目标 URL 或主机", true),
			intArg("kali_timeout", "超时秒数", false, 5, 300),
		}, false, false, kaliWhatwebRun),
		localTool("kali-wpscan", "wpscan WordPress 漏洞扫描", []argSpec{
			strArg("url", "目标 URL", true), boolArg("enumerate", "枚举插件/主题/用户（默认 true）"),
			intArg("kali_timeout", "超时秒数", false, 5, 300),
		}, false, false, kaliWpscanRun),
		localTool("kali-msfconsole", "metasploit 漏洞利用", []argSpec{
			strArg("target", "目标主机/IP", true), optStr("module", "MSF 模块路径（必填）"),
			intArg("rport", "目标端口（默认 80）", false, 1, 65535), boolArg("ssl", "使用 SSL"),
			optStr("payload", "payload 名称"), optStr("lhost", "监听地址"),
			intArg("lport", "监听端口（默认 4444）", false, 1, 65535),
			intArg("kali_timeout", "超时秒数", false, 5, 300),
		}, false, false, kaliMsfconsoleRun),
		localTool("kali-autoexploit", "根据漏洞类型自动选择 Kali 工具利用", []argSpec{
			strArg("url", "目标 URL", true),
			enumArg("vuln_type", "漏洞类型", true, "sqli", "cmdi", "xss", "lfi", "ssrf", "http", "service", "wordpress"),
			optStr("param", "参数名"), optStr("dbms", "数据库类型"),
			optStr("service", "服务类型"), optStr("user", "用户名"),
			intArg("kali_timeout", "超时秒数", false, 5, 300),
		}, false, false, kaliAutoexploitRun),
	}
}
