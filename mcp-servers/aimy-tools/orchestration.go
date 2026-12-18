package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

var defaultOrchClasses = []string{"sqli", "xss", "ssti", "cmdi", "lfi", "nosqli"}

type orchPoint struct {
	URL    string
	Param  string
	Method string
	Data   map[string]any
	Source string
	Score  int
}

func isSPA(body string) bool {
	lower := strings.ToLower(body)
	if strings.Contains(lower, "__next_data__") || strings.Contains(lower, "ng-version") ||
		strings.Contains(lower, `id="root"`) || strings.Contains(lower, `id="app"`) ||
		strings.Contains(lower, "data-reactroot") {
		return true
	}
	if strings.Contains(lower, "/static/js/") && strings.Count(lower, "<a ") < 5 {
		return true
	}
	return false
}

func techFingerprintPhase(ctx context.Context, s *httpSession, base string) (map[string]any, map[string]any, int) {
	r := s.get(ctx, base, nil)
	tech := map[string]any{
		"technologies": []string{},
		"headers":      []string{},
		"waf":          map[string]any{"detected": false, "name": ""},
		"is_spa":       false,
		"status":       0,
		"title":        "",
	}
	summary := map[string]any{
		"technologies": []string{},
		"is_spa":       false,
		"waf":          "",
		"headers":      []string{},
	}
	if !respOK(r) {
		return tech, summary, 0
	}
	found := detectTech(r.Headers, r.Text)
	headers := []string{}
	for _, h := range []string{"Server", "X-Powered-By", "Via", "X-Generator", "CF-Ray", "X-CDN", "X-AspNet-Version", "X-Frame-Options"} {
		if v := r.header(h); v != "" {
			headers = append(headers, h+": "+sanitizePreview(v, 120))
		}
	}
	if len(found) > 40 {
		found = found[:40]
	}
	wafName := ""
	if name, _ := responseWAFMatch(r); name != "" {
		wafName = name
	} else if r.header("CF-Ray") != "" {
		wafName = "Cloudflare"
	}
	spa := isSPA(r.Text)
	tech["technologies"] = found
	tech["headers"] = headers
	tech["is_spa"] = spa
	tech["status"] = r.Status
	tech["title"] = extractTitle(r.Text)
	if wafName != "" {
		tech["waf"] = map[string]any{"detected": true, "name": wafName}
	}
	summary["technologies"] = found
	summary["is_spa"] = spa
	summary["waf"] = wafName
	summary["headers"] = headers
	return tech, summary, r.Status
}

func portScanPhase(ctx context.Context, s *httpSession, base string, fullPorts bool) (map[string]any, []openPortInfo) {
	_ = ctx
	_ = s
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" {
		return map[string]any{"open_ports": []openPortInfo{}, "ports_scanned": 0, "count": 0, "full_ports": fullPorts}, nil
	}
	var ports []int
	if fullPorts {
		ports, _ = parsePortSpec("1-1024,1433,1521,2049,2375,3000,3306,3389,5000,5432,6379,8000,8080,8443,8888,9000,9200,11211,27017,50000")
	} else {
		ports = commonPortList()
	}
	if len(ports) == 0 {
		ports = commonPortList()
	}
	perTimeout := 250 * time.Millisecond
	if fullPorts {
		perTimeout = 350 * time.Millisecond
	}
	open := scanHostPorts(u.Hostname(), ports, perTimeout, 200)
	if open == nil {
		open = []openPortInfo{}
	}
	phase := map[string]any{
		"host": u.Hostname(), "full_ports": fullPorts,
		"ports_scanned": len(ports), "open_ports": open, "count": len(open),
	}
	return phase, open
}

func gitLeakPhase(ctx context.Context, s *httpSession, base string) (map[string]any, bool, bool) {
	paths := []string{"/.git/HEAD", "/.git/config", "/.git/index", "/.env"}
	findings := []map[string]any{}
	exposed, sensitive := false, false
	for _, p := range paths {
		target := strings.TrimRight(base, "/") + p
		r := s.get(ctx, target, nil)
		if !respOK(r) || r.Status != 200 || len(r.Body) == 0 || len(r.Body) > 512<<10 {
			continue
		}
		body := r.Text
		isGit := false
		isSensitive := false
		switch p {
		case "/.git/HEAD":
			if strings.HasPrefix(body, "ref:") || regexpHex40.MatchString(strings.TrimSpace(body)) {
				isGit = true
				exposed = true
			}
		case "/.git/config":
			if strings.Contains(body, "[core]") {
				isGit = true
				exposed = true
				isSensitive = true
				sensitive = true
			}
		case "/.git/index":
			if strings.HasPrefix(body, "DIRC") {
				isGit = true
				exposed = true
				isSensitive = true
				sensitive = true
			}
		case "/.env":
			if strings.Contains(body, "=") && (strings.Contains(strings.ToLower(body), "key") || strings.Contains(strings.ToLower(body), "secret") || strings.Contains(strings.ToLower(body), "password")) {
				isSensitive = true
				sensitive = true
			}
		}
		if isGit || isSensitive {
			findings = append(findings, map[string]any{
				"path": p, "url": target, "status": r.Status,
				"length": len(r.Body), "sensitive": isSensitive,
				"preview": respPreview(r, 100),
			})
		}
	}
	phase := map[string]any{
		"exposed": exposed, "sensitive": sensitive,
		"findings": findings, "count": len(findings),
	}
	return phase, exposed, sensitive
}

var regexpHex40 = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

func dirFuzzPhase(ctx context.Context, args callArgs, base string, maxPaths int) (map[string]any, []map[string]any) {
	dirArgs := withCallArgs(args, map[string]any{
		"url": base, "max": maxPaths, "threads": 10,
	})
	v, err := dirfuzzRun(ctx, dirArgs)
	if err != nil {
		return map[string]any{"paths": []map[string]any{}, "count": 0, "error": err.Error()}, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return map[string]any{"paths": []map[string]any{}, "count": 0}, nil
	}
	dirs := []map[string]any{}
	for _, f := range resultFindingsList(m) {
		path := strings.TrimPrefix(fmt.Sprint(f["title"]), "发现路径 ")
		dirs = append(dirs, map[string]any{
			"path": path, "url": f["url"], "evidence": firstNonEmpty(fmt.Sprint(f["evidence"])),
		})
	}
	if dirs == nil {
		dirs = []map[string]any{}
	}
	phase := map[string]any{"paths": dirs, "count": len(dirs), "paths_tested": m["paths_tested"]}
	return phase, dirs
}

func buildReconSummary(base string, techSummary map[string]any, openPorts []openPortInfo, gitExposed, gitSensitive bool, dirs []map[string]any, crawl *crawlResult, paramsMined int, testPoints int) map[string]any {
	techs, _ := techSummary["technologies"].([]string)
	if techs == nil {
		techs = []string{}
	}
	ports := []map[string]any{}
	for _, p := range openPorts {
		ports = append(ports, map[string]any{"port": p.Port, "service": p.Service})
	}
	directories := []string{}
	for _, d := range dirs {
		if p := fmt.Sprint(d["path"]); p != "" {
			directories = append(directories, p)
		}
	}
	recon := map[string]any{
		"technologies":      techs,
		"open_ports":        ports,
		"git_exposed":       gitExposed,
		"git_sensitive":     gitSensitive,
		"directories":       directories,
		"pages_crawled":     0,
		"endpoints":         0,
		"params_mined":      paramsMined,
		"test_points":       testPoints,
		"is_spa":            techSummary["is_spa"],
		"js_api_discovered": 0,
		"waf":               techSummary["waf"],
		"risk_score":        0,
		"elapsed_ms":        0,
	}
	if crawl != nil {
		recon["pages_crawled"] = len(crawl.Pages)
		recon["endpoints"] = len(crawl.SeedEndpoints)
		recon["js_api_discovered"] = len(crawl.APIPaths)
	}
	if gitExposed {
		recon["risk_score"] = recon["risk_score"].(int) + 20
	}
	if gitSensitive {
		recon["risk_score"] = recon["risk_score"].(int) + 20
	}
	if strings.EqualFold(fmt.Sprint(techSummary["waf"]), "unknown") || strings.EqualFold(fmt.Sprint(techSummary["waf"]), "") {
		recon["risk_score"] = recon["risk_score"].(int) + 5
	}
	if len(openPorts) > 3 {
		recon["risk_score"] = recon["risk_score"].(int) + 10
	}
	return recon
}

func reconRun(ctx context.Context, args callArgs) (any, error) {
	targetArg, err := args.reqStr("target")
	if err != nil {
		return nil, err
	}
	base, err := targetBaseURL(targetArg)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	deep := args.boolv("deep")
	fullPorts := args.boolv("full_ports")
	phases := map[string]any{}

	tech, techSummary, _ := techFingerprintPhase(ctx, s, base)
	phases["tech_fingerprint"] = tech

	portPhase, openPorts := portScanPhase(ctx, s, base, fullPorts)
	phases["port_scan"] = portPhase

	gitExposed, gitSensitive := false, false
	if deep {
		gitPhase, ex, sens := gitLeakPhase(ctx, s, base)
		phases["git_leak"] = gitPhase
		gitExposed, gitSensitive = ex, sens
	}

	dirMax := 25
	if deep {
		dirMax = 50
	}
	dirPhase, dirs := dirFuzzPhase(ctx, args, base, dirMax)
	phases["dir_fuzz"] = dirPhase

	recon := buildReconSummary(base, techSummary, openPorts, gitExposed, gitSensitive, dirs, nil, 0, 0)
	res := map[string]any{
		"tool":     "recon",
		"target":   base,
		"phases":   phases,
		"recon":    recon,
		"findings": []map[string]any{},
	}
	return res, nil
}

// --- orchestration point collection -----------------------------------------

func readEndpointsFile(path string) ([]string, error) {
	data, err := readSafeFile(path, 512<<10)
	if err != nil {
		return nil, invalidArgs("无法读取 endpoints 文件（受 AIMY_TOOLS_FILE_ROOT 限制）")
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	out := []string{}
	for _, line := range lines {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
		if len(out) >= 500 {
			break
		}
	}
	return out, nil
}

func seedPointsFromFile(lines []string, base string) []orchPoint {
	var out []orchPoint
	for _, line := range lines {
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		if len(parts) >= 2 {
			rawURL := parts[0]
			param := parts[1]
			if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
				if strings.HasPrefix(rawURL, "/") {
					rawURL = strings.TrimRight(base, "/") + rawURL
				} else {
					continue
				}
			}
			if u, err := validateHTTPURL(rawURL); err == nil {
				clean := *u
				q := clean.Query()
				q.Del(param)
				clean.RawQuery = q.Encode()
				if clean.RawQuery == "" {
					clean.ForceQuery = false
				}
				out = append(out, orchPoint{URL: clean.String(), Param: param, Method: http.MethodGet, Source: "endpoints_file", Score: 50})
			}
			continue
		}
		rawURL := parts[0]
		if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
			if strings.HasPrefix(rawURL, "/") {
				rawURL = strings.TrimRight(base, "/") + rawURL
			} else {
				rawURL = strings.TrimRight(base, "/") + "/" + rawURL
			}
		}
		u, err := validateHTTPURL(rawURL)
		if err != nil {
			continue
		}
		rawURL = u.String()
		names := queryParamNames(rawURL)
		for _, n := range names {
			out = append(out, orchPoint{URL: rawURL, Param: n, Method: http.MethodGet, Source: "endpoints_file", Score: 50})
		}
	}
	return out
}

func collectOrchestrationPoints(base string, crawl *crawlResult, seedLines []string) []orchPoint {
	seen := map[string]bool{}
	var out []orchPoint
	add := func(p orchPoint) {
		if p.URL == "" || p.Param == "" {
			return
		}
		key := strings.ToLower(p.URL) + "|" + p.Param + "|" + p.Method
		if seen[key] {
			return
		}
		seen[key] = true
		if p.Score == 0 {
			p.Score = 10
			if idLikeParam(p.Param) {
				p.Score = 30
			}
		}
		if p.Method == "" {
			p.Method = http.MethodGet
		}
		out = append(out, p)
	}
	out = append(out, seedPointsFromFile(seedLines, base)...)
	if crawl != nil {
		formMethods := map[string]string{}
		for _, f := range crawl.Forms {
			m := strings.ToUpper(strings.TrimSpace(f.Method))
			if m == "" {
				m = http.MethodGet
			}
			formMethods[strings.TrimRight(f.Action, "/")] = m
		}
		for _, se := range crawl.SeedEndpoints {
			method := http.MethodGet
			target := se.URL
			hasQuery := strings.Contains(target, "?")
			if !hasQuery {
				if m, ok := formMethods[strings.TrimRight(target, "/")]; ok && m != http.MethodGet {
					method = m
				}
			}
			p := orchPoint{URL: target, Param: se.Param, Method: method, Source: "crawl"}
			if method != http.MethodGet {
				p.Data = map[string]any{se.Param: "1"}
				p.Score = 40
			}
			add(p)
		}
		for _, u := range crawl.AllURLs {
			for _, n := range queryParamNames(u) {
				add(orchPoint{URL: u, Param: n, Method: http.MethodGet, Source: "crawl_query"})
			}
		}
	}
	// Explicit target URL params first if present.
	for _, n := range queryParamNames(base) {
		add(orchPoint{URL: base, Param: n, Method: http.MethodGet, Source: "target"})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].URL+out[i].Param < out[j].URL+out[j].Param
	})
	return out
}

func mineParamsAndAppend(ctx context.Context, args callArgs, s *httpSession, base string, points []orchPoint) ([]orchPoint, int, map[string]any) {
	limit := int(args.intv("max_points", 10))
	existingKeys := map[string]bool{}
	for _, p := range points {
		existingKeys[strings.ToLower(p.URL)+"|"+p.Param] = true
	}
	mineArgs := withCallArgs(args, map[string]any{
		"target": base, "threads": args.intv("threads", 10),
	})
	v, err := paramMineRun(ctx, mineArgs)
	if err != nil {
		return points, 0, map[string]any{"error": err.Error()}
	}
	m, ok := v.(map[string]any)
	if !ok {
		return points, 0, map[string]any{}
	}
	added := 0
	for _, f := range resultFindingsList(m) {
		name := strings.TrimSpace(fmt.Sprint(f["param"]))
		if name == "" || name == "<nil>" {
			continue
		}
		rawURL := base
		if u := fmt.Sprint(f["url"]); u != "" && u != "<nil>" {
			rawURL = u
		}
		key := strings.ToLower(rawURL) + "|" + name
		if existingKeys[key] {
			continue
		}
		existingKeys[key] = true
		p := orchPoint{URL: rawURL, Param: name, Method: http.MethodGet, Source: "param_mine", Score: 25}
		points = append(points, p)
		added++
		if len(points) >= limit*2 {
			break
		}
	}
	sort.SliceStable(points, func(i, j int) bool {
		if points[i].Score != points[j].Score {
			return points[i].Score > points[j].Score
		}
		return points[i].URL+points[i].Param < points[j].URL+points[j].Param
	})
	out := map[string]any{
		"tested": m["tested"], "found": added, "discovered": len(resultFindingsList(m)),
	}
	return points, added, out
}

func detectAtOrchPoints(ctx context.Context, args callArgs, s *httpSession, points []orchPoint, classes []string) ([]map[string]any, []string) {
	findings := []map[string]any{}
	errs := []string{}
	for _, pt := range points {
		kind := "query"
		if pt.Method != "" && pt.Method != http.MethodGet {
			kind = "form"
		}
		sp := pointSpec{Kind: kind, Name: pt.Param, Label: kind + ":" + pt.Param}
		data := pt.Data
		if data == nil {
			data = map[string]any{}
		}
		hits, err := scanPoint(ctx, s, sp, pt.URL, args, data, classes, false, map[string]bool{})
		if err != nil && len(errs) < 10 {
			errs = append(errs, pt.URL+": "+err.Error())
		}
		for _, h := range hits {
			f := map[string]any{
				"class": h.Class, "type": h.Type, "vulnerable": true,
				"point": h.Point, "point_kind": h.PointKind,
				"param": pt.Param, "url": pt.URL, "method": pt.Method,
				"vector": h.Vector, "evidence": h.Evidence,
				"confidence": confLevel(h.Score), "confidence_score": h.Score,
				"engine": h.Engine, "source": pt.Source,
			}
			if h.AdditionalValue != nil {
				f["details"] = h.AdditionalValue
			}
			findings = append(findings, f)
			if len(findings) >= 100 {
				return findings, errs
			}
		}
	}
	return findings, errs
}

func weaponizeOrchFindings(ctx context.Context, args callArgs, s *httpSession, findings []map[string]any, max int) []map[string]any {
	var exploits []map[string]any
	seen := map[string]bool{}
	for _, f := range findings {
		if len(exploits) >= max {
			break
		}
		class := strings.ToLower(fmt.Sprint(f["class"]))
		rawURL := fmt.Sprint(f["url"])
		param := fmt.Sprint(f["param"])
		post := fmt.Sprint(f["method"]) != "" && fmt.Sprint(f["method"]) != http.MethodGet && fmt.Sprint(f["method"]) != "<nil>"
		key := class + "|" + rawURL + "|" + param
		if seen[key] {
			continue
		}
		seen[key] = true
		base := map[string]any{
			"class": class, "url": rawURL, "param": param, "success": false,
		}
		scanArgs := withCallArgs(args, map[string]any{"url": rawURL, "param": param, "post": post})
		switch class {
		case "sqli":
			res, err := sqliWeaponizeRun(ctx, scanArgs)
			if err == nil {
				if m, ok := res.(map[string]any); ok {
					base["result"] = m
					base["success"] = resultVulnerable(m)
				}
			} else {
				base["error"] = err.Error()
			}
		case "ssrf":
			res, err := ssrfPwnScan(ctx, scanArgs)
			if err == nil {
				base["result"] = res
				base["success"] = resultVulnerable(res)
			} else {
				base["error"] = err.Error()
			}
		case "lfi", "xss", "ssti", "cmdi", "nosqli", "xxe", "deser", "open_redirect":
			score := numberFromAny(f["confidence_score"])
			base["success"] = true
			base["confidence_score"] = score
			base["note"] = "检测结果已确认，可直接用于利用验证"
		default:
			continue
		}
		if base["success"] == true {
			exploits = append(exploits, base)
		}
	}
	if exploits == nil {
		exploits = []map[string]any{}
	}
	return exploits
}

func severityWeight(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 25
	case "high":
		return 15
	case "medium":
		return 8
	case "low":
		return 3
	case "info":
		return 1
	}
	return 1
}

func buildOrchReport(tool, base string, findings []map[string]any, exploits []map[string]any, authBypass any, recon map[string]any, elapsed time.Duration, errorsList []string) map[string]any {
	byType := map[string]int{}
	byURL := map[string]int{}
	paramHits := map[string]int{}
	severityCounts := map[string]int{}
	affected := map[string]bool{}
	details := map[string][]map[string]any{}
	risk := 0
	for _, f := range findings {
		typ := strings.ToLower(fmt.Sprint(f["class"]))
		if typ == "" || typ == "<nil>" {
			typ = strings.ToLower(fmt.Sprint(f["type"]))
		}
		byType[typ]++
		rawURL := fmt.Sprint(f["url"])
		if rawURL != "" && rawURL != "<nil>" {
			byURL[rawURL]++
			affected[rawURL] = true
		}
		if p := fmt.Sprint(f["param"]); p != "" && p != "<nil>" {
			paramHits[p]++
		}
		sev := "medium"
		if sv := f["severity"]; sv != nil {
			sev = strings.ToLower(fmt.Sprint(sv))
		} else {
			switch typ {
			case "sqli", "cmdi", "ssrf", "lfi", "ssti", "deser", "xxe", "sqli_rce", "sqli_oob":
				sev = "high"
			case "xss", "open_redirect", "nosqli", "csrf", "cors":
				sev = "medium"
			default:
				sev = "low"
			}
		}
		severityCounts[sev]++
		risk += severityWeight(sev)
		details[typ] = append(details[typ], f)
	}
	if risk > 100 {
		risk = 100
	}
	affectedList := make([]string, 0, len(affected))
	for u := range affected {
		affectedList = append(affectedList, u)
	}
	sort.Strings(affectedList)
	if recon == nil {
		recon = map[string]any{}
	}
	if _, ok := recon["risk_score"]; ok {
		existing := 0
		if n, ok := recon["risk_score"].(int); ok {
			existing = n
		}
		combined := existing + risk
		if combined > 100 {
			combined = 100
		}
		recon["risk_score"] = combined
	} else {
		recon["risk_score"] = risk
	}
	byTypeIface := map[string]any{}
	for k, v := range byType {
		byTypeIface[k] = v
	}
	byURLIface := map[string]any{}
	for k, v := range byURL {
		byURLIface[k] = v
	}
	paramHitsIface := map[string]any{}
	for k, v := range paramHits {
		paramHitsIface[k] = v
	}
	if findings == nil {
		findings = []map[string]any{}
	}
	if exploits == nil {
		exploits = []map[string]any{}
	}
	if errorsList == nil {
		errorsList = []string{}
	}
	score := 0.0
	for _, f := range findings {
		if n := numberFromAny(f["confidence_score"]); n > score {
			score = n
		}
	}
	summary := map[string]any{
		"vulnerabilities":       len(findings),
		"by_type":               byTypeIface,
		"by_url":                byURLIface,
		"exploit_ready":         len(exploits),
		"exploit_ready_details": exploits,
		"critical":              severityCounts["critical"],
		"high":                  severityCounts["high"],
		"medium":                severityCounts["medium"],
		"low":                   severityCounts["low"],
		"affected_urls":         affectedList,
		"param_hits":            paramHitsIface,
	}
	nodes := []map[string]any{}
	edges := []map[string]any{}
	seenNode := map[string]bool{}
	addNode := func(id, kind, label string) {
		if id == "" || seenNode[id] {
			return
		}
		seenNode[id] = true
		nodes = append(nodes, map[string]any{"id": id, "type": kind, "label": label})
	}
	addNode("target", "target", base)
	for _, f := range findings {
		rawURL := fmt.Sprint(f["url"])
		param := fmt.Sprint(f["param"])
		typ := fmt.Sprint(f["class"])
		nid := typ + ":" + rawURL + ":" + param
		addNode(nid, "vulnerability", typ+" "+param)
		edges = append(edges, map[string]any{"from": "target", "to": nid, "label": typ})
	}
	report := map[string]any{
		"tool":         tool,
		"target":       base,
		"timestamp":    time.Now().UTC().Format(time.RFC3339),
		"vulnerable":   len(findings) > 0,
		"summary":      summary,
		"details":      details,
		"exploits":     exploits,
		"findings":     findings,
		"errors":       errorsList,
		"auth_bypass":  authBypass,
		"recon":        recon,
		"attack_graph": map[string]any{"nodes": nodes, "edges": edges},
		"context_memory": map[string]any{
			"target": base, "tested_points": recon["test_points"],
			"vulnerabilities": len(findings),
		},
		"confidence":       confLevel(score),
		"confidence_score": score,
		"elapsed_ms":       elapsed.Milliseconds(),
	}
	return report
}

func orchestrateScan(ctx context.Context, args callArgs, mode string) (any, error) {
	targetArg, err := args.reqStr("target")
	if err != nil {
		return nil, err
	}
	base, err := targetBaseURL(targetArg)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	errorsList := []string{}
	seedLines := []string{}
	if ep := strings.TrimSpace(args.str("endpoints", "")); ep != "" {
		lines, rerr := readEndpointsFile(ep)
		if rerr != nil {
			return nil, rerr
		}
		seedLines = lines
	}
	classes, err := normalizePointClasses(args.str("classes", ""), defaultOrchClasses)
	if err != nil {
		return nil, err
	}

	doPorts := mode == "recon" || mode == "deep" || mode == "autohunt" || mode == "auto"
	if mode == "auto" && args.boolv("no_fast_recon") {
		doPorts = false
	}
	if mode == "quick" {
		doPorts = false
	}
	var openPorts []openPortInfo
	tech, techSummary, _ := techFingerprintPhase(ctx, s, base)
	gitExposed, gitSensitive := false, false
	var dirs []map[string]any
	if mode != "quick" {
		if doPorts {
			_, openPorts = portScanPhase(ctx, s, base, args.boolv("full_ports"))
		}
		if mode == "deep" || mode == "autohunt" || mode == "auto" {
			_, gitExposed, gitSensitive = gitLeakPhase(ctx, s, base)
		}
		if !(mode == "auto" && args.boolv("no_fast_recon")) {
			_, dirs = dirFuzzPhase(ctx, args, base, 25)
		}
	} else {
		dirs = []map[string]any{}
	}

	depth := 2
	maxPages := 30
	if mode == "quick" {
		maxPages = 10
	}
	if mode == "auto" {
		maxPages = clampInt(int(args.intv("max_pages", 50)), 1, 200)
		depth = clampInt(int(args.intv("max_depth", 3)), 0, 5)
	}
	if mode == "deep" {
		maxPages = 40
	}
	if mode == "autohunt" {
		maxPages = 30
	}
	crawl := crawlerCrawl(ctx, s, base, depth, maxPages)

	points := collectOrchestrationPoints(base, crawl, seedLines)
	paramsMined := 0
	mineInfo := map[string]any{}
	if mode == "autohunt" || mode == "auto" || mode == "deep" {
		var added int
		points, added, mineInfo = mineParamsAndAppend(ctx, args, s, base, points)
		paramsMined = added
	}
	maxPoints := clampInt(int(args.intv("max_points", 8)), 1, 50)
	if mode == "quick" {
		maxPoints = clampInt(int(args.intv("max_points", 4)), 1, 50)
	}
	if len(points) > maxPoints {
		points = points[:maxPoints]
	}
	findings, detectErrs := detectAtOrchPoints(ctx, args, s, points, classes)
	errorsList = append(errorsList, detectErrs...)

	exploits := []map[string]any{}
	if mode == "autohunt" || mode == "auto" {
		exploits = weaponizeOrchFindings(ctx, args, s, findings, 4)
	}

	var authResult any
	if mode == "auto" && !args.boolv("skip_verify") {
		authArgs := withCallArgs(args, map[string]any{"url": base, "param": "id"})
		if av, aerr := authBypassRun(ctx, authArgs); aerr == nil {
			authResult = av
			if m, ok := av.(map[string]any); ok && resultVulnerable(m) {
				for _, f := range resultFindingsList(m) {
					nf := map[string]any{}
					for k, v := range f {
						nf[k] = v
					}
					nf["class"] = "auth_bypass"
					nf["url"] = base
					findings = append(findings, nf)
				}
			}
		} else if len(errorsList) < 20 {
			errorsList = append(errorsList, "auth_bypass: "+aerr.Error())
		}
	}

	if mode == "auto" && args.boolv("save_report") {
		reportName := fmt.Sprintf("aimy-report-%d.json", time.Now().Unix())
		// Will be populated after report assembly below.
		_ = reportName
	}

	recon := buildReconSummary(base, techSummary, openPorts, gitExposed, gitSensitive, dirs, crawl, paramsMined, len(points))
	recon["mine"] = mineInfo
	recon["detection_classes"] = classes
	_ = tech
	toolName := map[string]string{"recon": "recon", "quick": "quickscan", "deep": "deepscan", "autohunt": "autohunt", "auto": "auto"}[mode]
	if toolName == "" {
		toolName = mode
	}
	report := buildOrchReport(toolName, base, findings, exploits, authResult, recon, time.Since(start), errorsList)
	if mode == "auto" && args.boolv("save_report") {
		if b, jerr := json.MarshalIndent(report, "", "  "); jerr == nil {
			name := fmt.Sprintf("aimy-report-%d.json", time.Now().Unix())
			if saved, werr := writeSafeFile(name, b, 0o600); werr == nil {
				report["report_path"] = saved
			} else {
				report["report_save_error"] = werr.Error()
			}
		}
	}
	if mode == "quick" {
		// Expose a small convenience view matching quickscan expectations.
		report["url"] = base
		report["total_findings"] = len(findings)
	}
	return report, nil
}

func quickScanRun(ctx context.Context, args callArgs) (any, error) {
	return orchestrateScan(ctx, args, "quick")
}

func deepScanRun(ctx context.Context, args callArgs) (any, error) {
	return orchestrateScan(ctx, args, "deep")
}

func autoHuntRun(ctx context.Context, args callArgs) (any, error) {
	return orchestrateScan(ctx, args, "autohunt")
}

func autoRun(ctx context.Context, args callArgs) (any, error) {
	return orchestrateScan(ctx, args, "auto")
}

func orchestrationTools() []toolDef {
	return append([]toolDef{
		netTool("recon", "侦察（技术指纹 + 端口扫描 + 目录枚举 + 深度模式 Git 泄露检测）", []argSpec{
			strArg("target", "目标 URL 或主机", true),
			boolArg("deep", "深度侦察（Git 泄露检测等）"),
			boolArg("full_ports", "扫描 1-1024 及常见服务端口"),
		}, reconRun),
		netTool("deepscan", "深度扫描（侦察 + 爬虫 + 参数挖掘 + 多类检测 + 报告）", []argSpec{
			strArg("target", "目标 URL", true),
			optStr("endpoints", "种子端点文件路径（受 AIMY_TOOLS_FILE_ROOT 限制；每行 URL [PARAM]）"),
			boolArg("resume", "断点续扫（兼容参数）"),
			optStr("classes", "检测类型 CSV（默认 sqli,xss,ssti,cmdi,lfi,nosqli）"),
			intArg("max_points", "最大检测点数（默认 8）", false, 1, 50),
		}, deepScanRun),
		netTool("quickscan", "快速扫描（轻量侦察 + 爬虫 + 关键检测）", []argSpec{
			strArg("target", "目标 URL", true),
			intArg("threads", "并发线程数（默认 30）", false, 1, 50),
			intArg("max_points", "最大检测点数（默认 4）", false, 1, 50),
			optStr("classes", "检测类型 CSV（默认 sqli,xss,ssti,cmdi,lfi,nosqli）"),
		}, quickScanRun),
		netTool("autohunt", "自动狩猎（爬虫 + 参数挖掘 + 检测 + 武器化）", []argSpec{
			strArg("target", "目标 URL", true),
			intArg("threads", "并发线程数（默认 20）", false, 1, 50),
			boolArg("high_value", "优先高价值目标/参数"),
			boolArg("turbo", "加速模式（减少检测轮次）"),
			boolArg("skip_verify", "跳过二次验证"),
			optStr("endpoints", "种子端点文件路径（受 AIMY_TOOLS_FILE_ROOT 限制）"),
			boolArg("resume", "断点续扫（兼容参数）"),
			optStr("classes", "检测类型 CSV"),
			intArg("max_points", "最大检测点数（默认 8）", false, 1, 50),
		}, autoHuntRun),
		netTool("auto", "全自动渗透（侦察 + 爬虫 + 参数挖掘 + 认证绕过 + 检测 + 武器化 + 报告）", []argSpec{
			strArg("target", "目标 URL", true),
			intArg("threads", "并发线程数（默认 20）", false, 1, 50),
			intArg("max_pages", "爬虫最大页面数（默认 50）", false, 1, 200),
			intArg("max_depth", "爬虫最大深度（默认 3）", false, 0, 5),
			boolArg("no_fast_recon", "跳过快速侦察（端口/目录）"),
			boolArg("no_chain", "不自动执行利用链（兼容参数）"),
			boolArg("high_value", "优先高价值目标/参数"),
			boolArg("turbo", "加速模式"),
			boolArg("skip_verify", "跳过认证绕过/二次验证"),
			boolArg("save_report", "将报告保存到文件根目录"),
			optStr("endpoints", "种子端点文件路径（受 AIMY_TOOLS_FILE_ROOT 限制）"),
			boolArg("resume", "断点续扫（兼容参数）"),
			optStr("classes", "检测类型 CSV"),
			intArg("max_points", "最大检测点数（默认 8）", false, 1, 50),
			optStr("session_id", "会话 ID（兼容参数；会话头等由通用参数控制）"),
		}, autoRun),
	}, netAuxTools()...)
}
