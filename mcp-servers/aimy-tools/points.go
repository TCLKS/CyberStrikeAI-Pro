package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var defaultPointClasses = []string{"sqli", "xss", "ssti", "cmdi", "lfi", "nosqli"}
var allPointClasses = map[string]bool{
	"sqli": true, "xss": true, "ssti": true, "cmdi": true, "lfi": true,
	"nosqli": true, "open_redirect": true,
}
var pointKindOrder = []string{"query", "cookie", "header", "json", "form", "path"}
var defaultHeaderNames = []string{"X-Forwarded-For", "X-Real-IP", "Client-IP", "X-Originating-IP", "Referer", "User-Agent", "Origin", "X-Forwarded-Host"}
var commonCookieNames = []string{"uid", "id", "user", "userid", "role", "is_admin", "debug"}

type pointSpec struct {
	Kind  string
	Name  string
	Label string
	Index int
}

type pointHit struct {
	Class           string
	Type            string
	Vector          string
	Evidence        []string
	Score           float64
	Engine          string
	Param           string
	Point           string
	PointKind       string
	URL             string
	AdditionalValue any
}

func isValidPointKind(k string) bool {
	for _, x := range pointKindOrder {
		if x == k {
			return true
		}
	}
	return false
}

func normalizePointClasses(raw string, def []string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		out := append([]string{}, def...)
		return out, nil
	}
	parts := splitCSV(raw)
	out := []string{}
	seen := map[string]bool{}
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || seen[p] {
			continue
		}
		if !allPointClasses[p] {
			return nil, invalidArgs("不支持的检测类型: " + p)
		}
		seen[p] = true
		out = append(out, p)
	}
	if len(out) == 0 {
		out = append(out, def...)
	}
	return out, nil
}

func normalizePointKinds(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return append([]string{}, pointKindOrder...), nil
	}
	parts := splitCSV(raw)
	selected := map[string]bool{}
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if !isValidPointKind(p) {
			return nil, invalidArgs("不支持的注入点类型: " + p)
		}
		selected[p] = true
	}
	out := []string{}
	for _, k := range pointKindOrder {
		if selected[k] {
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		out = append(out, pointKindOrder...)
	}
	return out, nil
}

func pathSegmentCandidates(rawURL string) []int {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	var idxs []int
	excluded := map[string]bool{"api": true, "admin": true, "index": true, "home": true, "login": true, "user": true}
	reNum := regexp.MustCompile(`^\d+$`)
	reHex := regexp.MustCompile(`^[0-9a-fA-F]{8,}$`)
	reUUID := regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	for i, seg := range segs {
		if seg == "" || strings.HasPrefix(seg, ".") || len(seg) > 24 {
			continue
		}
		if excluded[strings.ToLower(seg)] {
			continue
		}
		if reNum.MatchString(seg) || reHex.MatchString(seg) || reUUID.MatchString(seg) {
			idxs = append(idxs, i)
			continue
		}
		if strings.ContainsAny(seg, "0123456789") && !strings.Contains(seg, ".") {
			idxs = append(idxs, i)
		}
		if len(idxs) >= 3 {
			break
		}
	}
	return idxs
}

func replacePathSegment(rawURL string, wanted int, payload string) (string, bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", false
	}
	trimmed := strings.Trim(u.Path, "/")
	if trimmed == "" {
		return "", false
	}
	segs := strings.Split(trimmed, "/")
	cands := pathSegmentCandidates(rawURL)
	actual := -1
	for _, ci := range cands {
		if ci == wanted {
			actual = ci
			break
		}
	}
	if actual < 0 || actual >= len(segs) {
		return "", false
	}
	segs[actual] = payload
	u.Path = "/" + strings.Join(segs, "/")
	u.RawPath = ""
	return u.String(), true
}

func dataKeysForPoint(data map[string]any, fallback []string) []string {
	keys := []string{}
	seen := map[string]bool{}
	for k := range data {
		if k == "" || len(k) > 64 || seen[k] {
			continue
		}
		seen[k] = true
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return append([]string{}, fallback...)
	}
	return keys
}

func harvestFormInputNames(ctx context.Context, s *httpSession, rawURL string) []string {
	r := s.get(ctx, rawURL, nil)
	if !respOK(r) || r.Status != 200 {
		return nil
	}
	matches := reInput.FindAllStringSubmatch(r.Text, 20)
	out := []string{}
	seen := map[string]bool{}
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		n := strings.TrimSpace(m[1])
		if n == "" || len(n) > 64 || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

func buildPointSpecs(ctx context.Context, s *httpSession, rawURL, param string, kinds []string, allParams bool) []pointSpec {
	var specs []pointSpec
	kindSet := map[string]bool{}
	for _, k := range kinds {
		kindSet[k] = true
	}
	if kindSet["query"] {
		names := queryParamNames(rawURL)
		seen := map[string]bool{}
		addName := func(n string) {
			n = strings.TrimSpace(n)
			if n == "" || seen[n] {
				return
			}
			seen[n] = true
			specs = append(specs, pointSpec{Kind: "query", Name: n, Label: "query:" + n})
		}
		if param != "" && !allParams {
			addName(param)
		} else {
			for _, n := range names {
				addName(n)
			}
			if param != "" {
				addName(param)
			}
		}
	}
	if kindSet["cookie"] {
		for _, n := range commonCookieNames {
			specs = append(specs, pointSpec{Kind: "cookie", Name: n, Label: "cookie:" + n})
		}
	}
	if kindSet["header"] {
		for _, n := range defaultHeaderNames {
			specs = append(specs, pointSpec{Kind: "header", Name: n, Label: "header:" + n})
		}
	}
	if kindSet["json"] {
		for _, n := range dataKeysForPoint(nil, nil) {
			_ = n
		}
		// JSON body fields are discovered from supplied data or a small guess set.
	}
	if kindSet["form"] {
		names := harvestFormInputNames(ctx, s, rawURL)
		if len(names) == 0 {
			names = []string{"id", "username", "q"}
		}
		for _, n := range names {
			specs = append(specs, pointSpec{Kind: "form", Name: n, Label: "form:" + n})
		}
	}
	if kindSet["path"] {
		for _, idx := range pathSegmentCandidates(rawURL) {
			specs = append(specs, pointSpec{Kind: "path", Name: strconv.Itoa(idx), Label: "path:" + strconv.Itoa(idx), Index: idx})
		}
	}
	return specs
}

func buildPointSpecsWithData(ctx context.Context, s *httpSession, rawURL, param string, kinds []string, allParams bool, data map[string]any) []pointSpec {
	specs := buildPointSpecs(ctx, s, rawURL, param, kinds, allParams)
	kindSet := map[string]bool{}
	for _, k := range kinds {
		kindSet[k] = true
	}
	if kindSet["json"] {
		// Insert json points after header/query group, before form.
		var jsonSpecs []pointSpec
		for _, n := range dataKeysForPoint(data, []string{"id", "username", "q"}) {
			jsonSpecs = append(jsonSpecs, pointSpec{Kind: "json", Name: n, Label: "json:" + n})
		}
		var head, tail []pointSpec
		inserted := false
		for _, sp := range specs {
			if !inserted && (sp.Kind == "form" || sp.Kind == "path") {
				head = append(head, jsonSpecs...)
				inserted = true
			}
			head = append(head, sp)
		}
		if !inserted {
			tail = append(tail, jsonSpecs...)
		}
		specs = append(head, tail...)
	}
	return specs
}

func cookieSafeValue(v string) string {
	var b strings.Builder
	for _, r := range v {
		if r == ';' || r == ',' || r == ' ' || r == '\r' || r == '\n' || r == '\t' {
			b.WriteString(url.QueryEscape(string(r)))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func headerSafePayload(name, payload string) string {
	if strings.EqualFold(name, "Cookie") {
		return cookieSafeValue(payload)
	}
	return sanitizeHeaderValue(payload)
}

func isSafeInjectHeader(name string) bool {
	if !validHeaderName(name) || isHopHeader(name) {
		return false
	}
	switch strings.ToLower(name) {
	case "host", "content-length", "content-type", "transfer-encoding", "connection", "cookie", "authorization":
		return false
	}
	return true
}

func carrierRequest(ctx context.Context, s *httpSession, sp pointSpec, rawURL string, value string, data map[string]any, useValue bool) (*httpResult, error) {
	switch sp.Kind {
	case "query":
		if !useValue {
			return s.get(ctx, rawURL, nil), nil
		}
		target, err := appendURLParam(rawURL, sp.Name, value)
		if err != nil {
			return nil, err
		}
		return s.get(ctx, target, nil), nil
	case "cookie":
		hdr := map[string]string{}
		if useValue {
			hdr["Cookie"] = sp.Name + "=" + cookieSafeValue(value)
		}
		return s.request(ctx, rawURL, reqOpts{Method: http.MethodGet, Headers: hdr, NoRedirects: true}), nil
	case "header":
		hdr := map[string]string{}
		if useValue {
			if !isSafeInjectHeader(sp.Name) {
				return nil, invalidArgs("不可注入的请求头: " + sp.Name)
			}
			hdr[sp.Name] = headerSafePayload(sp.Name, value)
		}
		return s.request(ctx, rawURL, reqOpts{Method: http.MethodGet, Headers: hdr, NoRedirects: true}), nil
	case "json":
		merged := map[string]any{}
		for k, v := range data {
			merged[k] = v
		}
		if _, ok := merged[sp.Name]; !ok || useValue {
			if useValue {
				merged[sp.Name] = value
			} else if _, exists := merged[sp.Name]; !exists {
				merged[sp.Name] = "1"
			}
		}
		return s.request(ctx, rawURL, reqOpts{Method: http.MethodPost, JSON: merged, NoRedirects: true}), nil
	case "form":
		form := map[string]string{}
		for k, v := range data {
			form[k] = fmt.Sprint(v)
		}
		if _, ok := form[sp.Name]; !ok || useValue {
			if useValue {
				form[sp.Name] = value
			} else if _, exists := form[sp.Name]; !exists {
				form[sp.Name] = "1"
			}
		}
		return s.request(ctx, rawURL, reqOpts{Method: http.MethodPost, Form: form, NoRedirects: true}), nil
	case "path":
		if !useValue {
			return s.get(ctx, rawURL, nil), nil
		}
		target, ok := replacePathSegment(rawURL, sp.Index, value)
		if !ok {
			return nil, invalidArgs("路径段不存在")
		}
		return s.get(ctx, target, nil), nil
	}
	return nil, invalidArgs("不支持的注入点类型: " + sp.Kind)
}

var reSQLSqliError = regexp.MustCompile(`(?i)(sql syntax|mysql_|mysqli|you have an error in your sql|sqlite3?\.|unrecognized token|postgresql|pg_query|ora-0\d{4}|unclosed quotation mark|quoted string not properly terminated|syntax error at or near|microsoft ole db|odbc sql|sqlstate\[)`)
var reCmdUID = regexp.MustCompile(`uid=\d+\([^)]+\)|gid=\d+\([^)]+\)`)
var reNoSQLiError = regexp.MustCompile(`(?i)(mongoerror|mongodb|bson|casterror|json\.parse|unexpected token|where.*failed|mongo.*query)`)

type carrierPayload struct {
	Class    string
	Payload  string
	Type     string
	Score    float64
	Detector func(payload string, base, r *httpResult) (bool, string)
}

func baseContains(base *httpResult, needle string) bool {
	return base != nil && strings.Contains(base.Text, needle)
}

func carrierPayloads() []carrierPayload {
	return []carrierPayload{
		{"sqli", "'", "error_based", 0.55, func(payload string, base, r *httpResult) (bool, string) {
			if m := reSQLSqliError.FindString(r.Text); m != "" && !reSQLSqliError.MatchString(base.Text) {
				return true, "SQL 错误回显: " + sanitizePreview(m, 80)
			}
			return false, ""
		}},
		{"sqli", `"`, "error_based", 0.55, func(payload string, base, r *httpResult) (bool, string) {
			if m := reSQLSqliError.FindString(r.Text); m != "" && !reSQLSqliError.MatchString(base.Text) {
				return true, "SQL 错误回显: " + sanitizePreview(m, 80)
			}
			return false, ""
		}},
		{"xss", "<aimyxss1>", "reflected", 0.6, func(payload string, base, r *httpResult) (bool, string) {
			marker := "aimyxss1"
			if strings.Contains(r.Text, "<"+marker+">") && !baseContains(base, marker) {
				return true, "未编码反射标记 " + marker
			}
			return false, ""
		}},
		{"ssti", "{{1337*7}}", "reflected", 0.6, func(payload string, base, r *httpResult) (bool, string) {
			if strings.Contains(r.Text, "9359") && !baseContains(base, "9359") {
				return true, "模板表达式求值结果 9359 回显"
			}
			return false, ""
		}},
		{"ssti", "${1337*7}", "reflected", 0.6, func(payload string, base, r *httpResult) (bool, string) {
			if strings.Contains(r.Text, "9359") && !baseContains(base, "9359") {
				return true, "模板表达式求值结果 9359 回显"
			}
			return false, ""
		}},
		{"ssti", "<%= 1337*7 %>", "reflected", 0.6, func(payload string, base, r *httpResult) (bool, string) {
			if strings.Contains(r.Text, "9359") && !baseContains(base, "9359") {
				return true, "模板表达式求值结果 9359 回显"
			}
			return false, ""
		}},
		{"cmdi", ";id", "output_based", 0.55, func(payload string, base, r *httpResult) (bool, string) {
			if m := reCmdUID.FindString(r.Text); m != "" && !reCmdUID.MatchString(base.Text) {
				return true, "命令回显: " + sanitizePreview(m, 80)
			}
			return false, ""
		}},
		{"cmdi", "|id", "output_based", 0.55, func(payload string, base, r *httpResult) (bool, string) {
			if m := reCmdUID.FindString(r.Text); m != "" && !reCmdUID.MatchString(base.Text) {
				return true, "命令回显: " + sanitizePreview(m, 80)
			}
			return false, ""
		}},
		{"cmdi", "$(id)", "output_based", 0.55, func(payload string, base, r *httpResult) (bool, string) {
			if m := reCmdUID.FindString(r.Text); m != "" && !reCmdUID.MatchString(base.Text) {
				return true, "命令回显: " + sanitizePreview(m, 80)
			}
			return false, ""
		}},
		{"lfi", "../../../../etc/passwd", "file_read", 0.6, func(payload string, base, r *httpResult) (bool, string) {
			for _, sig := range []string{"root:x:0:0", "root:*:0:0", "[fonts]"} {
				if strings.Contains(r.Text, sig) && !baseContains(base, sig) {
					return true, "文件内容回显: " + sig
				}
			}
			return false, ""
		}},
		{"lfi", "....//....//....//....//etc/passwd", "file_read", 0.6, func(payload string, base, r *httpResult) (bool, string) {
			for _, sig := range []string{"root:x:0:0", "root:*:0:0", "[fonts]"} {
				if strings.Contains(r.Text, sig) && !baseContains(base, sig) {
					return true, "文件内容回显: " + sig
				}
			}
			return false, ""
		}},
		{"nosqli", "' || '1'=='1", "error_based", 0.5, func(payload string, base, r *httpResult) (bool, string) {
			if m := reNoSQLiError.FindString(r.Text); m != "" && !reNoSQLiError.MatchString(base.Text) {
				return true, "NoSQL 错误回显: " + sanitizePreview(m, 80)
			}
			return false, ""
		}},
		{"nosqli", `{"$ne":null}`, "error_based", 0.5, func(payload string, base, r *httpResult) (bool, string) {
			if m := reNoSQLiError.FindString(r.Text); m != "" && !reNoSQLiError.MatchString(base.Text) {
				return true, "NoSQL 错误回显: " + sanitizePreview(m, 80)
			}
			return false, ""
		}},
		{"open_redirect", "https://evil.example/aimy", "location", 0.7, func(payload string, base, r *httpResult) (bool, string) {
			if strings.Contains(r.header("Location"), "evil.example") && !baseContains(base, "evil.example") {
				return true, "Location 指向外部域: " + sanitizePreview(r.header("Location"), 80)
			}
			return false, ""
		}},
	}
}

func probeCarrierPoint(ctx context.Context, s *httpSession, sp pointSpec, rawURL string, data map[string]any, classes []string) ([]pointHit, error) {
	base, berr := carrierRequest(ctx, s, sp, rawURL, "1", data, false)
	if berr != nil {
		return nil, berr
	}
	if base == nil || base.Err != nil || base.Status == 0 {
		return nil, fmt.Errorf("目标不可达")
	}
	classSet := map[string]bool{}
	for _, c := range classes {
		classSet[c] = true
	}
	var hits []pointHit
	for _, cp := range carrierPayloads() {
		if !classSet[cp.Class] {
			continue
		}
		r, err := carrierRequest(ctx, s, sp, rawURL, cp.Payload, data, true)
		if err != nil {
			continue
		}
		if !respOK(r) {
			continue
		}
		if ok, ev := cp.Detector(cp.Payload, base, r); ok {
			hits = append(hits, pointHit{
				Class: cp.Class, Type: cp.Type, Vector: cp.Payload,
				Evidence: []string{ev}, Score: cp.Score, Engine: "carrier_probe",
			})
			break
		}
	}
	return hits, nil
}

func evidenceFromFinding(f map[string]any) []string {
	var out []string
	switch ev := f["evidence"].(type) {
	case []string:
		out = append(out, ev...)
	case []any:
		for _, item := range ev {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			} else {
				b, _ := json.Marshal(item)
				if len(b) > 0 {
					out = append(out, string(b))
				}
			}
		}
	case string:
		if ev != "" {
			out = append(out, ev)
		}
	}
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}

func numberFromAny(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	}
	return 0
}

func hitsFromScannerResult(class string, res map[string]any) []pointHit {
	if res == nil || !resultVulnerable(res) {
		return nil
	}
	findings := resultFindingsList(res)
	if len(findings) == 0 {
		return []pointHit{{
			Class: class, Type: class, Engine: "scanner",
			Evidence: resultEvidenceList(res), Score: resultScore(res),
		}}
	}
	var hits []pointHit
	for _, f := range findings {
		typ := fmt.Sprint(firstNonEmpty(fmt.Sprint(f["type"]), class))
		if typ == "<nil>" || typ == "" {
			typ = class
		}
		score := numberFromAny(f["confidence_score"])
		if score <= 0 {
			score = resultScore(res)
		}
		if score <= 0 {
			score = 0.5
		}
		hits = append(hits, pointHit{
			Class: class, Type: typ,
			Vector: fmt.Sprint(f["payload"]), Evidence: evidenceFromFinding(f),
			Score: score, Engine: "scanner",
			AdditionalValue: f["details"],
		})
		if len(hits) >= 5 {
			break
		}
	}
	return hits
}

func scanPoint(ctx context.Context, s *httpSession, sp pointSpec, rawURL string, args callArgs, data map[string]any, classes []string, allParams bool, validated map[string]bool) ([]pointHit, error) {
	if sp.Kind == "query" || sp.Kind == "form" {
		mergedData := map[string]any{}
		for k, v := range data {
			mergedData[k] = v
		}
		if sp.Kind == "form" {
			if _, ok := mergedData[sp.Name]; !ok {
				mergedData[sp.Name] = "1"
			}
		}
		var hits []pointHit
		var firstErr error
		for _, class := range classes {
			scanArgs := cloneCallArgs(args)
			scanArgs["url"] = rawURL
			scanArgs["param"] = sp.Name
			if sp.Kind == "form" {
				scanArgs["post"] = true
				scanArgs["data"] = mergedData
			} else {
				scanArgs["post"] = false
				if len(mergedData) > 0 {
					scanArgs["data"] = mergedData
				}
			}
			res, err := runClassScanner(ctx, class, scanArgs)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			for _, h := range hitsFromScannerResult(class, res) {
				h.Point = sp.Label
				h.PointKind = sp.Kind
				h.Param = sp.Name
				h.URL = rawURL
				// Prefer the concrete vector/payload from the scanner finding.
				if h.Engine == "scanner" && h.Score <= 0 {
					h.Score = 0.5
				}
				hits = append(hits, h)
			}
		}
		return hits, firstErr
	}
	// cookie/header/json/path: lightweight carrier probing.
	rawHits, err := probeCarrierPoint(ctx, s, sp, rawURL, data, classes)
	if err != nil {
		return nil, err
	}
	for i := range rawHits {
		rawHits[i].Point = sp.Label
		rawHits[i].PointKind = sp.Kind
		rawHits[i].Param = sp.Name
		rawHits[i].URL = rawURL
	}
	return rawHits, nil
}

type pointScanOptions struct {
	Param     string
	Classes   []string
	Kinds     []string
	MaxPoints int
	AllParams bool
	MaxHits   int
}

func runPointScanWithOpts(ctx context.Context, args callArgs, rawURL string, data map[string]any, s *httpSession, opts pointScanOptions) (map[string]any, error) {
	res := map[string]any{
		"tool":     "pointscan",
		"url":      rawURL,
		"param":    opts.Param,
		"findings": []map[string]any{},
		"errors":   []string{},
		"notes":    []string{},
	}
	classes := opts.Classes
	if len(classes) == 0 {
		classes = append([]string{}, defaultPointClasses...)
	}
	kinds := opts.Kinds
	if len(kinds) == 0 {
		kinds = append([]string{}, pointKindOrder...)
	}
	maxPoints := clampInt(opts.MaxPoints, 1, 100)
	maxHits := clampInt(opts.MaxHits, 1, 200)

	queryNames := queryParamNames(rawURL)
	if opts.Param == "" && len(queryNames) == 0 {
		res["matrix"] = map[string]any{
			"tested": 0, "vulnerable": 0, "points": []string{},
			"classes": classes, "hit_points": []string{},
		}
		res["notes"] = []string{"no query parameter found; pass --param explicitly"}
		return res, nil
	}

	specs := buildPointSpecsWithData(ctx, s, rawURL, opts.Param, kinds, opts.AllParams, data)
	if len(specs) > maxPoints {
		specs = specs[:maxPoints]
		res["notes"] = append(res["notes"].([]string), fmt.Sprintf("points truncated to %d", maxPoints))
	}

	findings := []map[string]any{}
	errorsList := []string{}
	var mu sync.Mutex
	tested := 0
	validated := map[string]bool{}
	for _, sp := range specs {
		hits, err := scanPoint(ctx, s, sp, rawURL, args, data, classes, opts.AllParams, validated)
		mu.Lock()
		tested += len(classes)
		if err != nil && len(errorsList) < 10 {
			msg := sp.Label + ": " + err.Error()
			dup := false
			for _, e := range errorsList {
				if e == msg {
					dup = true
					break
				}
			}
			if !dup {
				errorsList = append(errorsList, msg)
			}
		}
		for _, h := range hits {
			if len(findings) >= maxHits {
				break
			}
			f := map[string]any{
				"class":            h.Class,
				"point":            h.Point,
				"point_kind":       h.PointKind,
				"param":            h.Param,
				"vulnerable":       true,
				"type":             h.Type,
				"vector":           h.Vector,
				"engine":           h.Engine,
				"evidence":         h.Evidence,
				"confidence":       confLevel(h.Score),
				"confidence_score": h.Score,
				"url":              rawURL,
			}
			if h.AdditionalValue != nil {
				f["details"] = h.AdditionalValue
			}
			findings = append(findings, f)
		}
		mu.Unlock()
	}
	if len(findings) == 0 {
		findings = []map[string]any{}
	}
	pointLabels := make([]string, 0, len(specs))
	seenPoint := map[string]bool{}
	hitPoints := []string{}
	seenHit := map[string]bool{}
	for _, sp := range specs {
		if !seenPoint[sp.Label] {
			seenPoint[sp.Label] = true
			pointLabels = append(pointLabels, sp.Label)
		}
	}
	for _, f := range findings {
		p := fmt.Sprint(f["point"])
		if !seenHit[p] {
			seenHit[p] = true
			hitPoints = append(hitPoints, p)
		}
	}
	if errorsList == nil {
		errorsList = []string{}
	}
	res["findings"] = findings
	res["errors"] = errorsList
	res["matrix"] = map[string]any{
		"tested":     tested,
		"vulnerable": len(findings),
		"points":     pointLabels,
		"classes":    classes,
		"hit_points": hitPoints,
	}
	return res, nil
}

func pointScanRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	classes, err := normalizePointClasses(args.str("classes", ""), defaultPointClasses)
	if err != nil {
		return nil, err
	}
	kinds, err := normalizePointKinds(args.str("points", ""))
	if err != nil {
		return nil, err
	}
	param := args.str("param", "")
	if param != "" && len(param) > 128 {
		return nil, invalidArgs("param 过长")
	}
	opts := pointScanOptions{
		Param:     param,
		Classes:   classes,
		Kinds:     kinds,
		MaxPoints: int(args.intv("max_points", 20)),
		AllParams: args.boolv("all_params"),
		MaxHits:   50,
	}
	data := postDataMap(args)
	return runPointScanWithOpts(ctx, args, rawURL, data, s, opts)
}

// --- surface matrix ---------------------------------------------------------

type surfaceEndpoint struct {
	URL    string
	Param  string
	Method string
	Source string
	Score  int
}

func idLikeParam(name string) bool {
	lower := strings.ToLower(name)
	for _, k := range []string{"id", "uid", "user", "order", "item", "product", "account", "page", "file", "path", "url", "uri", "redirect", "next", "callback", "q", "search", "query", "name"} {
		if lower == k || strings.HasSuffix(lower, "_"+k) || strings.HasPrefix(lower, k+"_") {
			return true
		}
	}
	return false
}

func buildSurfaceEndpoints(c *crawlResult, rawURL, param string) []surfaceEndpoint {
	seen := map[string]bool{}
	var out []surfaceEndpoint
	add := func(u, p, method, source string) {
		if u == "" || p == "" {
			return
		}
		key := strings.ToLower(u) + "|" + p
		if seen[key] {
			return
		}
		seen[key] = true
		score := 10
		if idLikeParam(p) {
			score = 30
		}
		if method != "" && method != http.MethodGet {
			score += 10
		}
		if source == "query" || source == "param" {
			score += 5
		}
		out = append(out, surfaceEndpoint{URL: u, Param: p, Method: method, Source: source, Score: score})
	}
	if param != "" {
		add(rawURL, param, http.MethodGet, "param")
	}
	for _, se := range c.SeedEndpoints {
		method := http.MethodGet
		if se.URL != "" && !strings.Contains(se.URL, "?") {
			method = http.MethodPost
		}
		if strings.Contains(se.URL, "?") {
			method = http.MethodGet
		}
		add(se.URL, se.Param, method, "endpoint")
	}
	for _, u := range c.AllURLs {
		for _, p := range queryParamNames(u) {
			add(u, p, http.MethodGet, "query")
		}
	}
	for _, f := range c.Forms {
		if len(f.Inputs) == 0 {
			continue
		}
		for _, in := range f.Inputs {
			method := strings.ToUpper(f.Method)
			if method == "" {
				method = http.MethodGet
			}
			add(f.Action, in, method, "form")
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].URL != out[j].URL {
			return out[i].URL < out[j].URL
		}
		return out[i].Param < out[j].Param
	})
	return out
}

func surfaceMatrixRun(ctx context.Context, args callArgs) (any, error) {
	targetArg, err := args.reqStr("url")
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
	classes, err := normalizePointClasses(args.str("classes", "sqli,xss"), []string{"sqli", "xss"})
	if err != nil {
		return nil, err
	}
	kinds, err := normalizePointKinds(args.str("points", ""))
	if err != nil {
		return nil, err
	}
	maxEndpoints := clampInt(int(args.intv("max_endpoints", 15)), 1, 50)
	maxPoints := clampInt(int(args.intv("max_points", 6)), 1, 30)
	maxPages := clampInt(int(args.intv("max_pages", 20)), 1, 100)
	param := args.str("param", "")

	targetURL := base
	if u, uerr := appendURLParam(base, "", ""); uerr == nil {
		_ = u
	}
	if strings.Contains(targetArg, "?") {
		if v, verr := validateHTTPURL(targetArg); verr == nil {
			targetURL = v.String()
		}
	}
	start := time.Now()
	crawl := crawlerCrawl(ctx, s, targetURL, 2, maxPages)
	endpoints := buildSurfaceEndpoints(crawl, targetURL, param)
	surfaceStats := map[string]any{
		"urls":             len(crawl.AllURLs),
		"endpoints":        len(endpoints),
		"forms":            len(crawl.Forms),
		"pages":            len(crawl.Pages),
		"query_params":     len(crawl.QueryParams),
		"js_files":         len(crawl.JSFiles),
		"api_paths":        len(crawl.APIPaths),
		"tested_endpoints": 0,
	}
	if len(endpoints) > maxEndpoints {
		endpoints = endpoints[:maxEndpoints]
	}
	surfaceStats["tested_endpoints"] = len(endpoints)

	allFindings := []map[string]any{}
	allErrors := []string{}
	notes := []string{}
	for _, ep := range endpoints {
		data := map[string]any{}
		if ep.Method != "" && ep.Method != http.MethodGet {
			data[ep.Param] = "1"
		}
		epArgs := withCallArgs(args, map[string]any{
			"url": ep.URL, "param": ep.Param,
			"post": ep.Method != "" && ep.Method != http.MethodGet,
			"data": data,
		})
		scanRes, serr := runPointScanWithOpts(ctx, epArgs, ep.URL, data, s, pointScanOptions{
			Param: ep.Param, Classes: classes, Kinds: kinds,
			MaxPoints: maxPoints, MaxHits: 20,
		})
		if serr != nil {
			if len(allErrors) < 10 {
				allErrors = append(allErrors, ep.URL+": "+serr.Error())
			}
			continue
		}
		for _, f := range resultFindingsList(scanRes) {
			f["url"] = ep.URL
			f["param"] = ep.Param
			f["method"] = ep.Method
			f["source"] = ep.Source
			if len(allFindings) < 200 {
				allFindings = append(allFindings, f)
			}
		}
		for _, e := range anyStringList(scanRes["errors"]) {
			if len(allErrors) < 20 {
				allErrors = append(allErrors, ep.URL+": "+e)
			}
		}
	}
	if allFindings == nil {
		allFindings = []map[string]any{}
	}
	if allErrors == nil {
		allErrors = []string{}
	}
	byClass := map[string]int{}
	byKind := map[string]int{}
	for _, f := range allFindings {
		byClass[fmt.Sprint(f["class"])]++
		byKind[fmt.Sprint(f["point_kind"])]++
	}
	res := map[string]any{
		"tool":     "surface-matrix",
		"target":   targetURL,
		"surface":  surfaceStats,
		"findings": allFindings,
		"errors":   allErrors,
		"notes":    notes,
		"summary": map[string]any{
			"findings":         len(allFindings),
			"by_class":         byClass,
			"by_point_kind":    byKind,
			"endpoints_tested": len(endpoints),
			"elapsed_ms":       time.Now().Sub(start).Milliseconds(),
		},
	}
	return res, nil
}

func anyStringList(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := []string{}
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func pointScanTools() []toolDef {
	return []toolDef{
		netTool("pointscan", "注入点扫描（query/cookie/header/json/form/path 多点位 × 多检测类）", []argSpec{
			urlArg(),
			optStr("param", "指定参数名（仅 query 点；默认枚举 URL 查询参数）"),
			optStr("classes", "检测类型 CSV（默认 sqli,xss,ssti,cmdi,lfi,nosqli；支持 open_redirect）"),
			optStr("points", "注入点类型 CSV（默认全部：query,cookie,header,json,form,path）"),
			intArg("max_points", "最大注入点数（默认 20）", false, 1, 100),
			boolArg("all_params", "枚举 URL 全部查询参数（默认 false）"),
		}, pointScanRun),
		netTool("surface-matrix", "攻击面矩阵（爬虫发现端点 × 参数 × 注入点 × 检测类）", []argSpec{
			urlArg(),
			optStr("param", "优先测试的参数名"),
			optStr("classes", "检测类型 CSV（默认 sqli,xss）"),
			optStr("points", "注入点类型 CSV（默认全部）"),
			intArg("max_endpoints", "最大端点数（默认 15）", false, 1, 50),
			intArg("max_points", "每端点最大注入点数（默认 6）", false, 1, 30),
			intArg("max_pages", "爬虫最大页面数（默认 20）", false, 1, 100),
		}, surfaceMatrixRun),
	}
}
