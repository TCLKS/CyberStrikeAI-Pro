package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// --- shared form / login helpers -------------------------------------------

type htmlFormInfo struct {
	Action      string            `json:"action"`
	Method      string            `json:"method"`
	Inputs      []string          `json:"inputs"`
	TokenFields []string          `json:"token_fields"`
	FileFields  []string          `json:"file_fields,omitempty"`
	Hidden      map[string]string `json:"hidden,omitempty"`
}

var reFormTag = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
var reInputName = regexp.MustCompile(`(?i)\bname\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))`)
var reInputTag = regexp.MustCompile(`(?is)<(input|textarea|select)\b([^>]*)>`)

func resolveFormAction(baseURL, action string) string {
	action = strings.TrimSpace(action)
	if action == "" {
		return baseURL
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return baseURL
	}
	ref, err := base.Parse(action)
	if err != nil {
		return baseURL
	}
	return ref.String()
}

func extractHTMLForms(htmlBody, pageURL string) []htmlFormInfo {
	matches := reFormTag.FindAllStringSubmatch(htmlBody, 12)
	var forms []htmlFormInfo
	for _, m := range matches {
		attrs, inner := m[1], m[2]
		f := htmlFormInfo{Action: pageURL, Method: "GET", Hidden: map[string]string{}}
		if am := reFormAct.FindStringSubmatch(attrs); len(am) > 1 {
			f.Action = resolveFormAction(pageURL, am[1])
		}
		if mm := reFormMet.FindStringSubmatch(attrs); len(mm) > 1 {
			f.Method = strings.ToUpper(strings.TrimSpace(mm[1]))
		}
		for _, im := range reInputTag.FindAllStringSubmatch(inner, -1) {
			fattrs := im[2]
			nm := reInputName.FindStringSubmatch(fattrs)
			if len(nm) < 2 {
				continue
			}
			name := firstNonEmpty(nm[1], nm[2], nm[3])
			if name == "" {
				continue
			}
			f.Inputs = append(f.Inputs, name)
			low := strings.ToLower(name)
			typ := "text"
			if tm := reAttrType.FindStringSubmatch(fattrs); len(tm) > 1 {
				typ = strings.ToLower(tm[1])
			}
			if typ == "file" {
				f.FileFields = append(f.FileFields, name)
			}
			if typ == "hidden" {
				if vm := reAttrValue.FindStringSubmatch(fattrs); len(vm) > 1 {
					f.Hidden[name] = vm[1]
				}
			}
			if strings.Contains(low, "csrf") || strings.Contains(low, "xsrf") ||
				strings.Contains(low, "token") || strings.Contains(low, "authenticity") || strings.Contains(low, "nonce") {
				f.TokenFields = append(f.TokenFields, name)
			}
		}
		f.Inputs = dedupeStrings(f.Inputs)
		f.TokenFields = dedupeStrings(f.TokenFields)
		f.FileFields = dedupeStrings(f.FileFields)
		forms = append(forms, f)
	}
	return forms
}

// --- generic response comparison helpers -----------------------------------

func looksProtectedResponse(r *httpResult) bool {
	if r == nil || r.Err != nil {
		return false
	}
	switch {
	case r.Status == http.StatusUnauthorized, r.Status == http.StatusForbidden:
		return true
	case r.Status >= 300 && r.Status < 400:
		loc := strings.ToLower(r.header("Location"))
		return strings.Contains(loc, "login") || strings.Contains(loc, "signin") ||
			strings.Contains(loc, "auth") || strings.Contains(loc, "sso") || loc == ""
	}
	if r.Status == 200 {
		low := strings.ToLower(r.Text)
		if strings.Contains(low, "logout") || strings.Contains(low, "sign out") || strings.Contains(low, "退出") {
			return false
		}
		return looksLikeLoginBody(r.Text) || strings.Contains(low, "请登录") ||
			strings.Contains(low, "access denied") || strings.Contains(low, "unauthorized") ||
			strings.Contains(low, "forbidden")
	}
	return false
}

func authBypassChanged(base, test *httpResult) bool {
	if !respOK(test) || !respOK(base) {
		return false
	}
	if test.Status != base.Status {
		if test.Status >= 200 && test.Status < 300 && !looksLikeLoginBody(test.Text) {
			return true
		}
	}
	if test.Status >= 200 && test.Status < 300 && test.Status != base.Status && looksProtectedResponse(base) {
		return true
	}
	if test.Status == 200 && !looksLikeLoginBody(test.Text) && !strings.Contains(strings.ToLower(test.Text), "not found") {
		if absInt(len(test.Body)-len(base.Body)) > 80 && bodySimilarity(base.Text, test.Text) < 0.92 {
			return true
		}
		if base.Status == 200 && !looksProtectedResponse(base) && looksProtectedResponse(base) == false {
			if strings.Contains(strings.ToLower(test.Text), "welcome") || strings.Contains(strings.ToLower(test.Text), "dashboard") ||
				strings.Contains(strings.ToLower(test.Text), "admin") && !strings.Contains(strings.ToLower(base.Text), "admin") {
				return bodySimilarity(base.Text, test.Text) < 0.95
			}
		}
	}
	return false
}

func authHeaderPair(spec string) (string, string, bool) {
	parts := strings.SplitN(spec, ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	name := strings.TrimSpace(parts[0])
	value := strings.TrimSpace(parts[1])
	if !validHeaderName(name) || value == "" {
		return "", "", false
	}
	return name, value, true
}

func requestRaw(ctx context.Context, s *httpSession, rawURL, method string, headers map[string]string, body []byte) *httpResult {
	return s.request(ctx, rawURL, reqOpts{Method: method, Headers: headers, RawBody: body})
}

// --- auth-bypass ------------------------------------------------------------

func authBypassRun(ctx context.Context, args callArgs) (any, error) {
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
	res := newResult("auth-bypass", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	res["protected"] = looksProtectedResponse(base)
	res["baseline_status"] = base.Status
	tried := 0

	u, _ := validateHTTPURL(rawURL)
	origin := u.Scheme + "://" + u.Host

	// 1. Path bypass variants against the origin.
	var pathCandidates []string
	for _, bp := range authPathBypasses {
		pathCandidates = append(pathCandidates, origin+bp)
	}
	if u.Path != "" && u.Path != "/" {
		pathCandidates = append(pathCandidates,
			origin+strings.TrimRight(u.Path, "/")+"/",
			origin+strings.TrimRight(u.Path, "/")+"/..;/",
			origin+strings.TrimRight(u.Path, "/")+"/%2e/",
			origin+strings.TrimRight(u.Path, "/")+"%20",
			origin+strings.TrimRight(u.Path, "/")+"%00",
			origin+strings.TrimRight(u.Path, "/")+".json",
		)
	}
	pathCandidates = limitStrings(dedupeStrings(pathCandidates), 34)
	for _, candidate := range pathCandidates {
		if ctx.Err() != nil {
			break
		}
		tried++
		r := s.get(ctx, candidate, nil)
		if authBypassChanged(base, r) {
			addFinding(res, findingSpec{
				Type: "auth_bypass", Severity: "high", Title: "认证绕过（路径变体）",
				URL: candidate, Evidence: fmt.Sprintf("基线 %d -> 绕过请求 %d，%s", base.Status, r.Status, respPreview(r, 120)),
				ConfidenceScore: 0.86,
			})
			res["best_bypass"] = candidate
			break
		}
	}

	// 2. Header-based trust bypasses.
	if v, _ := res["vulnerable"].(bool); !v {
		for _, spec := range authHeaderInjections {
			if ctx.Err() != nil {
				break
			}
			name, value, ok := authHeaderPair(spec)
			if !ok {
				continue
			}
			tried++
			r := s.get(ctx, rawURL, map[string]string{name: value})
			if authBypassChanged(base, r) {
				addFinding(res, findingSpec{
					Type: "auth_bypass", Severity: "high", Title: "认证绕过（信任代理头）",
					URL: rawURL, Evidence: fmt.Sprintf("请求头 %s: %s 使响应由 %d 变为 %d", name, value, base.Status, r.Status),
					ConfidenceScore: 0.78,
					Details:         map[string]any{"header": name, "value": value},
				})
				res["best_bypass"] = spec
				break
			}
		}
	}

	// 3. HTTP method bypasses.
	if v, _ := res["vulnerable"].(bool); !v {
		for _, method := range authBypassMethods {
			if ctx.Err() != nil {
				break
			}
			tried++
			r := requestRaw(ctx, s, rawURL, method, nil, nil)
			if authBypassChanged(base, r) {
				addFinding(res, findingSpec{
					Type: "auth_bypass", Severity: "high", Title: "认证绕过（HTTP 方法）",
					URL: rawURL, Evidence: fmt.Sprintf("方法 %s 使响应由 %d 变为 %d", method, base.Status, r.Status),
					ConfidenceScore: 0.8,
					Details:         map[string]any{"method": method},
				})
				res["best_bypass"] = method
				break
			}
		}
	}

	// 4. Token/query tampering when a token argument is supplied.
	if token := strings.TrimSpace(args.str("token", "")); token != "" {
		for _, hdr := range []string{"Authorization", "X-Auth-Token", "X-Access-Token"} {
			tried++
			val := token
			if hdr == "Authorization" && !strings.Contains(strings.ToLower(token), "bearer ") {
				val = "Bearer " + token
			}
			r := s.get(ctx, rawURL, map[string]string{hdr: val})
			if authBypassChanged(base, r) {
				addFinding(res, findingSpec{
					Type: "auth_bypass", Severity: "high", Title: "认证绕过（Token 提交）",
					URL: rawURL, Evidence: fmt.Sprintf("请求头 %s 携带 token 后响应变化", hdr),
					ConfidenceScore: 0.75,
				})
				break
			}
		}
	}

	res["attempts"] = tried
	if !res["vulnerable"].(bool) {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

// --- CORS -------------------------------------------------------------------

func corsRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	res := newResult("cors", rawURL)
	res["url"] = rawURL
	res["origins_tested"] = []string{}
	res["preflight"] = map[string]any{}
	base := s.get(ctx, rawURL, nil)
	if !respOK(base) {
		return nil, requireReachable(base)
	}
	res["baseline_status"] = base.Status
	origins := []string{"https://evil.example.com", "http://evil.example.com", "null"}
	seenFindings := false
	for _, origin := range origins {
		r := s.get(ctx, rawURL, map[string]string{"Origin": origin})
		if !respOK(r) {
			continue
		}
		acao := strings.TrimSpace(r.header("Access-Control-Allow-Origin"))
		acac := strings.ToLower(strings.TrimSpace(r.header("Access-Control-Allow-Credentials")))
		res["origins_tested"] = append(res["origins_tested"].([]string), origin)
		res["acao"] = acao
		res["acac"] = acac
		if acao == "" {
			continue
		}
		if acao == "*" || strings.EqualFold(acao, origin) {
			score := 0.72
			sev := "medium"
			title := "CORS 配置宽松（允许任意 Origin）"
			if acao == origin || strings.EqualFold(acao, origin) {
				title = "CORS 反射任意 Origin"
				score = 0.82
			}
			if acac == "true" && acao != "*" {
				score = 0.9
				sev = "high"
				title += " 且允许携带凭据"
			}
			if acac == "true" && acao == "*" && origin == "null" {
				score = 0.85
				sev = "high"
			}
			addFinding(res, findingSpec{
				Type: "cors_misconfig", Severity: sev, Title: title,
				URL: rawURL, Evidence: fmt.Sprintf("Origin: %s -> Access-Control-Allow-Origin: %s; Allow-Credentials: %s", origin, acao, acac),
				ConfidenceScore: score,
				Details:         map[string]any{"origin": origin, "acao": acao, "acac": acac},
			})
			seenFindings = true
			break
		}
	}
	// Preflight check.
	pre := s.request(ctx, rawURL, reqOpts{
		Method: http.MethodOptions,
		Headers: map[string]string{
			"Origin":                         "https://evil.example.com",
			"Access-Control-Request-Method":  "GET",
			"Access-Control-Request-Headers": "authorization, content-type",
		},
	})
	if respOK(pre) {
		preflight := map[string]any{
			"status": pre.Status,
			"acao":   pre.header("Access-Control-Allow-Origin"),
			"acac":   pre.header("Access-Control-Allow-Credentials"),
			"acam":   pre.header("Access-Control-Allow-Methods"),
			"acah":   pre.header("Access-Control-Allow-Headers"),
		}
		res["preflight"] = preflight
		if !seenFindings {
			acao := pre.header("Access-Control-Allow-Origin")
			if acao == "*" || strings.EqualFold(acao, "https://evil.example.com") {
				addFinding(res, findingSpec{
					Type: "cors_misconfig", Severity: "medium", Title: "CORS 预检反射任意 Origin",
					URL: rawURL, Evidence: fmt.Sprintf("OPTIONS 预检返回 ACAO=%s", acao),
					ConfidenceScore: 0.75,
				})
			}
		}
	}
	if !res["vulnerable"].(bool) {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

// --- auth-default-creds -----------------------------------------------------

func authDefaultCredsRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	res := newResult("auth-default-creds", rawURL)
	res["url"] = rawURL
	res["attempts"] = 0
	res["tested"] = [][2]string{}
	page := s.get(ctx, rawURL, nil)
	if !respOK(page) {
		res["error"] = respPreview(page, 120)
		return finishResult(res), nil
	}
	form := parseLoginForm(page.Text, rawURL)
	basicChallenge := strings.Contains(strings.ToLower(page.header("WWW-Authenticate")), "basic")
	if form == nil {
		apiForm := &loginFormInfo{Action: rawURL, Method: "POST", User: "username", Pass: "password", Hidden: map[string]string{}}
		// If the endpoint looks like JSON API, test JSON; otherwise form.
		jsonAPI := strings.Contains(strings.ToLower(page.header("Content-Type")), "json") ||
			strings.Contains(strings.ToLower(page.Text), "application/json")
		if basicChallenge {
			// handled below
		} else if jsonAPI {
			apiForm = &loginFormInfo{Action: rawURL, Method: "JSON", User: "username", Pass: "password", Hidden: map[string]string{}}
		}
		form = apiForm
	}
	for _, cred := range authDefaultCreds {
		if ctx.Err() != nil {
			break
		}
		res["attempts"] = res["attempts"].(int) + 1
		res["tested"] = append(res["tested"].([][2]string), cred)
		var r *httpResult
		if basicChallenge && form.User == "username" && form.Pass == "password" {
			token := base64.StdEncoding.EncodeToString([]byte(cred[0] + ":" + cred[1]))
			r = s.get(ctx, rawURL, map[string]string{"Authorization": "Basic " + token})
		} else if form.Method == "JSON" {
			r = s.postJSON(ctx, form.Action, map[string]any{form.User: cred[0], form.Pass: cred[1]}, nil)
		} else {
			vals := map[string]string{}
			for k, v := range form.Hidden {
				vals[k] = v
			}
			vals[form.User] = cred[0]
			vals[form.Pass] = cred[1]
			if form.Method == "GET" {
				u, perr := url.Parse(form.Action)
				if perr == nil {
					q := u.Query()
					for k, v := range vals {
						q.Set(k, v)
					}
					u.RawQuery = q.Encode()
					r = s.get(ctx, u.String(), nil)
				}
			} else {
				r = s.postForm(ctx, form.Action, vals, nil)
			}
		}
		if r == nil || r.Err != nil {
			continue
		}
		ok := false
		reason := ""
		switch {
		case basicChallenge && r.Status >= 200 && r.Status < 300:
			ok, reason = true, "HTTP Basic 认证通过"
		case r.Status >= 200 && r.Status < 300 && !looksLikeLoginBody(r.Text) &&
			(strings.Contains(r.Text, "token") || strings.Contains(r.Text, "welcome") ||
				strings.Contains(r.Text, "dashboard") || r.header("Set-Cookie") != ""):
			ok, reason = true, "响应出现登录成功特征"
		case r.header("Set-Cookie") != "" && page.header("Set-Cookie") != r.header("Set-Cookie"):
			low := strings.ToLower(r.header("Set-Cookie"))
			if !strings.Contains(low, "deleted") && !strings.Contains(low, "=;") {
				ok, reason = true, "设置新会话 Cookie"
			}
		case r.Status == 200 && bodySimilarity(page.Text, r.Text) < 0.85 &&
			!looksLikeLoginBody(r.Text) && len(r.Body) > 100:
			ok, reason = true, "登录后响应内容变化"
		}
		if ok {
			addFinding(res, findingSpec{
				Type: "default_credentials", Severity: "high",
				Title: fmt.Sprintf("默认凭证有效 %s:%s", cred[0], cred[1]),
				URL:   form.Action, Evidence: reason,
				ConfidenceScore: 0.8,
				Details:         map[string]any{"username": cred[0], "password": cred[1]},
			})
			res["found_credentials"] = map[string]string{"username": cred[0], "password": cred[1]}
			if sid := s.saveSessionFor(form.Action, nil); sid != "" {
				res["session_id"] = sid
			}
			break
		}
	}
	if !res["vulnerable"].(bool) {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

// --- auth-cookie-tamper -----------------------------------------------------

func cookieNamesFromResponse(r *httpResult) []string {
	if r == nil || r.Headers == nil {
		return nil
	}
	var names []string
	for _, c := range r.Headers.Values("Set-Cookie") {
		if i := strings.Index(c, "="); i > 0 {
			name := strings.TrimSpace(c[:i])
			if name != "" {
				names = append(names, name)
			}
		}
	}
	return dedupeStrings(names)
}

func cookieTamperSuccess(base, test *httpResult) (bool, string) {
	if !respOK(test) || base == nil || base.Err != nil {
		return false, ""
	}
	if test.Status >= 200 && test.Status < 300 && !looksLikeLoginBody(test.Text) {
		if looksProtectedResponse(base) && (test.Status != base.Status || (!looksProtectedResponse(test) && absInt(len(test.Body)-len(base.Body)) > 30)) {
			return true, fmt.Sprintf("基线状态 %d，篡改后状态 %d", base.Status, test.Status)
		}
		low := strings.ToLower(test.Text)
		if (strings.Contains(low, "welcome") || strings.Contains(low, "dashboard") || strings.Contains(low, "admin panel")) &&
			bodySimilarity(base.Text, test.Text) < 0.9 {
			return true, "响应出现管理/登录后特征"
		}
		if base.Status == 401 || base.Status == 403 {
			return true, "基线受保护，篡改后返回 2xx"
		}
	}
	if test.Status >= 200 && test.Status < 300 && base.Status == 401 || base.Status == 403 && test.Status >= 200 && test.Status < 300 {
		return true, "受保护资源返回 2xx"
	}
	return false, ""
}

func authCookieTamperRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	res := newResult("auth-cookie-tamper", rawURL)
	res["url"] = rawURL
	res["protected"] = false
	res["attempts"] = 0
	base := s.get(ctx, rawURL, nil)
	if !respOK(base) {
		return nil, requireReachable(base)
	}
	res["protected"] = looksProtectedResponse(base)
	res["baseline_status"] = base.Status
	names := cookieNamesFromResponse(base)
	if len(names) == 0 {
		names = []string{"session", "sessionid", "PHPSESSID", "auth", "token", "role", "admin"}
	}
	tried := 0
	var attempts []map[string]any
	for _, payload := range authCookieTamperPayloads {
		if ctx.Err() != nil || tried >= 24 {
			break
		}
		cookie := payload
		if !strings.Contains(payload, "=") {
			cookie = names[0] + "=" + payload
		}
		tried++
		r := s.get(ctx, rawURL, map[string]string{"Cookie": cookie})
		attempts = append(attempts, map[string]any{"cookie": cookie, "status": r.Status})
		if ok, reason := cookieTamperSuccess(base, r); ok {
			addFinding(res, findingSpec{
				Type: "cookie_tamper", Severity: "high", Title: "Cookie 篡改导致权限/认证绕过",
				URL: rawURL, Evidence: fmt.Sprintf("Cookie: %s -> %s；%s", cookie, reason, respPreview(r, 100)),
				ConfidenceScore: 0.78,
				Details:         map[string]any{"cookie": cookie},
			})
		}
	}
	// Also replace the value of each detected cookie name with admin-like values.
	if !res["vulnerable"].(bool) {
		for _, name := range names {
			for _, val := range []string{"admin", "1", "true", "administrator"} {
				if tried >= 40 || ctx.Err() != nil {
					break
				}
				tried++
				cookie := name + "=" + val
				r := s.get(ctx, rawURL, map[string]string{"Cookie": cookie})
				attempts = append(attempts, map[string]any{"cookie": cookie, "status": r.Status})
				if ok, reason := cookieTamperSuccess(base, r); ok {
					addFinding(res, findingSpec{
						Type: "cookie_tamper", Severity: "high", Title: "Cookie 值篡改绕过认证",
						URL: rawURL, Evidence: fmt.Sprintf("Cookie: %s -> %s", cookie, reason),
						ConfidenceScore: 0.76,
						Details:         map[string]any{"cookie": cookie},
					})
					break
				}
			}
			if res["vulnerable"].(bool) {
				break
			}
		}
	}
	res["attempts"] = tried
	res["tests"] = limitAnyMaps(attempts, 20)
	if !res["vulnerable"].(bool) {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

func limitAnyMaps(in []map[string]any, n int) []map[string]any {
	if n <= 0 || len(in) <= n {
		return in
	}
	return in[:n]
}

// --- auth-header-injection --------------------------------------------------

func authHeaderInjectionRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	res := newResult("auth-header-injection", rawURL)
	res["url"] = rawURL
	base := s.get(ctx, rawURL, nil)
	if !respOK(base) {
		return nil, requireReachable(base)
	}
	res["baseline_status"] = base.Status
	res["protected"] = looksProtectedResponse(base)
	tried := 0
	for _, spec := range authHeaderInjections {
		if ctx.Err() != nil {
			break
		}
		name, value, ok := authHeaderPair(spec)
		if !ok {
			continue
		}
		tried++
		r := s.get(ctx, rawURL, map[string]string{name: value})
		if authBypassChanged(base, r) || (looksProtectedResponse(base) && r.Status >= 200 && r.Status < 300 && !looksLikeLoginBody(r.Text)) {
			addFinding(res, findingSpec{
				Type: "header_injection", Severity: "high", Title: "HTTP 头注入绕过认证/访问控制",
				URL: rawURL, Evidence: fmt.Sprintf("%s: %s -> 状态 %d（基线 %d）", name, value, r.Status, base.Status),
				ConfidenceScore: 0.8,
				Details:         map[string]any{"header": name, "value": value},
			})
			res["best_header"] = spec
			break
		}
	}
	res["attempts"] = tried
	if !res["vulnerable"].(bool) {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

// --- auth-method-bypass -----------------------------------------------------

func authMethodBypassRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	res := newResult("auth-method-bypass", rawURL)
	res["url"] = rawURL
	base := s.get(ctx, rawURL, nil)
	if !respOK(base) {
		return nil, requireReachable(base)
	}
	res["baseline_status"] = base.Status
	res["protected"] = looksProtectedResponse(base)
	tried := 0
	for _, method := range authBypassMethods {
		if ctx.Err() != nil {
			break
		}
		tried++
		r := requestRaw(ctx, s, rawURL, method, nil, nil)
		if r.Status == http.StatusMethodNotAllowed || r.Status == http.StatusNotImplemented {
			continue
		}
		if authBypassChanged(base, r) || (looksProtectedResponse(base) && r.Status >= 200 && r.Status < 300 && !looksLikeLoginBody(r.Text)) {
			addFinding(res, findingSpec{
				Type: "method_bypass", Severity: "high", Title: "使用非预期 HTTP 方法绕过访问控制",
				URL: rawURL, Evidence: fmt.Sprintf("%s 返回 %d（基线 GET 返回 %d）", method, r.Status, base.Status),
				ConfidenceScore: 0.82,
				Details:         map[string]any{"method": method},
			})
			res["best_method"] = method
			break
		}
	}
	// X-HTTP-Method-Override fallback.
	if !res["vulnerable"].(bool) && looksProtectedResponse(base) {
		for _, m := range []string{"GET", "POST", "PUT", "DELETE"} {
			tried++
			r := s.get(ctx, rawURL, map[string]string{"X-HTTP-Method-Override": m})
			if r.Status >= 200 && r.Status < 300 && !looksLikeLoginBody(r.Text) {
				addFinding(res, findingSpec{
					Type: "method_bypass", Severity: "high", Title: "X-HTTP-Method-Override 绕过访问控制",
					URL: rawURL, Evidence: fmt.Sprintf("X-HTTP-Method-Override: %s -> %d", m, r.Status),
					ConfidenceScore: 0.78,
				})
				break
			}
		}
	}
	res["attempts"] = tried
	if !res["vulnerable"].(bool) {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

// --- auth-mass-assignment ---------------------------------------------------

func authMassAssignmentRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	res := newResult("auth-mass-assignment", rawURL)
	res["url"] = rawURL
	baseline := s.postJSON(ctx, rawURL, map[string]any{}, nil)
	if baseline == nil || baseline.Err != nil {
		baseline = s.get(ctx, rawURL, nil)
	}
	if !respOK(baseline) {
		return nil, requireReachable(baseline)
	}
	res["baseline_status"] = baseline.Status
	tried := 0
	for _, payload := range authMassAssignPayloads {
		if ctx.Err() != nil {
			break
		}
		var body map[string]any
		if !jsonUnmarshalString(payload, &body) {
			continue
		}
		tried++
		r := s.postJSON(ctx, rawURL, body, nil)
		if !respOK(r) || r.Err != nil {
			continue
		}
		low := strings.ToLower(r.Text)
		evidence := ""
		if (r.Status >= 200 && r.Status < 300) && (baseline.Status == 400 || baseline.Status == 401 || baseline.Status == 403 || baseline.Status == 422) {
			evidence = fmt.Sprintf("基线状态 %d -> POST 接受状态 %d", baseline.Status, r.Status)
		}
		for _, marker := range []string{`"is_admin":true`, `"is_admin": true`, `"admin":true`, `"role":"admin"`, `"role": "admin"`, `"is_superuser":true`, `"everyone":`, `"balance":`} {
			if strings.Contains(low, marker) && !strings.Contains(strings.ToLower(baseline.Text), marker) {
				evidence = "响应回显被批量赋值的敏感字段: " + marker
				break
			}
		}
		if evidence == "" && r.Status >= 200 && r.Status < 300 && !looksLikeLoginBody(r.Text) &&
			absInt(len(r.Body)-len(baseline.Body)) > 60 && bodySimilarity(baseline.Text, r.Text) < 0.9 &&
			strings.Contains(low, "admin") {
			evidence = "提交批量赋值字段后响应出现 admin 相关变化"
		}
		if evidence != "" {
			addFinding(res, findingSpec{
				Type: "mass_assignment", Severity: "high", Title: "批量赋值（Mass Assignment）可修改敏感字段",
				URL: rawURL, Payload: payload, Evidence: evidence,
				ConfidenceScore: 0.72,
				Details:         map[string]any{"payload": body},
			})
			res["accepted_payload"] = payload
			break
		}
	}
	res["attempts"] = tried
	if !res["vulnerable"].(bool) {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

// --- CSRF -------------------------------------------------------------------

func csrfRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	res := newResult("csrf", rawURL)
	res["url"] = rawURL
	res["forms"] = []htmlFormInfo{}
	res["csrf_tokens"] = []string{}
	page := s.get(ctx, rawURL, nil)
	if !respOK(page) {
		return nil, requireReachable(page)
	}
	forms := extractHTMLForms(page.Text, rawURL)
	res["forms"] = forms
	var tokens []string
	for _, f := range forms {
		for _, tf := range f.TokenFields {
			if v, ok := f.Hidden[tf]; ok && v != "" {
				tokens = append(tokens, tf)
				res["csrf_tokens"] = append(res["csrf_tokens"].([]string), tf)
			} else {
				tokens = append(tokens, tf)
			}
		}
	}
	for _, f := range forms {
		if len(f.TokenFields) == 0 && (f.Method == "POST" || len(f.Inputs) > 0) {
			addFinding(res, findingSpec{
				Type: "csrf", Severity: "medium", Title: "POST 表单缺少 CSRF Token",
				URL: f.Action, Evidence: fmt.Sprintf("表单 %s 方法 %s 包含字段 %s，未发现 csrf/token 字段", f.Action, f.Method, strings.Join(f.Inputs, ",")),
				ConfidenceScore: 0.55,
				Details:         map[string]any{"form": f},
			})
		}
	}
	// Cookie SameSite notes (not counted as a definitive finding).
	cookieFlags := []string{}
	for _, c := range page.Headers.Values("Set-Cookie") {
		low := strings.ToLower(c)
		if strings.Contains(low, "samesite=lax") || strings.Contains(low, "samesite=strict") || strings.Contains(low, "samesite=none") {
			cookieFlags = append(cookieFlags, sanitizePreview(c, 120))
		}
	}
	res["set_cookie"] = cookieFlags

	if args.boolv("bypass") {
		targetAction := strings.TrimSpace(args.str("action", ""))
		var data map[string]any
		if raw := strings.TrimSpace(args.str("data", "")); raw != "" {
			dec := json.NewDecoder(strings.NewReader(raw))
			dec.UseNumber()
			if err := dec.Decode(&data); err != nil {
				return nil, invalidArgs("data 必须是 JSON 对象")
			}
		}
		if targetAction == "" && len(forms) > 0 {
			targetAction = forms[0].Action
		}
		if targetAction == "" {
			targetAction = rawURL
		}
		if data == nil {
			data = map[string]any{"test": "value"}
		}
		if _, err := validateHTTPURL(targetAction); err != nil {
			return nil, invalidArgs("action 必须是合法 URL")
		}
		bypasses := []map[string]any{}
		attempts := []struct {
			name    string
			headers map[string]string
			json    bool
		}{
			{"no-origin-form", nil, false},
			{"cross-origin-form", map[string]string{"Origin": "https://evil.example.com", "Referer": "https://evil.example.com/page"}, false},
			{"cross-origin-json", map[string]string{"Origin": "https://evil.example.com", "Referer": "https://evil.example.com/page"}, true},
		}
		baseStatus := page.Status
		for _, at := range attempts {
			var r *httpResult
			if at.json {
				r = s.postJSON(ctx, targetAction, data, at.headers)
			} else {
				form := map[string]string{}
				for k, v := range data {
					form[k] = scalarString(v)
				}
				r = s.postForm(ctx, targetAction, form, at.headers)
			}
			ok := respOK(r) && r.Status >= 200 && r.Status < 300 && !looksLikeLoginBody(r.Text)
			low := strings.ToLower(respBody(r))
			if ok && (strings.Contains(low, "csrf") || strings.Contains(low, "invalid token") || strings.Contains(low, "missing token") || strings.Contains(low, "token missing")) {
				ok = false
			}
			bypasses = append(bypasses, map[string]any{
				"name": at.name, "status": r.Status, "accepted": ok,
				"preview": respPreview(r, 120),
			})
			if ok && (r.Status != baseStatus || !similarResponse(page, r) || len(forms) > 0) {
				addFinding(res, findingSpec{
					Type: "csrf_bypass", Severity: "medium", Title: "CSRF 绕过（缺少 Origin/Token 校验）",
					URL: targetAction, Evidence: fmt.Sprintf("%s 返回 %d 且未见 CSRF 错误", at.name, r.Status),
					ConfidenceScore: 0.62,
					Details:         map[string]any{"mode": at.name},
				})
				break
			}
		}
		res["bypass"] = bypasses
	}
	if !res["vulnerable"].(bool) {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

// --- SAML SSO ---------------------------------------------------------------

var reSAMLToken = regexp.MustCompile(`[A-Za-z0-9+/=_-]{80,}`)

func samlSSORun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	res := newResult("saml-sso", rawURL)
	res["url"] = rawURL
	res["parameter"] = args.str("param", "SAMLResponse")
	page := s.get(ctx, rawURL, nil)
	if !respOK(page) {
		return nil, requireReachable(page)
	}
	forms := extractHTMLForms(page.Text, rawURL)
	var samlForm *htmlFormInfo
	for i := range forms {
		for _, in := range forms[i].Inputs {
			if strings.EqualFold(in, "SAMLResponse") || strings.Contains(strings.ToLower(in), "samlresponse") {
				samlForm = &forms[i]
				break
			}
		}
		if samlForm != nil {
			break
		}
	}
	res["saml_form_found"] = samlForm != nil
	var token string
	if samlForm != nil {
		res["sso_endpoint"] = samlForm.Action
		for _, raw := range reSAMLToken.FindAllString(page.Text, 3) {
			if len(raw) > 120 {
				token = raw
				break
			}
		}
	}
	if token == "" {
		for _, raw := range reSAMLToken.FindAllString(page.Text, 3) {
			if len(raw) > 120 {
				token = raw
				break
			}
		}
	}
	decode := func(tok string) string {
		if dec, derr := base64.StdEncoding.DecodeString(tok); derr == nil && len(dec) > 20 {
			return string(dec)
		}
		if dec, derr := base64.RawStdEncoding.DecodeString(tok); derr == nil && len(dec) > 20 {
			return string(dec)
		}
		if dec, derr := base64.RawURLEncoding.DecodeString(tok); derr == nil && len(dec) > 20 {
			return string(dec)
		}
		if dec, derr := url.QueryUnescape(tok); derr == nil && len(dec) > 20 {
			return dec
		}
		return tok
	}
	if token == "" {
		res["notes"] = []string{"页面中未找到 SAMLResponse"}
		return finishResult(res), nil
	}
	xmlText := decode(token)
	res["response_bytes"] = len(xmlText)
	sigPresent := strings.Contains(xmlText, "<ds:Signature") || strings.Contains(xmlText, "<Signature")
	res["signature_present"] = sigPresent
	if !sigPresent {
		addFinding(res, findingSpec{
			Type: "saml_unsigned", Severity: "high", Title: "SAMLResponse 未包含 XML 签名",
			URL: rawURL, Evidence: "解码后的 SAMLResponse 未发现 ds:Signature/Signature 节点",
			ConfidenceScore: 0.72,
		})
	}
	// Test unsigned/mutated assertion and XML signature wrapping heuristics.
	action := rawURL
	param := args.str("param", "SAMLResponse")
	if samlForm != nil {
		action = samlForm.Action
	}
	basePost := map[string]string{param: token}
	for _, hidden := range forms {
		for k, v := range hidden.Hidden {
			if !strings.EqualFold(k, param) {
				basePost[k] = v
			}
		}
	}
	formBase := s.postForm(ctx, action, basePost, nil)
	res["baseline_post_status"] = formBase.Status
	mutatedXML := xmlText
	if strings.Contains(mutatedXML, "NameID") {
		mutatedXML = strings.Replace(mutatedXML, "NameID", "NameID", 1)
	}
	if strings.Contains(mutatedXML, "admin") {
		// no-op marker; keep original structure for unsigned test
	}
	unsigned := base64.StdEncoding.EncodeToString([]byte(mutatedXML))
	// If no signature, remove signature blocks to test acceptance.
	if sigPresent {
		reSig := regexp.MustCompile(`(?is)<ds:Signature.*?</ds:Signature>|<Signature.*?</Signature>`)
		unsignedXML := reSig.ReplaceAllString(xmlText, "")
		unsigned = base64.StdEncoding.EncodeToString([]byte(unsignedXML))
	}
	r := s.postForm(ctx, action, map[string]string{param: unsigned, "RelayState": ""}, nil)
	if respOK(r) && formBase != nil && respOK(formBase) {
		low := strings.ToLower(r.Text)
		if r.Status >= 200 && r.Status < 300 && !strings.Contains(low, "invalid") && !strings.Contains(low, "error") &&
			!strings.Contains(low, "signature") && (formBase.Status >= 400 || bodySimilarity(formBase.Text, r.Text) < 0.9 || strings.Contains(low, "welcome") || strings.Contains(low, "dashboard")) {
			addFinding(res, findingSpec{
				Type: "saml_signature_bypass", Severity: "critical", Title: "SAML 签名剥离/未验证签名可能被接受",
				URL: action, Evidence: fmt.Sprintf("移除签名后返回 %d，与基线 %d 不同且未见错误", r.Status, formBase.Status),
				ConfidenceScore: 0.65,
			})
		}
	}
	// Check basic XML wrapping / entity hints.
	lowXML := strings.ToLower(xmlText)
	if strings.Contains(lowXML, "doctype") && strings.Contains(lowXML, "entity") {
		res["xml_doctype_entity"] = true
	}
	if !res["vulnerable"].(bool) {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

// --- login ------------------------------------------------------------------

func loginSubmit(ctx context.Context, s *httpSession, form *loginFormInfo, authType, rawURL, user, pass string) (*httpResult, string, error) {
	switch authType {
	case "basic":
		tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		return s.get(ctx, rawURL, map[string]string{"Authorization": "Basic " + tok}), "basic", nil
	case "api":
		body := map[string]any{"username": user, "password": pass, "email": user}
		return s.postJSON(ctx, rawURL, body, nil), "api", nil
	case "form":
		if form == nil {
			return nil, "form", invalidArgs("未发现登录表单")
		}
		vals := map[string]string{}
		for k, v := range form.Hidden {
			vals[k] = v
		}
		vals[form.User] = user
		vals[form.Pass] = pass
		if form.Method == "GET" {
			u, err := url.Parse(form.Action)
			if err != nil {
				return nil, "form", invalidArgs("表单 action URL 无效")
			}
			q := u.Query()
			for k, v := range vals {
				q.Set(k, v)
			}
			u.RawQuery = q.Encode()
			return s.get(ctx, u.String(), nil), "form", nil
		}
		return s.postForm(ctx, form.Action, vals, nil), "form", nil
	default:
		// auto: form if present, else api, else basic
		if form != nil {
			vals := map[string]string{}
			for k, v := range form.Hidden {
				vals[k] = v
			}
			vals[form.User] = user
			vals[form.Pass] = pass
			if form.Method == "GET" {
				u, err := url.Parse(form.Action)
				if err == nil {
					q := u.Query()
					for k, v := range vals {
						q.Set(k, v)
					}
					u.RawQuery = q.Encode()
					return s.get(ctx, u.String(), nil), "form", nil
				}
			}
			return s.postForm(ctx, form.Action, vals, nil), "form", nil
		}
		r := s.postJSON(ctx, rawURL, map[string]any{"username": user, "password": pass, "email": user}, nil)
		if respOK(r) {
			return r, "api", nil
		}
		tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		return s.get(ctx, rawURL, map[string]string{"Authorization": "Basic " + tok}), "basic", nil
	}
}

func loginSuccess(page, test *httpResult) (bool, string) {
	if !respOK(test) {
		return false, ""
	}
	if page != nil && respOK(page) {
		if ok, reason := weakpassLikelySuccess(page, test, nil); ok {
			return true, reason
		}
	}
	if test.Status >= 200 && test.Status < 300 {
		low := strings.ToLower(test.Text)
		for _, marker := range []string{"access_token", "\"token\"", "welcome", "dashboard", "logout", "登录成功"} {
			if strings.Contains(low, marker) {
				return true, "响应出现成功特征: " + marker
			}
		}
		if !looksLikeLoginBody(test.Text) && !strings.Contains(low, "invalid") && !strings.Contains(low, "incorrect") && test.header("Set-Cookie") != "" {
			return true, "设置新会话 Cookie"
		}
	}
	return false, ""
}

func writeSafeFile(p string, data []byte, perm os.FileMode) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", invalidArgs("路径不能为空")
	}
	root := fileRoot()
	cand := p
	if !filepath.IsAbs(cand) {
		cand = filepath.Join(root, p)
	}
	cand = filepath.Clean(cand)
	rel, err := filepath.Rel(root, cand)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", invalidArgs("路径超出允许的目录范围")
	}
	if err := os.MkdirAll(filepath.Dir(cand), 0o700); err != nil {
		return "", invalidArgs("无法创建输出目录")
	}
	real, err := resolveSafePath(cand)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(real, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return "", invalidArgs("无法写入文件")
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return "", invalidArgs("写入文件失败")
	}
	return real, nil
}

type storedSessionFile struct {
	BaseURL string            `json:"base_url,omitempty"`
	Cookies map[string]string `json:"cookies,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Token   string            `json:"token,omitempty"`
}

func loadSessionFile(p string) (storedSessionFile, error) {
	var sf storedSessionFile
	if strings.TrimSpace(p) == "" {
		return sf, nil
	}
	data, err := readSafeFile(p, 1<<20)
	if err != nil {
		return sf, err
	}
	if err := json.Unmarshal(data, &sf); err != nil {
		// Accept a flat map of cookie name -> value.
		var flat map[string]string
		if json.Unmarshal(data, &flat) == nil {
			sf.Cookies = flat
		} else {
			return sf, invalidArgs("会话文件格式无效")
		}
	}
	return sf, nil
}

func loginRun(ctx context.Context, args callArgs) (any, error) {
	authURL := strings.TrimSpace(args.str("auth_url", ""))
	if authURL == "" {
		authURL = strings.TrimSpace(args.str("url", ""))
	}
	if authURL == "" {
		return nil, invalidArgs("缺少必填参数 auth_url")
	}
	if _, err := validateHTTPURL(authURL); err != nil {
		return nil, err
	}
	user := args.str("auth_user", "")
	pass := args.str("auth_pass", "")
	if user == "" || pass == "" {
		return nil, invalidArgs("login 需要 auth_user 和 auth_pass")
	}
	authType := strings.ToLower(strings.TrimSpace(args.str("auth_type", "auto")))
	if authType == "" {
		authType = "auto"
	}
	if authType != "auto" && authType != "form" && authType != "api" && authType != "basic" {
		return nil, invalidArgs("auth_type 必须是 auto/form/api/basic")
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	page := s.get(ctx, authURL, nil)
	var form *loginFormInfo
	if respOK(page) {
		form = parseLoginForm(page.Text, authURL)
	}
	r, usedType, err := loginSubmit(ctx, s, form, authType, authURL, user, pass)
	if err != nil {
		return nil, err
	}
	if authType == "auto" && usedType == "api" && !respOK(r) {
		form = &loginFormInfo{Action: authURL, Method: "POST", User: "username", Pass: "password", Hidden: map[string]string{}}
		r, usedType, err = loginSubmit(ctx, s, form, "form", authURL, user, pass)
		if err != nil {
			return nil, err
		}
	}
	ok, reason := loginSuccess(page, r)
	if !ok && usedType == "auto" && form != nil {
		r2, _, _ := loginSubmit(ctx, s, nil, "api", authURL, user, pass)
		if ok2, reason2 := loginSuccess(page, r2); ok2 {
			r, ok, reason, usedType = r2, true, reason2, "api"
		}
	}
	if !ok {
		return nil, codedError{msg: "login failed", code: "auth_failed"}
	}
	res := map[string]any{
		"success":    true,
		"auth_url":   authURL,
		"login_type": usedType,
		"status":     r.Status,
		"reason":     reason,
	}
	cookies := map[string]string{}
	if u, err := url.Parse(authURL); err == nil {
		for _, c := range s.jar.Cookies(u) {
			cookies[c.Name] = c.Value
		}
	}
	res["cookies"] = cookies
	res["cookie_count"] = len(cookies)
	sid := s.saveSessionFor(authURL, nil)
	res["session_id"] = sid
	sf := storedSessionFile{BaseURL: authURL, Cookies: cookies, Headers: map[string]string{}}
	if authType == "basic" || usedType == "basic" {
		sf.Headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	} else if r.Headers != nil && r.header("Authorization") != "" {
		sf.Headers["Authorization"] = r.header("Authorization")
	}
	if path := strings.TrimSpace(args.str("session_file", "")); path != "" {
		data, _ := json.MarshalIndent(sf, "", "  ")
		real, werr := writeSafeFile(path, data, 0o600)
		if werr != nil {
			return nil, werr
		}
		res["session_file"] = path
		res["session_file_resolved"] = real
	}
	return res, nil
}

// --- IDOR -------------------------------------------------------------------

func idorApplySessionFile(c callArgs, headers map[string]string) error {
	sf, err := loadSessionFile(c.str("session_file_b", ""))
	if err != nil {
		return err
	}
	if len(sf.Cookies) > 0 {
		keys := make([]string, 0, len(sf.Cookies))
		for k := range sf.Cookies {
			keys = append(keys, k)
		}
		sortStrings(keys)
		var parts []string
		for _, k := range keys {
			parts = append(parts, k+"="+sanitizeHeaderValue(sf.Cookies[k]))
		}
		headers["Cookie"] = strings.Join(parts, "; ")
	}
	for k, v := range sf.Headers {
		if validHeaderName(k) && !isHopHeader(k) {
			headers[k] = sanitizeHeaderValue(v)
		}
	}
	if sf.Token != "" {
		headers["Authorization"] = "Bearer " + sf.Token
	}
	return nil
}

func idorProbe(ctx context.Context, s *httpSession, rawURL, param, val, method, jsonParam string, headers map[string]string) *httpResult {
	if method == "POST" {
		if jsonParam != "" {
			return s.postJSON(ctx, rawURL, map[string]any{jsonParam: val}, headers)
		}
		return s.postForm(ctx, rawURL, map[string]string{param: val}, headers)
	}
	u, err := buildURLParam(rawURL, param, val)
	if err != nil {
		return &httpResult{Err: err}
	}
	return s.get(ctx, u, headers)
}

func idorLooksDenied(r *httpResult) bool {
	if r == nil || r.Err != nil || r.Status < 200 || r.Status >= 300 {
		return true
	}
	low := strings.ToLower(r.Text)
	return looksLikeLoginBody(r.Text) || strings.Contains(low, "unauthorized") || strings.Contains(low, "forbidden") ||
		strings.Contains(low, "access denied") || strings.Contains(low, "not found") || strings.Contains(low, "无权限") ||
		strings.Contains(low, "不存在") || strings.Contains(low, "permission denied")
}

func nextIDValue(s string) string {
	if n, err := parseInt64Safe(s); err == nil {
		return fmt.Sprintf("%d", n+1)
	}
	if s == "" {
		return "2"
	}
	return s + "1"
}

func parseInt64Safe(s string) (int64, error) {
	var n int64
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	return n, err
}

func idorRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "id")
	method := strings.ToUpper(args.str("method", "GET"))
	if method != "GET" && method != "POST" {
		return nil, invalidArgs("method 必须是 GET 或 POST")
	}
	jsonParam := strings.TrimSpace(args.str("json_param", ""))
	myID := strings.TrimSpace(args.str("my_id", ""))
	otherID := strings.TrimSpace(args.str("other_id", ""))
	if myID == "" {
		myID = "1"
	}
	if otherID == "" {
		otherID = nextIDValue(myID)
	}
	headersB := map[string]string{}
	if args.str("session_file_b", "") != "" {
		if err := idorApplySessionFile(args, headersB); err != nil {
			return nil, err
		}
	}
	res := newResult("idor", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	res["my_id"] = myID
	res["other_id"] = otherID
	res["method"] = method
	res["no_auth"] = args.boolv("no_auth")

	if args.boolv("no_auth") {
		authBase := idorProbe(ctx, s, rawURL, param, myID, method, jsonParam, headersB)
		if !respOK(authBase) {
			authBase = s.get(ctx, rawURL, headersB)
		}
		anonS, _ := newHTTPSession(callArgs{"timeout": args["timeout"], "ssl_verify": args["ssl_verify"]})
		anon := idorProbe(ctx, anonS, rawURL, param, otherID, method, jsonParam, nil)
		if !respOK(anon) {
			anon = anonS.get(ctx, rawURL, nil)
		}
		res["auth_status"] = statusOf(authBase)
		res["anon_status"] = statusOf(anon)
		res["anon_preview"] = respPreview(anon, 160)
		if !idorLooksDenied(anon) {
			addFinding(res, findingSpec{
				Type: "unauthorized_access", Severity: "high", Title: "未授权访问受保护资源",
				URL: rawURL, Param: param, Evidence: fmt.Sprintf("匿名请求返回 %d: %s", anon.Status, respPreview(anon, 120)),
				ConfidenceScore: 0.75,
				Details:         map[string]any{"anonymous_status": anon.Status},
			})
		}
		return finishResult(res), nil
	}

	base := idorProbe(ctx, s, rawURL, param, myID, method, jsonParam, nil)
	if !respOK(base) {
		return nil, requireReachable(base)
	}
	other := idorProbe(ctx, s, rawURL, param, otherID, method, jsonParam, headersB)
	res["baseline_status"] = base.Status
	res["other_status"] = statusOf(other)
	res["baseline_preview"] = respPreview(base, 160)
	res["other_preview"] = respPreview(other, 160)
	if !idorLooksDenied(other) && other.Err == nil {
		diff := !similarResponse(base, other) || strings.Contains(other.Text, otherID)
		if diff && (!strings.Contains(other.Text, otherID) || base.Status == 200) {
			sev := "high"
			score := 0.7
			if headersB != nil && len(headersB) > 0 {
				score = 0.74
			}
			addFinding(res, findingSpec{
				Type: "idor", Severity: sev, Title: "越权访问（IDOR）疑似存在",
				URL: rawURL, Param: param, Evidence: fmt.Sprintf("my_id=%s 状态 %d，other_id=%s 状态 %d 且响应不同", myID, base.Status, otherID, other.Status),
				ConfidenceScore: score,
				Details:         map[string]any{"my_id": myID, "other_id": otherID},
			})
		}
	}
	if !res["vulnerable"].(bool) {
		res["confidence"] = "low"
		res["confidence_score"] = 0.0
	}
	return finishResult(res), nil
}

func statusOf(r *httpResult) int {
	if r == nil {
		return 0
	}
	return r.Status
}

// --- tool registration ------------------------------------------------------

func authTools() []toolDef {
	all := []toolDef{
		netTool("auth-bypass", "认证绕过检测（路径变体、代理头、HTTP 方法、Token）", injectArgs("id",
			optStr("token", "可选 Token，用于验证 Token 认证是否可绕过"),
		), authBypassRun),
		netTool("cors", "CORS 跨域配置检测（任意 Origin 反射、凭据携带、预检）", []argSpec{urlArg()}, corsRun),
		netTool("auth-default-creds", "常见默认凭证检测（表单/API/HTTP Basic 自动适配）", []argSpec{urlArg()}, authDefaultCredsRun),
		netTool("auth-cookie-tamper", "Cookie 篡改检测（伪造角色/认证 Cookie 尝试绕过）", []argSpec{urlArg()}, authCookieTamperRun),
		netTool("auth-header-injection", "HTTP 信任头注入检测（X-Forwarded-For、X-Original-URL 等）", []argSpec{urlArg()}, authHeaderInjectionRun),
		netTool("auth-method-bypass", "HTTP 方法绕过检测（非预期方法/X-HTTP-Method-Override）", []argSpec{urlArg()}, authMethodBypassRun),
		netTool("auth-mass-assignment", "批量赋值（Mass Assignment）检测", []argSpec{urlArg()}, authMassAssignmentRun),
		netTool("csrf", "CSRF 检测与绕过验证（表单 Token、Origin/Referer、无 Token POST）", []argSpec{
			urlArg(),
			optBool("bypass", "尝试绕过 CSRF 保护"),
			optStr("action", "目标 action 路径/URL"),
			optStr("data", "POST JSON 数据（JSON 对象字符串）"),
			optStr("param", "可选，表单字段名"),
		}, csrfRun),
		netTool("saml-sso", "SAML SSO 漏洞检测（签名缺失、签名剥离、XML 实体）", injectArgs("SAMLResponse"), samlSSORun),
		netTool("idor", "水平越权/未授权访问检测（IDOR）", []argSpec{
			urlArg(),
			optStr("param", "参数名（默认 id）"),
			optStr("my_id", "自己资源的 ID"),
			optStr("other_id", "目标用户资源的 ID"),
			enumArg("method", "HTTP 方法", false, "GET", "POST"),
			optStr("json_param", "POST JSON body 中的参数名"),
			optStr("session_file_b", "账号 B 的会话文件（受文件根目录限制）"),
			optBool("no_auth", "检测无会话的未授权访问"),
		}, idorRun),
		netTool("login", "登录并保存会话（form/api/basic），返回可复用的 session_id", []argSpec{
			strArg("auth_url", "登录 URL", true),
			strArg("auth_user", "用户名", true),
			strArg("auth_pass", "密码", true),
			enumArg("auth_type", "认证类型（默认 auto）", false, "auto", "form", "api", "basic"),
			optStr("session_file", "会话文件输出路径（受文件根目录限制，0600 写入）"),
		}, loginRun),
	}
	all = append(all, jwtTools()...)
	all = append(all, webMiscTools()...)
	return all
}

var _ = io.EOF
var _ = time.Second
