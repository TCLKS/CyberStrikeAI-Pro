package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"math"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// --- tool constructors ------------------------------------------------------

func defTool(name, desc string, args []argSpec, readOnly, idempotent, openWorld bool, run func(context.Context, callArgs) (any, error)) toolDef {
	return toolDef{
		name:        name,
		description: desc,
		args:        args,
		readOnly:    readOnly,
		idempotent:  idempotent,
		openWorld:   openWorld,
		run:         run,
	}
}

// netTool registers a network-facing tool and appends common HTTP arguments
// without duplicating names already declared by the tool.
func netTool(name, desc string, args []argSpec, run func(context.Context, callArgs) (any, error)) toolDef {
	return defTool(name, desc, httpArgs(args...), false, false, true, run)
}

// localTool registers a local-only tool with explicit annotations.
func localTool(name, desc string, args []argSpec, readOnly, idempotent bool, run func(context.Context, callArgs) (any, error)) toolDef {
	return defTool(name, desc, args, readOnly, idempotent, false, run)
}

func httpArgs(base ...argSpec) []argSpec {
	out := append([]argSpec{}, base...)
	have := map[string]bool{}
	for _, a := range out {
		have[a.name] = true
	}
	for _, a := range commonHTTPArgs() {
		if !have[a.name] {
			out = append(out, a)
		}
	}
	return out
}

func noArgs() []argSpec { return nil }

func optBool(name, desc string) argSpec { return boolArg(name, desc) }

func optIntArray(name, desc string) argSpec {
	return argSpec{name: name, kind: "array", itemKind: "integer", desc: desc}
}

func optStrArray(name, desc string) argSpec { return strArrayArg(name, desc) }

// --- common argument groups -------------------------------------------------

func injectArgs(defParam string, extras ...argSpec) []argSpec {
	base := []argSpec{
		urlArg(),
		paramArg(defParam),
		boolArg("post", "以 POST 表单提交（默认 GET query 参数）"),
		objectArg("data", "POST 时的附加表单字段（JSON 对象）"),
	}
	return append(base, extras...)
}

func urlOnlyArgs(extra ...argSpec) []argSpec {
	return append([]argSpec{urlArg()}, extra...)
}

// --- result envelope helpers ------------------------------------------------

func newResult(tool, target string) map[string]any {
	return map[string]any{
		"tool":             tool,
		"target":           target,
		"vulnerable":       false,
		"findings":         []map[string]any{},
		"evidence":         []string{},
		"confidence":       "low",
		"confidence_score": 0.0,
	}
}

func confLevel(score float64) string {
	switch {
	case score >= 0.85:
		return "confirmed"
	case score >= 0.65:
		return "high"
	case score >= 0.35:
		return "medium"
	default:
		return "low"
	}
}

type findingSpec struct {
	Type            string
	Severity        string
	Title           string
	URL             string
	Param           string
	Payload         string
	Evidence        string
	ConfidenceScore float64
	Details         map[string]any
}

func addFinding(res map[string]any, f findingSpec) {
	if f.ConfidenceScore <= 0 {
		f.ConfidenceScore = 0.5
	}
	if f.ConfidenceScore > 1 {
		f.ConfidenceScore = 1
	}
	if f.Severity == "" {
		f.Severity = "medium"
	}
	m := map[string]any{
		"type":             f.Type,
		"severity":         f.Severity,
		"title":            f.Title,
		"url":              f.URL,
		"parameter":        f.Param,
		"payload":          f.Payload,
		"evidence":         f.Evidence,
		"confidence":       confLevel(f.ConfidenceScore),
		"confidence_score": f.ConfidenceScore,
	}
	if f.Details != nil {
		m["details"] = f.Details
	}
	list, _ := res["findings"].([]map[string]any)
	res["findings"] = append(list, m)
	res["vulnerable"] = true
	if f.Evidence != "" {
		ev, _ := res["evidence"].([]string)
		res["evidence"] = append(ev, f.Evidence)
	}
	if cur, ok := res["confidence_score"].(float64); !ok || f.ConfidenceScore > cur {
		res["confidence_score"] = f.ConfidenceScore
		res["confidence"] = confLevel(f.ConfidenceScore)
	}
}

func addEvidence(res map[string]any, msg string, score float64) {
	if msg == "" {
		return
	}
	ev, _ := res["evidence"].([]string)
	res["evidence"] = append(ev, msg)
	if score > 0 {
		if cur, ok := res["confidence_score"].(float64); !ok || score > cur {
			res["confidence_score"] = score
			res["confidence"] = confLevel(score)
		}
	}
}

func finishResult(res map[string]any) map[string]any {
	if list, ok := res["findings"].([]map[string]any); ok {
		res["finding_count"] = len(list)
		if len(list) > 0 {
			res["vulnerable"] = true
		}
	}
	if _, ok := res["evidence"]; !ok {
		res["evidence"] = []string{}
	}
	return res
}

// --- argument helpers -------------------------------------------------------

func requiredURL(c callArgs) (string, error) {
	raw := strings.TrimSpace(c.str("url", ""))
	if raw == "" {
		return "", invalidArgs("缺少必填参数 url")
	}
	if _, err := validateHTTPURL(raw); err != nil {
		return "", err
	}
	return raw, nil
}

func optionalURL(c callArgs) string {
	raw := strings.TrimSpace(c.str("url", ""))
	if raw == "" {
		return ""
	}
	return raw
}

func targetHost(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", invalidArgs("缺少必填参数 target")
	}
	if strings.Contains(t, "://") {
		u, err := validateHTTPURL(t)
		if err != nil {
			return "", err
		}
		if u.Hostname() == "" {
			return "", invalidArgs("目标无效")
		}
		return u.Hostname(), nil
	}
	h, err := validateTarget(t)
	if err != nil {
		return "", err
	}
	return h, nil
}

func targetBaseURL(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", invalidArgs("缺少必填参数 target")
	}
	if !strings.Contains(t, "://") {
		t = "http://" + t
	}
	u, err := validateHTTPURL(t)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func postDataMap(c callArgs) map[string]any {
	v, ok := c["data"]
	if !ok || v == nil {
		return nil
	}
	switch t := v.(type) {
	case map[string]any:
		return t
	case string:
		if strings.TrimSpace(t) == "" {
			return nil
		}
		var m map[string]any
		if json.Unmarshal([]byte(t), &m) == nil {
			return m
		}
	}
	return nil
}

func scalarString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case nil:
		return ""
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func formFromData(data map[string]any) map[string]string {
	if len(data) == 0 {
		return nil
	}
	out := make(map[string]string, len(data))
	for k, v := range data {
		if k == "" || len(k) > 256 {
			continue
		}
		out[k] = sanitizeHeaderValue(scalarString(v))
	}
	return out
}

// --- HTTP probing helpers ---------------------------------------------------

func openSession(c callArgs) (*httpSession, error) {
	return newHTTPSession(c)
}

func sendProbe(ctx context.Context, s *httpSession, rawURL, param, value string, post bool, data map[string]any) *httpResult {
	if post {
		form := formFromData(data)
		if form == nil {
			form = map[string]string{}
		}
		form[param] = value
		return s.postForm(ctx, rawURL, form, nil)
	}
	u, err := buildURLParam(rawURL, param, value)
	if err != nil {
		return &httpResult{Err: err}
	}
	return s.get(ctx, u, nil)
}

func sendJSONProbe(ctx context.Context, s *httpSession, rawURL string, body map[string]any) *httpResult {
	return s.postJSON(ctx, rawURL, body, nil)
}

func respBody(r *httpResult) string {
	if r == nil {
		return ""
	}
	return r.Text
}

func respOK(r *httpResult) bool { return r != nil && r.Err == nil && r.Status > 0 }

func respPreview(r *httpResult, max int) string {
	if r == nil {
		return ""
	}
	if r.Err != nil {
		return r.Err.Error()
	}
	return previewBody(r, max)
}

// reflected reports whether needle appears unescaped or HTML-escaped in text.
func reflected(text, needle string) bool {
	if needle == "" || text == "" {
		return false
	}
	if strings.Contains(text, needle) {
		return true
	}
	return strings.Contains(text, html.EscapeString(needle))
}

// reflectedRaw reports whether needle appears verbatim.
func reflectedRaw(text, needle string) bool {
	return needle != "" && strings.Contains(text, needle)
}

func bodyHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

func respFingerprint(r *httpResult) string {
	if r == nil {
		return ""
	}
	return fmt.Sprintf("%d:%d:%d", r.Status, len(r.Body), 0)
}

func bodyDigest(r *httpResult) string {
	if r == nil {
		return ""
	}
	h := sha256.Sum256(r.Body)
	return fmt.Sprintf("%d:%d:%s", r.Status, len(r.Body), hex.EncodeToString(h[:8]))
}

// bodySimilarity returns a 0..1 byte-histogram cosine similarity.
func bodySimilarity(a, b string) float64 {
	if a == b {
		return 1
	}
	if a == "" || b == "" {
		return 0
	}
	var ca, cb [256]int
	for i := 0; i < len(a); i++ {
		ca[a[i]]++
	}
	for i := 0; i < len(b); i++ {
		cb[b[i]]++
	}
	var dot, na, nb float64
	for i := 0; i < 256; i++ {
		dot += float64(ca[i] * cb[i])
		na += float64(ca[i] * ca[i])
		nb += float64(cb[i] * cb[i])
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

// similarResponse treats status equality and high body similarity as the same
// response; length tolerance absorbs small reflections/CSRF tokens.
func similarResponse(a, b *httpResult) bool {
	if a == nil || b == nil || a.Err != nil || b.Err != nil {
		return false
	}
	if a.Status != b.Status {
		return false
	}
	if len(a.Body) == len(b.Body) && len(a.Body) > 0 {
		diff := 0
		la, lb := a.Body, b.Body
		for i := 0; i < len(la) && i < len(lb); i++ {
			if la[i] != lb[i] {
				diff++
			}
		}
		if diff*100 <= len(la) {
			return true
		}
	}
	tol := 24 + len(a.Body)/50
	if absInt(len(a.Body)-len(b.Body)) <= tol {
		if bodySimilarity(a.Text, b.Text) >= 0.985 {
			return true
		}
	}
	return bodySimilarity(a.Text, b.Text) >= 0.99
}

func durationOf(r *httpResult) time.Duration {
	if r == nil {
		return 0
	}
	if r.Duration > 0 {
		return r.Duration
	}
	if r.Err != nil {
		return 10 * time.Second
	}
	return 0
}

// --- target parameter helpers ----------------------------------------------

func firstQueryParam(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	for k := range u.Query() {
		if k != "" {
			return k
		}
	}
	return ""
}

func queryParamNames(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	var names []string
	seen := map[string]bool{}
	for k := range u.Query() {
		if k != "" && !seen[k] {
			seen[k] = true
			names = append(names, k)
		}
	}
	sortStrings(names)
	return names
}

// --- concurrency ------------------------------------------------------------

func forEachConcurrent[T any](items []T, workers int, fn func(T)) {
	if workers < 1 {
		workers = 1
	}
	if workers > len(items) && len(items) > 0 {
		workers = len(items)
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for _, item := range items {
		sem <- struct{}{}
		wg.Add(1)
		go func(x T) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() { _ = recover() }()
			fn(x)
		}(item)
	}
	wg.Wait()
}

func mapConcurrent[T any, R any](items []T, workers int, fn func(T) R) []R {
	out := make([]R, len(items))
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(1, workers))
	for i, item := range items {
		sem <- struct{}{}
		wg.Add(1)
		go func(idx int, x T) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if p := recover(); p != nil {
					var zero R
					out[idx] = zero
				}
			}()
			out[idx] = fn(x)
		}(i, item)
	}
	wg.Wait()
	return out
}

// --- misc string helpers ----------------------------------------------------

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func limitStrings(in []string, n int) []string {
	if n <= 0 || len(in) <= n {
		return in
	}
	return in[:n]
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func compileError(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
