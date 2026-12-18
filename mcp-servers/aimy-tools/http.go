package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxBodyBytes = 2 << 20
	readCapBytes = 8 << 20
	maxRedirects = 10
)

var (
	defaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
	reSpace   = regexp.MustCompile(`\s+`)
	reControl = regexp.MustCompile(`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]`)
)

type httpResult struct {
	Status   int
	Headers  http.Header
	Body     []byte
	Text     string
	FinalURL string
	Duration time.Duration
	Err      error
}

func (r *httpResult) ok() bool { return r != nil && r.Err == nil && r.Status > 0 }

func (r *httpResult) header(name string) string {
	if r == nil || r.Headers == nil {
		return ""
	}
	return r.Headers.Get(name)
}

func (r *httpResult) sig() string {
	if r == nil {
		return ""
	}
	return fmt.Sprintf("%d:%d:%s", r.Status, len(r.Body), shortHash(r.Body))
}

func shortHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:6])
}

type storedSession struct {
	Cookies map[string][]*http.Cookie
	Headers map[string]string
	SavedAt time.Time
}

var (
	sessionMu    sync.Mutex
	sessions     = map[string]*storedSession{}
	maxSessions  = 64
	sessionTTL   = 24 * time.Hour
	fileRootOnce sync.Once
	fileRootVal  string
)

func fileRoot() string {
	fileRootOnce.Do(func() {
		if v := strings.TrimSpace(os.Getenv("AIMY_TOOLS_FILE_ROOT")); v != "" {
			abs, err := filepath.Abs(v)
			if err == nil {
				fileRootVal = abs
				return
			}
		}
		cwd, err := os.Getwd()
		if err != nil {
			fileRootVal = "."
		} else {
			fileRootVal = cwd
		}
	})
	return fileRootVal
}

// resolveSafePath confines local file access to AIMY_TOOLS_FILE_ROOT (default cwd).
func resolveSafePath(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", invalidArgs("路径不能为空")
	}
	if len(p) > 1024 || strings.ContainsRune(p, 0) {
		return "", invalidArgs("路径无效")
	}
	root := fileRoot()
	var cand string
	if filepath.IsAbs(p) {
		cand = filepath.Clean(p)
	} else {
		cand = filepath.Clean(filepath.Join(root, p))
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		realRoot = root
	}
	realCand, err := filepath.EvalSymlinks(cand)
	if err != nil {
		// Path may not exist yet (e.g. --out); resolve its parent.
		parent, perr := filepath.EvalSymlinks(filepath.Dir(cand))
		if perr != nil {
			return "", invalidArgs("路径不存在或不可访问")
		}
		realCand = filepath.Join(parent, filepath.Base(cand))
	}
	rel, err := filepath.Rel(realRoot, realCand)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", invalidArgs("路径超出允许的目录范围")
	}
	return realCand, nil
}

func readSafeFile(p string, maxBytes int64) ([]byte, error) {
	rp, err := resolveSafePath(p)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(rp)
	if err != nil || !st.Mode().IsRegular() {
		return nil, invalidArgs("文件不存在或不是普通文件")
	}
	if st.Size() > maxBytes {
		return nil, invalidArgs("文件过大")
	}
	f, err := os.Open(rp)
	if err != nil {
		return nil, invalidArgs("文件无法读取")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, invalidArgs("文件读取失败或过大")
	}
	return data, nil
}

type httpSession struct {
	client           *http.Client
	jar              http.CookieJar
	timeout          time.Duration
	delay            time.Duration
	headers          http.Header
	cookiejarOK      bool
	mu               sync.Mutex
	lastAt           time.Time
	sessionID        string
	argsCookieHeader string
}

type reqOpts struct {
	Method      string
	Headers     map[string]string
	Form        map[string]string
	FormValues  url.Values
	JSON        any
	RawBody     []byte
	NoRedirects bool
	Timeout     time.Duration
}

func newHTTPSession(args callArgs) (*httpSession, error) {
	timeout := args.floatv("timeout", 10)
	if timeout < 0.5 {
		timeout = 0.5
	}
	if timeout > 30 {
		timeout = 30
	}
	delay := args.floatv("delay", 0)
	if delay < 0 || delay > 10 {
		delay = 0
	}
	jar, _ := cookiejar.New(nil)
	s := &httpSession{
		jar:     jar,
		timeout: time.Duration(timeout * float64(time.Second)),
		delay:   time.Duration(delay * float64(time.Second)),
		headers: http.Header{},
	}
	s.headers.Set("User-Agent", defaultUA)
	for k, v := range args.strMap("headers") {
		if validHeaderName(k) && !isHopHeader(k) {
			s.headers.Set(k, sanitizeHeaderValue(v))
		}
	}
	verify := args.boolv("ssl_verify")
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: !verify, // #nosec G402 - scans self-signed lab targets by default (upstream parity)
			MinVersion:         tls.VersionTLS12,
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 0,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       30 * time.Second,
		DisableCompression:    false,
	}
	s.client = &http.Client{
		Jar:       jar,
		Timeout:   s.timeout,
		Transport: &boundedTransport{base: tr, host: args.str("_host", "")},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return http.ErrUseLastResponse
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	if c := args.strMap("cookies"); len(c) > 0 {
		s.setArgCookies(c)
	}
	s.sessionID = args.str("session_id", "")
	if s.sessionID != "" {
		if err := s.loadSession(s.sessionID); err != nil {
			return nil, err
		}
	}
	return s, nil
}

type boundedTransport struct {
	base http.RoundTripper
	host string
}

func (t *boundedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "http" && r.URL.Scheme != "https" {
		return nil, errors.New("仅支持 http/https")
	}
	if r.URL.Hostname() == "" {
		return nil, errors.New("URL 缺少主机名")
	}
	return t.base.RoundTrip(r)
}

func validHeaderName(k string) bool {
	if k == "" || len(k) > 128 {
		return false
	}
	for _, c := range k {
		if c <= 32 || c >= 127 || strings.ContainsRune("()<>@,;:\\\"/[]?={}", c) {
			return false
		}
	}
	return true
}

func isHopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "host", "content-length", "transfer-encoding", "connection", "upgrade", "proxy-authorization":
		return true
	}
	return false
}

func sanitizeHeaderValue(v string) string {
	v = strings.ReplaceAll(v, "\r", " ")
	v = strings.ReplaceAll(v, "\n", " ")
	if len(v) > 4096 {
		v = v[:4096]
	}
	return v
}

func (s *httpSession) loadSession(id string) error {
	if len(id) > 64 || id == "" {
		return invalidArgs("session_id 无效")
	}
	sessionMu.Lock()
	defer sessionMu.Unlock()
	st, ok := sessions[id]
	if !ok || time.Since(st.SavedAt) > sessionTTL {
		return invalidArgs("session_id 不存在或已过期")
	}
	for rawURL, cookies := range st.Cookies {
		u, err := url.Parse(rawURL)
		if err == nil {
			s.jar.SetCookies(u, cookies)
		}
	}
	for k, v := range st.Headers {
		s.headers.Set(k, v)
	}
	return nil
}

func (s *httpSession) saveSession() string {
	id := randomID(16)
	sessionMu.Lock()
	defer sessionMu.Unlock()
	if len(sessions) >= maxSessions {
		var oldest string
		var when time.Time
		for k, v := range sessions {
			if when.IsZero() || v.SavedAt.Before(when) {
				oldest, when = k, v.SavedAt
			}
		}
		delete(sessions, oldest)
	}
	st := &storedSession{Cookies: map[string][]*http.Cookie{}, Headers: map[string]string{}, SavedAt: time.Now()}
	// Persist cookies for common origins by probing cookie jar via synthetic URLs
	// is not possible without the original URLs, so callers pass them through
	// saveSessionFor.
	for k, vals := range s.headers {
		if len(vals) > 0 && !strings.HasPrefix(k, "X-Aimy-") && k != "Cookie" {
			st.Headers[k] = vals[0]
		}
	}
	sessions[id] = st
	s.sessionID = id
	return id
}

func (s *httpSession) saveSessionFor(base string, extraCookies []*http.Cookie) string {
	id := randomID(16)
	sessionMu.Lock()
	defer sessionMu.Unlock()
	if len(sessions) >= maxSessions {
		var oldest string
		var when time.Time
		for k, v := range sessions {
			if when.IsZero() || v.SavedAt.Before(when) {
				oldest, when = k, v.SavedAt
			}
		}
		delete(sessions, oldest)
	}
	st := &storedSession{Cookies: map[string][]*http.Cookie{}, Headers: map[string]string{}, SavedAt: time.Now()}
	if u, err := url.Parse(base); err == nil {
		cookies := s.jar.Cookies(u)
		if len(extraCookies) > 0 {
			cookies = append(cookies, extraCookies...)
		}
		if len(cookies) > 0 {
			st.Cookies[u.Scheme+"://"+u.Host] = cookies
		}
	}
	for k, vals := range s.headers {
		if len(vals) > 0 && !strings.HasPrefix(k, "X-Aimy-") && k != "Cookie" {
			st.Headers[k] = vals[0]
		}
	}
	sessions[id] = st
	s.sessionID = id
	return id
}

func (s *httpSession) request(ctx context.Context, rawURL string, opts reqOpts) *httpResult {
	if s == nil {
		return &httpResult{Err: errors.New("会话未初始化")}
	}
	method := opts.Method
	if method == "" {
		method = http.MethodGet
	}
	su, err := validateHTTPURL(rawURL)
	if err != nil {
		return &httpResult{Err: err}
	}
	bodyBytes := opts.RawBody
	if opts.JSON != nil {
		b, err := json.Marshal(opts.JSON)
		if err != nil {
			return &httpResult{Err: errors.New("JSON 序列化失败")}
		}
		bodyBytes = b
	} else if opts.FormValues != nil {
		bodyBytes = []byte(opts.FormValues.Encode())
	} else if len(opts.Form) > 0 {
		vals := url.Values{}
		for k, v := range opts.Form {
			vals.Set(k, v)
		}
		bodyBytes = []byte(vals.Encode())
	}
	var lastErr error
	var res *httpResult
	for attempt := 0; attempt < 2; attempt++ {
		if s.delay > 0 {
			s.mu.Lock()
			wait := s.delay - time.Since(s.lastAt)
			s.mu.Unlock()
			if wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
					return &httpResult{Err: ctx.Err()}
				}
			}
		}
		req, rerr := http.NewRequestWithContext(ctx, method, su.String(), bytes.NewReader(bodyBytes))
		if rerr != nil {
			return &httpResult{Err: errors.New("请求构造失败")}
		}
		req.Header.Set("User-Agent", defaultUA)
		for k, vals := range s.headers {
			if len(vals) > 0 && !strings.HasPrefix(k, "X-Aimy-") && !strings.EqualFold(k, "Cookie") {
				req.Header.Set(k, vals[0])
			}
		}
		if len(opts.Headers) > 0 {
			for k, v := range opts.Headers {
				if validHeaderName(k) && !isHopHeader(k) {
					req.Header.Set(k, sanitizeHeaderValue(v))
				}
			}
		}
		if opts.JSON != nil {
			req.Header.Set("Content-Type", "application/json")
		} else if opts.FormValues != nil || len(opts.Form) > 0 {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		// Extra cookies passed via arguments.
		if cookieHeader := s.cookieHeaderFromArgs(); cookieHeader != "" {
			if existing := req.Header.Get("Cookie"); existing != "" {
				req.Header.Set("Cookie", existing+"; "+cookieHeader)
			} else {
				req.Header.Set("Cookie", cookieHeader)
			}
		}
		timeout := s.timeout
		if opts.Timeout > 0 {
			timeout = opts.Timeout
		}
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		req = req.WithContext(reqCtx)
		start := time.Now()
		client := s.client
		if opts.NoRedirects {
			clone := *s.client
			clone.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}
			client = &clone
		}
		resp, derr := client.Do(req)
		s.mu.Lock()
		s.lastAt = time.Now()
		s.mu.Unlock()
		if derr != nil {
			cancel()
			lastErr = derr
			if ctx.Err() != nil {
				break
			}
			if ne, ok := derr.(net.Error); ok && ne.Timeout() {
				lastErr = errors.New("请求超时")
			}
			// Retry once on transient connection errors.
			if attempt == 0 {
				continue
			}
			break
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
		resp.Body.Close()
		cancel()
		if len(data) > maxBodyBytes {
			data = data[:maxBodyBytes]
		}
		if rerr != nil && len(data) == 0 {
			lastErr = rerr
			continue
		}
		res = &httpResult{
			Status:   resp.StatusCode,
			Headers:  resp.Header,
			Body:     data,
			Text:     string(data),
			FinalURL: resp.Request.URL.String(),
			Duration: time.Since(start),
		}
		break
	}
	if res == nil {
		if lastErr == nil {
			lastErr = errors.New("请求失败")
		}
		res = &httpResult{Err: lastErr}
	}
	return res
}

func (s *httpSession) cookieHeaderFromArgs() string {
	return s.argsCookieHeader
}

// argsCookieHeader is stored per session via setArgCookies.
func (s *httpSession) setArgCookies(c map[string]string) {
	if len(c) == 0 {
		return
	}
	var parts []string
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	sortStrings(keys)
	for _, k := range keys {
		if k != "" && !strings.ContainsAny(k, ";\r\n=") {
			parts = append(parts, k+"="+sanitizeHeaderValue(c[k]))
		}
	}
	s.argsCookieHeader = strings.Join(parts, "; ")
}

func (s *httpSession) get(ctx context.Context, rawURL string, headers map[string]string) *httpResult {
	return s.request(ctx, rawURL, reqOpts{Method: http.MethodGet, Headers: headers})
}

func (s *httpSession) postForm(ctx context.Context, rawURL string, form map[string]string, headers map[string]string) *httpResult {
	return s.request(ctx, rawURL, reqOpts{Method: http.MethodPost, Form: form, Headers: headers})
}

func (s *httpSession) postValues(ctx context.Context, rawURL string, vals url.Values, headers map[string]string) *httpResult {
	return s.request(ctx, rawURL, reqOpts{Method: http.MethodPost, FormValues: vals, Headers: headers})
}

func (s *httpSession) postJSON(ctx context.Context, rawURL string, body any, headers map[string]string) *httpResult {
	return s.request(ctx, rawURL, reqOpts{Method: http.MethodPost, JSON: body, Headers: headers})
}

func (s *httpSession) requestWithParam(ctx context.Context, rawURL, param, value string, post bool, postData map[string]any) *httpResult {
	if post {
		form := map[string]string{}
		for k, v := range postData {
			form[k] = fmt.Sprint(v)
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

func validateHTTPURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 4096 || strings.ContainsAny(raw, "\r\n\t ") {
		return nil, invalidArgs("URL 无效")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, invalidArgs("URL 无效")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, invalidArgs("URL 仅支持 http/https")
	}
	return u, nil
}

func validateTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 1024 || strings.ContainsAny(raw, " \t\r\n") {
		return "", invalidArgs("目标无效")
	}
	if strings.Contains(raw, "://") {
		u, err := validateHTTPURL(raw)
		if err != nil {
			return "", err
		}
		return u.Hostname(), nil
	}
	if h, _, err := net.SplitHostPort(raw); err == nil && h != "" {
		return h, nil
	}
	if strings.ContainsAny(raw, "/?#\\") {
		return "", invalidArgs("目标无效")
	}
	return raw, nil
}

func buildURLParam(rawURL, param, value string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" {
		return "", invalidArgs("URL 无效")
	}
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func appendURLParam(rawURL, param, value string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" {
		return "", invalidArgs("URL 无效")
	}
	q := u.Query()
	q.Add(param, value)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// sanitizePreview makes untrusted remote text safe for bounded JSON display.
func sanitizePreview(s string, max int) string {
	s = reControl.ReplaceAllString(s, " ")
	s = reSpace.ReplaceAllString(s, " ")
	s = strings.TrimSpace(s)
	if max > 0 && len(s) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}

func previewBody(r *httpResult, max int) string {
	if r == nil {
		return ""
	}
	return sanitizePreview(r.Text, max)
}

type confidenceVoter struct {
	votes []string
	codes []string
}

func (v *confidenceVoter) add(code string, weight float64, evidence string) {
	v.votes = append(v.votes, fmt.Sprintf("%s:%.2f", code, weight))
	v.codes = append(v.codes, code)
}

func (v *confidenceVoter) score() float64 {
	// Noisy-OR over provided weights, matching upstream's independent evidence layering.
	prod := 1.0
	for _, raw := range v.votes {
		idx := strings.LastIndex(raw, ":")
		if idx < 0 {
			continue
		}
		w, err := strconv.ParseFloat(raw[idx+1:], 64)
		if err != nil || w <= 0 {
			continue
		}
		if w > 0.95 {
			w = 0.95
		}
		prod *= 1 - w
	}
	score := 1 - prod
	return math.Round(score*100) / 100
}

func (v *confidenceVoter) level() string {
	s := v.score()
	switch {
	case s >= 0.85:
		return "confirmed"
	case s >= 0.65:
		return "high"
	case s >= 0.35:
		return "medium"
	default:
		return "low"
	}
}

func (v *confidenceVoter) apply(result map[string]any) map[string]any {
	score := v.score()
	result["confidence_score"] = score
	result["confidence"] = v.level()
	ev := append([]string{}, v.votes...)
	if ev == nil {
		ev = []string{}
	}
	result["confidence_votes"] = ev
	return result
}

// --- small generic helpers -------------------------------------------------

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func uniqueStrings(in []string) []string {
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

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func containsAnyFold(s string, subs ...string) bool {
	ls := strings.ToLower(s)
	for _, sub := range subs {
		if strings.Contains(ls, strings.ToLower(sub)) {
			return true
		}
	}
	return false
}

func reAny(patterns []string, text string) (string, bool) {
	for _, p := range patterns {
		if re, err := regexp.Compile("(?i)" + p); err == nil && re.MatchString(text) {
			return p, true
		}
	}
	return "", false
}

func jsonUnmarshalString(s string, dst any) bool {
	dec := json.NewDecoder(strings.NewReader(s))
	if err := dec.Decode(dst); err != nil {
		return false
	}
	return true
}

func b64urlRaw(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	return base64.RawURLEncoding.DecodeString(s)
}

func b64urlEncode(b []byte) string {
	return strings.TrimRight(base64.URLEncoding.EncodeToString(b), "=")
}

func medianDuration(vals []time.Duration) time.Duration {
	if len(vals) == 0 {
		return 0
	}
	c := append([]time.Duration{}, vals...)
	for i := 1; i < len(c); i++ {
		for j := i; j > 0 && c[j] < c[j-1]; j-- {
			c[j], c[j-1] = c[j-1], c[j]
		}
	}
	return c[len(c)/2]
}

func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func absFloat(n float64) float64 {
	if n < 0 {
		return -n
	}
	return n
}

func parseJSONBody(r *httpResult, dst any) bool {
	if r == nil || r.Err != nil || len(r.Body) == 0 {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(r.Body))
	dec.UseNumber()
	return dec.Decode(dst) == nil
}
