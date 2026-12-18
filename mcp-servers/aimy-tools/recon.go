package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// --- shared scan helpers ----------------------------------------------------

func parsePortSpec(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return commonPortList(), nil
	}
	var out []int
	seen := map[int]bool{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, invalidArgs("端口范围无效: " + part)
			}
			for p := lo; p <= hi; p++ {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, invalidArgs("端口无效: " + part)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, invalidArgs("端口列表为空")
	}
	return out, nil
}

type openPortInfo struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
	Banner  string `json:"banner,omitempty"`
}

func scanHostPorts(host string, ports []int, perTimeout time.Duration, workers int) []openPortInfo {
	type job struct {
		port int
		open bool
	}
	jobs := make([]job, len(ports))
	for i, p := range ports {
		jobs[i] = job{port: p}
	}
	if workers < 1 {
		workers = 1
	}
	if workers > 500 {
		workers = 500
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i := range jobs {
		sem <- struct{}{}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			p := jobs[idx].port
			address := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(p))
			conn, err := net.DialTimeout("tcp", address, perTimeout)
			if err != nil {
				return
			}
			_ = conn.Close()
			jobs[idx].open = true
		}(i)
	}
	wg.Wait()
	var out []openPortInfo
	for _, j := range jobs {
		if j.open {
			out = append(out, openPortInfo{Port: j.port, Service: serviceName(j.port)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractTitle(body string) string {
	m := reTitle.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return sanitizePreview(m[1], 120)
}

// --- portscan ---------------------------------------------------------------

func portscanRun(ctx context.Context, args callArgs) (any, error) {
	host, err := targetHost(args.str("target", ""))
	if err != nil {
		return nil, err
	}
	ports, err := parsePortSpec(args.str("ports", ""))
	if err != nil {
		return nil, err
	}
	timeout := clampFloat(args.floatv("timeout", 1.5), 0.2, 30)
	workers := int(args.intv("threads", 100))
	start := time.Now()
	open := scanHostPorts(host, ports, time.Duration(timeout*float64(time.Second)), workers)
	res := newResult("portscan", host)
	res["host"] = host
	res["ports_scanned"] = len(ports)
	res["open_ports"] = open
	res["open_count"] = len(open)
	res["elapsed_ms"] = time.Since(start).Milliseconds()
	return finishResult(res), nil
}

// --- dirfuzz ----------------------------------------------------------------

func loadWordlistArg(args callArgs, maxBytes int64) ([]string, error) {
	w := strings.TrimSpace(args.str("wordlist", ""))
	if w == "" {
		return nil, nil
	}
	if list, err := bundledWordlist(w); err == nil {
		return list, nil
	}
	data, err := readSafeFile(w, maxBytes)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, nil
}

func dirfuzzRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	maxPaths := int(args.intv("max", 50))
	maxPaths = clampInt(maxPaths, 1, 5000)
	words, err := loadWordlistArg(args, 2<<20)
	if err != nil {
		return nil, err
	}
	if len(words) == 0 {
		words = append([]string{}, defaultDirPaths...)
	}
	if exts := splitCSV(args.str("extensions", "")); len(exts) > 0 {
		var expanded []string
		for _, w := range words {
			for _, e := range exts {
				expanded = append(expanded, w+e)
				if len(expanded) >= maxPaths*2 {
					break
				}
			}
			if len(expanded) >= maxPaths*2 {
				break
			}
		}
		words = expanded
	}
	words = limitStrings(words, maxPaths)
	base := strings.TrimRight(rawURL, "/")

	// Catch-all detection with a random nonexistent path.
	probeRes := s.get(ctx, base+"/"+randomID(16), nil)
	catchStatus, catchLen := 0, -1
	if probeRes != nil && probeRes.Err == nil {
		catchStatus, catchLen = probeRes.Status, len(probeRes.Body)
	}

	type hit struct {
		Path     string `json:"path"`
		URL      string `json:"url"`
		Status   int    `json:"status"`
		Length   int    `json:"length"`
		Redirect string `json:"redirect,omitempty"`
		Title    string `json:"title,omitempty"`
	}
	results := make([]*hit, len(words))
	workers := clampInt(int(args.intv("threads", 10)), 1, 50)
	type indexed struct {
		i int
		w string
	}
	items := make([]indexed, len(words))
	for i, w := range words {
		items[i] = indexed{i, w}
	}
	forEachConcurrent(items, workers, func(it indexed) {
		u := base + "/" + strings.TrimLeft(it.w, "/")
		r := s.get(ctx, u, nil)
		if !respOK(r) {
			return
		}
		if r.Status == 404 || r.Status == 0 {
			return
		}
		if r.Status == catchStatus && catchLen >= 0 && absInt(len(r.Body)-catchLen) <= 16 {
			return
		}
		if r.Status >= 500 || r.Status == 400 {
			return
		}
		results[it.i] = &hit{
			Path: it.w, URL: u, Status: r.Status, Length: len(r.Body),
			Redirect: r.header("Location"), Title: extractTitle(r.Text),
		}
	})
	res := newResult("dirfuzz", base)
	paths := make([]hit, 0, len(words))
	for _, h := range results {
		if h != nil {
			paths = append(paths, *h)
			sev := "info"
			if h.Status == 401 || h.Status == 403 {
				sev = "low"
			}
			addFinding(res, findingSpec{
				Type: "path", Severity: sev, Title: "发现路径 " + h.Path,
				URL: h.URL, Evidence: fmt.Sprintf("HTTP %d, %d bytes", h.Status, h.Length),
				ConfidenceScore: 0.5,
			})
		}
	}
	sort.Slice(paths, func(i, j int) bool { return paths[i].Path < paths[j].Path })
	res["url"] = base
	res["paths_tested"] = len(words)
	res["paths"] = paths
	res["count"] = len(paths)
	return finishResult(res), nil
}

// --- crawl ------------------------------------------------------------------

var (
	reAttrURL = regexp.MustCompile(`(?i)(?:href|src|action)\s*=\s*["']([^"'#{}]+)["']`)
	reForm    = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	reInput   = regexp.MustCompile(`(?i)<(?:input|select|textarea)\b[^>]*\bname\s*=\s*["']([^"']+)["']`)
	reFormAct = regexp.MustCompile(`(?i)\baction\s*=\s*["']([^"']*)["']`)
	reFormMet = regexp.MustCompile(`(?i)\bmethod\s*=\s*["']([^"']*)["']`)
	reJSFile  = regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["']([^"']+\.js(?:\?[^"']*)?)["']`)
	reAPIPath = regexp.MustCompile(`["'](/api/[A-Za-z0-9_./\-?=&%]+)["']`)
)

var crawlerIgnoreExts = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".bmp": true, ".svg": true,
	".ico": true, ".webp": true, ".css": true, ".js": true, ".map": true, ".woff": true,
	".woff2": true, ".ttf": true, ".eot": true, ".pdf": true, ".zip": true, ".tar": true,
	".gz": true, ".rar": true, ".7z": true, ".mp3": true, ".mp4": true, ".avi": true,
	".mov": true, ".wmv": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true,
	".ppt": true, ".pptx": true,
}

type crawlForm struct {
	Action string   `json:"action"`
	Method string   `json:"method"`
	Inputs []string `json:"inputs"`
}

type crawlResult struct {
	Start         string
	Depth         int
	MaxPages      int
	Pages         []map[string]any
	Forms         []crawlForm
	JSFiles       []string
	APIPaths      []string
	QueryParams   map[string][]string
	AllURLs       []string
	SeedEndpoints []seedEndpoint
}

type seedEndpoint struct {
	URL   string
	Param string
}

func crawlerCrawl(ctx context.Context, s *httpSession, start string, depth, maxPages int) *crawlResult {
	out := &crawlResult{
		Start: start, Depth: depth, MaxPages: maxPages,
		QueryParams: map[string][]string{},
	}
	su, err := validateHTTPURL(start)
	if err != nil {
		return out
	}
	baseHost := strings.ToLower(su.Hostname())
	clean := func(u *url.URL) string {
		c := *u
		c.Fragment = ""
		return c.String()
	}
	seenPage := map[string]bool{}
	seenURL := map[string]bool{}
	seenForm := map[string]bool{}
	seenJS := map[string]bool{}
	seenAPI := map[string]bool{}
	queue := []struct {
		u string
		d int
	}{{clean(su), 0}}
	seenPage[clean(su)] = true

	for len(queue) > 0 && len(out.Pages) < maxPages {
		cur := queue[0]
		queue = queue[1:]
		r := s.get(ctx, cur.u, nil)
		if !respOK(r) {
			continue
		}
		if len(out.AllURLs) == 0 || out.AllURLs[len(out.AllURLs)-1] != cur.u {
			out.AllURLs = append(out.AllURLs, cur.u)
		}
		if pageParams := queryParamNames(cur.u); len(pageParams) > 0 {
			for _, p := range pageParams {
				out.QueryParams[p] = append(out.QueryParams[p], cur.u)
				out.SeedEndpoints = append(out.SeedEndpoints, seedEndpoint{URL: cur.u, Param: p})
			}
		}
		body := r.Text
		out.Pages = append(out.Pages, map[string]any{
			"url": cur.u, "status": r.Status, "length": len(r.Body), "title": extractTitle(body),
		})
		for _, m := range reForm.FindAllStringSubmatch(body, -1) {
			attrs, inner := m[1], m[2]
			action := ""
			if am := reFormAct.FindStringSubmatch(attrs); len(am) > 1 {
				action = strings.TrimSpace(am[1])
			}
			method := "GET"
			if mm := reFormMet.FindStringSubmatch(attrs); len(mm) > 1 {
				method = strings.ToUpper(strings.TrimSpace(mm[1]))
			}
			var inputs []string
			seenIn := map[string]bool{}
			for _, im := range reInput.FindAllStringSubmatch(inner, -1) {
				n := strings.TrimSpace(im[1])
				if n != "" && !seenIn[n] {
					seenIn[n] = true
					inputs = append(inputs, n)
				}
			}
			absAction := cur.u
			if action != "" {
				if au, err := su.Parse(action); err == nil {
					absAction = clean(au)
				}
			}
			key := method + " " + absAction + " " + strings.Join(inputs, ",")
			if !seenForm[key] {
				seenForm[key] = true
				f := crawlForm{Action: absAction, Method: method, Inputs: inputs}
				out.Forms = append(out.Forms, f)
				for _, in := range inputs {
					if method == "GET" {
						out.QueryParams[in] = append(out.QueryParams[in], absAction)
					}
					out.SeedEndpoints = append(out.SeedEndpoints, seedEndpoint{URL: absAction, Param: in})
				}
			}
		}
		for _, jm := range reJSFile.FindAllStringSubmatch(body, -1) {
			if ju, err := su.Parse(jm[1]); err == nil {
				ju.Fragment = ""
				js := ju.String()
				if !seenJS[js] {
					seenJS[js] = true
					out.JSFiles = append(out.JSFiles, js)
				}
			}
		}
		for _, am := range reAPIPath.FindAllStringSubmatch(body, -1) {
			if !seenAPI[am[1]] {
				seenAPI[am[1]] = true
				out.APIPaths = append(out.APIPaths, am[1])
			}
		}
		if cur.d >= depth {
			continue
		}
		for _, lm := range reAttrURL.FindAllStringSubmatch(body, -1) {
			raw := strings.TrimSpace(lm[1])
			if raw == "" || strings.HasPrefix(strings.ToLower(raw), "mailto:") ||
				strings.HasPrefix(strings.ToLower(raw), "javascript:") ||
				strings.HasPrefix(strings.ToLower(raw), "data:") ||
				strings.HasPrefix(raw, "#") {
				continue
			}
			ru, err := su.Parse(raw)
			if err != nil || (ru.Scheme != "http" && ru.Scheme != "https") {
				continue
			}
			if strings.ToLower(ru.Hostname()) != baseHost {
				continue
			}
			ext := pathExt(ru.Path)
			u := clean(ru)
			if !seenURL[u] {
				seenURL[u] = true
				if !crawlerIgnoreExts[ext] && len(seenPage) < maxPages && !seenPage[u] {
					seenPage[u] = true
					queue = append(queue, struct {
						u string
						d int
					}{u, cur.d + 1})
				}
			}
		}
	}
	return out
}

func pathExt(p string) string {
	i := strings.LastIndex(p, ".")
	if i < 0 {
		return ""
	}
	ext := strings.ToLower(p[i:])
	if strings.ContainsAny(ext, "/?") {
		return ""
	}
	return ext
}

func crawlRun(ctx context.Context, args callArgs) (any, error) {
	target := args.str("target", "")
	base, err := targetBaseURL(target)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	depth := clampInt(int(args.intv("depth", 2)), 0, 5)
	maxPages := clampInt(int(args.intv("max_pages", 30)), 1, 500)
	start := time.Now()
	c := crawlerCrawl(ctx, s, base, depth, maxPages)
	res := newResult("crawl", base)
	res["target"] = base
	res["pages"] = c.Pages
	res["page_count"] = len(c.Pages)
	res["urls"] = c.AllURLs
	res["forms"] = c.Forms
	res["js_files"] = c.JSFiles
	res["api_paths"] = c.APIPaths
	res["params"] = c.QueryParams
	res["endpoints"] = c.SeedEndpoints
	res["elapsed_ms"] = time.Since(start).Milliseconds()
	return finishResult(res), nil
}

// --- param-mine -------------------------------------------------------------

var reJSGetParam = regexp.MustCompile(`(?i)(?:getParameter|searchParams\.get|URLSearchParams|query\.)\s*\(?\s*["']([A-Za-z_][A-Za-z0-9_]{0,40})["']`)
var reJSKeyString = regexp.MustCompile(`["']([A-Za-z_][A-Za-z0-9_]{1,30})["']\s*:`)

func paramMineRun(ctx context.Context, args callArgs) (any, error) {
	target := args.str("target", "")
	base, err := targetBaseURL(target)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	workers := clampInt(int(args.intv("threads", 5)), 1, 30)

	// Gather page, forms and JS sources for parameter hints.
	r := s.get(ctx, base, nil)
	pageBody := ""
	if respOK(r) {
		pageBody = r.Text
	}
	crawl := crawlerCrawl(ctx, s, base, 1, 10)
	candidates := map[string]string{} // name -> source
	addCand := func(name, source string) {
		name = strings.TrimSpace(name)
		if name == "" || len(name) > 64 {
			return
		}
		if _, ok := candidates[name]; !ok {
			candidates[name] = source
		}
	}
	for _, p := range getParamCandidates {
		addCand(p, "common")
	}
	for _, f := range crawl.Forms {
		for _, in := range f.Inputs {
			src := "form"
			if f.Method == "GET" {
				src = "form_get"
			}
			addCand(in, src)
		}
	}
	for _, jsURL := range crawl.JSFiles {
		if jr := s.get(ctx, jsURL, nil); respOK(jr) && len(jr.Body) < maxBodyBytes {
			for _, m := range reJSGetParam.FindAllStringSubmatch(jr.Text, -1) {
				addCand(m[1], "js")
			}
			for _, m := range reJSKeyString.FindAllStringSubmatch(jr.Text, -1) {
				addCand(m[1], "js_object")
			}
		}
	}
	for _, m := range reJSGetParam.FindAllStringSubmatch(pageBody, -1) {
		addCand(m[1], "page")
	}
	if custom := splitCSV(args.str("params", "")); len(custom) > 0 {
		for _, p := range custom {
			addCand(p, "custom")
		}
	}

	names := make([]string, 0, len(candidates))
	for n := range candidates {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) > 200 {
		names = names[:200]
	}
	baseline := s.get(ctx, base, nil)
	type probe struct {
		Name        string `json:"name"`
		Method      string `json:"method"`
		Source      string `json:"source"`
		Status      int    `json:"status"`
		LengthDelta int    `json:"length_delta"`
		Reflected   bool   `json:"reflected"`
		BaselineLen int    `json:"-"`
	}
	probes := make([]*probe, len(names))
	for i, name := range names {
		item := probe{Name: name, Method: "GET", Source: candidates[name]}
		if baseParams := baseline; baseParams != nil {
			item.BaselineLen = len(baseParams.Body)
		}
		probes[i] = &item
	}
	type idxName struct {
		i int
		n string
	}
	items := make([]idxName, len(names))
	for i, n := range names {
		items[i] = idxName{i, n}
	}
	forEachConcurrent(items, workers, func(it idxName) {
		marker := "aimyparam" + randomID(8)
		res := sendProbe(ctx, s, base, it.n, marker, false, nil)
		p := probes[it.i]
		if !respOK(res) {
			return
		}
		p.Status = res.Status
		p.LengthDelta = len(res.Body) - p.BaselineLen
		p.Reflected = strings.Contains(res.Text, marker)
		if p.Source == "form" || p.Source == "form_get" {
			p.Method = "POST"
		}
	})
	res := newResult("param-mine", base)
	found := make([]probe, 0, len(names))
	for _, p := range probes {
		if p == nil {
			continue
		}
		if p.Reflected || absInt(p.LengthDelta) > 24 {
			found = append(found, *p)
			conf := 0.4
			if p.Reflected {
				conf = 0.65
			}
			addFinding(res, findingSpec{
				Type: "parameter", Severity: "info", Title: "发现参数 " + p.Name,
				URL: base, Param: p.Name,
				Evidence:        fmt.Sprintf("reflected=%v length_delta=%d source=%s", p.Reflected, p.LengthDelta, p.Source),
				ConfidenceScore: conf,
			})
		}
	}
	res["target"] = base
	res["tested"] = len(names)
	res["params"] = found
	res["count"] = len(found)
	res["discovered_params"] = found
	return finishResult(res), nil
}

// --- cms-fingerprint --------------------------------------------------------

var reCMSVersion = regexp.MustCompile(`(?i)(?:version|ver|v)\s*[=:]\s*["']?([0-9]+(?:\.[0-9]+){1,3})`)

func detectTech(headers http.Header, body string) []string {
	lowerH := map[string]string{}
	for k, vals := range headers {
		lowerH[strings.ToLower(k)] = strings.ToLower(strings.Join(vals, " "))
	}
	lowerB := strings.ToLower(body)
	found := map[string]bool{}
	var out []string
	add := func(name string) {
		if !found[name] {
			found[name] = true
			out = append(out, name)
		}
	}
	for _, sig := range techSignatures {
		matched := false
		for _, h := range sig.Headers {
			parts := strings.SplitN(h, ":", 2)
			if len(parts) != 2 {
				continue
			}
			k := strings.TrimSpace(parts[0])
			v := strings.TrimSpace(parts[1])
			if hv, ok := lowerH[k]; ok {
				if v == "" || strings.Contains(hv, v) {
					matched = true
					break
				}
			}
		}
		if !matched {
			for _, b := range sig.Body {
				if b != "" && strings.Contains(lowerB, strings.ToLower(b)) {
					matched = true
					break
				}
			}
		}
		if matched {
			add(sig.Name)
		}
	}
	sort.Strings(out)
	return out
}

func cmsFingerprintOne(ctx context.Context, s *httpSession, rawURL string, cmsDB map[string]cmsProduct) map[string]any {
	res := newResult("cms-fingerprint", rawURL)
	r := s.get(ctx, rawURL, nil)
	if !respOK(r) {
		res["url"] = rawURL
		res["cms"] = []string{}
		res["error"] = respPreview(r, 120)
		return res
	}
	tech := detectTech(r.Headers, r.Text)
	cmsNames := map[string]bool{}
	var cmsList []map[string]any
	base := strings.TrimRight(rawURL, "/")

	// Product-specific probes from the embedded CMS database.
	names := make([]string, 0, len(cmsDB))
	for name := range cmsDB {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		prod := cmsDB[name]
		if strings.Contains(strings.ToLower(r.Text), strings.ToLower(name)) ||
			strings.Contains(strings.ToLower(r.header("X-Powered-By")), strings.ToLower(name)) {
			cmsNames[name] = true
		}
		versionMatches := map[string]bool{}
		for ver, info := range prod.Versions {
			for _, dp := range info.Detect {
				dp = strings.TrimSpace(dp)
				if dp == "" || strings.Contains(dp, " ") || !strings.HasPrefix(dp, "/") {
					continue
				}
				pr := s.get(ctx, base+dp, nil)
				if respOK(pr) && pr.Status >= 200 && pr.Status < 400 {
					if strings.Contains(strings.ToLower(pr.Text), strings.ToLower(name)) ||
						strings.Contains(strings.ToLower(pr.Text), "74cms") || name == "74cms" {
						cmsNames[name] = true
						versionMatches[ver] = true
					}
				}
			}
		}
	}
	if strings.Contains(strings.ToLower(base), "74cms") {
		cmsNames["74cms"] = true
	}
	for _, name := range names {
		if !cmsNames[name] {
			continue
		}
		prod := cmsDB[name]
		verNames := make([]string, 0, len(prod.Versions))
		for v := range prod.Versions {
			verNames = append(verNames, v)
		}
		sort.Strings(verNames)
		entry := map[string]any{"product": name, "description": prod.Description, "versions": verNames}
		var vulns []map[string]any
		addVulns := func(raws []map[string]any) {
			for _, v := range raws {
				vulns = append(vulns, v)
				vt := scalarString(v["type"])
				if vt == "" {
					vt = "cms"
				}
				addFinding(res, findingSpec{
					Type: vt, Severity: "medium", Title: scalarString(v["name"]),
					URL: rawURL, Param: scalarString(v["param"]),
					Evidence:        fmt.Sprintf("%s %s: %s", name, scalarString(v["detail"]), scalarString(v["cve"])),
					ConfidenceScore: 0.55,
					Details:         v,
				})
			}
		}
		for _, ver := range verNames {
			info := prod.Versions[ver]
			var raw []map[string]any
			for _, rv := range info.Vulns {
				var m map[string]any
				if jsonUnmarshalString(string(rv), &m) {
					raw = append(raw, m)
				}
			}
			addVulns(raw)
		}
		var generic []map[string]any
		for _, gv := range prod.Generic {
			var m map[string]any
			if jsonUnmarshalString(string(gv), &m) {
				generic = append(generic, m)
			}
		}
		addVulns(generic)
		entry["vulnerabilities"] = vulns
		cmsList = append(cmsList, entry)
	}
	res["url"] = rawURL
	res["status"] = r.Status
	res["tech"] = tech
	res["cms"] = cmsList
	res["cms_names"] = mapKeys(cmsNames)
	return finishResult(res)
}

func mapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func cmsFingerprintRun(ctx context.Context, args callArgs) (any, error) {
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	cmsDB, _ := loadCMSDB()
	var urls []string
	if u := optionalURL(args); u != "" {
		urls = append(urls, u)
	}
	urls = append(urls, args.list("urls")...)
	if len(urls) == 0 {
		return nil, invalidArgs("需要 url 或 urls")
	}
	if len(urls) > 50 {
		urls = urls[:50]
	}
	results := make([]map[string]any, 0, len(urls))
	var mu sync.Mutex
	forEachConcurrent(urls, clampInt(len(urls), 1, 10), func(u string) {
		if _, err := validateHTTPURL(u); err != nil {
			return
		}
		r := cmsFingerprintOne(ctx, s, u, cmsDB)
		mu.Lock()
		results = append(results, r)
		mu.Unlock()
	})
	if len(urls) == 1 {
		if len(results) == 1 {
			return results[0], nil
		}
		res := newResult("cms-fingerprint", urls[0])
		res["cms"] = []map[string]any{}
		return finishResult(res), nil
	}
	res := newResult("cms-fingerprint", fmt.Sprintf("%d urls", len(urls)))
	res["results"] = results
	res["count"] = len(results)
	for _, r := range results {
		if v, _ := r["vulnerable"].(bool); v {
			res["vulnerable"] = true
		}
	}
	return finishResult(res), nil
}

// --- leak-scan --------------------------------------------------------------

func leakScanRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(rawURL, "/")
	rules := leakRules
	if custom := splitCSV(args.str("paths", "")); len(custom) > 0 {
		byPath := map[string]leakRule{}
		for _, r := range leakRules {
			byPath[r.Path] = r
		}
		rules = nil
		for _, p := range custom {
			if !strings.HasPrefix(p, "/") {
				p = "/" + p
			}
			if r, ok := byPath[p]; ok {
				rules = append(rules, r)
			} else {
				rules = append(rules, leakRule{Path: p, Label: "custom_path", Severity: "low"})
			}
		}
	}
	catchRes := s.get(ctx, base+"/"+randomID(16), nil)
	catchStatus, catchLen := 0, -1
	if respOK(catchRes) {
		catchStatus, catchLen = catchRes.Status, len(catchRes.Body)
	}
	type leak struct {
		Path     string `json:"path"`
		Label    string `json:"label"`
		Severity string `json:"severity"`
		Status   int    `json:"status"`
		Size     int    `json:"size"`
		Snippet  string `json:"snippet"`
	}
	hits := make([]*leak, len(rules))
	forEachConcurrent(rules, 10, func(rl leakRule) {
		idx := -1
		for i := range rules {
			if rules[i].Path == rl.Path {
				idx = i
				break
			}
		}
		if idx < 0 {
			return
		}
		r := s.get(ctx, base+rl.Path, nil)
		if !respOK(r) || r.Status == 404 || r.Status == 0 {
			return
		}
		if catchStatus == r.Status && catchLen >= 0 && absInt(len(r.Body)-catchLen) <= 16 {
			return
		}
		matched := len(rl.Markers) == 0
		bodyLower := strings.ToLower(r.Text)
		for _, mk := range rl.Markers {
			if strings.Contains(bodyLower, strings.ToLower(mk)) {
				matched = true
				break
			}
		}
		if !matched {
			return
		}
		hits[idx] = &leak{
			Path: rl.Path, Label: rl.Label, Severity: rl.Severity, Status: r.Status,
			Size: len(r.Body), Snippet: sanitizePreview(r.Text, 200),
		}
	})
	res := newResult("leak-scan", base)
	leaks := make([]leak, 0)
	for _, h := range hits {
		if h == nil {
			continue
		}
		leaks = append(leaks, *h)
		addFinding(res, findingSpec{
			Type: h.Label, Severity: h.Severity, Title: "信息泄露 " + h.Path,
			URL: base + h.Path, Evidence: fmt.Sprintf("HTTP %d %d bytes: %s", h.Status, h.Size, h.Snippet),
			ConfidenceScore: 0.8,
		})
	}
	res["target"] = base
	res["leaks"] = leaks
	res["count"] = len(leaks)
	return finishResult(res), nil
}

// --- unauth middleware probes -----------------------------------------------

type unauthProbeResult struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Service  string `json:"service"`
	Unauth   bool   `json:"unauth"`
	Status   string `json:"status"`
	Evidence string `json:"evidence"`
	Banner   string `json:"banner,omitempty"`
}

func probeRedis(ctx context.Context, address string, timeout time.Duration) unauthProbeResult {
	pr := unauthProbeResult{Host: address, Port: 6379, Service: "redis"}
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		pr.Status = "unreachable"
		pr.Evidence = "connect failed"
		return pr
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		pr.Status = "error"
		return pr
	}
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	line := strings.TrimSpace(string(buf[:n]))
	pr.Banner = sanitizePreview(line, 120)
	if strings.Contains(line, "+PONG") {
		pr.Unauth = true
		pr.Status = "unauth"
		pr.Evidence = "Redis PING 返回 +PONG（无需认证）"
	} else if strings.Contains(line, "NOAUTH") {
		pr.Status = "protected"
		pr.Evidence = "Redis 需要认证"
	} else if strings.Contains(line, "-DENIED") || strings.Contains(line, "ERR") {
		pr.Status = "reachable"
		pr.Evidence = "Redis 可达（响应受限）"
	} else {
		pr.Status = "unknown"
	}
	return pr
}

func probeES(ctx context.Context, address string, timeout time.Duration) unauthProbeResult {
	pr := unauthProbeResult{Host: address, Port: 9200, Service: "es"}
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/", nil)
	if err != nil {
		pr.Status = "error"
		return pr
	}
	resp, err := client.Do(req)
	if err != nil {
		pr.Status = "unreachable"
		pr.Evidence = "connect failed"
		return pr
	}
	defer resp.Body.Close()
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	text := string(buf)
	pr.Banner = sanitizePreview(text, 120)
	if resp.StatusCode == 200 && (strings.Contains(text, "cluster_name") ||
		strings.Contains(text, "you Know, for Search") || strings.Contains(text, "you know, for search")) {
		pr.Unauth = true
		pr.Status = "unauth"
		pr.Evidence = "Elasticsearch 无需认证返回集群信息"
	} else if resp.StatusCode == 401 || resp.StatusCode == 403 {
		pr.Status = "protected"
		pr.Evidence = fmt.Sprintf("HTTP %d 需要认证", resp.StatusCode)
	} else {
		pr.Status = "reachable"
		pr.Evidence = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return pr
}

func mongoHelloDoc() []byte {
	// BSON: {"isMaster": 1}
	doc := []byte{0, 0, 0, 0, 0x10, 'i', 's', 'M', 'a', 's', 't', 'e', 'r', 0, 1, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(doc[0:4], uint32(len(doc)))
	return doc
}

func probeMongo(ctx context.Context, address string, timeout time.Duration) unauthProbeResult {
	pr := unauthProbeResult{Host: address, Port: 27017, Service: "mongo"}
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		pr.Status = "unreachable"
		pr.Evidence = "connect failed"
		return pr
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	// OP_QUERY (2004) admin.$cmd, isMaster=1
	doc := mongoHelloDoc()
	collection := append([]byte("admin.$cmd\x00"), 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff)
	bodyLen := 4 + len(collection) + len(doc)
	pkt := make([]byte, 16+bodyLen)
	binary.LittleEndian.PutUint32(pkt[0:4], uint32(16+bodyLen))
	binary.LittleEndian.PutUint32(pkt[4:8], 1)
	binary.LittleEndian.PutUint32(pkt[8:12], 0)
	binary.LittleEndian.PutUint32(pkt[12:16], 2004)
	binary.LittleEndian.PutUint32(pkt[16:20], 0)
	copy(pkt[20:], collection)
	copy(pkt[20+len(collection):], doc)
	if _, err := conn.Write(pkt); err != nil {
		pr.Status = "error"
		return pr
	}
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	if n <= 0 {
		pr.Status = "unknown"
		pr.Evidence = "无响应"
		return pr
	}
	text := string(buf[:n])
	pr.Banner = sanitizePreview(text, 120)
	if strings.Contains(text, "ismaster") || strings.Contains(text, "isWritablePrimary") ||
		strings.Contains(text, "maxBsonObjectSize") || strings.Contains(text, "ok") {
		pr.Unauth = true
		pr.Status = "unauth"
		pr.Evidence = "MongoDB 无需认证响应 hello/isMaster"
	} else if strings.Contains(strings.ToLower(text), "unauthorized") || strings.Contains(text, "auth") {
		pr.Status = "protected"
		pr.Evidence = "MongoDB 需要认证"
	} else {
		pr.Status = "reachable"
		pr.Evidence = "收到响应但未确认"
	}
	return pr
}

func probeMySQL(ctx context.Context, address string, timeout time.Duration) unauthProbeResult {
	pr := unauthProbeResult{Host: address, Port: 3306, Service: "mysql"}
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		pr.Status = "unreachable"
		pr.Evidence = "connect failed"
		return pr
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	if n <= 4 {
		pr.Status = "unknown"
		pr.Evidence = "无握手数据"
		return pr
	}
	text := string(buf[:n])
	pr.Banner = sanitizePreview(text[4:], 160)
	if strings.Contains(text, "mysql_native_password") || strings.Contains(text, "caching_sha2_password") ||
		strings.Contains(text, "5.") || strings.Contains(text, "8.") || strings.Contains(text, "MariaDB") {
		pr.Unauth = true
		pr.Status = "exposed"
		pr.Evidence = "MySQL 服务可达并返回握手包: " + pr.Banner
	} else {
		pr.Status = "reachable"
		pr.Evidence = "收到非标准响应"
	}
	return pr
}

func probePostgres(ctx context.Context, address string, timeout time.Duration) unauthProbeResult {
	pr := unauthProbeResult{Host: address, Port: 5432, Service: "pg"}
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		pr.Status = "unreachable"
		pr.Evidence = "connect failed"
		return pr
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	sslReq := []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}
	if _, err := conn.Write(sslReq); err != nil {
		pr.Status = "error"
		return pr
	}
	one := make([]byte, 1)
	if _, err := io.ReadFull(conn, one); err != nil {
		pr.Status = "unknown"
		return pr
	}
	// StartupMessage: user=postgres database=postgres
	var params []byte
	for _, kv := range []string{"user", "postgres", "database", "postgres", "client_encoding", "UTF8"} {
		params = append(params, []byte(kv)...)
		params = append(params, 0)
	}
	params = append(params, 0)
	pkt := make([]byte, 4+4+len(params))
	binary.BigEndian.PutUint32(pkt[0:4], uint32(len(pkt)))
	binary.BigEndian.PutUint32(pkt[4:8], 196608) // protocol 3.0
	copy(pkt[8:], params)
	if _, err := conn.Write(pkt); err != nil {
		pr.Status = "error"
		return pr
	}
	buf := make([]byte, 2048)
	n, _ := conn.Read(buf)
	if n <= 0 {
		pr.Status = "unknown"
		return pr
	}
	text := string(buf[:n])
	pr.Banner = sanitizePreview(text, 120)
	// 'R' AuthRequest with int32 0 = AuthenticationOk
	if n > 9 && buf[0] == 'R' {
		code := binary.BigEndian.Uint32(buf[5:9])
		if code == 0 {
			pr.Unauth = true
			pr.Status = "unauth"
			pr.Evidence = "PostgreSQL trust 认证成功（无密码）"
			return pr
		}
		pr.Status = "protected"
		pr.Evidence = fmt.Sprintf("PostgreSQL 要求认证 (code=%d)", code)
		return pr
	}
	if buf[0] == 'E' {
		pr.Status = "protected"
		pr.Evidence = "PostgreSQL 返回错误（通常表示需要认证）: " + pr.Banner
		return pr
	}
	pr.Status = "reachable"
	pr.Evidence = "收到 PostgreSQL 响应"
	return pr
}

func unauthCheckHost(ctx context.Context, hostport string, services map[string]bool, timeout time.Duration) []unauthProbeResult {
	specs := []struct {
		name  string
		port  int
		probe func(context.Context, string, time.Duration) unauthProbeResult
	}{
		{"redis", 6379, probeRedis},
		{"es", 9200, probeES},
		{"mongo", 27017, probeMongo},
		{"mysql", 3306, probeMySQL},
		{"pg", 5432, probePostgres},
	}
	var out []unauthProbeResult
	host := hostport
	explicitPort := 0
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host = h
		explicitPort, _ = strconv.Atoi(p)
	}
	for _, sp := range specs {
		if !services[sp.name] {
			continue
		}
		port := sp.port
		if explicitPort > 0 {
			port = explicitPort
		}
		address := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
		r := sp.probe(ctx, address, timeout)
		r.Host = host
		if explicitPort > 0 {
			r.Port = explicitPort
		}
		if r.Status == "unreachable" {
			continue
		}
		out = append(out, r)
	}
	return out
}

func unauthRun(ctx context.Context, args callArgs) (any, error) {
	host := strings.TrimSpace(args.str("host", ""))
	hostsArg := strings.TrimSpace(args.str("hosts", ""))
	var hosts []string
	if host != "" {
		hosts = append(hosts, host)
	}
	if hostsArg != "" {
		if data, err := readSafeFile(hostsArg, 1<<20); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line != "" && !strings.HasPrefix(line, "#") {
					hosts = append(hosts, line)
				}
			}
		} else if strings.Contains(hostsArg, ",") {
			for _, h := range strings.Split(hostsArg, ",") {
				if strings.TrimSpace(h) != "" {
					hosts = append(hosts, strings.TrimSpace(h))
				}
			}
		} else {
			return nil, err
		}
	}
	if len(hosts) == 0 {
		return nil, invalidArgs("需要 host 或 hosts")
	}
	if len(hosts) > 500 {
		hosts = hosts[:500]
	}
	services := map[string]bool{}
	for _, s := range splitCSV(args.str("service", "redis,es,mongo,mysql,pg")) {
		switch strings.ToLower(s) {
		case "redis", "es", "mongo", "mysql", "pg":
			services[strings.ToLower(s)] = true
		}
	}
	timeout := time.Duration(clampFloat(args.floatv("timeout", 5), 0.5, 30) * float64(time.Second))
	workers := clampInt(int(args.intv("threads", 30)), 1, 200)
	results := make([][]unauthProbeResult, len(hosts))
	type idx struct {
		i int
		h string
	}
	items := make([]idx, len(hosts))
	for i, h := range hosts {
		items[i] = idx{i, h}
	}
	forEachConcurrent(items, workers, func(it idx) {
		results[it.i] = unauthCheckHost(ctx, it.h, services, timeout)
	})
	res := newResult("unauth", strings.Join(hosts, ","))
	all := []unauthProbeResult{}
	for _, group := range results {
		for _, r := range group {
			all = append(all, r)
			if r.Unauth {
				addFinding(res, findingSpec{
					Type: "unauth_" + r.Service, Severity: "high",
					Title:    fmt.Sprintf("%s 未授权访问 (%s:%d)", r.Service, r.Host, r.Port),
					URL:      fmt.Sprintf("%s:%d", r.Host, r.Port),
					Evidence: r.Evidence, ConfidenceScore: 0.85,
					Details: map[string]any{"service": r.Service, "banner": r.Banner},
				})
			}
		}
	}
	res["hosts_tested"] = len(hosts)
	res["results"] = all
	res["count"] = len(all)
	return finishResult(res), nil
}

// --- weakpass ---------------------------------------------------------------

var reFormField = regexp.MustCompile(`(?is)<(input|select|textarea)\b([^>]*)>`)
var reAttrName = regexp.MustCompile(`(?i)\bname\s*=\s*["']([^"']+)["']`)
var reAttrType = regexp.MustCompile(`(?i)\btype\s*=\s*["']([^"']+)["']`)
var reAttrValue = regexp.MustCompile(`(?i)\bvalue\s*=\s*["']([^"']*)["']`)

type loginFormInfo struct {
	Action string
	Method string
	User   string
	Pass   string
	Hidden map[string]string
}

func parseLoginForm(htmlBody string, baseURL string) *loginFormInfo {
	m := reForm.FindStringSubmatch(htmlBody)
	if len(m) < 3 {
		return nil
	}
	attrs, inner := m[1], m[2]
	form := &loginFormInfo{Action: baseURL, Method: "POST", Hidden: map[string]string{}}
	if am := reFormAct.FindStringSubmatch(attrs); len(am) > 1 && strings.TrimSpace(am[1]) != "" {
		if base, err := url.Parse(baseURL); err == nil {
			if ref, err := base.Parse(am[1]); err == nil {
				form.Action = ref.String()
			}
		}
	}
	if mm := reFormMet.FindStringSubmatch(attrs); len(mm) > 1 {
		form.Method = strings.ToUpper(strings.TrimSpace(mm[1]))
	}
	for _, fm := range reFormField.FindAllStringSubmatch(inner, -1) {
		fattrs := fm[2]
		nm := reAttrName.FindStringSubmatch(fattrs)
		if len(nm) < 2 {
			continue
		}
		name := nm[1]
		typ := "text"
		if tm := reAttrType.FindStringSubmatch(fattrs); len(tm) > 1 {
			typ = strings.ToLower(tm[1])
		}
		val := ""
		if vm := reAttrValue.FindStringSubmatch(fattrs); len(vm) > 1 {
			val = vm[1]
		}
		lname := strings.ToLower(name)
		if typ == "password" || (form.Pass == "" && matchesAnyHint(lname, loginFieldHints["pass"])) {
			if form.Pass == "" {
				form.Pass = name
			}
			continue
		}
		if typ == "hidden" || typ == "submit" || typ == "button" || typ == "checkbox" || typ == "radio" {
			if typ == "hidden" && val != "" {
				form.Hidden[name] = val
			}
			continue
		}
		if form.User == "" && (typ == "email" || typ == "text" || typ == "tel" || matchesAnyHint(lname, loginFieldHints["user"])) {
			form.User = name
		}
	}
	if form.User == "" {
		form.User = "username"
	}
	if form.Pass == "" {
		form.Pass = "password"
	}
	return form
}

func matchesAnyHint(name string, hints []string) bool {
	for _, h := range hints {
		if name == h {
			return true
		}
	}
	return false
}

func looksLikeLoginBody(body string) bool {
	b := strings.ToLower(body)
	return strings.Contains(b, "password") || strings.Contains(b, "login") ||
		strings.Contains(b, "sign in") || strings.Contains(b, "username")
}

func weakpassLikelySuccess(negative *httpResult, test *httpResult, form *loginFormInfo) (bool, string) {
	if test == nil || test.Err != nil {
		return false, ""
	}
	if negative == nil {
		return false, ""
	}
	if test.Status != negative.Status && (test.Status == 302 || test.Status == 301 || test.Status == 303) {
		loc := strings.ToLower(test.header("Location"))
		if loc != "" && !strings.Contains(loc, "login") && !strings.Contains(loc, "error") && !strings.Contains(loc, "fail") {
			return true, fmt.Sprintf("重定向到 %s", sanitizePreview(loc, 80))
		}
	}
	if test.Status == 200 && negative.Status == 200 {
		if !looksLikeLoginBody(test.Text) && looksLikeLoginBody(negative.Text) {
			return true, "页面不再包含登录提示"
		}
		if len(test.Body) > len(negative.Body)+80 && !strings.Contains(strings.ToLower(test.Text), "invalid") &&
			!strings.Contains(strings.ToLower(test.Text), "incorrect") &&
			!strings.Contains(strings.ToLower(test.Text), "错误") {
			return true, "响应长度显著增加且无失败提示"
		}
		if bodySimilarity(negative.Text, test.Text) < 0.9 {
			low := strings.ToLower(test.Text)
			for _, ok := range []string{"welcome", "dashboard", "logout", "欢迎", "退出"} {
				if strings.Contains(low, ok) {
					return true, "响应出现登录成功特征: " + ok
				}
			}
		}
	}
	if negC, testC := negative.header("Set-Cookie"), test.header("Set-Cookie"); testC != "" && testC != negC {
		low := strings.ToLower(testC)
		if !strings.Contains(low, "deleted") && !strings.Contains(low, "phpsessid=;") {
			return true, "设置新会话 Cookie"
		}
	}
	return false, ""
}

func weakpassRun(ctx context.Context, args callArgs) (any, error) {
	rawURL, err := requiredURL(args)
	if err != nil {
		return nil, err
	}
	s, err := openSession(args)
	if err != nil {
		return nil, err
	}
	maxAttempts := int(args.intv("max_attempts", 0))
	if maxAttempts < 0 {
		maxAttempts = 0
	}
	if maxAttempts > 1000 {
		maxAttempts = 1000
	}
	delaySec := clampFloat(args.floatv("delay", 0.3), 0, 10)
	res := newResult("weakpass", rawURL)
	page := s.get(ctx, rawURL, nil)
	if !respOK(page) {
		res["url"] = rawURL
		res["attempts"] = 0
		res["error"] = respPreview(page, 120)
		return finishResult(res), nil
	}
	form := parseLoginForm(page.Text, rawURL)
	apiURL := strings.TrimSpace(args.str("api_url", ""))
	userField := args.str("user_field", "username")
	passField := args.str("pass_field", "password")
	if form == nil && apiURL == "" {
		// Heuristic: if the target itself looks like an API or login endpoint.
		form = &loginFormInfo{Action: rawURL, Method: "POST", User: userField, Pass: passField, Hidden: map[string]string{}}
	}
	submit := func(u, p string) *httpResult {
		if apiURL != "" {
			return s.postJSON(ctx, apiURL, map[string]any{userField: u, passField: p}, nil)
		}
		vals := map[string]string{}
		for k, v := range form.Hidden {
			vals[k] = v
		}
		vals[form.User] = u
		vals[form.Pass] = p
		if form.Method == "GET" {
			base, _ := url.Parse(form.Action)
			q := base.Query()
			for k, v := range vals {
				q.Set(k, v)
			}
			base.RawQuery = q.Encode()
			return s.get(ctx, base.String(), nil)
		}
		return s.postForm(ctx, form.Action, vals, nil)
	}
	neg := submit("aimy_invalid_"+randomID(6), "wrongpass_"+randomID(6))
	creds := weakpassCreds
	if custom := splitCSV(args.str("creds", "")); len(custom) > 0 {
		var parsed [][2]string
		for _, c := range custom {
			parts := strings.SplitN(c, ":", 2)
			if len(parts) == 2 {
				parsed = append(parsed, [2]string{parts[0], parts[1]})
			}
		}
		if len(parsed) > 0 {
			creds = parsed
		}
	}
	if maxAttempts == 0 {
		maxAttempts = len(creds)
	}
	attempts := 0
	for _, cred := range creds {
		if attempts >= maxAttempts {
			break
		}
		if ctx.Err() != nil {
			break
		}
		if delaySec > 0 && attempts > 0 {
			select {
			case <-time.After(time.Duration(delaySec * float64(time.Second))):
			case <-ctx.Done():
				return finishResult(res), nil
			}
		}
		attempts++
		r := submit(cred[0], cred[1])
		ok, reason := weakpassLikelySuccess(neg, r, form)
		if ok {
			addFinding(res, findingSpec{
				Type: "weak_credentials", Severity: "high",
				Title: fmt.Sprintf("弱口令/默认凭据 %s:%s", cred[0], cred[1]),
				URL:   form.Action, Evidence: reason + " | " + respPreview(r, 100),
				ConfidenceScore: 0.7,
				Details:         map[string]any{"username": cred[0], "password": cred[1]},
			})
			res["findings_user"] = cred[0]
			res["findings_pass"] = cred[1]
			break
		}
	}
	res["url"] = rawURL
	res["login_form"] = form
	res["attempts"] = attempts
	res["count"] = len(res["findings"].([]map[string]any))
	return finishResult(res), nil
}

// --- batch-recon ------------------------------------------------------------

func batchReconRun(ctx context.Context, args callArgs) (any, error) {
	hostsFile := strings.TrimSpace(args.str("hosts_file", ""))
	if hostsFile == "" {
		return nil, invalidArgs("缺少必填参数 hosts_file")
	}
	data, err := readSafeFile(hostsFile, 2<<20)
	if err != nil {
		return nil, err
	}
	var hosts []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexAny(line, " \t"); idx > 0 {
			line = line[:idx]
		}
		hosts = append(hosts, line)
	}
	if len(hosts) == 0 {
		return nil, invalidArgs("hosts_file 为空")
	}
	if len(hosts) > 500 {
		hosts = hosts[:500]
	}
	ports, err := parsePortSpec(args.str("ports", ""))
	if err != nil {
		return nil, err
	}
	threads := clampInt(int(args.intv("threads", 100)), 1, 500)
	perTimeout := time.Duration(clampFloat(args.floatv("timeout", 1.5), 0.3, 10) * float64(time.Second))
	doUnauth, _ := args["unauth"].(bool)
	services := map[string]bool{"redis": true, "es": true, "mongo": true, "mysql": true, "pg": true}

	type asset struct {
		Host      string              `json:"host"`
		OpenPorts []openPortInfo      `json:"open_ports"`
		Web       []map[string]any    `json:"web"`
		Unauth    []unauthProbeResult `json:"unauth,omitempty"`
		Score     int                 `json:"score"`
	}
	assets := make([]*asset, len(hosts))
	hostWorkers := clampInt(threads/10, 1, 20)
	type hostItem struct {
		i int
		h string
	}
	items := make([]hostItem, len(hosts))
	for i, h := range hosts {
		items[i] = hostItem{i, h}
	}
	forEachConcurrent(items, hostWorkers, func(it hostItem) {
		host, port := it.h, 0
		if h, p, err := net.SplitHostPort(it.h); err == nil {
			host = h
			port, _ = strconv.Atoi(p)
		}
		scanPorts := ports
		if port > 0 {
			scanPorts = []int{port}
		}
		open := scanHostPorts(host, scanPorts, perTimeout, clampInt(threads/len(hosts)+10, 10, 100))
		a := &asset{Host: it.h, OpenPorts: open, Web: []map[string]any{}}
		for _, op := range open {
			web := isWebPort(op.Port, op.Service)
			if !web {
				continue
			}
			scheme := "http"
			if op.Port == 443 || op.Port == 8443 || op.Port == 9443 || strings.Contains(op.Service, "HTTPS") || strings.Contains(op.Service, "SSL") {
				scheme = "https"
			}
			u := fmt.Sprintf("%s://%s:%d/", scheme, strings.Trim(host, "[]"), op.Port)
			cargs := callArgs{"url": u, "timeout": 5.0, "ssl_verify": false}
			sess, serr := newHTTPSession(cargs)
			if serr != nil {
				continue
			}
			r := sess.get(ctx, u, nil)
			if respOK(r) {
				tech := detectTech(r.Headers, r.Text)
				a.Web = append(a.Web, map[string]any{
					"url": u, "status": r.Status, "title": extractTitle(r.Text),
					"tech": tech, "length": len(r.Body),
				})
				a.Score += 10 + len(tech)*5
				if r.Status >= 200 && r.Status < 400 {
					a.Score += 5
				}
			}
		}
		if doUnauth {
			for _, op := range open {
				svc := ""
				switch op.Port {
				case 6379:
					svc = "redis"
				case 9200:
					svc = "es"
				case 27017:
					svc = "mongo"
				case 3306:
					svc = "mysql"
				case 5432:
					svc = "pg"
				}
				if svc == "" || !services[svc] {
					continue
				}
				addr := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(op.Port))
				var probe func(context.Context, string, time.Duration) unauthProbeResult
				switch svc {
				case "redis":
					probe = probeRedis
				case "es":
					probe = probeES
				case "mongo":
					probe = probeMongo
				case "mysql":
					probe = probeMySQL
				case "pg":
					probe = probePostgres
				}
				pr := probe(ctx, addr, perTimeout)
				pr.Host = host
				pr.Port = op.Port
				if pr.Status != "unreachable" {
					a.Unauth = append(a.Unauth, pr)
				}
				if pr.Unauth {
					a.Score += 40
				}
			}
		}
		for _, op := range open {
			switch op.Port {
			case 22, 3389, 445, 1433, 3306, 5432, 6379, 9200, 27017, 2375, 11211, 5985, 5986:
				a.Score += 8
			}
		}
		if len(open) > 0 {
			a.Score += len(open) * 3
		}
		assets[it.i] = a
	})
	res := newResult("batch-recon", hostsFile)
	list := make([]*asset, 0, len(hosts))
	for _, a := range assets {
		if a != nil {
			list = append(list, a)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Score != list[j].Score {
			return list[i].Score > list[j].Score
		}
		return list[i].Host < list[j].Host
	})
	for _, a := range list {
		if a.Score >= 30 {
			addFinding(res, findingSpec{
				Type: "high_value_asset", Severity: "medium",
				Title: "高价值资产 " + a.Host,
				URL:   a.Host, Evidence: fmt.Sprintf("score=%d open_ports=%d web=%d", a.Score, len(a.OpenPorts), len(a.Web)),
				ConfidenceScore: 0.5,
			})
		}
	}
	res["hosts_file"] = hostsFile
	res["total_hosts"] = len(hosts)
	res["assets"] = list
	res["high_value"] = list
	return finishResult(res), nil
}

func isWebPort(port int, service string) bool {
	ls := strings.ToLower(service)
	if strings.Contains(ls, "http") || strings.Contains(ls, "web") || strings.Contains(ls, "tomcat") ||
		strings.Contains(ls, "weblogic") || strings.Contains(ls, "flask") || strings.Contains(ls, "hadoop") ||
		strings.Contains(ls, "prometheus") || strings.Contains(ls, "splunk") || strings.Contains(ls, "spring") {
		return true
	}
	switch port {
	case 80, 443, 8000, 8001, 8008, 8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089,
		8090, 8161, 8180, 8443, 8888, 9000, 9001, 9080, 9090, 9443, 10000, 18080, 28017, 50000, 50070:
		return true
	}
	return false
}

// --- tool registration ------------------------------------------------------

func reconTools() []toolDef {
	return []toolDef{
		netTool("portscan", "TCP 端口扫描（并发 connect 扫描，可自定义端口列表/范围）", []argSpec{
			strArg("target", "目标主机、IP 或 URL", true),
			optStr("ports", "端口列表/范围，如 80,443 或 1-1000（默认常见端口）"),
			intArg("threads", "并发线程数（默认 100）", false, 1, 500),
			numArg("timeout", "单端口连接超时秒数（默认 1.5）", false, 0.2, 30),
		}, portscanRun),
		netTool("dirfuzz", "目录/路径枚举（支持内置默认字典或本机字典文件）", []argSpec{
			urlArg(),
			optStr("wordlist", "字典路径（受 AIMY_TOOLS_FILE_ROOT 限制）或内置字典名"),
			intArg("max", "最多测试路径数（默认 50）", false, 1, 5000),
			optStr("extensions", "追加扩展名列表，逗号分隔（如 .php,.bak）"),
			intArg("threads", "并发数（默认 10）", false, 1, 50),
		}, dirfuzzRun),
		netTool("crawl", "网页爬虫（提取同域链接、表单、JS、API 路径与参数）", []argSpec{
			strArg("target", "目标 URL 或主机", true),
			intArg("depth", "爬取深度（默认 2）", false, 0, 5),
			intArg("max_pages", "最大页面数（默认 30）", false, 1, 500),
		}, crawlRun),
		netTool("param-mine", "参数挖掘（结合页面/表单/JS 与常见参数字典探测反射和长度差异）", []argSpec{
			strArg("target", "目标 URL 或主机", true),
			intArg("threads", "并发数（默认 5）", false, 1, 30),
			optStr("params", "额外自定义候选参数，逗号分隔"),
		}, paramMineRun),
		netTool("cms-fingerprint", "CMS/技术栈指纹识别与已知漏洞映射（内置 CMS 漏洞库）", []argSpec{
			optStr("url", "单个目标 URL"),
			strArrayArg("urls", "批量目标 URL 列表"),
		}, cmsFingerprintRun),
		netTool("leak-scan", "信息泄露专项扫描（.git/.env/备份/Swagger/actuator 等）", []argSpec{
			urlArg(),
			optStr("paths", "自定义路径列表，逗号分隔（默认内置规则）"),
		}, leakScanRun),
		netTool("unauth", "未授权中间件检测（Redis/Elasticsearch/MongoDB/MySQL/PostgreSQL）", []argSpec{
			optStr("host", "单个目标 host 或 host:port"),
			optStr("hosts", "IP/主机列表文件（受 AIMY_TOOLS_FILE_ROOT 限制）或逗号分隔"),
			optStr("service", "检测服务，逗号分隔（默认 redis,es,mongo,mysql,pg）"),
			intArg("threads", "并发线程数（默认 30）", false, 1, 200),
		}, unauthRun),
		netTool("weakpass", "业务系统弱口令/默认凭据检测（低频差分，命中后停止）", []argSpec{
			urlArg(),
			numArg("delay", "每次尝试间隔秒数（默认 0.3）", false, 0, 10),
			intArg("max_attempts", "最多尝试组数（0=全部）", false, 0, 1000),
			optStr("api_url", "JSON API 登录端点（跳过表单解析）"),
			optStr("user_field", "API 用户名字段（默认 username）"),
			optStr("pass_field", "API 密码字段（默认 password）"),
			optStr("creds", "自定义凭据列表，逗号分隔 user:pass"),
		}, weakpassRun),
		netTool("batch-recon", "批量资产发现（端口+Web 指纹+高价值排序，可选联动未授权检测）", []argSpec{
			strArg("hosts_file", "IP/域名列表文件（每行一个，受 AIMY_TOOLS_FILE_ROOT 限制）", true),
			optStr("ports", "端口列表，逗号分隔（默认常见端口）"),
			intArg("threads", "并发线程数（默认 100）", false, 1, 500),
			boolArg("unauth", "对发现的数据库/中间件端口联动未授权检测"),
		}, batchReconRun),
	}
}
