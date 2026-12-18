package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var testRoot string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "aimy-tools-test-*")
	if err != nil {
		panic(err)
	}
	testRoot = dir
	_ = os.Setenv("AIMY_TOOLS_FILE_ROOT", dir)
	_ = os.Unsetenv("AIMY_TOOLS_ENABLE_KALI")
	_ = os.Unsetenv("AIMY_TOOLS_ENABLE_KALI_EXEC")
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func TestTransportLimits(t *testing.T) {
	for _, s := range []string{"[]", `{"k":1,"\u006b":2}`, `{"k":{"nested":1,"nested":2}}`, `{"x":` + strings.Repeat("[", 16) + "1" + strings.Repeat("]", 16) + "}", "{\"x\":\"\xff\"}", strings.Repeat(" ", maxFrame) + "{}"} {
		_, err := io.ReadAll(bounded(io.NopCloser(strings.NewReader(s + "\n"))))
		if err == nil {
			t.Fatalf("accepted invalid frame of size %d", len(s))
		}
	}
	lines := "{\"a\":1}\n{\"b\":2}\n"
	b, err := io.ReadAll(bounded(io.NopCloser(strings.NewReader(lines))))
	if err != nil || string(b) != lines {
		t.Fatal(err, string(b))
	}
}

func TestToolRegistry(t *testing.T) {
	list := tools()
	if len(list) < 100 {
		t.Fatalf("expected full tool inventory, got %d", len(list))
	}
	seen := map[string]bool{}
	required := []string{
		"portscan", "dirfuzz", "crawl", "param-mine", "sqlcheck", "sqli-blind", "sqli-oob",
		"xsscheck", "xss-validate", "cmdi", "ssti", "ssrf", "nosqli", "lfi", "auth-bypass",
		"jwt", "jwt-exploit", "cors", "bizlogic", "race", "workflow", "chain", "sqli-weaponize",
		"ssrf-pwn", "ssrf-lateral", "deser-weaponize", "reverse-shell", "waf", "waf-heavy",
		"graphql", "deser", "proto-pollution", "deepscan", "autohunt", "auto", "proxy", "capture",
		"fuzz", "fuzz-engine", "payload-mutate", "doctor", "list", "manifest", "wordgen",
		"pointscan", "surface-matrix", "domain", "code-audit", "binary-scan", "mobile-scan",
		"kali", "kali-exec", "kali-nmap", "kali-sqlmap", "kali-autoexploit",
	}
	for _, tool := range list {
		if tool.name == "" || seen[tool.name] {
			t.Fatalf("duplicate or empty tool name %q", tool.name)
		}
		seen[tool.name] = true
		if tool.description == "" {
			t.Fatalf("%s has empty description", tool.name)
		}
		if tool.run == nil {
			t.Fatalf("%s has nil run", tool.name)
		}
		sch := tool.schema()
		if sch["additionalProperties"] != false {
			t.Fatalf("%s schema must reject additional properties", tool.name)
		}
		argSeen := map[string]bool{}
		for _, a := range tool.args {
			if a.name == "" || argSeen[a.name] {
				t.Fatalf("%s has duplicate arg %q", tool.name, a.name)
			}
			argSeen[a.name] = true
		}
	}
	for _, n := range required {
		if !seen[n] {
			t.Errorf("missing required tool %q", n)
		}
	}
	// local-only tools must not be marked open-world
	for _, tool := range list {
		switch tool.name {
		case "doctor", "list", "manifest", "code-audit", "binary-scan", "mobile-scan":
			if tool.openWorld || !tool.readOnly {
				t.Errorf("%s should be local read-only", tool.name)
			}
		case "kali-exec", "kali-nmap", "proxy":
			if tool.openWorld {
				t.Errorf("%s should be local", tool.name)
			}
		}
	}
}

func connectClient(t *testing.T) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	a, b := mcp.NewInMemoryTransports()
	srv, err := newServer().Connect(ctx, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	client, err := mcp.NewClient(&mcp.Implementation{Name: "aimy-tools-test", Version: "1"}, nil).Connect(ctx, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func callToolRaw(t *testing.T, client *mcp.ClientSession, name, raw string) (bool, map[string]any, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: json.RawMessage(raw)})
	if err != nil {
		t.Fatalf("%s transport error: %v", name, err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("%s unexpected content", name)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	var payload map[string]any
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("%s non-json payload: %s", name, text)
	}
	return res.IsError, payload, text
}

func TestMCPSessionBasics(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client := connectClient(t)
	catalog, err := client.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog.Tools) != len(tools()) {
		t.Fatalf("catalog size %d != registry %d", len(catalog.Tools), len(tools()))
	}
	for _, x := range catalog.Tools {
		if x.Annotations == nil {
			t.Fatalf("%s missing annotations", x.Name)
		}
		if x.Name == "portscan" || x.Name == "deepscan" {
			if *x.Annotations.OpenWorldHint != true {
				t.Errorf("%s missing open-world hint", x.Name)
			}
		}
		sch, _ := json.Marshal(x.InputSchema)
		if !strings.Contains(string(sch), `"additionalProperties":false`) {
			t.Errorf("%s schema lacks additionalProperties:false", x.Name)
		}
	}

	isErr, doctor, _ := callToolRaw(t, client, "doctor", `{}`)
	if isErr {
		t.Fatalf("doctor failed: %v", doctor)
	}
	if doctor["ready"] != true || doctor["version"] != serverVer {
		t.Fatalf("unexpected doctor payload %v", doctor)
	}
	if doctor["tools_count"] != float64(len(tools())) {
		t.Fatalf("doctor tools_count mismatch: %v", doctor["tools_count"])
	}

	isErr, listOut, _ := callToolRaw(t, client, "list", `{}`)
	if isErr {
		t.Fatalf("list failed: %v", listOut)
	}
	if _, ok := listOut["portscan"]; !ok {
		t.Fatal("list missing portscan")
	}
	if _, ok := listOut["kali-nmap"]; !ok {
		t.Fatal("list missing kali-nmap")
	}

	isErr, manifest, _ := callToolRaw(t, client, "manifest", `{}`)
	if isErr {
		t.Fatalf("manifest failed: %v", manifest)
	}
	if manifest["schema_version"] != float64(1) || manifest["project"] != "aimy-skill" {
		t.Fatalf("unexpected manifest header %v", manifest)
	}
	if cmds, ok := manifest["commands"].([]any); !ok || len(cmds) == 0 {
		t.Fatalf("manifest commands missing")
	}
	if nested, ok := manifest["nested_commands"].([]any); !ok || len(nested) == 0 {
		t.Fatalf("manifest nested commands missing")
	}

	// strict argument validation
	isErr, payload, _ := callToolRaw(t, client, "doctor", `{"bogus":1}`)
	if !isErr {
		t.Fatal("expected unknown arg rejection")
	}
	if payload["code"] != "invalid_args" {
		t.Fatalf("unexpected error code %v", payload["code"])
	}
	isErr, _, _ = callToolRaw(t, client, "portscan", `{}`)
	if !isErr {
		t.Fatal("expected missing required arg error")
	}
	isErr, payload, _ = callToolRaw(t, client, "portscan", `{"target":"127.0.0.1","threads":9999}`)
	if !isErr || payload["code"] != "invalid_args" {
		t.Fatalf("expected range validation, got %v", payload)
	}
	var portscan toolDef
	for _, def := range tools() {
		if def.name == "portscan" {
			portscan = def
		}
	}
	if _, err := portscan.validate(json.RawMessage(`{"target":"127.0.0.1"} trailing`)); err == nil {
		t.Fatal("expected trailing data rejection")
	}

	// Kali disabled by default
	isErr, dis, _ := callToolRaw(t, client, "kali-nmap", `{"target":"127.0.0.1"}`)
	if isErr || dis["disabled"] != true || dis["success"] != false {
		t.Fatalf("kali should be disabled by default: %v", dis)
	}
	isErr, dis, _ = callToolRaw(t, client, "kali-exec", `{"cmd":"id"}`)
	if isErr || dis["disabled"] != true {
		t.Fatalf("kali-exec should be disabled by default: %v", dis)
	}
}

func TestSafePaths(t *testing.T) {
	if _, err := writeSafeFile("nested/inside.txt", []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := readSafeFile("nested/inside.txt", 1024)
	if err != nil || string(data) != "hello" {
		t.Fatal(err, string(data))
	}
	for _, bad := range []string{"../outside.txt", "nested/../../outside.txt", filepath.Join("..", "outside.txt"), "/etc/passwd", "a\x00b", strings.Repeat("a", 1100)} {
		if _, err := resolveSafePath(bad); err == nil {
			t.Errorf("accepted unsafe path %q", bad)
		}
	}
	if _, err := readSafeFile("nested", 1024); err == nil {
		t.Error("directory accepted as regular file")
	}
	if _, err := readSafeFile("nested/inside.txt", 2); err == nil {
		t.Error("oversized read accepted")
	}
	// symlink escape (skip when the platform forbids creating symlinks)
	outside := filepath.Join(os.TempDir(), "aimy-outside-"+randomID(8)+".txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err == nil {
		defer os.Remove(outside)
		link := filepath.Join(testRoot, "escape-link.txt")
		if err := os.Symlink(outside, link); err == nil {
			if _, err := resolveSafePath("escape-link.txt"); err == nil {
				t.Error("symlink escape accepted")
			}
		}
	}
}

func TestCodeAuditFixture(t *testing.T) {
	dir := filepath.Join(testRoot, "audit-src")
	if err := os.MkdirAll(filepath.Join(dir, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	php := "<?php\n$id = $_GET['id'];\n$r = mysqli_query($conn, \"SELECT * FROM users WHERE id=\" . $id);\necho $_GET['name'];\nunserialize($_COOKIE['data']);\n"
	if err := os.WriteFile(filepath.Join(dir, "bad.php"), []byte(php), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node_modules", "skip.php"), []byte("<?php echo $_GET['x']; ?>"), 0o600); err != nil {
		t.Fatal(err)
	}
	js := "const x = eval(userInput);\napp.get('/a', (req,res)=>res.query(`SELECT ${req.query.id}`));\n"
	if err := os.WriteFile(filepath.Join(dir, "bad.js"), []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := codeAuditRun(context.Background(), callArgs{"path": "audit-src", "threads": float64(2)})
	if err != nil {
		t.Fatal(err)
	}
	res := out.(map[string]any)
	if res["files_scanned"].(int) != 2 {
		t.Fatalf("expected 2 scanned files, got %v", res["files_scanned"])
	}
	rawFindings, _ := json.Marshal(res["findings"])
	var findings []map[string]any
	if err := json.Unmarshal(rawFindings, &findings); err != nil {
		t.Fatal(err)
	}
	rules := map[string]bool{}
	for _, f := range findings {
		rules[f["rule"].(string)] = true
	}
	for _, want := range []string{"SQL_INJECTION", "COMMAND_INJECTION", "XSS", "DESERIALIZATION"} {
		if !rules[want] {
			t.Errorf("missing rule %s in %+v", want, rules)
		}
	}
	// traversal rejected
	if _, err := codeAuditRun(context.Background(), callArgs{"path": "../"}); err == nil {
		t.Error("code-audit traversal accepted")
	}
}

func TestBinaryScanFixture(t *testing.T) {
	dir := filepath.Join(testRoot, "bins")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Minimal MZ header padded with suspicious strings.
	blob := []byte("MZ" + strings.Repeat("\x00", 62))
	blob = append(blob, []byte("kernel32.dll\x00CreateRemoteThread\x00http://1.2.3.4/x\x00powershell -e AAA\x00UPX!\x00")...)
	blob = append(blob, bytes.Repeat([]byte{0x90, 0xcc}, 64)...)
	if err := os.WriteFile(filepath.Join(dir, "sample.exe"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plain.txt"), []byte("ignore"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := binaryScanRun(context.Background(), callArgs{"path": "bins"})
	if err != nil {
		t.Fatal(err)
	}
	res := out.(map[string]any)
	if res["files_scanned"].(int) != 1 || res["binaries_analyzed"].(int) != 1 {
		t.Fatalf("unexpected counts %v %v", res["files_scanned"], res["binaries_analyzed"])
	}
	bins := res["binaries"].([]map[string]any)
	if len(bins) != 1 || bins[0]["format"] != "PE" || bins[0]["packed"] != true {
		t.Fatalf("unexpected binary result %+v", bins)
	}
	imps := bins[0]["suspicious_imports"].([]string)
	found := false
	for _, imp := range imps {
		if strings.Contains(imp, "CreateRemoteThread") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected suspicious import, got %v", imps)
	}
	stringsFound := bins[0]["strings_found"].([]map[string]any)
	if len(stringsFound) == 0 {
		t.Fatal("expected suspicious strings")
	}
}

func makeZip(t *testing.T, name string, entries map[string]string) string {
	t.Helper()
	rel := filepath.Join("mobile", name)
	abs := filepath.Join(testRoot, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for k, v := range entries {
		w, err := zw.Create(k)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return rel
}

func TestMobileScanFixtures(t *testing.T) {
	apk := makeZip(t, "weak.apk", map[string]string{
		"AndroidManifest.xml": `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app"><application android:allowBackup="true" android:debuggable="true" android:usesCleartextTraffic="true"><activity android:exported="true"/><uses-permission android:name="android.permission.READ_SMS"/></application></manifest>`,
		"classes.dex":         "dex",
		"res/layout/main.xml": "<xml/>",
	})
	out, err := mobileScanRun(context.Background(), callArgs{"path": apk})
	if err != nil {
		t.Fatal(err)
	}
	res := out.(map[string]any)
	if res["total_findings"].(int) == 0 {
		t.Fatalf("expected android findings, got %+v", res)
	}
	findings := res["findings"].([]mobileFinding)
	rules := map[string]bool{}
	for _, f := range findings {
		rules[f.Title] = true
	}
	for _, want := range []string{"Backup Allowed", "Debuggable App", "Cleartext Traffic Allowed"} {
		if !rules[want] {
			t.Errorf("missing android finding %q in %+v", want, rules)
		}
	}

	ipa := makeZip(t, "weak.ipa", map[string]string{
		"Payload/App.app/Info.plist":                     `<plist><dict><key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict><key>UIWebView</key><true/></dict></plist>`,
		"Payload/App.app/Frameworks/FLEX.framework/FLEX": "bin",
	})
	out, err = mobileScanRun(context.Background(), callArgs{"path": ipa})
	if err != nil {
		t.Fatal(err)
	}
	res = out.(map[string]any)
	if res["total_findings"].(int) == 0 {
		t.Fatalf("expected ios findings, got %+v", res)
	}
	if res["framework_count"].(int) < 1 {
		t.Fatalf("expected framework count, got %+v", res["framework_count"])
	}

	out, err = mobileScanRun(context.Background(), callArgs{"path": "mobile/unknown.zip"})
	if err != nil {
		t.Fatal(err)
	}
	if res := out.(map[string]any); !strings.Contains(res["error"].(string), "Unsupported format") {
		t.Fatalf("unexpected unsupported result %+v", res)
	}
	bad := makeZip(t, "bad.apk", map[string]string{"x": "y"})
	if err := os.Rename(filepath.Join(testRoot, bad), filepath.Join(testRoot, "mobile", "broken.apk")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(testRoot, "mobile", "broken.apk"), []byte("not-a-zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = mobileScanRun(context.Background(), callArgs{"path": "mobile/broken.apk"})
	if err != nil {
		t.Fatal(err)
	}
	if res := out.(map[string]any); res["error"] != "Invalid APK file" {
		t.Fatalf("unexpected invalid apk result %+v", res)
	}
}

func TestScannerHTTP(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<html><head><title>Test App</title></head><body>
<a href="/about">About</a> <a href="/search?q=hello">Search</a>
<form action="/login" method="post"><input name="user"><input name="pass" type="password"></form>
<script src="/app.js"></script></body></html>`)
		case "/about":
			_, _ = io.WriteString(w, `<html><title>About</title><a href="/contact">c</a></html>`)
		case "/app.js":
			_, _ = io.WriteString(w, `fetch('/api/user?id=' + id);`)
		case "/admin":
			_, _ = io.WriteString(w, `<html><title>Admin</title>ok</html>`)
		case "/login":
			_, _ = io.WriteString(w, "login")
		case "/search":
			w.Header().Set("Content-Type", "text/html")
			echo := r.URL.Query().Get("q")
			_, _ = io.WriteString(w, "<html><body>results for "+echo+"</body></html>")
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	out, err := crawlRun(ctx, callArgs{"target": srv.URL, "depth": float64(1), "max_pages": float64(10), "timeout": float64(5)})
	if err != nil {
		t.Fatal(err)
	}
	crawlRes := out.(map[string]any)
	if crawlRes["page_count"].(int) < 2 {
		t.Fatalf("crawl did not discover pages: %+v", crawlRes)
	}
	if len(crawlRes["urls"].([]string)) == 0 {
		t.Fatalf("crawl returned no urls: %+v", crawlRes)
	}
	formsRaw, _ := json.Marshal(crawlRes["forms"])
	if !strings.Contains(string(formsRaw), "/login") {
		t.Errorf("crawl missed form: %s", formsRaw)
	}
	// dirfuzz accepts a wordlist file confined to fileRoot.
	if _, err := writeSafeFile("words.txt", []byte("admin\nmissing-path\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = dirfuzzRun(ctx, callArgs{"url": srv.URL, "wordlist": "words.txt", "max": float64(10), "timeout": float64(5), "threads": float64(2)})
	if err != nil {
		t.Fatal(err)
	}
	dirRes := out.(map[string]any)
	found, _ := json.Marshal(dirRes)
	if !strings.Contains(string(found), "/admin") {
		t.Fatalf("dirfuzz missed /admin: %s", found)
	}

	// pointscan reflects XSS in /search?q=
	out, err = pointScanRun(ctx, callArgs{"url": srv.URL + "/search?q=1", "param": "q", "classes": "xss", "max_points": float64(5), "timeout": float64(5)})
	if err != nil {
		t.Fatal(err)
	}
	if out == nil {
		t.Fatal("pointscan returned nil")
	}
	ps := out.(map[string]any)
	raw, _ := json.Marshal(ps)
	if !strings.Contains(string(raw), "xss") && !strings.Contains(string(raw), "XSS") {
		t.Fatalf("pointscan result lacks xss: %s", raw)
	}
}

func TestOrchestrationHTTP(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/search":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Server", "nginx")
			echo := r.URL.Query().Get("q")
			_, _ = io.WriteString(w, `<html><head><title>Orch</title></head><body><form action="/search" method="get"><input name="q"></form> results for `+echo+`</body></html>`)
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	out, err := quickScanRun(ctx, callArgs{"target": srv.URL + "/search?q=1", "classes": "xss", "max_points": float64(1), "timeout": float64(5)})
	if err != nil {
		t.Fatal(err)
	}
	rep, ok := out.(map[string]any)
	if !ok {
		t.Fatalf("unexpected quick scan type %T", out)
	}
	for _, key := range []string{"summary", "details", "exploits", "findings", "errors", "attack_graph", "recon", "confidence", "elapsed_ms"} {
		if _, ok := rep[key]; !ok {
			t.Errorf("quick scan report missing %q", key)
		}
	}
	if rep["tool"] != "quickscan" || rep["url"] != srv.URL+"/search?q=1" {
		t.Fatalf("unexpected report identity: %v %v", rep["tool"], rep["url"])
	}
	summary := rep["summary"].(map[string]any)
	if _, ok := summary["vulnerabilities"]; !ok {
		t.Fatalf("summary missing vulnerabilities: %v", summary)
	}

	out, err = autoHuntRun(ctx, callArgs{"target": srv.URL + "/search?q=1", "classes": "xss", "max_points": float64(1), "timeout": float64(5), "threads": float64(4)})
	if err != nil {
		t.Fatal(err)
	}
	hunt := out.(map[string]any)
	if hunt["tool"] != "autohunt" {
		t.Fatalf("unexpected autohunt tool: %v", hunt["tool"])
	}
	if _, ok := hunt["recon"].(map[string]any)["risk_score"]; !ok {
		t.Fatalf("autohunt recon missing risk_score")
	}
}

func TestLogicToolsHTTP(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		echo := r.URL.Query().Get("q") + r.URL.Query().Get("id")
		_, _ = io.WriteString(w, `<html><body><form method="post" action="/buy"><input name="price" value="10"><input name="qty" value="1"></form>hello `+echo+` <a href="/next">next</a></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	base := srv.URL + "/?q=1&id=1"
	cases := []struct {
		name string
		args callArgs
		run  func(context.Context, callArgs) (any, error)
	}{
		{"bizlogic", callArgs{"url": base, "param": "q", "timeout": float64(4)}, bizLogicRun},
		{"bizlogic-v2", callArgs{"url": base, "param": "q", "timeout": float64(4)}, bizLogicV2Run},
		{"race", callArgs{"url": base, "param": "q", "concurrency": float64(2), "rounds": float64(1), "timeout": float64(4)}, raceRun},
		{"workflow-trace", callArgs{"url": base, "timeout": float64(4)}, workflowTraceRun},
		{"deviation", callArgs{"url": base, "param": "q", "timeout": float64(4)}, deviationRun},
		{"constraint", callArgs{"url": base, "param": "q", "timeout": float64(4)}, constraintRun},
		{"verify", callArgs{"url": base, "param": "q", "vuln_type": "sqli", "timeout": float64(4)}, verifyRun},
		{"chain-sqli-lfi", callArgs{"url": base, "param": "q", "timeout": float64(4)}, chainSqliLfiRun},
		{"chain-ssrf-lfi", callArgs{"url": base, "param": "url", "timeout": float64(4)}, chainSsrfLfiRun},
	}
	for _, tc := range cases {
		out, err := tc.run(ctx, tc.args)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		m, ok := out.(map[string]any)
		if !ok || m == nil {
			t.Errorf("%s: unexpected output %T", tc.name, out)
			continue
		}
		_, hasVuln := m["vulnerable"]
		_, hasConfirmed := m["confirmed"]
		if !hasVuln && !hasConfirmed {
			t.Errorf("%s: result lacks vulnerable/confirmed field", tc.name)
		}
		if _, err := json.Marshal(m); err != nil {
			t.Errorf("%s: result not serializable: %v", tc.name, err)
		}
	}
}

func TestUtilityHelpers(t *testing.T) {
	if !proxyIsLoopback("127.0.0.1") || !proxyIsLoopback("localhost") || !proxyIsLoopback("::1") {
		t.Fatal("loopback detection failed")
	}
	if proxyIsLoopback("0.0.0.0") || proxyIsLoopback("example.com") {
		t.Fatal("non-loopback accepted")
	}
	masked := maskProxyValue("Authorization", "Bearer SECRET_TOKEN")
	if strings.Contains(masked, "SECRET_TOKEN") || !strings.Contains(masked, "*") {
		t.Fatalf("mask failed: %q", masked)
	}
	body := maskProxyBody(`{"password":"hunter2","token":"abc123","user":"bob"}`)
	if strings.Contains(body, "hunter2") || strings.Contains(body, "abc123") {
		t.Fatalf("body mask failed: %q", body)
	}
	if !strings.Contains(body, "bob") {
		t.Fatalf("body mask lost non-secret: %q", body)
	}
	url := maskProxyURL("https://user:pass@example.com/path?token=abc&x=1")
	if strings.Contains(url, "pass") || strings.Contains(url, "abc") {
		t.Fatalf("url mask failed: %q", url)
	}
	if got := cleanHostInput("https://Example.COM:8443/x"); got != "Example.COM" {
		t.Fatalf("cleanHostInput: %q", got)
	}
	req := buildASReq("EXAMPLE.COM", "alice", 12345)
	if len(req) < 20 {
		t.Fatal("AS-REQ too short")
	}
	if code, ok := parseKrbErrorCode(req); ok && code == 0 {
		t.Fatal("unexpected zero krb error code")
	}
	hash := buildASRepHash(23, bytes.Repeat([]byte{0xab}, 32), "alice", "EXAMPLE.COM")
	if !strings.HasPrefix(hash, "$krb5asrep$23$alice@EXAMPLE.COM:") {
		t.Fatalf("unexpected hash format: %s", hash)
	}
	if got := ldapBaseDN("corp.example.com"); got != "dc=corp,dc=example,dc=com" {
		t.Fatalf("ldapBaseDN: %s", got)
	}
	// BER round trip
	seq := berSeq(berInt(3), berOctet([]byte("x")), berCtx(0, berGS("alice")))
	tag, val, next, ok := berParseTLV(seq, 0)
	if !ok || tag != 0x30 || next != len(seq) || len(val) == 0 {
		t.Fatal("BER round trip failed")
	}
	fields := berFields(seq[1:])
	if len(fields) < 3 {
		t.Fatalf("expected 3 BER fields, got %d", len(fields))
	}
}

func TestKaliGating(t *testing.T) {
	t.Setenv("AIMY_TOOLS_ENABLE_KALI", "0")
	if _, err := kaliNmapRun(context.Background(), callArgs{"target": "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	out, err := kaliNmapRun(context.Background(), callArgs{"target": "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["disabled"] != true {
		t.Fatalf("expected disabled, got %v", out)
	}
	// Enabled but exec still off: exec must remain disabled.
	t.Setenv("AIMY_TOOLS_ENABLE_KALI", "1")
	t.Setenv("AIMY_TOOLS_ENABLE_KALI_EXEC", "0")
	out, err = kaliExecRun(context.Background(), callArgs{"cmd": "echo hi"})
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["disabled"] != true {
		t.Fatalf("kali-exec should need separate opt-in: %v", out)
	}
	// Invalid inputs must be rejected before any subprocess lookup.
	if _, err := kaliNmapRun(context.Background(), callArgs{"target": "127.0.0.1; rm -rf /"}); err == nil {
		t.Fatal("shell metacharacters accepted in target")
	}
	if _, err := kaliSqlmapRun(context.Background(), callArgs{"url": "http://example.com/?a=1", "param": "id;id"}); err == nil {
		t.Fatal("invalid param accepted")
	}
	if _, err := kaliNucleiRun(context.Background(), callArgs{"url": "http://example.com/", "severity": "critical;id"}); err == nil {
		t.Fatal("invalid severity accepted")
	}
	if _, err := kaliMsfconsoleRun(context.Background(), callArgs{"target": "127.0.0.1", "module": "exploit/x; exit"}); err == nil {
		t.Fatal("invalid msf module accepted")
	}
	// Enabled exec with a simple command.
	t.Setenv("AIMY_TOOLS_ENABLE_KALI_EXEC", "1")
	out, err = kaliExecRun(context.Background(), callArgs{"cmd": "echo aimy-ok", "kali_timeout": float64(10)})
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["success"] != true || !strings.Contains(m["stdout"].(string), "aimy-ok") {
		t.Fatalf("kali-exec failed: %v", m)
	}
}

func TestManifestArgumentsSorted(t *testing.T) {
	out, err := manifestRun(context.Background(), callArgs{})
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	cmds := m["commands"].([]map[string]any)
	for i := 1; i < len(cmds); i++ {
		if cmds[i-1]["name"].(string) > cmds[i]["name"].(string) {
			t.Fatalf("commands not sorted: %s > %s", cmds[i-1]["name"], cmds[i]["name"])
		}
	}
	nested := m["nested_commands"].([]map[string]any)
	if len(nested) < 14 {
		t.Fatalf("expected kali nested commands, got %d", len(nested))
	}
	for _, n := range nested {
		if n["parent"] != "kali" || !strings.HasPrefix(n["name"].(string), "kali-") {
			t.Fatalf("unexpected nested entry %v", n)
		}
	}
}
