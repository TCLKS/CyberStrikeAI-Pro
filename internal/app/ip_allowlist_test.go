package app

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/handler"
	"cyberstrike-ai/internal/ipallowlist"
	"cyberstrike-ai/internal/security"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"golang.org/x/net/http2"
)

func TestIPAllowlistAdminAndRouteCoverage(t *testing.T) {
	t.Chdir("../..")
	db, err := database.NewDB(filepath.Join(t.TempDir(), "test.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	gate, err := ipallowlist.Open(db.DB, "")
	if err != nil {
		t.Fatal(err)
	}
	auth := security.NewAuthManager(1)
	password, err := auth.AttachRBACStore(db)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := auth.Authenticate("admin", password)
	if err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	router.Use(corsMiddleware(nil))
	app := &App{db: db, auth: auth, config: &config.Config{}, access: gate, router: router}
	// Registration only. No application runtime, workers or external services.
	setupRoutes(router, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, app,
		nil, nil, nil, // vulnerability, report, eduSRC
		nil, nil, nil, nil, nil, // asset, project, workflow, webshell, chat uploads
		nil, nil, nil, nil, nil, nil, // role, skills, markdown agents, FOFA, terminal, C2
		nil, nil, nil, nil, // audit handler, audit service, RBAC, MCP
		auth, nil, nil)
	main := &http.Server{Handler: router}
	gate.Protect(main)
	const path = "/api/config/ip-allowlist"
	const admin = "192.0.2.45:4321"
	const other = "203.0.113.9:443"
	call := func(method, addr, body, origin, bearer string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = addr
		r.Header.Set("Content-Type", "application/json")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if bearer == "cookie" {
			r.AddCookie(&http.Cookie{Name: "auth_token", Value: token})
		} else if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		main.Handler.ServeHTTP(w, r)
		if w.Code != want || strings.Contains(w.Body.String(), password) {
			t.Fatalf("%s %s: status %d, expected %d (or credentials exposed)", method, addr, w.Code, want)
		}
		return w.Body.String()
	}
	call("GET", admin, "", "", "", 401)
	var info struct {
		Client string `json:"client_ip"`
		ipallowlist.Policy
	}
	if err := json.Unmarshal([]byte(call("GET", admin, "", "", token, 200)), &info); err != nil || info.Client != "192.0.2.45" || info.Enabled || info.Entries == nil {
		t.Fatal(info, err)
	}
	hash, err := security.HashPassword("viewer-pswd")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateRBACUser("viewer1", "Viewer", hash, true, []string{database.RBACSystemRoleViewer}); err != nil {
		t.Fatal(err)
	}
	viewer, _, err := auth.Authenticate("viewer1", "viewer-pswd")
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"enabled":true,"entries":["192.0.2.0/24"],"password":%q,"revision":0}`, password)
	call("GET", admin, "", "", viewer, 403)
	call("PUT", admin, body, "", viewer, 403)
	call("PUT", admin, body, "", "cookie", 403)
	call("PUT", admin, body, "https://unrelated.invalid", token, 403)
	call("PUT", admin, body+"{}", "", token, 400)
	call("PUT", admin, strings.Replace(body, "\"enabled\":true,", "", 1), "", token, 400)
	call("PUT", admin, strings.Replace(body, password, "incorrect", 1), "", token, 403)
	call("PUT", other, body, "", token, 400)
	if gate.Snapshot().Revision != 0 {
		t.Fatal("rejected change persisted")
	}
	call("PUT", admin, body, "", token, 200)
	call("PUT", admin, body, "", token, 409)
	call("GET", other, "", "", token, 403)
	call("GET", admin, "", "", token, 200)
	call("GET", admin, "", "", "", 401)
	mcpSrv := &http.Server{Handler: http.HandlerFunc(app.mcpHandlerWithAuth)}
	redirect := &http.Server{Handler: newHTTPToHTTPSRedirectHandler(8443)}
	gate.Protect(mcpSrv)
	gate.Protect(redirect)
	for _, srv := range []*http.Server{main, mcpSrv, redirect} {
		for _, u := range []string{
			"/", "/classic", "/api-docs", "/static/logo.png",
			"/api/auth/login", "/api/auth/validate", "/api/robot/wecom", "/api/config",
			"/api/reports", "/api/edusrc/status", "/api/mcp", "/mcp", "/api/config/", "/missing",
		} {
			for _, method := range []string{"GET", "OPTIONS", "POST", "PUT", "DELETE"} {
				r := httptest.NewRequest(method, u, nil)
				r.RemoteAddr = other
				r.Header.Set("Authorization", "Bearer "+token)
				w := httptest.NewRecorder()
				srv.Handler.ServeHTTP(w, r)
				if w.Code != 403 || w.Header().Get("Location") != "" || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("%s %s: %d", method, u, w.Code)
				}
			}
		}
	}
	disable := fmt.Sprintf(`{"enabled":false,"entries":[],"revision":1,"password":%q}`, password)
	call("PUT", other, disable, "", token, 403)
	call("PUT", admin, disable, "", token, 200)
	call("GET", other, "", "", token, 200)
}

func TestIPAllowlistRequiresAdminRoleAndGlobalScope(t *testing.T) {
	for _, s := range []security.Session{
		{Roles: []string{"delegate"}, Permissions: map[string]bool{"config:write": true}, Scope: database.RBACScopeAll},
		{Roles: []string{"admin"}, Permissions: map[string]bool{"config:write": true}, Scope: database.RBACScopeAll, PermissionScopes: map[string]string{"config:write": "own"}},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("PUT", "/api/config/ip-allowlist", nil)
		c.Set(security.ContextSessionKey, s)
		handler.NewIPAllowlistHandler(nil, nil, nil)(c)
		if w.Code != 403 || !strings.Contains(w.Body.String(), "administrator_required") {
			t.Fatal(w.Body.String())
		}
	}
}

// Exercise both sides of the single-port TLS mux with a real HTTP/2 connection.
func TestIPAllowlistTLSMux(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "mux.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`INSERT INTO admin_ip_allowlist(id, enabled, entries, revision) VALUES(1,1,'["192.0.2.10"]',1)`)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := ipallowlist.Open(db.DB, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, _, _, err := prepareMainServerTLS(&config.ServerConfig{TLSAutoSelfSign: true}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{TLSConfig: tlsConfig, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })}
	gate.Protect(srv)
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	mux := newMainServerMux(ln, srv, portFromListenAddr(ln.Addr().String()), zap.NewNop())
	gate.Protect(mux.redirectSrv)
	go func() { _ = mux.Serve() }()
	client := http.Client{
		Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // test-only self-signed loopback
		Timeout:   5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	for _, tc := range []struct {
		scheme, clientIP string
		want             int
	}{
		{"http", "", 403},
		{"http", "192.0.2.10", 308}, {"https", "192.0.2.10", 204}, {"https", "192.0.2.11", 403},
		{"https", "192.0.2.10, 192.0.2.11", 403}, {"https", "", 403},
	} {
		r, err := http.NewRequest("GET", tc.scheme+"://"+ln.Addr().String()+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.clientIP != "" {
			r.Header.Set("X-Forwarded-For", tc.clientIP)
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want || (tc.scheme == "https" && resp.ProtoMajor != 2) {
			t.Fatalf("%+v: %s %d", tc, resp.Proto, resp.StatusCode)
		}
	}
}
