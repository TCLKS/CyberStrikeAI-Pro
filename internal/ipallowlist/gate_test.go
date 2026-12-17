package ipallowlist

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"cyberstrike-ai/internal/database"
	"github.com/gorilla/websocket"
	"go.uber.org/zap"
)

func testGate(t *testing.T, proxies string) *Gate {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "access.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	gate, err := Open(db.DB, proxies)
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

func editor(ip string) context.Context {
	return context.WithValue(context.Background(), clientKey{}, netip.MustParseAddr(ip))
}

func TestIPAllowlistValidation(t *testing.T) {
	for _, entry := range []string{"", "*", "localhost", "127.1", "192.0.2.1:80", "0.0.0.0", "::", "::/0", "0.0.0.0/0",
		"2001:db8::1/64", "192.0.2.1/24", "::ffff:192.0.2.0/120", "fe80::1%eth0", "192.0.2.0/33", "203.0.113.009"} {
		if _, err := compile(Policy{Enabled: true, Entries: []string{"192.0.2.3", entry}}); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %q", entry)
		}
	}
	for _, entries := range [][]string{nil, {}, make([]string, 257)} {
		if _, err := compile(Policy{Enabled: true, Entries: entries}); err == nil {
			t.Fatal("accepted invalid list length")
		}
	}
	p, err := compile(Policy{Enabled: true, Entries: []string{" 192.0.2.3 ", "::ffff:192.0.2.3", "192.0.2.3/32", "2001:db8::/64", "198.51.100.0/24"}})
	if err != nil || len(p.Entries) != 3 {
		t.Fatalf("%v: %v", p, err)
	}
	if !p.allows(netip.MustParseAddr("2001:db8::ff")) || !p.allows(netip.MustParseAddr("198.51.100.255")) ||
		p.allows(netip.MustParseAddr("2001:db8:0:1::")) || p.allows(netip.MustParseAddr("198.51.101.0")) {
		t.Fatal("prefix boundary mismatch")
	}
}

func TestIPAllowlistForwarding(t *testing.T) {
	g := testGate(t, "10.0.0.1,2001:db8:1::1")
	if _, err := Open(g.db, "10.0.0.0/8"); err == nil {
		t.Fatal("accepted proxy subnet")
	}
	if err := g.Save(editor("192.0.2.8"), Policy{Enabled: true, Entries: []string{"192.0.2.8", "2001:db8::/64"}}); err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })}
	g.Protect(srv)
	for _, tc := range []struct {
		remote string
		xff    []string
		want   int
	}{
		{"192.0.2.8:1", nil, 204}, {"[::ffff:192.0.2.8]:44", nil, 204}, {"[2001:db8::10]:20", nil, 204},
		{"127.0.0.1:1", nil, 403}, {"[::1]:1", nil, 403}, {"bad", nil, 403}, {"[2001:db8::10%bad]:4", nil, 403},
		{"192.0.2.9:1", []string{"192.0.2.8"}, 403}, {"192.0.2.8:1", []string{"192.0.2.9"}, 403},
		{"10.0.0.1:1", nil, 403}, {"10.0.0.1:1", []string{"192.0.2.8, 192.0.2.9"}, 403},
		{"10.0.0.1:1", []string{"192.0.2.8", "192.0.2.9"}, 403}, {"10.0.0.1:1", []string{"192.0.2.8:9"}, 403},
		{"10.0.0.1:1", []string{"192.0.2.8"}, 204}, {"[2001:db8:1::1]:8", []string{"2001:db8::5"}, 204},
		{"10.0.0.1:1", []string{"10.0.0.1"}, 403},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.remote
		for _, value := range tc.xff {
			r.Header.Add("X-Forwarded-For", value)
		}
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%+v: status %d", tc, w.Code)
		}
	}
	for _, header := range []string{"X-Real-IP", "Forwarded", "CF-Connecting-IP", "True-Client-IP"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "203.0.113.1:10"
		r.Header.Set(header, "192.0.2.8")
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Errorf("trusted %s", header)
		}
	}
}

func TestIPAllowlistPersistence(t *testing.T) {
	g := testGate(t, "")
	ctx := editor("192.0.2.9")
	if g.Snapshot().Enabled {
		t.Fatal("new installs must remain accessible")
	}
	if err := g.Save(ctx, Policy{Enabled: true, Entries: []string{"192.0.2.1"}}); !errors.Is(err, ErrLockout) {
		t.Fatal(err)
	}
	p := Policy{Enabled: true, Entries: []string{"192.0.2.0/24"}}
	if err := g.Save(ctx, p); err != nil {
		t.Fatal(err)
	}
	got := g.Snapshot()
	reopened, err := Open(g.db, "")
	if err != nil || !reflect.DeepEqual(got, reopened.Snapshot()) || got.Revision != 1 {
		t.Fatalf("reload %v: %v", got, err)
	}
	if err := g.Save(ctx, Policy{}); !errors.Is(err, ErrStale) {
		t.Fatalf("stale disable: %v", err)
	}
	if _, err = g.db.Exec("UPDATE admin_ip_allowlist SET entries = '[]'"); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(g.db, ""); err == nil {
		t.Fatal("corrupt enabled list failed open")
	}
	if _, err = g.db.Exec("DROP TABLE admin_ip_allowlist"); err != nil {
		t.Fatal(err)
	}
	if err := g.Save(ctx, Policy{Revision: 1}); err == nil || !reflect.DeepEqual(got, g.Snapshot()) {
		t.Fatal("write error weakened live policy")
	}
}

func TestIPAllowlistConcurrentSave(t *testing.T) {
	g := testGate(t, "")
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- g.Save(editor("192.0.2.8"), Policy{Enabled: true, Entries: []string{"192.0.2.8"}})
		}()
	}
	wg.Wait()
	a, b := <-results, <-results
	if (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), ErrStale) {
		t.Fatal(a, b)
	}
}

func TestIPAllowlistRevokesOpenConnections(t *testing.T) {
	g := testGate(t, "")
	stream := make(chan struct{})
	stopped := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		close(stream)
		<-r.Context().Done()
		close(stopped)
	})
	mux.HandleFunc("/socket", func(w http.ResponseWriter, r *http.Request) {
		up := websocket.Upgrader{}
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		_, _, _ = c.ReadMessage()
	})
	server := httptest.NewUnstartedServer(mux)
	g.Protect(server.Config)
	server.Start()
	defer server.Close()
	ws, _, err := websocket.DefaultDialer.Dial("ws://"+server.Listener.Addr().String()+"/socket", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		r, _ := http.NewRequestWithContext(ctx, "GET", server.URL+"/stream", nil)
		if resp, err := server.Client().Do(r); err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-stream:
	case <-ctx.Done():
		t.Fatal("stream never opened")
	}
	if err := g.Save(editor("192.0.2.8"), Policy{Enabled: true, Entries: []string{"192.0.2.8"}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("stream still active")
	}
	_ = ws.SetReadDeadline(time.Now().Add(time.Second))
	_, _, err = ws.ReadMessage()
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("socket not revoked: %v", err)
	}
	resp, err := server.Client().Get(server.URL + "/socket")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatal(resp.StatusCode)
	}
}
