package ipallowlist

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
)

type Gate struct {
	db      *sql.DB
	trusted proxies
	saveMu  sync.Mutex
	mu      sync.Mutex
	current compiled
	active  map[*request]struct{}
}

type request struct {
	ip     netip.Addr
	cancel context.CancelFunc
	conn   net.Conn
}

type connKey struct{}
type clientKey struct{}

// Open must succeed before any listener starts. Only a fresh database with no
// saved row defaults to disabled; a malformed saved policy is a startup error.
func Open(db *sql.DB, proxyIPs string) (*Gate, error) {
	trusted, err := parseProxies(proxyIPs)
	if err != nil {
		return nil, err
	}
	var p Policy
	var entries string
	err = db.QueryRow("SELECT enabled, entries, revision FROM admin_ip_allowlist WHERE id = 1").Scan(&p.Enabled, &entries, &p.Revision)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		if json.Unmarshal([]byte(entries), &p.Entries) != nil || p.Entries == nil || p.Revision < 1 {
			return nil, ErrInvalid
		}
	}
	current, err := compile(p)
	if err != nil {
		return nil, err
	}
	return &Gate{db: db, trusted: trusted, current: current, active: make(map[*request]struct{})}, nil
}

func (g *Gate) Snapshot() Policy {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.current.Policy
	p.Entries = slices.Clone(p.Entries)
	return p
}

func Client(ctx context.Context) netip.Addr {
	ip, _ := ctx.Value(clientKey{}).(netip.Addr)
	return ip
}

// Save serializes writers, but never holds the admission lock during disk IO.
// Require both current access and continued access under the new policy.
func (g *Gate) Save(ctx context.Context, p Policy) error {
	next, err := compile(p)
	if err != nil {
		return err
	}
	ip := Client(ctx)
	if !ip.IsValid() || !next.allows(ip) {
		return ErrLockout
	}

	g.saveMu.Lock()
	defer g.saveMu.Unlock()
	g.mu.Lock()
	current := g.current
	g.mu.Unlock()
	if current.Revision != p.Revision || !current.allows(ip) {
		return ErrStale
	}
	encoded, err := json.Marshal(next.Entries)
	if err != nil {
		return err
	}
	next.Revision++
	var res sql.Result
	if p.Revision == 0 {
		res, err = g.db.ExecContext(ctx, `INSERT INTO admin_ip_allowlist (id, enabled, entries, revision)
            VALUES (1, ?, ?, 1) ON CONFLICT(id) DO NOTHING`, next.Enabled, string(encoded))
	} else {
		res, err = g.db.ExecContext(ctx, `UPDATE admin_ip_allowlist SET enabled=?, entries=?, revision=? WHERE id=1 AND revision=?`,
			next.Enabled, string(encoded), next.Revision, p.Revision)
	}
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrStale
	}

	var revoked []*request
	g.mu.Lock()
	g.current = next
	for req := range g.active {
		if !next.allows(req.ip) {
			revoked = append(revoked, req)
		}
	}
	g.mu.Unlock()
	for _, req := range revoked {
		req.cancel()
		// Context cancellation alone doesn't stop hijacked WebSockets or
		// handlers blocked in a socket read. A shared HTTP/2 link may reconnect.
		if req.conn != nil {
			_ = req.conn.Close()
		}
	}
	return nil
}

// Protect wraps net/http outside the router, including redirects, unmatched
// paths, preflight, static files, and the server's special OPTIONS * handling.
func (g *Gate) Protect(s *http.Server) {
	next := s.Handler
	s.DisableGeneralOptionsHandler = true
	previous := s.ConnContext
	s.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		if previous != nil {
			ctx = previous(ctx, conn)
		}
		return context.WithValue(ctx, connKey{}, conn)
	}
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := g.trusted.client(r)
		ctx, cancel := context.WithCancel(context.WithValue(r.Context(), clientKey{}, ip))
		defer cancel()
		conn, _ := ctx.Value(connKey{}).(net.Conn)
		req := &request{ip: ip, cancel: cancel, conn: conn}
		// Admission and registration must be atomic with policy replacement.
		g.mu.Lock()
		if !g.current.allows(ip) {
			g.mu.Unlock()
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if g.current.Enabled {
			w.Header().Set("Cache-Control", "private, no-store")
		}
		g.active[req] = struct{}{}
		g.mu.Unlock()
		defer func() {
			g.mu.Lock()
			delete(g.active, req)
			g.mu.Unlock()
		}()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
