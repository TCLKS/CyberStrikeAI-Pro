package database

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestAuditTimeRangeIncludesExactBoundaries(t *testing.T) {
	db, err := NewDB(filepath.Join(t.TempDir(), "audit.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	start := time.Date(2026, 6, 16, 17, 2, 0, 0, time.UTC)
	since, until := start.Add(400*time.Millisecond), start.Add(600*time.Millisecond)
	for id, at := range map[string]time.Time{
		"before": since.Add(-1), "lower": since, "inside": start.Add(500 * time.Millisecond),
		"upper": until, "after": until.Add(1), "end": start.Add(time.Second - 1),
	} {
		if err := db.AppendAuditLog(&AuditLog{ID: id, CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	// Legacy rows used a space separator and a local zone offset.
	if _, err := db.Exec("UPDATE audit_logs SET created_at=? WHERE id='inside'", "2026-06-17 01:02:00.500+08:00"); err != nil {
		t.Fatal(err)
	}
	filter := ListAuditLogsFilter{Since: &since, Until: &until}
	count, err := db.CountAuditLogs(filter)
	if err != nil || count != 3 {
		t.Fatalf("count %d, err %v", count, err)
	}
	rows, err := db.ListAuditLogs(filter)
	if err != nil || len(rows) != 3 || rows[0].ID != "upper" || rows[1].ID != "inside" || rows[2].ID != "lower" {
		t.Fatalf("unexpected results %v, err %v", rows, err)
	}
	next := start.Add(time.Second)
	if n, err := db.CountAuditLogs(ListAuditLogsFilter{Since: &next}); err != nil || n != 0 {
		t.Fatalf("rounded into next second: %d, %v", n, err)
	}
}

func TestBuildAuditLogsWhere_relatedUserID(t *testing.T) {
	where, args := buildAuditLogsWhere(ListAuditLogsFilter{Category: "rbac", RelatedUserID: "user-123"})
	if !strings.Contains(where, "resource_id = ?") || !strings.Contains(where, "detail_json LIKE ?") {
		t.Fatalf("expected related-user predicates, got %q", where)
	}
	if len(args) != 4 {
		t.Fatalf("expected category plus 3 related-user args, got %#v", args)
	}
	if args[1] != "user-123" || args[2] != `%"user_id":"user-123"%` || args[3] != `%"userId":"user-123"%` {
		t.Fatalf("unexpected related-user args: %#v", args)
	}
}

func TestListAuditLogs_timeFilterMixedStorageFormats(t *testing.T) {
	root, err := os.Getwd()
	if err != nil {
		t.Skip(err)
	}
	dbPath := filepath.Join(root, "..", "..", "data", "conversations.db")
	if _, err := os.Stat(dbPath); err != nil {
		t.Skip("conversations.db not found")
	}
	db, err := NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	since, _ := ParseRFC3339Time("2026-06-16T17:02:00Z")
	until, _ := ParseRFC3339Time("2026-06-17T03:03:00Z")
	filter := ListAuditLogsFilter{Since: &since, Until: &until, Limit: 50}
	logs, err := db.ListAuditLogs(filter)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range logs {
		at := row.CreatedAt.UTC()
		if at.Before(since) || at.After(until) {
			t.Fatalf("log %s at %s outside [%s, %s]", row.ID, at, since, until)
		}
	}
}
