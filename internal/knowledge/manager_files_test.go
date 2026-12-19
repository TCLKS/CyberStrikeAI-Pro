package knowledge

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"cyberstrike-ai/internal/database"
	"go.uber.org/zap"
)

func newFileTestManager(t *testing.T) *Manager {
	t.Helper()
	db, err := database.NewKnowledgeDB(filepath.Join(t.TempDir(), "items.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return NewManager(db.DB, t.TempDir(), zap.NewNop())
}

func TestKnowledgeItemFileConflicts(t *testing.T) {
	m := newFileTestManager(t)
	one, err := m.CreateItem("笔记", "周末", "第一版")
	if err != nil {
		t.Fatal(err)
	}
	two, err := m.CreateItem("其它", "周末", "第二版")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateItem(one.Category, one.Title, "duplicate"); !errors.Is(err, ErrItemFileConflict) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := m.UpdateItem(two.ID, one.Category, one.Title, "rename"); !errors.Is(err, ErrItemFileConflict) {
		t.Fatalf("rename: %v", err)
	}
	if ids, err := m.ScanKnowledgeBase(); err != nil || len(ids) != 0 {
		t.Fatalf("rescan %v, %v", ids, err)
	}
	for _, item := range []*KnowledgeItem{one, two} {
		got, err := m.GetItem(item.ID)
		if err != nil || got.Content != item.Content {
			t.Fatalf("row changed %v, %v", got, err)
		}
		data, err := os.ReadFile(item.FilePath)
		if err != nil || string(data) != item.Content {
			t.Fatalf("file changed %q, %v", data, err)
		}
	}
	// A file that has not been imported must not be overwritten either.
	path := filepath.Join(m.basePath, "笔记", "待导入.md")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateItem("笔记", "待导入", "changed"); !errors.Is(err, ErrItemFileConflict) {
		t.Fatalf("untracked: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "original" {
		t.Fatalf("file changed %q, %v", data, err)
	}
}

func TestKnowledgeLegacySharedPathIsPreserved(t *testing.T) {
	m := newFileTestManager(t)
	first, err := m.CreateItem("notes", "same", "one")
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.db.Exec(`INSERT INTO knowledge_base_items(id,category,title,file_path,content,created_at,updated_at)
        SELECT 'other',category,title,file_path,'two',created_at,updated_at FROM knowledge_base_items WHERE id=?`, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(first.FilePath, []byte("on disk"), 0600); err != nil {
		t.Fatal(err)
	}
	if ids, err := m.ScanKnowledgeBase(); err != nil || len(ids) != 0 {
		t.Fatalf("rescan %v, %v", ids, err)
	}
	if _, err := m.UpdateItem(first.ID, "notes", "same", "replaced"); !errors.Is(err, ErrItemFileConflict) {
		t.Fatalf("update: %v", err)
	}
	if err := m.DeleteItem("other"); !errors.Is(err, ErrItemFileConflict) {
		t.Fatalf("delete: %v", err)
	}
	for id, want := range map[string]string{first.ID: "one", "other": "two"} {
		got, err := m.GetItem(id)
		if err != nil || got.Content != want {
			t.Fatalf("row %q changed: %v, %v", id, got, err)
		}
	}
	if data, err := os.ReadFile(first.FilePath); err != nil || string(data) != "on disk" {
		t.Fatalf("file changed: %q, %v", data, err)
	}
}

func TestKnowledgeConcurrentCreate(t *testing.T) {
	m := newFileTestManager(t)
	const writers = 8
	results := make(chan error, writers)
	for range writers {
		go func() { _, err := m.CreateItem("notes", "same", "note"); results <- err }()
	}
	count := 0
	for range writers {
		if err := <-results; err == nil {
			count++
		} else if !errors.Is(err, ErrItemFileConflict) {
			t.Error(err)
		}
	}
	if count != 1 {
		t.Fatalf("created %d copies", count)
	}
}
