package handler

import (
	"net/http/httptest"
	"strings"
	"testing"

	"cyberstrike-ai/internal/database"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestProjectRejectsBlankName(t *testing.T) {
	db := newRESTSemanticsDB(t)
	r := gin.New()
	r.POST("/projects", NewProjectHandler(db, zap.NewNop()).CreateProject)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/projects", strings.NewReader(`{"name":"  \t　"}`)))
	var count int
	err := db.QueryRow("SELECT COUNT(*) FROM projects").Scan(&count)
	if err != nil || count != 0 || w.Code != 400 {
		t.Fatalf("status %d, projects %d, error %v", w.Code, count, err)
	}
}

func TestProjectFactAndLinksAreAtomic(t *testing.T) {
	db := newRESTSemanticsDB(t)
	p, err := db.CreateProject(&database.Project{Name: "notes"})
	if err != nil {
		t.Fatal(err)
	}
	h := NewProjectHandler(db, zap.NewNop())
	r := gin.New()
	r.POST("/projects/:id/facts", h.CreateFact)
	r.PUT("/projects/:id/facts/:factId", h.UpdateFact)
	path := "/projects/" + p.ID + "/facts"
	send := func(method, url, body string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, url, strings.NewReader(body)))
		if w.Code != want {
			t.Fatalf("%s expected %d, got %d %s", method, want, w.Code, w.Body)
		}
	}
	send("POST", path, `{"fact_key":"new","summary":"bad","links":[{"type":"supports"}]}`, 400)
	if row, err := db.GetProjectFactByKey(p.ID, "new"); err == nil || row != nil {
		t.Fatal("rejected fact was inserted")
	}
	send("POST", path, `{"fact_key":"old","summary":"original","body":"note","links":[{"type":"supports","from":"a"}]}`, 200)
	old, err := db.GetProjectFactByKey(p.ID, "old")
	if err != nil {
		t.Fatal(err)
	}
	// Fail after the key change, edge replacement and first insertion.
	if _, err := db.Exec(`CREATE TRIGGER reject_edge BEFORE INSERT ON project_fact_edges
        WHEN NEW.source_fact_key='reject' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"summary":"bad","links":[{"type":"supports"}]}`,
		`{"summary":"bad","links":[{"type":"supports","from":"old"}]}`,
		`{"summary":"bad","fact_key":"renamed","links":[{"type":"supports","from":"b"},{"type":"supports","from":"reject"}]}`,
	} {
		send("PUT", path+"/"+old.ID, body, 400)
		saved, err := db.GetProjectFact(old.ID)
		if err != nil || saved.FactKey != old.FactKey || saved.Summary != old.Summary || saved.Body != old.Body {
			t.Fatalf("partial write: %v, %v", saved, err)
		}
		edges, err := db.ListProjectFactEdgesByProject(p.ID)
		if err != nil || len(edges) != 1 || edges[0].SourceFactKey != "a" || edges[0].TargetFactKey != "old" {
			t.Fatalf("edges changed: %v, %v", edges, err)
		}
	}
	send("PUT", path+"/"+old.ID, `{"fact_key":"renamed","summary":"updated"}`, 200)
	edges, err := db.ListIncomingProjectFactEdges(p.ID, "renamed")
	if err != nil || len(edges) != 1 || edges[0].SourceFactKey != "a" {
		t.Fatalf("rename: %v, %v", edges, err)
	}
}
