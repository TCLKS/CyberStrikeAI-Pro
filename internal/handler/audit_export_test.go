package handler

import (
	"encoding/csv"
	"encoding/json"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestAuditExportUsesAdvertisedLimit(t *testing.T) {
	db := newRESTSemanticsDB(t)
	h := NewAuditHandler(db, nil, zap.NewNop())
	r := gin.New()
	r.GET("/meta", h.Meta)
	r.GET("/export", h.ExportLogs)
	var meta struct {
		Limit int `json:"max_export"`
	}
	if err := json.Unmarshal(restSemanticsRequest(r, "GET", "/meta").Body.Bytes(), &meta); err != nil || meta.Limit != 5000 {
		t.Fatalf("meta: %v, error %v", meta, err)
	}
	_, err := db.Exec(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < ?)
        INSERT INTO audit_logs(id, created_at, category, action, result, message)
        SELECT i, '2026-01-01T00:00:00Z', CASE WHEN i<=80 THEN 'small' ELSE 'other' END, 'read', 'success', 'test' FROM n`, meta.Limit+1)
	if err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]int{"?category=small": 80, "?category=": meta.Limit} {
		var body struct {
			Logs []json.RawMessage `json:"logs"`
		}
		err := json.Unmarshal(restSemanticsRequest(r, "GET", "/export"+query).Body.Bytes(), &body)
		if err != nil || len(body.Logs) != want {
			t.Fatalf("JSON: got %d want %d, error %v", len(body.Logs), want, err)
		}
		records, err := csv.NewReader(restSemanticsRequest(r, "GET", "/export"+query+"&format=csv").Body).ReadAll()
		if err != nil || len(records)-1 != want {
			t.Fatalf("CSV: got %d want %d, error %v", len(records)-1, want, err)
		}
	}
}
