package handler

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
)

func TestPublishReportImagesRewritesShotsToStatic(t *testing.T) {
	base := t.TempDir()
	wsBase := filepath.Join(base, "workspace")
	shots := filepath.Join(wsBase, "projects", "p1", "shots")
	if err := os.MkdirAll(shots, 0o755); err != nil {
		t.Fatal(err)
	}
	png := []byte("\x89PNG\r\n\x1a\nfakepngdata")
	if err := os.WriteFile(filepath.Join(shots, "onlyoffice.png"), png, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(base)

	cfg := &config.Config{}
	cfg.Agent.WorkspaceRootDir = wsBase
	h := &ReportHandler{config: cfg}
	report := &database.Report{
		ID:        "r1",
		ProjectID: "p1",
		Title:     "onlyoffice.hunnu.edu.cn 报告",
		FilePath:  "reports/r1.md",
		Content:   "# 标题\n\n![图](shots/onlyoffice.png)\n",
	}
	changed, missing, err := h.publishReportImages(report)
	if err != nil {
		t.Fatalf("publishReportImages: %v", err)
	}
	if !changed || len(missing) != 0 {
		t.Fatalf("changed=%v missing=%v", changed, missing)
	}
	want := "/static/reports/onlyoffice.hunnu.edu.cn_S0/onlyoffice.png"
	if !strings.Contains(report.Content, want) {
		t.Fatalf("正文未改写为静态路径：%q", report.Content)
	}
	dst := filepath.Join(base, "web", "static", "reports", "onlyoffice.hunnu.edu.cn_S0", "onlyoffice.png")
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("静态图片不存在：%v", err)
	}
	if string(got) != string(png) {
		t.Fatalf("静态图片内容不一致")
	}
	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	wantPerm := os.FileMode(0o644)
	if runtime.GOOS == "windows" {
		// Windows 只区分是否只读，Go 将可写的普通文件报告为 0666。
		wantPerm = 0o666
	}
	if gotPerm := fi.Mode().Perm(); gotPerm != wantPerm {
		t.Fatalf("静态图片权限=%o，期望 %o", gotPerm, wantPerm)
	}
	changed2, missing2, err := h.publishReportImages(report)
	if err != nil || changed2 || len(missing2) != 0 {
		t.Fatalf("二次发布应幂等：changed=%v missing=%v err=%v", changed2, missing2, err)
	}
}
