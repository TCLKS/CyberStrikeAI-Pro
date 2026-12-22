package handler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
)

func TestCollectReportImagesResolvesPublishedStaticRefs(t *testing.T) {
	base := t.TempDir()
	staticDir := filepath.Join(base, "web", "static", "reports", "demo_S0")
	if err := os.MkdirAll(staticDir, 0o755); err != nil {
		t.Fatal(err)
	}
	png := []byte("\x89PNG\r\n\x1a\nfakepngdata")
	if err := os.WriteFile(filepath.Join(staticDir, "demo.S0.tool-1.png"), png, 0o644); err != nil {
		t.Fatal(err)
	}
	wsBase := filepath.Join(base, "workspace")
	if err := os.MkdirAll(filepath.Join(wsBase, "projects", "p1", "shots"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsBase, "projects", "p1", "shots", "old.png"), png, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(base)

	cfg := &config.Config{}
	cfg.Agent.WorkspaceRootDir = wsBase
	report := &database.Report{ProjectID: "p1"}
	content := "# 标题\n\n![图1](/static/reports/demo_S0/demo.S0.tool-1.png)\n\n![图2](/static/reports/demo_S0/missing.png)\n"

	got, images, notes := collectReportImages(cfg, report, content)
	if len(images) != 1 {
		t.Fatalf("期望收集 1 张已发布静态图片，实际 %d（notes=%v）", len(images), notes)
	}
	if images[0].Ref != "/static/reports/demo_S0/demo.S0.tool-1.png" {
		t.Fatalf("Ref 应保留正文原引用，实际 %q", images[0].Ref)
	}
	if images[0].Filename != "demo.S0.tool-1.png" || string(images[0].Data) != string(png) {
		t.Fatalf("文件名或内容不符：%q / %d 字节", images[0].Filename, len(images[0].Data))
	}
	if got != content {
		t.Fatalf("不应追加 shots 自动截图块，实际正文：%q", got)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "missing.png") {
		t.Fatalf("缺失图片应写入 notes，实际 %v", notes)
	}
	uploaded := "https://edusrc.example/upload/abc.png"
	if replaced := strings.ReplaceAll(got, images[0].Ref, uploaded); !strings.Contains(replaced, "!["+"图1"+"]("+uploaded+")") {
		t.Fatalf("正文中的图片位置无法被替换：%q", replaced)
	}
}
