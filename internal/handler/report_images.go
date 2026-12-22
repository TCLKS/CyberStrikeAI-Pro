package handler

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"cyberstrike-ai/internal/database"

	"go.uber.org/zap"
)

var reportAssetDomainRe = regexp.MustCompile(`(?i)\b([a-z0-9][a-z0-9.-]*\.[a-z]{2,})\b`)

// reportPublishStaticRoot 返回 web/static 的磁盘目录；不存在时尝试创建。
func reportPublishStaticRoot() (string, error) {
	if roots := reportStaticRoots(); len(roots) > 0 {
		return roots[0], nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	base := filepath.Join(wd, "web", "static")
	if err := os.MkdirAll(base, 0o755); err != nil {
		return "", err
	}
	return base, nil
}

// publishReportImages 把报告正文中的工作区图片发布到 web/static/reports/<slug>/，
// 并把正文引用改写为 /static/reports/<slug>/<file>。平台前端只给 /static 提供静态路由。
func (h *ReportHandler) publishReportImages(report *database.Report) (bool, []string, error) {
	if report == nil || strings.TrimSpace(report.Content) == "" {
		return false, nil, nil
	}
	refs := findImagesInMarkdown(report.Content)
	if len(refs) == 0 {
		return false, nil, nil
	}
	root, err := reportEnsureWorkspace(h.config, report.ProjectID, report.ConversationID)
	if err != nil {
		return false, nil, err
	}
	staticBase, err := reportPublishStaticRoot()
	if err != nil {
		return false, nil, err
	}
	slug := h.reportImageSlug(report)
	if slug == "" {
		return false, nil, fmt.Errorf("无法生成报告图片目录名")
	}
	newContent, missing := rewriteReportImageRefs(report.Content, root, staticBase, slug, report.FilePath)
	if newContent == report.Content {
		return false, missing, nil
	}
	report.Content = newContent
	return true, missing, nil
}

// prepareReportImages 是保存报告前的统一图片发布入口。失败时返回错误，
// 避免把无法加载的本地图片路径写入平台报告。
func (h *ReportHandler) prepareReportImages(report *database.Report) error {
	changed, missing, err := h.publishReportImages(report)
	if err != nil {
		return err
	}
	if len(missing) > 0 && h.logger != nil {
		h.logger.Warn("报告引用的部分图片未找到，已保留原引用",
			zap.String("report_id", report.ID), zap.Strings("missing", missing))
	}
	_ = changed
	return nil
}

func (h *ReportHandler) reportImageSlug(report *database.Report) string {
	if slug := reportStaticSlugFromContent(report.Content); slug != "" {
		return slug
	}
	if h != nil && h.db != nil && report.VulnerabilityID != "" {
		if v, err := h.db.GetVulnerability(report.VulnerabilityID); err == nil && v != nil {
			target := strings.TrimSpace(v.Target)
			if target == "" && v.TargetHost != nil {
				target = strings.TrimSpace(*v.TargetHost)
			}
			if target == "" {
				target = strings.TrimSpace(v.TargetDomain)
			}
			if asset := reportAssetSlug(target); asset != "" {
				return asset + "_S0"
			}
		}
	}
	if asset := reportTitleAssetSlug(report.Title); asset != "" {
		return asset + "_S0"
	}
	id := strings.TrimSpace(report.ID)
	if len(id) > 8 {
		id = id[:8]
	}
	if id == "" {
		id = "report"
	}
	return "report-" + id
}

func reportStaticSlugFromContent(content string) string {
	const prefix = "/static/reports/"
	for _, ref := range findImagesInMarkdown(content) {
		clean := cleanLocalImageRef(ref)
		if !strings.HasPrefix(clean, prefix) {
			continue
		}
		rest := strings.TrimPrefix(clean, prefix)
		slug := strings.SplitN(rest, "/", 2)[0]
		if reportSlugSafe(slug) {
			return slug
		}
	}
	return ""
}

func reportSlugSafe(slug string) bool {
	if slug == "" || len(slug) > 120 || strings.Contains(slug, "..") {
		return false
	}
	for _, r := range slug {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func reportAssetSlug(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	host := raw
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
	} else if strings.Contains(raw, "/") {
		if u, err := url.Parse("//" + raw); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
	} else if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	host = strings.TrimPrefix(host, "www.")
	var b strings.Builder
	for _, r := range host {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	s := strings.Trim(b.String(), "._-")
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

func reportTitleAssetSlug(title string) string {
	m := reportAssetDomainRe.FindStringSubmatch(title)
	if len(m) >= 2 {
		return reportAssetSlug(m[1])
	}
	return ""
}

func rewriteReportImageRefs(content, root, staticBase, slug, reportFilePath string) (string, []string) {
	var missing []string
	outdir := filepath.Join(staticBase, "reports", slug)
	replace := func(raw string) (string, bool) {
		if isRemoteRef(raw) {
			return "", false
		}
		clean := cleanLocalImageRef(raw)
		if clean == "" {
			return "", false
		}
		if strings.HasPrefix(clean, "/static/reports/") {
			if _, ok := reportStaticAbs(clean); ok {
				return "", false
			}
			if src, ok := resolveReportWorkspaceImage(root, filepath.Base(clean), reportFilePath); ok {
				if dst, err := publishReportImageFile(src, outdir); err == nil {
					return "/static/reports/" + slug + "/" + filepath.Base(dst), true
				}
			}
			missing = append(missing, raw)
			return "", false
		}
		src, ok := resolveReportWorkspaceImage(root, clean, reportFilePath)
		if !ok {
			missing = append(missing, raw)
			return "", false
		}
		dst, err := publishReportImageFile(src, outdir)
		if err != nil {
			missing = append(missing, raw+" ("+err.Error()+")")
			return "", false
		}
		return "/static/reports/" + slug + "/" + filepath.Base(dst), true
	}

	content = mdImageRe.ReplaceAllStringFunc(content, func(m string) string {
		idx := mdImageRe.FindStringSubmatchIndex(m)
		if len(idx) < 4 {
			return m
		}
		raw := m[idx[2]:idx[3]]
		if replacement, ok := replace(raw); ok {
			return m[:idx[2]] + replacement + m[idx[3]:]
		}
		return m
	})
	content = htmlImgRe.ReplaceAllStringFunc(content, func(m string) string {
		idx := htmlImgRe.FindStringSubmatchIndex(m)
		if len(idx) < 4 {
			return m
		}
		raw := m[idx[2]:idx[3]]
		if replacement, ok := replace(raw); ok {
			return m[:idx[2]] + replacement + m[idx[3]:]
		}
		return m
	})
	return content, missing
}

func resolveReportWorkspaceImage(root, ref, reportFilePath string) (string, bool) {
	ref = strings.TrimSpace(filepath.ToSlash(ref))
	if ref == "" {
		return "", false
	}
	ref = strings.TrimPrefix(ref, "./")
	var candidates []string
	if strings.TrimSpace(reportFilePath) != "" {
		if rel, ok := safeReportRelativePath(filepath.Join(filepath.Dir(filepath.FromSlash(reportFilePath)), ref)); ok {
			candidates = append(candidates, rel)
		}
	}
	candidates = append(candidates, ref)
	candidates = append(candidates, filepath.ToSlash(filepath.Join("shots", filepath.Base(ref))))
	candidates = append(candidates, filepath.Base(ref))
	for _, c := range candidates {
		abs, ok := workspaceAbsUnderRoot(root, c)
		if !ok {
			continue
		}
		if fi, err := os.Stat(abs); err == nil && !fi.IsDir() {
			return abs, true
		}
	}
	return "", false
}

func publishReportImageFile(src, outdir string) (string, error) {
	ext := strings.ToLower(filepath.Ext(src))
	if _, ok := imageExts[ext]; !ok {
		return "", fmt.Errorf("不支持的图片格式")
	}
	if err := os.MkdirAll(outdir, 0o755); err != nil {
		return "", err
	}
	_ = os.Chmod(outdir, 0o755)
	data, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	dst := filepath.Join(outdir, filepath.Base(src))
	if old, err := os.ReadFile(dst); err == nil && string(old) == string(data) {
		_ = os.Chmod(dst, 0o644)
		return dst, nil
	}
	if err := writeReportFileAtomic(dst, data); err != nil {
		return "", err
	}
	return dst, nil
}

// ReconcileReportImages 在启动时修复历史报告：把 shots/ 等本地图片发布到
// /static/reports/...，保证平台报告管理中的图片可以直接加载。幂等。
func (h *ReportHandler) ReconcileReportImages() {
	if h == nil || h.db == nil {
		return
	}
	rows, err := h.db.Query(`SELECT id FROM reports WHERE status != 'generating' AND (content LIKE '%![%' OR content LIKE '%<img%')`)
	if err != nil {
		if h.logger != nil {
			h.logger.Warn("查询待修复报告图片失败", zap.Error(err))
		}
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil && strings.TrimSpace(id) != "" {
			ids = append(ids, id)
		}
	}
	_ = rows.Close()
	for _, id := range ids {
		report, err := h.db.GetReport(id)
		if err != nil || report == nil {
			continue
		}
		changed, missing, err := h.publishReportImages(report)
		if err != nil {
			if h.logger != nil {
				h.logger.Warn("修复报告图片失败", zap.String("report_id", id), zap.Error(err))
			}
			continue
		}
		if len(missing) > 0 && h.logger != nil {
			h.logger.Warn("报告存在未找到的图片", zap.String("report_id", id), zap.Strings("missing", missing))
		}
		if !changed {
			continue
		}
		if err := h.writeWorkspaceFile(report); err != nil {
			if h.logger != nil {
				h.logger.Warn("写回已修复报告文件失败", zap.String("report_id", id), zap.Error(err))
			}
			continue
		}
		if err := h.db.UpdateReport(report); err != nil {
			if h.logger != nil {
				h.logger.Warn("写回已修复报告记录失败", zap.String("report_id", id), zap.Error(err))
			}
			continue
		}
		if h.logger != nil {
			h.logger.Info("已修复报告图片引用", zap.String("report_id", id), zap.Strings("published_files", reportPublishedImageNames(report.Content)))
		}
	}
}

func reportPublishedImageNames(content string) []string {
	const prefix = "/static/reports/"
	seen := map[string]bool{}
	var out []string
	for _, ref := range findImagesInMarkdown(content) {
		clean := cleanLocalImageRef(ref)
		if !strings.HasPrefix(clean, prefix) || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	return out
}
