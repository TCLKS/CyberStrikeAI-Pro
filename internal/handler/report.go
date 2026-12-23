package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"cyberstrike-ai/internal/audit"
	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/project"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

const (
	reportMaxContentBytes = 4 << 20
	reportMaxTitleRunes   = 300
	reportMaxAttachment   = 5 << 20
	reportGenerateTimeout = 9999999 * time.Minute
	reportRoleName        = "漏洞报告编写"
)

// ReportHandler 漏洞报告管理与一键生成处理器。
type ReportHandler struct {
	db     *database.DB
	agent  *AgentHandler
	config *config.Config
	logger *zap.Logger
	audit  *audit.Service

	mu       sync.Mutex
	progress map[string][]string
	active   map[string]context.CancelFunc
}

// NewReportHandler 创建报告处理器。
func NewReportHandler(db *database.DB, agent *AgentHandler, cfg *config.Config, logger *zap.Logger) *ReportHandler {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &ReportHandler{
		db:       db,
		agent:    agent,
		config:   cfg,
		logger:   logger,
		progress: make(map[string][]string),
		active:   make(map[string]context.CancelFunc),
	}
}

// SetAudit 注入审计服务。
func (h *ReportHandler) SetAudit(s *audit.Service) {
	h.audit = s
}

func reportWorkspaceRoot(cfg *config.Config, projectID, conversationID string) string {
	base := ""
	if cfg != nil {
		base = cfg.Agent.WorkspaceRootDir
	}
	return project.WorkspaceRootDir(base, projectID, conversationID)
}

func reportEnsureWorkspace(cfg *config.Config, projectID, conversationID string) (string, error) {
	return project.EnsureWorkspace(reportWorkspaceRoot(cfg, projectID, conversationID))
}

func writeReportFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".report-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// safeReportRelativePath 保证相对路径不会逃逸出工作区。
func safeReportRelativePath(rel string) (string, bool) {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return "", false
	}
	rel = filepath.ToSlash(rel)
	if strings.HasPrefix(rel, "/") || strings.Contains(rel, ":") {
		return "", false
	}
	clean := filepath.ToSlash(filepath.Clean(rel))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", false
	}
	return clean, true
}

func safeReportSegment(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "x"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := b.String()
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

// reportCaller 返回当前登录用户及其报告权限作用域。
func reportCaller(c *gin.Context, permission string) (security.Session, string, bool) {
	session, ok := security.CurrentSession(c)
	if !ok || strings.TrimSpace(session.UserID) == "" {
		// 鉴权关闭（本地单用户/测试）时按管理员处理。
		return security.Session{}, database.RBACScopeAll, true
	}
	scope := session.ScopeFor(permission)
	if strings.TrimSpace(scope) == "" {
		scope = strings.TrimSpace(session.Scope)
	}
	if strings.TrimSpace(scope) == "" {
		scope = database.RBACScopeAssigned
	}
	return session, scope, true
}

func reportUserID(session security.Session) string {
	return strings.TrimSpace(session.UserID)
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func truncateBytesSafe(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "\n…（内容过长已截断）"
}

// ---------- 列表 / 统计 / 元数据 ----------

// ListReports GET /api/reports
func (h *ReportHandler) ListReports(c *gin.Context) {
	session, scope, _ := reportCaller(c, "report:read")
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	if page < 1 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(strings.TrimSpace(c.Query("page_size")))
	if pageSize <= 0 {
		pageSize, _ = strconv.Atoi(strings.TrimSpace(c.Query("limit")))
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	filter := database.ReportListFilter{
		Query:           strings.TrimSpace(c.DefaultQuery("q", c.Query("search"))),
		Status:          strings.TrimSpace(c.Query("status")),
		ProjectID:       strings.TrimSpace(c.Query("project_id")),
		VulnerabilityID: strings.TrimSpace(c.Query("vulnerability_id")),
		Source:          strings.TrimSpace(c.Query("source")),
	}
	offset := (page - 1) * pageSize
	if off, err := strconv.Atoi(strings.TrimSpace(c.Query("offset"))); err == nil && off >= 0 {
		offset = off
		page = off/pageSize + 1
	}
	reports, total, err := h.db.ListReports(filter, pageSize, offset, reportUserID(session), scope)
	if err != nil {
		h.logger.Error("列出报告失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "列出报告失败"})
		return
	}
	stats, err := h.db.StatsForAccess(database.ReportListFilter{}, reportUserID(session), scope)
	if err != nil {
		stats = &database.ReportStats{}
	}
	totalPages := 0
	if total > 0 {
		totalPages = (total + pageSize - 1) / pageSize
	}
	c.JSON(http.StatusOK, gin.H{
		"reports":     reports,
		"total":       total,
		"page":        page,
		"page_size":   pageSize,
		"total_pages": totalPages,
		"stats":       stats,
	})
}

// GetReportStats GET /api/reports/stats
func (h *ReportHandler) GetReportStats(c *gin.Context) {
	session, scope, _ := reportCaller(c, "report:read")
	stats, err := h.db.StatsForAccess(database.ReportListFilter{}, reportUserID(session), scope)
	if err != nil {
		h.logger.Error("统计报告失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "统计报告失败"})
		return
	}
	c.JSON(http.StatusOK, stats)
}

// GetReportMeta GET /api/reports/meta
func (h *ReportHandler) GetReportMeta(c *gin.Context) {
	roleAvailable := false
	if h.config != nil && h.config.Roles != nil {
		if r, ok := h.config.Roles[reportRoleName]; ok && r.Enabled {
			roleAvailable = true
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"statuses": []map[string]string{
			{"value": "ready", "label": "已完成"},
			{"value": "generating", "label": "生成中"},
			{"value": "draft", "label": "草稿"},
			{"value": "failed", "label": "生成失败"},
		},
		"sources": []map[string]string{
			{"value": "auto", "label": "自动生成"},
			{"value": "generated", "label": "自动生成"},
			{"value": "manual", "label": "手动创建"},
		},
		"report_role":         reportRoleName,
		"report_role_enabled": roleAvailable,
		"attachment_exts":     []string{".txt", ".py"},
		"max_attachment_mb":   5,
	})
}

// ---------- 详情 ----------

type reportDetailResponse struct {
	Report      *database.Report             `json:"report"`
	Attachments []*database.ReportAttachment `json:"attachments"`
	Progress    []string                     `json:"progress,omitempty"`
	Generating  bool                         `json:"generating"`
}

func (h *ReportHandler) buildDetail(report *database.Report) reportDetailResponse {
	attachments, err := h.db.ListReportAttachments(report.ID)
	if err != nil || attachments == nil {
		attachments = []*database.ReportAttachment{}
	}
	h.mu.Lock()
	prog := append([]string(nil), h.progress[report.ID]...)
	_, active := h.active[report.ID]
	h.mu.Unlock()
	resp := reportDetailResponse{
		Report:      report,
		Attachments: attachments,
		Progress:    prog,
		Generating:  report.Status == "generating" || active,
	}
	if resp.Report != nil && len(resp.Report.Content) > reportMaxContentBytes {
		resp.Report.Content = ""
	}
	return resp
}

// GetReport GET /api/reports/:id
func (h *ReportHandler) GetReport(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	report, err := h.db.GetReport(id)
	if err != nil {
		h.logger.Error("获取报告失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取报告失败"})
		return
	}
	if report == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "报告不存在"})
		return
	}
	session, scope, _ := reportCaller(c, "report:read")
	if scope != database.RBACScopeAll && !h.db.UserCanAccessReport(reportUserID(session), scope, report.ID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该报告"})
		return
	}
	c.JSON(http.StatusOK, h.buildDetail(report))
}

// CreateReport POST /api/reports 手动新建报告
type createReportRequest struct {
	Title           string `json:"title"`
	Content         string `json:"content"`
	VulnerabilityID string `json:"vulnerability_id"`
	ProjectID       string `json:"project_id"`
	ConversationID  string `json:"conversation_id"`
}

// CreateReport 新建手动报告。
func (h *ReportHandler) CreateReport(c *gin.Context) {
	session, scope, _ := reportCaller(c, "report:write")
	var req createReportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}
	req.Title = strings.TrimSpace(req.Title)
	req.VulnerabilityID = strings.TrimSpace(req.VulnerabilityID)
	req.ProjectID = strings.TrimSpace(req.ProjectID)
	req.ConversationID = strings.TrimSpace(req.ConversationID)
	if req.Title == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "报告标题不能为空"})
		return
	}
	if utf8.RuneCountInString(req.Title) > reportMaxTitleRunes {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("报告标题不能超过 %d 个字符", reportMaxTitleRunes)})
		return
	}
	if len(req.Content) > reportMaxContentBytes {
		c.JSON(http.StatusBadRequest, gin.H{"error": "报告内容过大（最大 4MB）"})
		return
	}
	if req.VulnerabilityID != "" {
		vuln, err := h.db.GetVulnerability(req.VulnerabilityID)
		if err != nil || vuln == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "关联的漏洞不存在"})
			return
		}
		if scope != database.RBACScopeAll && !h.db.UserCanAccessResource(reportUserID(session), scope, "vulnerability", vuln.ID) {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权关联该漏洞"})
			return
		}
		if req.ProjectID == "" {
			req.ProjectID = vuln.ProjectID
			if req.ProjectID == "" && vuln.ConversationID != "" {
				if pid, err := h.db.GetConversationProjectID(vuln.ConversationID); err == nil {
					req.ProjectID = pid
				}
			}
		}
		if req.ConversationID == "" {
			req.ConversationID = vuln.ConversationID
		}
	}
	if req.ProjectID != "" {
		if _, err := h.db.GetProject(req.ProjectID); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "关联的项目不存在"})
			return
		}
		if scope != database.RBACScopeAll && !h.db.UserCanAccessResource(reportUserID(session), scope, "project", req.ProjectID) {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权关联该项目"})
			return
		}
	}
	if req.ConversationID != "" {
		if _, err := h.db.GetConversation(req.ConversationID); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "关联的对话不存在"})
			return
		}
		if scope != database.RBACScopeAll && !h.db.UserCanAccessResource(reportUserID(session), scope, "conversation", req.ConversationID) {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权关联该对话"})
			return
		}
	}

	id := uuid.New().String()
	status := "ready"
	if strings.TrimSpace(req.Content) == "" {
		status = "draft"
	}
	report := &database.Report{
		ID:              id,
		VulnerabilityID: req.VulnerabilityID,
		ProjectID:       req.ProjectID,
		ConversationID:  req.ConversationID,
		Title:           req.Title,
		FilePath:        "reports/" + id + ".md",
		Format:          "md",
		Status:          status,
		Source:          "manual",
		Content:         req.Content,
		MetaJSON:        "{}",
		CreatedBy:       reportUserID(session),
	}
	if err := h.prepareReportImages(report); err != nil {
		h.logger.Error("发布报告图片失败", zap.String("report_id", report.ID), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "发布报告图片失败: " + err.Error()})
		return
	}
	if err := h.writeWorkspaceFile(report); err != nil {
		h.logger.Error("写入报告文件失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存报告文件失败: " + err.Error()})
		return
	}
	if err := h.db.CreateReport(report); err != nil {
		h.logger.Error("创建报告失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建报告失败"})
		return
	}
	if uid := reportUserID(session); uid != "" {
		_ = h.db.SetResourceOwner("report", report.ID, uid)
		_ = h.db.AssignResourceToUser(uid, "report", report.ID)
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "report", "create", "手动创建漏洞报告", "report", report.ID, map[string]interface{}{
			"title": report.Title, "vulnerability_id": report.VulnerabilityID,
		})
	}
	created, err := h.db.GetReport(report.ID)
	if err != nil || created == nil {
		created = report
	}
	c.JSON(http.StatusCreated, h.buildDetail(created))
}

func (h *ReportHandler) writeWorkspaceFile(report *database.Report) error {
	rel, ok := safeReportRelativePath(report.FilePath)
	if !ok {
		return fmt.Errorf("报告文件路径无效")
	}
	root, err := reportEnsureWorkspace(h.config, report.ProjectID, report.ConversationID)
	if err != nil {
		return err
	}
	abs := filepath.Join(root, filepath.FromSlash(rel))
	return writeReportFileAtomic(abs, []byte(report.Content))
}

// UpdateReport PUT /api/reports/:id
type updateReportRequest struct {
	Title   *string `json:"title"`
	Content *string `json:"content"`
	Status  *string `json:"status"`
}

// UpdateReport 保存报告编辑内容并同步写入项目工作区文件。
func (h *ReportHandler) UpdateReport(c *gin.Context) {
	session, scope, _ := reportCaller(c, "report:write")
	id := strings.TrimSpace(c.Param("id"))
	report, err := h.db.GetReport(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取报告失败"})
		return
	}
	if report == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "报告不存在"})
		return
	}
	if scope != database.RBACScopeAll && !h.db.UserCanAccessReport(reportUserID(session), scope, report.ID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权编辑该报告"})
		return
	}
	if report.Status == "generating" {
		c.JSON(http.StatusConflict, gin.H{"error": "报告正在生成中，请等待完成或先取消生成"})
		return
	}
	var req updateReportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}
	if req.Title != nil {
		title := strings.TrimSpace(*req.Title)
		if title == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "报告标题不能为空"})
			return
		}
		if utf8.RuneCountInString(title) > reportMaxTitleRunes {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("报告标题不能超过 %d 个字符", reportMaxTitleRunes)})
			return
		}
		report.Title = title
	}
	if req.Content != nil {
		if len(*req.Content) > reportMaxContentBytes {
			c.JSON(http.StatusBadRequest, gin.H{"error": "报告内容过大（最大 4MB）"})
			return
		}
		report.Content = *req.Content
	}
	status := report.Status
	if req.Status != nil {
		s := strings.TrimSpace(*req.Status)
		if s == "ready" || s == "draft" {
			status = s
		}
	} else if status == "failed" || status == "draft" {
		if strings.TrimSpace(report.Content) != "" {
			status = "ready"
		} else {
			status = "draft"
		}
	}
	report.Status = status
	if report.FilePath == "" {
		report.FilePath = "reports/" + report.ID + ".md"
	}
	if err := h.prepareReportImages(report); err != nil {
		h.logger.Error("发布报告图片失败", zap.String("report_id", report.ID), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "发布报告图片失败: " + err.Error()})
		return
	}
	if err := h.writeWorkspaceFile(report); err != nil {
		h.logger.Error("写入报告工作区文件失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存报告文件失败: " + err.Error()})
		return
	}
	if err := h.db.UpdateReport(report); err != nil {
		h.logger.Error("保存报告失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存报告失败"})
		return
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "report", "update", "编辑保存漏洞报告", "report", report.ID, map[string]interface{}{
			"title": report.Title, "characters": utf8.RuneCountInString(report.Content),
		})
	}
	updated, err := h.db.GetReport(report.ID)
	if err != nil || updated == nil {
		updated = report
	}
	c.JSON(http.StatusOK, h.buildDetail(updated))
}

// DeleteReport DELETE /api/reports/:id
func (h *ReportHandler) DeleteReport(c *gin.Context) {
	session, scope, _ := reportCaller(c, "report:delete")
	id := strings.TrimSpace(c.Param("id"))
	report, err := h.db.GetReport(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取报告失败"})
		return
	}
	if report == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "报告不存在"})
		return
	}
	if scope != database.RBACScopeAll && !h.db.UserCanAccessReport(reportUserID(session), scope, report.ID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权删除该报告"})
		return
	}
	h.cancelGeneration(report.ID)
	if root, err := reportEnsureWorkspace(h.config, report.ProjectID, report.ConversationID); err == nil {
		if rel, ok := safeReportRelativePath(report.FilePath); ok {
			_ = os.Remove(filepath.Join(root, filepath.FromSlash(rel)))
		}
		_ = os.RemoveAll(filepath.Join(root, "reports", "attachments", safeReportSegment(report.ID)))
	}
	if err := h.db.DeleteReport(report.ID); err != nil {
		h.logger.Error("删除报告失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除报告失败"})
		return
	}
	h.mu.Lock()
	delete(h.progress, report.ID)
	h.mu.Unlock()
	if h.audit != nil {
		h.audit.RecordOK(c, "report", "delete", "删除漏洞报告", "report", report.ID, map[string]interface{}{
			"title": report.Title,
		})
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// DownloadReport GET /api/reports/:id/download
func (h *ReportHandler) DownloadReport(c *gin.Context) {
	session, scope, _ := reportCaller(c, "report:read")
	id := strings.TrimSpace(c.Param("id"))
	report, err := h.db.GetReport(id)
	if err != nil || report == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "报告不存在"})
		return
	}
	if scope != database.RBACScopeAll && !h.db.UserCanAccessReport(reportUserID(session), scope, report.ID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该报告"})
		return
	}
	filename := sanitizeDownloadFilename(report.Title, report.ID) + ".md"
	c.Header("Content-Type", "text/markdown; charset=utf-8")
	c.Header("Content-Disposition", "attachment; filename=\"report-"+safeReportSegment(report.ID)+".md\"; filename*=UTF-8''"+url.PathEscape(filename))
	c.String(http.StatusOK, report.Content)
}

func sanitizeDownloadFilename(title, fallback string) string {
	title = strings.TrimSpace(title)
	title = strings.Map(func(r rune) rune {
		switch r {
		case '<', '>', ':', '"', '/', '\\', '|', '?', '*':
			return '_'
		}
		if r < 32 {
			return -1
		}
		return r
	}, title)
	title = strings.TrimSpace(title)
	if title == "" {
		title = "report-" + safeReportSegment(fallback)
	}
	if utf8.RuneCountInString(title) > 80 {
		title = string([]rune(title)[:80])
	}
	return title
}

// ---------- 一键生成联动 ----------

type generateReportRequest struct {
	VulnerabilityID string `json:"vulnerability_id"`
	Title           string `json:"title"`
}

// GenerateReport POST /api/reports/generate
func (h *ReportHandler) GenerateReport(c *gin.Context) {
	session, scope, _ := reportCaller(c, "report:write")
	var req generateReportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}
	vulnID := strings.TrimSpace(req.VulnerabilityID)
	if vulnID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择要生成报告的漏洞 ID"})
		return
	}
	if h.agent == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Agent 未初始化，无法生成报告"})
		return
	}
	vuln, err := h.db.GetVulnerability(vulnID)
	if err != nil || vuln == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "漏洞不存在"})
		return
	}
	if scope != database.RBACScopeAll && !h.db.UserCanAccessResource(reportUserID(session), scope, "vulnerability", vuln.ID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该漏洞"})
		return
	}

	// 同一漏洞已有生成中的报告时避免重复触发。
	if existing, err := h.db.GetVulnerability(vuln.ID); err == nil && existing != nil {
		_ = existing
	}
	if rows, err := h.db.Query(`SELECT id FROM reports WHERE vulnerability_id = ? AND status = 'generating' LIMIT 1`, vuln.ID); err == nil {
		var existingID string
		if rows.Next() {
			_ = rows.Scan(&existingID)
		}
		rows.Close()
		if existingID != "" {
			c.JSON(http.StatusConflict, gin.H{"error": "该漏洞已有正在生成的报告", "report_id": existingID})
			return
		}
	}

	roleName := ""
	if h.config != nil && h.config.Roles != nil {
		if r, ok := h.config.Roles[reportRoleName]; ok && r.Enabled {
			roleName = reportRoleName
		}
	}

	// 定位漏洞所属项目；没有项目时自动创建报告项目。
	projectID := strings.TrimSpace(vuln.ProjectID)
	if projectID == "" && strings.TrimSpace(vuln.ConversationID) != "" {
		if pid, err := h.db.GetConversationProjectID(vuln.ConversationID); err == nil {
			projectID = strings.TrimSpace(pid)
		}
	}
	createdProject := false
	if projectID == "" {
		proj, err := h.db.CreateProject(&database.Project{
			Name:        truncateRunes("报告项目 · "+firstNonEmptyString(vuln.Title, "未命名漏洞"), 80),
			Description: "由漏洞报告一键生成自动创建，用于归档漏洞报告与编写对话",
			Status:      "active",
		})
		if err != nil {
			h.logger.Error("自动创建报告项目失败", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "自动创建报告所属项目失败"})
			return
		}
		projectID = proj.ID
		createdProject = true
	} else {
		if _, err := h.db.GetProject(projectID); err != nil {
			proj, cerr := h.db.CreateProject(&database.Project{
				Name:        truncateRunes("报告项目 · "+firstNonEmptyString(vuln.Title, "未命名漏洞"), 80),
				Description: "由漏洞报告一键生成自动创建，用于归档漏洞报告与编写对话",
				Status:      "active",
			})
			if cerr != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "关联项目不存在且自动创建失败"})
				return
			}
			projectID = proj.ID
			createdProject = true
		}
	}
	uid := reportUserID(session)
	if uid != "" && createdProject {
		_ = h.db.SetResourceOwner("project", projectID, uid)
		_ = h.db.AssignResourceToUser(uid, "project", projectID)
	} else if uid != "" && projectID != "" {
		_ = h.db.AssignResourceToUser(uid, "project", projectID)
	}

	convTitle := truncateRunes("漏洞报告 · "+firstNonEmptyString(vuln.Title, vuln.ID), 80)
	conv, err := h.db.CreateConversation(convTitle, database.ConversationCreateMeta{
		Source:    "report",
		ProjectID: projectID,
		RoleName:  roleName,
		AgentMode: config.NormalizeAgentMode("single"),
	})
	if err != nil {
		h.logger.Error("创建报告编写对话失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建报告编写对话失败"})
		return
	}
	if uid != "" {
		_ = h.db.SetResourceOwner("conversation", conv.ID, uid)
		_ = h.db.AssignResourceToUser(uid, "conversation", conv.ID)
	}

	reportID := uuid.New().String()
	reportTitle := strings.TrimSpace(req.Title)
	if reportTitle == "" {
		reportTitle = truncateRunes("漏洞报告 · "+firstNonEmptyString(vuln.Title, vuln.ID), reportMaxTitleRunes-2)
	}
	if utf8.RuneCountInString(reportTitle) > reportMaxTitleRunes {
		reportTitle = truncateRunes(reportTitle, reportMaxTitleRunes-1)
	}
	report := &database.Report{
		ID:              reportID,
		VulnerabilityID: vuln.ID,
		ProjectID:       projectID,
		ConversationID:  conv.ID,
		Title:           reportTitle,
		FilePath:        "reports/" + reportID + ".md",
		Format:          "md",
		Status:          "generating",
		Source:          "generated",
		Content:         "",
		MetaJSON:        "{}",
		CreatedBy:       uid,
	}
	if err := h.db.CreateReport(report); err != nil {
		h.logger.Error("创建报告记录失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建报告记录失败"})
		return
	}
	if uid != "" {
		_ = h.db.SetResourceOwner("report", reportID, uid)
		_ = h.db.AssignResourceToUser(uid, "report", reportID)
	}

	principal := buildReportPrincipal(session)
	prompt := buildReportGenerationPrompt(vuln, report)
	h.appendProgress(reportID, "已创建报告编写对话，正在启动 Agent…")

	ctx, cancel := context.WithTimeout(context.Background(), reportGenerateTimeout)
	h.mu.Lock()
	h.active[reportID] = cancel
	h.mu.Unlock()

	go h.runGeneration(ctx, reportID, vuln, report.ConversationID, prompt, principal, roleName)

	if h.audit != nil {
		h.audit.RecordOK(c, "report", "generate", "一键生成漏洞报告", "report", report.ID, map[string]interface{}{
			"vulnerability_id": vuln.ID, "project_id": projectID, "conversation_id": conv.ID, "role": roleName,
		})
	}
	detail := h.buildDetail(report)
	detail.Generating = true
	c.JSON(http.StatusAccepted, detail)
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func buildReportPrincipal(session security.Session) authctx.Principal {
	perms := make(map[string]bool)
	scopes := make(map[string]string)
	baseScope := strings.TrimSpace(session.Scope)
	if baseScope == "" {
		baseScope = database.RBACScopeAssigned
	}
	for k, v := range session.Permissions {
		if v {
			perms[k] = true
			if s := strings.TrimSpace(session.PermissionScopes[k]); s != "" {
				scopes[k] = s
			}
		}
	}
	needed := []string{
		"agent:execute", "chat:read", "chat:write",
		"project:read", "vulnerability:read", "report:read", "report:write",
	}
	for _, p := range needed {
		perms[p] = true
		if strings.TrimSpace(scopes[p]) == "" {
			scopes[p] = baseScope
		}
	}
	if len(session.PermissionScopes) > 0 {
		for k, v := range session.PermissionScopes {
			if perms[k] && strings.TrimSpace(scopes[k]) == "" && strings.TrimSpace(v) != "" {
				scopes[k] = v
			}
		}
	}
	return authctx.NewPrincipalWithScopes(strings.TrimSpace(session.UserID), strings.TrimSpace(session.Username), baseScope, perms, scopes)
}

func buildReportGenerationPrompt(vuln *database.Vulnerability, report *database.Report) string {
	var b strings.Builder
	b.WriteString("请先复核并复现以下漏洞记录，然后撰写一份结构完整、可直接用于审核与归档的中文 Markdown 漏洞报告。\n")
	b.WriteString("如记录中已有证据，请复用并核对；必要时在工作区内执行无害验证并截图。最终请把完整报告作为本次回复的正文输出。\n\n")
	b.WriteString("## 漏洞记录（ID: ")
	b.WriteString(vuln.ID)
	b.WriteString("）\n")
	writePromptField := func(label, value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			value = "（未填写）"
		}
		b.WriteString("- ")
		b.WriteString(label)
		b.WriteString("：")
		b.WriteString(truncateBytesSafe(value, 5000))
		b.WriteString("\n")
	}
	writePromptField("标题", vuln.Title)
	writePromptField("严重等级", vuln.Severity)
	writePromptField("状态", vuln.Status)
	writePromptField("漏洞类型", vuln.Type)
	writePromptField("目标", vuln.Target)
	var targets []string
	for _, t := range vuln.Targets {
		if s := strings.TrimSpace(t.Raw); s != "" {
			targets = append(targets, s)
		} else if s := strings.TrimSpace(t.Host); s != "" {
			targets = append(targets, s)
		} else if s := strings.TrimSpace(t.Domain); s != "" {
			targets = append(targets, s)
		}
	}
	if len(targets) > 0 {
		writePromptField("目标列表", strings.Join(targets, "\n"))
	}
	writePromptField("漏洞描述", vuln.Description)
	writePromptField("前置条件", vuln.Preconditions)
	writePromptField("复现步骤", vuln.ReproSteps)
	writePromptField("证据", vuln.Evidence)
	writePromptField("影响", vuln.Impact)
	writePromptField("修复建议", vuln.Recommendation)
	b.WriteString("\n## 报告输出要求\n")
	b.WriteString("1. 最终回复只输出完整 Markdown 报告正文本身，不要用 ``` 代码块整体包裹，不要输出寒暄、自检说明或“以下是报告”等套话。\n")
	b.WriteString("2. 第一行使用 `# 标题` 作为报告标题；必须包含：基本信息（漏洞标题/类型/等级/目标/所属项目或单位）、漏洞概述、漏洞详情、复现步骤（含请求与响应证据）、危害与影响、修复建议、附件说明。\n")
	b.WriteString("3. 截图引用使用工作区相对路径（如 `shots/xxx.png`），只引用实际存在的文件，不编造证据、不编造命令输出。\n")
	b.WriteString("4. 面向 eduSRC 提交标准组织内容：讲清受影响资产归属、测试账号/口令（如有）、完整 URL、复现过程、实际结果与直接影响；不要包含无关个人隐私。\n")
	b.WriteString("5. 报告标题与正文中的关键技术细节必须与漏洞记录一致；无法复现的内容要明确说明。\n")
	_ = report
	return b.String()
}

func cleanGeneratedMarkdown(raw string) (title, content string) {
	s := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if strings.HasPrefix(s, "```") {
		lines := strings.Split(s, "\n")
		for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
			lines = lines[:len(lines)-1]
		}
		if len(lines) >= 2 && strings.HasPrefix(strings.TrimSpace(lines[0]), "```") && strings.HasPrefix(strings.TrimSpace(lines[len(lines)-1]), "```") {
			inner := strings.Join(lines[1:len(lines)-1], "\n")
			if strings.Contains(inner, "# ") || strings.Contains(inner, "## ") {
				s = strings.TrimSpace(inner)
			}
		}
	}
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "# ") {
			title = strings.TrimSpace(strings.TrimPrefix(trimmed, "# "))
		}
		break
	}
	if utf8.RuneCountInString(title) > reportMaxTitleRunes {
		title = truncateRunes(title, reportMaxTitleRunes-1)
	}
	return title, s
}

func (h *ReportHandler) appendProgress(reportID, msg string) {
	msg = strings.TrimSpace(msg)
	if reportID == "" || msg == "" {
		return
	}
	msg = truncateRunes(msg, 240)
	h.mu.Lock()
	defer h.mu.Unlock()
	arr := h.progress[reportID]
	if len(arr) > 0 && arr[len(arr)-1] == msg {
		return
	}
	arr = append(arr, msg)
	if len(arr) > 60 {
		arr = arr[len(arr)-60:]
	}
	h.progress[reportID] = arr
}

func (h *ReportHandler) consumeAgentEvent(reportID string, line []byte) {
	s := strings.TrimSpace(string(line))
	if !strings.HasPrefix(s, "data:") {
		return
	}
	s = strings.TrimSpace(strings.TrimPrefix(s, "data:"))
	if s == "" {
		return
	}
	var ev struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(s), &ev); err != nil {
		return
	}
	if strings.TrimSpace(ev.Message) == "" {
		return
	}
	switch ev.Type {
	case "progress", "tool_call", "tool_result", "thinking", "response", "error":
		h.appendProgress(reportID, ev.Message)
	}
}

func (h *ReportHandler) setReportMetaError(reportID, errMsg string) {
	report, err := h.db.GetReport(reportID)
	if err != nil || report == nil {
		return
	}
	meta := map[string]interface{}{}
	if strings.TrimSpace(report.MetaJSON) != "" {
		_ = json.Unmarshal([]byte(report.MetaJSON), &meta)
	}
	if errMsg == "" {
		delete(meta, "error")
	} else {
		meta["error"] = errMsg
	}
	b, _ := json.Marshal(meta)
	report.MetaJSON = string(b)
	_ = h.db.UpdateReport(report)
}

func (h *ReportHandler) runGeneration(ctx context.Context, reportID string, vuln *database.Vulnerability, convID, prompt string, principal authctx.Principal, roleName string) {
	var unsub func()
	if h.agent != nil {
		if ch, u := h.agent.SubscribeTaskEvents(convID); ch != nil {
			unsub = u
			go func() {
				for line := range ch {
					h.consumeAgentEvent(reportID, line)
				}
			}()
		}
	}
	defer func() {
		if unsub != nil {
			unsub()
		}
		h.mu.Lock()
		delete(h.active, reportID)
		h.mu.Unlock()
	}()

	h.appendProgress(reportID, "正在调用报告编写角色自动复现与撰写…")
	response, _, err := h.agent.ProcessMessageForRobot(ctx, "report", principal, convID, prompt, roleName, "single")
	if err != nil {
		msg := err.Error()
		if ctx.Err() != nil {
			msg = "已取消生成"
		}
		h.appendProgress(reportID, "生成失败："+msg)
		h.failReport(reportID, msg)
		return
	}
	if ctx.Err() != nil {
		h.appendProgress(reportID, "生成已取消")
		h.failReport(reportID, "已取消生成")
		return
	}
	response = strings.TrimSpace(response)
	if response == "" {
		h.failReport(reportID, "报告角色未返回内容")
		return
	}
	if len(response) > reportMaxContentBytes {
		response = truncateBytesSafe(response, reportMaxContentBytes-64)
	}
	title, content := cleanGeneratedMarkdown(response)
	if content == "" {
		h.failReport(reportID, "报告角色返回内容为空")
		return
	}
	report, err := h.db.GetReport(reportID)
	if err != nil || report == nil {
		h.logger.Error("保存生成报告时读取记录失败", zap.String("report_id", reportID), zap.Error(err))
		return
	}
	if report.Status != "generating" && report.Status != "failed" {
		// 已被取消或手工处理过。
		return
	}
	report.Content = content
	if title != "" {
		report.Title = title
	}
	report.Status = "ready"
	if strings.TrimSpace(report.FilePath) == "" {
		report.FilePath = "reports/" + reportID + ".md"
	}
	if err := h.prepareReportImages(report); err != nil {
		h.appendProgress(reportID, "发布报告图片失败："+err.Error())
		h.failReportWithContent(reportID, report.Content, report.Title, "发布报告图片失败："+err.Error())
		return
	}
	if err := h.writeWorkspaceFile(report); err != nil {
		h.appendProgress(reportID, "写入项目报告目录失败："+err.Error())
		h.failReportWithContent(reportID, content, title, "写入项目报告目录失败："+err.Error())
		return
	}
	meta := map[string]interface{}{}
	if strings.TrimSpace(report.MetaJSON) != "" {
		_ = json.Unmarshal([]byte(report.MetaJSON), &meta)
	}
	delete(meta, "error")
	meta["file_path"] = report.FilePath
	meta["conversation_id"] = report.ConversationID
	meta["vulnerability_id"] = vuln.ID
	if b, err := json.Marshal(meta); err == nil {
		report.MetaJSON = string(b)
	}
	if err := h.db.UpdateReport(report); err != nil {
		h.logger.Error("保存生成报告失败", zap.String("report_id", reportID), zap.Error(err))
		h.appendProgress(reportID, "保存报告记录失败："+err.Error())
		return
	}
	h.appendProgress(reportID, "报告生成完成并已保存到项目报告目录")
	h.mu.Lock()
	delete(h.progress, reportID)
	h.mu.Unlock()
}

func (h *ReportHandler) failReport(reportID, errMsg string) {
	report, err := h.db.GetReport(reportID)
	if err != nil || report == nil {
		return
	}
	report.Status = "failed"
	h.setReportMetaErrorOnReport(report, errMsg)
	_ = h.db.UpdateReport(report)
}

func (h *ReportHandler) failReportWithContent(reportID, content, title, errMsg string) {
	report, err := h.db.GetReport(reportID)
	if err != nil || report == nil {
		return
	}
	report.Status = "failed"
	if content != "" {
		report.Content = content
	}
	if title != "" {
		report.Title = title
	}
	h.setReportMetaErrorOnReport(report, errMsg)
	_ = h.db.UpdateReport(report)
}

func (h *ReportHandler) setReportMetaErrorOnReport(report *database.Report, errMsg string) {
	meta := map[string]interface{}{}
	if strings.TrimSpace(report.MetaJSON) != "" {
		_ = json.Unmarshal([]byte(report.MetaJSON), &meta)
	}
	if errMsg == "" {
		delete(meta, "error")
	} else {
		meta["error"] = errMsg
	}
	if b, err := json.Marshal(meta); err == nil {
		report.MetaJSON = string(b)
	}
}

func (h *ReportHandler) cancelGeneration(reportID string) bool {
	h.mu.Lock()
	cancel := h.active[reportID]
	h.mu.Unlock()
	if cancel == nil {
		return false
	}
	report, err := h.db.GetReport(reportID)
	if err == nil && report != nil && strings.TrimSpace(report.ConversationID) != "" && h.agent != nil {
		h.agent.CancelRunningTaskForConversation(report.ConversationID)
	}
	cancel()
	return true
}

// CancelGenerateReport POST /api/reports/:id/cancel
func (h *ReportHandler) CancelGenerateReport(c *gin.Context) {
	session, scope, _ := reportCaller(c, "report:write")
	id := strings.TrimSpace(c.Param("id"))
	report, err := h.db.GetReport(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取报告失败"})
		return
	}
	if report == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "报告不存在"})
		return
	}
	if scope != database.RBACScopeAll && !h.db.UserCanAccessReport(reportUserID(session), scope, report.ID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权操作该报告"})
		return
	}
	if report.Status != "generating" {
		c.JSON(http.StatusOK, h.buildDetail(report))
		return
	}
	wasActive := h.cancelGeneration(report.ID)
	if report.ConversationID != "" && h.agent != nil {
		h.agent.CancelRunningTaskForConversation(report.ConversationID)
	}
	report.Status = "failed"
	h.setReportMetaErrorOnReport(report, "已取消生成")
	_ = h.db.UpdateReport(report)
	h.appendProgress(report.ID, "已请求取消生成")
	if h.audit != nil {
		h.audit.RecordOK(c, "report", "cancel_generate", "取消报告生成", "report", report.ID, map[string]interface{}{"active": wasActive})
	}
	updated, err := h.db.GetReport(report.ID)
	if err != nil || updated == nil {
		updated = report
	}
	c.JSON(http.StatusOK, h.buildDetail(updated))
}

// ---------- 附件 ----------

// ListReportAttachments GET /api/reports/:id/attachments
func (h *ReportHandler) ListReportAttachments(c *gin.Context) {
	session, scope, _ := reportCaller(c, "report:read")
	report, ok := h.loadAccessibleReport(c, session, scope, "report:read")
	if !ok {
		return
	}
	items, err := h.db.ListReportAttachments(report.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取附件列表失败"})
		return
	}
	if items == nil {
		items = []*database.ReportAttachment{}
	}
	c.JSON(http.StatusOK, gin.H{"attachments": items})
}

func (h *ReportHandler) loadAccessibleReport(c *gin.Context, session security.Session, scope, _ string) (*database.Report, bool) {
	id := strings.TrimSpace(c.Param("id"))
	report, err := h.db.GetReport(id)
	if err != nil {
		h.logger.Error("获取报告失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取报告失败"})
		return nil, false
	}
	if report == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "报告不存在"})
		return nil, false
	}
	if scope != database.RBACScopeAll && !h.db.UserCanAccessReport(reportUserID(session), scope, report.ID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该报告"})
		return nil, false
	}
	return report, true
}

func sanitizeAttachmentFilename(name string) string {
	name = strings.TrimSpace(name)
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.Map(func(r rune) rune {
		switch r {
		case '<', '>', ':', '"', '/', '\\', '|', '?', '*':
			return '_'
		}
		if r < 32 {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		name = "attachment.txt"
	}
	if utf8.RuneCountInString(name) > 100 {
		ext := filepath.Ext(name)
		base := strings.TrimSuffix(name, ext)
		br := []rune(base)
		if len(br) > 80 {
			base = string(br[:80])
		}
		name = base + ext
	}
	return name
}

// UploadReportAttachment POST /api/reports/:id/attachments
func (h *ReportHandler) UploadReportAttachment(c *gin.Context) {
	session, scope, _ := reportCaller(c, "report:write")
	report, ok := h.loadAccessibleReport(c, session, scope, "report:write")
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, reportMaxAttachment+1<<20)
	fileHeader, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择要上传的附件文件（multipart 字段名 file）"})
		return
	}
	if fileHeader.Size > reportMaxAttachment {
		c.JSON(http.StatusBadRequest, gin.H{"error": "附件大小不能超过 5MB"})
		return
	}
	filename := sanitizeAttachmentFilename(fileHeader.Filename)
	ext := strings.ToLower(filepath.Ext(filename))
	if ext != ".txt" && ext != ".py" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "eduSRC 仅支持上传 .txt 或 .py 附件"})
		return
	}
	if !strings.HasSuffix(strings.ToLower(filename), ext) {
		filename += ext
	}
	root, err := reportEnsureWorkspace(h.config, report.ProjectID, report.ConversationID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "准备报告工作区失败"})
		return
	}
	attID := uuid.New().String()
	relPath := "reports/attachments/" + safeReportSegment(report.ID) + "/" + attID + ext
	absPath := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建附件目录失败"})
		return
	}
	src, err := fileHeader.Open()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "读取上传文件失败"})
		return
	}
	defer src.Close()
	written, err := saveUploadedFileAtomic(src, absPath, reportMaxAttachment)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	att := &database.ReportAttachment{
		ID:         attID,
		ReportID:   report.ID,
		Filename:   filename,
		StoredPath: relPath,
		SizeBytes:  written,
	}
	if err := h.db.AddReportAttachment(att); err != nil {
		_ = os.Remove(absPath)
		h.logger.Error("保存附件记录失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存附件记录失败"})
		return
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "report", "upload_attachment", "上传报告附件", "report", report.ID, map[string]interface{}{
			"attachment_id": att.ID, "filename": att.Filename, "size_bytes": att.SizeBytes,
		})
	}
	c.JSON(http.StatusCreated, att)
}

func saveUploadedFileAtomic(src multipart.File, dst string, maxBytes int64) (int64, error) {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".att-*")
	if err != nil {
		return 0, fmt.Errorf("创建附件临时文件失败")
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	written, err := io.Copy(tmp, io.LimitReader(src, maxBytes+1))
	if err != nil {
		_ = tmp.Close()
		return 0, fmt.Errorf("写入附件失败")
	}
	if written > maxBytes {
		_ = tmp.Close()
		return 0, fmt.Errorf("附件大小不能超过 5MB")
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return 0, fmt.Errorf("设置附件权限失败")
	}
	if err := tmp.Close(); err != nil {
		return 0, fmt.Errorf("保存附件失败")
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return 0, fmt.Errorf("保存附件失败")
	}
	ok = true
	return written, nil
}

// DownloadReportAttachment GET /api/reports/:id/attachments/:attachmentId/download
func (h *ReportHandler) DownloadReportAttachment(c *gin.Context) {
	session, scope, _ := reportCaller(c, "report:read")
	report, ok := h.loadAccessibleReport(c, session, scope, "report:read")
	if !ok {
		return
	}
	attID := strings.TrimSpace(c.Param("attachmentId"))
	att, err := h.db.GetReportAttachment(report.ID, attID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取附件失败"})
		return
	}
	if att == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "附件不存在"})
		return
	}
	absPath, ok := h.attachmentAbsPath(report, att)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "附件路径无效"})
		return
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "附件文件不存在"})
		return
	}
	ext := strings.ToLower(filepath.Ext(att.Filename))
	contentType := "text/plain; charset=utf-8"
	if ext == ".py" {
		contentType = "text/x-python; charset=utf-8"
	}
	c.Header("Content-Type", contentType)
	c.Header("Content-Disposition", "attachment; filename=\""+safeReportSegment(att.Filename)+"\"; filename*=UTF-8''"+url.PathEscape(att.Filename))
	c.Data(http.StatusOK, contentType, data)
}

func (h *ReportHandler) attachmentAbsPath(report *database.Report, att *database.ReportAttachment) (string, bool) {
	rel, ok := safeReportRelativePath(att.StoredPath)
	if !ok {
		return "", false
	}
	root, err := reportEnsureWorkspace(h.config, report.ProjectID, report.ConversationID)
	if err != nil {
		return "", false
	}
	abs := filepath.Join(root, filepath.FromSlash(rel))
	rootClean := filepath.Clean(root) + string(filepath.Separator)
	if !strings.HasPrefix(filepath.Clean(abs)+string(filepath.Separator), rootClean) {
		return "", false
	}
	return abs, true
}

// DeleteReportAttachment DELETE /api/reports/:id/attachments/:attachmentId
func (h *ReportHandler) DeleteReportAttachment(c *gin.Context) {
	session, scope, _ := reportCaller(c, "report:write")
	report, ok := h.loadAccessibleReport(c, session, scope, "report:write")
	if !ok {
		return
	}
	attID := strings.TrimSpace(c.Param("attachmentId"))
	att, err := h.db.GetReportAttachment(report.ID, attID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取附件失败"})
		return
	}
	if att == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "附件不存在"})
		return
	}
	if absPath, ok := h.attachmentAbsPath(report, att); ok {
		_ = os.Remove(absPath)
	}
	if err := h.db.DeleteReportAttachment(report.ID, att.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除附件失败"})
		return
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "report", "delete_attachment", "删除报告附件", "report", report.ID, map[string]interface{}{
			"attachment_id": att.ID, "filename": att.Filename,
		})
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
