package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"cyberstrike-ai/internal/audit"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/edusrc"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

const (
	edusrcMaxImages       = 12
	edusrcMaxImageBytes   = 10 << 20
	edusrcMaxAutoImages   = 6
	edusrcContentMaxBytes = 4 << 20
)

// EdusrcHandler 提供 eduSRC 账号、登录自动化、预览/提交与记录查询接口。
type EdusrcHandler struct {
	db     *database.DB
	mgr    *edusrc.Manager
	enc    *edusrc.Encryptor
	cfg    *config.Config
	logger *zap.Logger
	audit  *audit.Service
}

// NewEdusrcHandler 创建 eduSRC 处理器。
func NewEdusrcHandler(db *database.DB, mgr *edusrc.Manager, enc *edusrc.Encryptor, cfg *config.Config, logger *zap.Logger) *EdusrcHandler {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &EdusrcHandler{db: db, mgr: mgr, enc: enc, cfg: cfg, logger: logger}
}

// SetAudit 注入审计服务。
func (h *EdusrcHandler) SetAudit(s *audit.Service) {
	h.audit = s
}

func edusrcCaller(c *gin.Context, permission string) (string, string) {
	session, ok := security.CurrentSession(c)
	if !ok || strings.TrimSpace(session.UserID) == "" {
		return "local", database.RBACScopeAll
	}
	scope := session.ScopeFor(permission)
	if strings.TrimSpace(scope) == "" {
		scope = strings.TrimSpace(session.Scope)
	}
	if strings.TrimSpace(scope) == "" {
		scope = database.RBACScopeAssigned
	}
	return strings.TrimSpace(session.UserID), scope
}

func (h *EdusrcHandler) available() bool {
	return h != nil && h.db != nil && h.mgr != nil && h.enc != nil
}

// accountView 是不含密码与 cookies 的账号视图。
type edusrcAccountView struct {
	Bound       bool           `json:"bound"`
	Username    string         `json:"username,omitempty"`
	HasPassword bool           `json:"has_password"`
	HasCookies  bool           `json:"has_cookies"`
	LastLoginAt *time.Time     `json:"last_login_at,omitempty"`
	LastLoginOK bool           `json:"last_login_ok"`
	LastError   string         `json:"last_error,omitempty"`
	Browser     edusrc.Status  `json:"browser"`
	ServerTime  string         `json:"server_time"`
	Extra       map[string]any `json:"extra,omitempty"`
}

func (h *EdusrcHandler) accountView(uid string) edusrcAccountView {
	view := edusrcAccountView{
		Browser:    h.mgr.Status(),
		ServerTime: time.Now().Format(time.RFC3339),
	}
	acc, err := h.db.GetEduSRCAccount(uid)
	if err != nil {
		h.logger.Warn("读取 eduSRC 账号失败", zap.Error(err))
		return view
	}
	if acc == nil {
		return view
	}
	view.Bound = true
	view.Username = acc.Username
	view.HasPassword = strings.TrimSpace(acc.PasswordEnc) != ""
	view.HasCookies = strings.TrimSpace(acc.CookiesEnc) != ""
	view.LastLoginAt = acc.LastLoginAt
	view.LastLoginOK = acc.LastLoginOK
	view.LastError = acc.LastError
	return view
}

// Status GET /api/edusrc/status
func (h *EdusrcHandler) Status(c *gin.Context) {
	if !h.available() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "eduSRC 模块未初始化"})
		return
	}
	uid, _ := edusrcCaller(c, "report:read")
	c.JSON(http.StatusOK, h.accountView(uid))
}

// Meta GET /api/edusrc/meta
func (h *EdusrcHandler) Meta(c *gin.Context) {
	networks := []map[string]string{
		{"value": "internet", "label": "互联网"},
		{"value": "intranet", "label": "内网"},
	}
	c.JSON(http.StatusOK, gin.H{
		"site":       edusrc.EduSRCBaseURL,
		"login_url":  edusrc.EduSRCLoginURL,
		"add_url":    edusrc.EduSRCAddURL,
		"categories": edusrc.CategoryOptions(),
		"levels":     edusrc.LevelOptions(),
		"networks":   networks,
		"max_images": edusrcMaxImages,
		"attachment_exts": []string{
			".txt", ".py",
		},
		"title_max_length": 256,
	})
}

type saveAccountRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// SaveAccount PUT /api/edusrc/account
func (h *EdusrcHandler) SaveAccount(c *gin.Context) {
	if !h.available() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "eduSRC 模块未初始化"})
		return
	}
	uid, _ := edusrcCaller(c, "report:submit")
	var req saveAccountRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Password = strings.TrimSpace(req.Password)
	if req.Username == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "eduSRC 账号（邮箱）不能为空"})
		return
	}
	if utf8.RuneCountInString(req.Username) > 128 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "eduSRC 账号过长"})
		return
	}
	existing, err := h.db.GetEduSRCAccount(uid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取 eduSRC 账号失败"})
		return
	}
	if req.Password == "" && (existing == nil || strings.TrimSpace(existing.PasswordEnc) == "" || existing.Username != req.Username) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请输入 eduSRC 密码"})
		return
	}
	if len(req.Password) > 256 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "eduSRC 密码过长"})
		return
	}
	passwordEnc := ""
	if req.Password != "" {
		enc, err := h.enc.Encrypt(req.Password)
		if err != nil {
			h.logger.Error("加密 eduSRC 密码失败", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "保存 eduSRC 账号失败"})
			return
		}
		passwordEnc = enc
	}
	if _, err := h.db.SaveEduSRCAccount(uid, req.Username, passwordEnc, false); err != nil {
		h.logger.Error("保存 eduSRC 账号失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存 eduSRC 账号失败"})
		return
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "edusrc", "save_account", "保存 eduSRC 账号", "edusrc_account", uid, map[string]interface{}{
			"username": req.Username, "password_changed": req.Password != "",
		})
	}
	c.JSON(http.StatusOK, h.accountView(uid))
}

// Login POST /api/edusrc/login
func (h *EdusrcHandler) Login(c *gin.Context) {
	if !h.available() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "eduSRC 模块未初始化"})
		return
	}
	uid, _ := edusrcCaller(c, "report:submit")
	acc, err := h.db.GetEduSRCAccount(uid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取 eduSRC 账号失败"})
		return
	}
	if acc == nil || strings.TrimSpace(acc.Username) == "" || strings.TrimSpace(acc.PasswordEnc) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请先保存 eduSRC 账号与密码"})
		return
	}
	username := acc.Username
	password, err := h.enc.Decrypt(acc.PasswordEnc)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解密 eduSRC 密码失败，请重新保存账号密码"})
		return
	}
	err = h.mgr.StartAction("login", func(ctx context.Context) (interface{}, error) {
		res, cookies, err := h.mgr.Login(ctx, username, password)
		if err != nil {
			_ = h.db.UpdateEduSRCAccountLogin(uid, false, truncateRunes(err.Error(), 300))
			return nil, err
		}
		if len(cookies) > 0 {
			if raw, merr := json.Marshal(cookies); merr == nil {
				if enc, eerr := h.enc.Encrypt(string(raw)); eerr == nil {
					_ = h.db.UpdateEduSRCAccountCookies(uid, enc)
				} else {
					h.logger.Warn("加密 eduSRC cookies 失败", zap.Error(eerr))
				}
			}
		}
		_ = h.db.UpdateEduSRCAccountLogin(uid, true, "")
		if res != nil {
			res.CookiesCount = len(cookies)
		}
		return res, nil
	})
	if err != nil {
		if err == edusrc.ErrBusy {
			c.JSON(http.StatusConflict, gin.H{"error": "已有自动化任务正在运行，请稍候或先停止当前任务"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "edusrc", "login", "启动 eduSRC 自动登录", "edusrc_account", uid, map[string]interface{}{"username": username})
	}
	c.JSON(http.StatusAccepted, gin.H{"started": true, "action": "login"})
}

// ClearSession POST /api/edusrc/session/clear
func (h *EdusrcHandler) ClearSession(c *gin.Context) {
	if !h.available() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "eduSRC 模块未初始化"})
		return
	}
	uid, _ := edusrcCaller(c, "report:submit")
	if err := h.db.ClearEduSRCAccountCookies(uid); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "清除 eduSRC 会话失败"})
		return
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "edusrc", "clear_session", "清除 eduSRC 登录会话", "edusrc_account", uid, nil)
	}
	c.JSON(http.StatusOK, h.accountView(uid))
}

// Stop POST /api/edusrc/stop
func (h *EdusrcHandler) Stop(c *gin.Context) {
	if !h.available() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "eduSRC 模块未初始化"})
		return
	}
	h.mgr.Stop()
	c.JSON(http.StatusOK, gin.H{"ok": true, "browser": h.mgr.Status()})
}

// Stream GET /api/edusrc/stream SSE 实时画面与日志
func (h *EdusrcHandler) Stream(c *gin.Context) {
	if !h.available() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "eduSRC 模块未初始化"})
		return
	}
	c.Header("Content-Type", "text/event-stream; charset=utf-8")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")

	subID, ch, latest := h.mgr.Hub().Subscribe()
	defer h.mgr.Hub().Unsubscribe(subID)

	flusher, _ := c.Writer.(http.Flusher)
	if latest != nil {
		_, _ = c.Writer.Write(latest)
		if flusher != nil {
			flusher.Flush()
		}
	}
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	ctx := c.Request.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case chunk, ok := <-ch:
			if !ok {
				return
			}
			if _, err := c.Writer.Write(chunk); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		case <-ticker.C:
			if _, err := c.Writer.WriteString(": ping\n\n"); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

// Input POST /api/edusrc/input 转发前端工作台交互事件到浏览器
func (h *EdusrcHandler) Input(c *gin.Context) {
	if !h.available() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "eduSRC 模块未初始化"})
		return
	}
	_, scope := edusrcCaller(c, "report:submit")
	_ = scope
	var ev edusrc.InputEvent
	if err := c.ShouldBindJSON(&ev); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}
	ev.Type = strings.ToLower(strings.TrimSpace(ev.Type))
	switch ev.Type {
	case "click", "move", "text", "key", "scroll":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "不支持的输入事件类型"})
		return
	}
	if len(ev.Text) > 2000 {
		ev.Text = ev.Text[:2000]
	}
	if len(ev.Key) > 32 {
		ev.Key = ev.Key[:32]
	}
	if err := h.mgr.ForwardInput(ev); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (h *EdusrcHandler) loadCookies(uid string) ([]edusrc.Cookie, *database.EduSRCAccount, error) {
	acc, err := h.db.GetEduSRCAccount(uid)
	if err != nil {
		return nil, nil, fmt.Errorf("读取 eduSRC 账号失败")
	}
	if acc == nil || strings.TrimSpace(acc.CookiesEnc) == "" {
		return nil, acc, fmt.Errorf("尚未登录 eduSRC，请先点击“自动登录”")
	}
	raw, err := h.enc.Decrypt(acc.CookiesEnc)
	if err != nil {
		return nil, acc, fmt.Errorf("解密 eduSRC 会话失败，请重新登录")
	}
	var cookies []edusrc.Cookie
	if err := json.Unmarshal([]byte(raw), &cookies); err != nil {
		return nil, acc, fmt.Errorf("读取 eduSRC 会话失败，请重新登录")
	}
	if len(cookies) == 0 {
		return nil, acc, fmt.Errorf("eduSRC 会话为空，请重新登录")
	}
	return cookies, acc, nil
}

// Lookup GET /api/edusrc/lookup?type=firm|company&q=关键词
func (h *EdusrcHandler) Lookup(c *gin.Context) {
	if !h.available() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "eduSRC 模块未初始化"})
		return
	}
	uid, _ := edusrcCaller(c, "report:submit")
	kind := strings.ToLower(strings.TrimSpace(c.DefaultQuery("type", c.Query("kind"))))
	if kind != "firm" && kind != "company" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "type 仅支持 firm 或 company"})
		return
	}
	term := strings.TrimSpace(c.Query("q"))
	if utf8.RuneCountInString(term) > 64 {
		term = string([]rune(term)[:64])
	}
	if utf8.RuneCountInString(term) < 2 {
		c.JSON(http.StatusOK, gin.H{"results": []edusrc.LookupItem{}, "hint": "请输入至少 2 个字符再搜索"})
		return
	}
	cookies, _, err := h.loadCookies(uid)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	items, err := edusrc.Lookup(ctx, cookies, kind, term)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"results": items})
}

// ---------- 报告预填与图片收集 ----------

var (
	mdImageRe  = regexp.MustCompile(`!\[[^\]]*\]\(([^)\s]+)(?:\s+["'][^"']*["'])?\)`)
	htmlImgRe  = regexp.MustCompile(`(?i)<img[^>]+src=["']([^"']+)["']`)
	imageExts  = map[string]string{".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp"}
	edusrcMode = map[string]bool{"preview": true, "submit": true}
)

func isRemoteRef(ref string) bool {
	lower := strings.ToLower(strings.TrimSpace(ref))
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "data:") || strings.HasPrefix(lower, "//") || strings.HasPrefix(lower, "#")
}

func cleanLocalImageRef(ref string) string {
	ref = strings.TrimSpace(ref)
	ref = strings.Trim(ref, "<>")
	if i := strings.IndexAny(ref, "?#"); i >= 0 {
		ref = ref[:i]
	}
	if dec, err := urlPathUnescape(ref); err == nil {
		ref = dec
	}
	ref = strings.TrimPrefix(ref, "./")
	return strings.TrimSpace(ref)
}

func urlPathUnescape(s string) (string, error) {
	// 仅处理本地引用中常见的百分号编码，避免额外依赖。
	if !strings.Contains(s, "%") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String(), nil
}

// findImagesInMarkdown 从 Markdown/HTML 中提取本地图片引用（不处理裸路径）。
func findImagesInMarkdown(content string) []string {
	var refs []string
	seen := map[string]bool{}
	add := func(ref string) {
		ref = strings.TrimSpace(ref)
		if ref == "" || isRemoteRef(ref) || seen[ref] {
			return
		}
		seen[ref] = true
		refs = append(refs, ref)
	}
	for _, m := range mdImageRe.FindAllStringSubmatch(content, -1) {
		add(m[1])
	}
	for _, m := range htmlImgRe.FindAllStringSubmatch(content, -1) {
		add(m[1])
	}
	return refs
}

func workspaceAbsUnderRoot(root, rel string) (string, bool) {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return "", false
	}
	rel = strings.ReplaceAll(rel, "\\", "/")
	if strings.HasPrefix(rel, "/") || strings.Contains(rel, ":") || strings.Contains(rel, "\x00") {
		return "", false
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", false
	}
	rootClean := filepath.Clean(root)
	abs := filepath.Join(rootClean, clean)
	prefix := rootClean + string(filepath.Separator)
	if !strings.HasPrefix(abs, prefix) {
		return "", false
	}
	return abs, true
}

// reportStaticRoots 列出 /static 路由对应的磁盘目录（router.Static("/static", "./web/static")）。
func reportStaticRoots() []string {
	var roots []string
	seen := map[string]bool{}
	add := func(p string) {
		if p == "" {
			return
		}
		abs, err := filepath.Abs(p)
		if err != nil || seen[abs] {
			return
		}
		if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
			return
		}
		seen[abs] = true
		roots = append(roots, abs)
	}
	if wd, err := os.Getwd(); err == nil {
		add(filepath.Join(wd, "web", "static"))
	}
	if exe, err := os.Executable(); err == nil {
		add(filepath.Join(filepath.Dir(exe), "web", "static"))
	}
	return roots
}

// reportStaticAbs 将已发布报告正文里的 /static/reports/... 引用解析到 web/static/reports/... 的实际文件。
func reportStaticAbs(ref string) (string, bool) {
	rel := strings.TrimSpace(strings.ReplaceAll(ref, "\\", "/"))
	rel = strings.TrimPrefix(rel, "/")
	if !strings.HasPrefix(rel, "static/reports/") {
		return "", false
	}
	rel = strings.TrimPrefix(rel, "static/")
	for _, root := range reportStaticRoots() {
		abs, ok := workspaceAbsUnderRoot(root, rel)
		if !ok {
			continue
		}
		if fi, err := os.Stat(abs); err == nil && !fi.IsDir() {
			return abs, true
		}
	}
	return "", false
}

func readWorkspaceImage(abs string) ([]byte, string, error) {
	ext := strings.ToLower(filepath.Ext(abs))
	mime, ok := imageExts[ext]
	if !ok {
		return nil, "", fmt.Errorf("不支持的图片格式")
	}
	fi, err := os.Stat(abs)
	if err != nil || fi.IsDir() {
		return nil, "", fmt.Errorf("图片不存在")
	}
	if fi.Size() <= 0 || fi.Size() > edusrcMaxImageBytes {
		return nil, "", fmt.Errorf("图片大小超出限制")
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, "", err
	}
	return data, mime, nil
}

// collectReportImages 收集报告正文引用的图片（工作区相对路径及 /static/reports/... 已发布静态资源），
// 并在正文没有任何本地图片引用时自动补充 shots/ 下的截图。
func collectReportImages(cfg *config.Config, report *database.Report, content string) (string, []edusrc.ImageUpload, []string) {
	if report == nil {
		return content, nil, nil
	}
	root, err := reportEnsureWorkspace(cfg, report.ProjectID, report.ConversationID)
	if err != nil {
		return content, nil, nil
	}
	var (
		images []edusrc.ImageUpload
		notes  []string
		seen   = map[string]bool{}
	)
	refs := findImagesInMarkdown(content)
	// 也尝试处理 Markdown 中直接出现的 workspace 相对路径（如 shots/xxx.png）。
	if len(refs) == 0 {
		for _, line := range strings.Split(content, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || isRemoteRef(trimmed) {
				continue
			}
			if hasImageExt(trimmed) && len(refs) < edusrcMaxImages {
				refs = append(refs, trimmed)
			}
		}
	}
	for _, ref := range refs {
		if len(images) >= edusrcMaxImages {
			notes = append(notes, "图片数量超过上限，多余图片未上传")
			break
		}
		clean := cleanLocalImageRef(ref)
		abs, ok := workspaceAbsUnderRoot(root, clean)
		if !ok {
			// 报告正文引用的是平台静态资源（/static/reports/<slug>/<file>），
			// 需从 web/static/reports/... 读取，才能上传后替换回报告正文里的图片地址。
			abs, ok = reportStaticAbs(clean)
		}
		if !ok {
			notes = append(notes, "跳过工作区与静态目录之外的图片引用: "+truncateRunes(ref, 120))
			continue
		}
		if seen[abs] {
			continue
		}
		data, mime, err := readWorkspaceImage(abs)
		if err != nil {
			notes = append(notes, "图片不可用（"+err.Error()+"）: "+truncateRunes(ref, 120))
			continue
		}
		seen[abs] = true
		images = append(images, edusrc.ImageUpload{
			Ref:      ref,
			Filename: filepath.Base(abs),
			Mime:     mime,
			Data:     data,
		})
	}
	if len(images) == 0 {
		// 自动补充工作区 shots/ 目录下的截图。
		var files []string
		for _, dir := range []string{filepath.Join(root, "shots"), root} {
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				ext := strings.ToLower(filepath.Ext(e.Name()))
				if _, ok := imageExts[ext]; ok {
					rel, rerr := filepath.Rel(root, filepath.Join(dir, e.Name()))
					if rerr == nil {
						files = append(files, filepath.ToSlash(rel))
					}
				}
			}
			if len(files) > 0 {
				break
			}
		}
		sort.Strings(files)
		if len(files) > edusrcMaxAutoImages {
			files = files[:edusrcMaxAutoImages]
		}
		var autoBlock strings.Builder
		for _, rel := range files {
			abs, ok := workspaceAbsUnderRoot(root, rel)
			if !ok {
				continue
			}
			data, mime, err := readWorkspaceImage(abs)
			if err != nil {
				continue
			}
			seen[abs] = true
			images = append(images, edusrc.ImageUpload{
				Ref:      rel,
				Filename: filepath.Base(abs),
				Mime:     mime,
				Data:     data,
			})
			autoBlock.WriteString("\n\n![证据截图](")
			autoBlock.WriteString(rel)
			autoBlock.WriteString(")\n")
		}
		if autoBlock.Len() > 0 {
			content = strings.TrimRight(content, "\n") + autoBlock.String()
			notes = append(notes, fmt.Sprintf("报告中未发现本地图片引用，已自动附加工作区 %d 张截图", len(images)))
		}
	}
	return content, images, notes
}

func hasImageExt(s string) bool {
	_, ok := imageExts[strings.ToLower(filepath.Ext(s))]
	return ok
}

// prefillImage 描述预填时发现的本地图片。
type prefillImage struct {
	Ref      string `json:"ref"`
	Filename string `json:"filename"`
	Size     int    `json:"size"`
}

type prefillResponse struct {
	ReportID      string                       `json:"report_id"`
	Title         string                       `json:"title"`
	Category      string                       `json:"category"`
	CategoryLabel string                       `json:"category_label"`
	Level         string                       `json:"level"`
	LevelLabel    string                       `json:"level_label"`
	URLText       string                       `json:"url_text"`
	Content       string                       `json:"content"`
	Username      string                       `json:"username"`
	Password      string                       `json:"password"`
	Credentials   bool                         `json:"credentials"`
	Images        []prefillImage               `json:"images"`
	Notes         []string                     `json:"notes"`
	Attachments   []*database.ReportAttachment `json:"attachments"`
	DefaultAttach string                       `json:"default_attachment_id"`
	FilenameHint  string                       `json:"filename_hint"`
}

// Prefill GET /api/edusrc/prefill?report_id=xxx
func (h *EdusrcHandler) Prefill(c *gin.Context) {
	if !h.available() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "eduSRC 模块未初始化"})
		return
	}
	uid, _ := edusrcCaller(c, "report:submit")
	_, scope := edusrcCaller(c, "report:read")
	reportID := strings.TrimSpace(c.Query("report_id"))
	if reportID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "缺少 report_id"})
		return
	}
	report, err := h.db.GetReport(reportID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取报告失败"})
		return
	}
	if report == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "报告不存在"})
		return
	}
	if scope != database.RBACScopeAll && !h.db.UserCanAccessReport(uid, scope, report.ID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该报告"})
		return
	}
	content := report.Content
	content, images, notes := collectReportImages(h.cfg, report, content)
	title := strings.TrimSpace(report.Title)
	if title == "" {
		title = "漏洞报告"
	}
	if utf8.RuneCountInString(title) > 256 {
		title = string([]rune(title)[:256])
	}
	vulnType := ""
	targets := ""
	if report.VulnerabilityID != "" {
		if v, err := h.db.GetVulnerability(report.VulnerabilityID); err == nil && v != nil {
			vulnType = v.Type
			targets = v.Target
			var parts []string
			for _, t := range v.Targets {
				if s := firstNonEmptyString(t.Raw, t.Host, t.Domain); s != "" {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				targets += "\n" + strings.Join(parts, "\n")
			}
			if strings.TrimSpace(content) == "" {
				content = strings.Join([]string{v.Title, v.Description, v.ReproSteps, v.Evidence}, "\n")
			}
			if report.Title == "" || strings.HasPrefix(report.Title, "漏洞报告") {
				if strings.TrimSpace(v.Title) != "" {
					title = truncateRunes(v.Title, 256)
				}
			}
		}
	}
	cat := edusrc.MapCategory(vulnType, title, content)
	lvl := "medium"
	if report.VulnerabilityID != "" {
		if v, err := h.db.GetVulnerability(report.VulnerabilityID); err == nil && v != nil {
			lvl = edusrc.MapLevel(v.Severity)
		}
	}
	urls := edusrc.ExtractURLs(targets, content, report.Title)
	user, pass := edusrc.ExtractCredentialsHint(content)
	atts, err := h.db.ListReportAttachments(report.ID)
	if err != nil || atts == nil {
		atts = []*database.ReportAttachment{}
	}
	defaultAtt := ""
	var allowedAtts []*database.ReportAttachment
	for _, a := range atts {
		ext := strings.ToLower(filepath.Ext(a.Filename))
		if ext == ".txt" || ext == ".py" {
			allowedAtts = append(allowedAtts, a)
			if defaultAtt == "" {
				defaultAtt = a.ID
			}
		}
	}
	pimgs := make([]prefillImage, 0, len(images))
	for _, img := range images {
		pimgs = append(pimgs, prefillImage{Ref: img.Ref, Filename: img.Filename, Size: len(img.Data)})
	}
	c.JSON(http.StatusOK, prefillResponse{
		ReportID:      report.ID,
		Title:         title,
		Category:      cat,
		CategoryLabel: edusrc.CategoryLabel(cat),
		Level:         lvl,
		LevelLabel:    edusrc.LevelLabel(lvl),
		URLText:       strings.Join(urls, "\n"),
		Content:       content,
		Username:      user,
		Password:      pass,
		Credentials:   user != "" || pass != "",
		Images:        pimgs,
		Notes:         notes,
		Attachments:   allowedAtts,
		DefaultAttach: defaultAtt,
		FilenameHint:  truncateRunes(title, 80),
	})
}

// ---------- 演练 / 提交 ----------

type edusrcActionRequest struct {
	Mode         string `json:"mode"`
	Confirm      bool   `json:"confirm"`
	ReportID     string `json:"report_id"`
	Title        string `json:"title"`
	Category     string `json:"category"`
	Level        string `json:"level"`
	FirmID       string `json:"firm_id"`
	FirmName     string `json:"firm_name"`
	CompanyID    string `json:"company_id"`
	CompanyName  string `json:"company_name"`
	Network      string `json:"network"`
	Credentials  bool   `json:"credentials"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	URLText      string `json:"url_text"`
	Content      string `json:"content"`
	AttachmentID string `json:"attachment_id"`
	SkipAttach   bool   `json:"skip_attachment"`
	SkipImages   bool   `json:"skip_images"`
}

func validOption(value string, options []edusrc.Option) bool {
	for _, o := range options {
		if o.Value == value {
			return true
		}
	}
	return false
}

func isDigits(s string) bool {
	if s == "" || len(s) > 16 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (h *EdusrcHandler) buildSubmitRequest(c *gin.Context, uid, scope string, payload *edusrcActionRequest) (*edusrc.SubmitRequest, *database.Report, int, error) {
	mode := strings.ToLower(strings.TrimSpace(payload.Mode))
	if !edusrcMode[mode] {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("不支持的执行模式")
	}
	payload.Title = strings.TrimSpace(payload.Title)
	payload.Category = strings.TrimSpace(payload.Category)
	payload.Level = strings.TrimSpace(payload.Level)
	payload.FirmID = strings.TrimSpace(payload.FirmID)
	payload.FirmName = strings.TrimSpace(payload.FirmName)
	payload.CompanyID = strings.TrimSpace(payload.CompanyID)
	payload.CompanyName = strings.TrimSpace(payload.CompanyName)
	payload.Network = strings.ToLower(strings.TrimSpace(payload.Network))
	payload.ReportID = strings.TrimSpace(payload.ReportID)
	payload.AttachmentID = strings.TrimSpace(payload.AttachmentID)
	payload.Username = strings.TrimSpace(payload.Username)

	if payload.Title == "" {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("标题不能为空")
	}
	if utf8.RuneCountInString(payload.Title) > 256 {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("标题不能超过 256 个字符")
	}
	if !validOption(payload.Category, edusrc.CategoryOptions()) {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("请选择有效的漏洞分类")
	}
	if !validOption(payload.Level, edusrc.LevelOptions()) {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("请选择有效的危害等级")
	}
	if !isDigits(payload.FirmID) {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("请先搜索并选择所属单位（厂商）")
	}
	if payload.CompanyID != "" && !isDigits(payload.CompanyID) {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("厂商/公司 ID 无效")
	}
	if payload.Network == "" {
		payload.Network = "internet"
	}
	if payload.Network != "internet" && payload.Network != "intranet" {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("网络类型无效")
	}
	if payload.Credentials {
		if payload.Username == "" || strings.TrimSpace(payload.Password) == "" {
			return nil, nil, http.StatusBadRequest, fmt.Errorf("已选择需要账号密码，请填写受影响系统的账号和密码")
		}
		if utf8.RuneCountInString(payload.Username) > 64 || utf8.RuneCountInString(payload.Password) > 64 {
			return nil, nil, http.StatusBadRequest, fmt.Errorf("账号或密码不能超过 64 个字符")
		}
	} else {
		payload.Username = ""
		payload.Password = ""
	}
	if len(payload.Content) > edusrcContentMaxBytes {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("报告正文过大（最大 4MB）")
	}

	var report *database.Report
	if payload.ReportID != "" {
		r, err := h.db.GetReport(payload.ReportID)
		if err != nil {
			return nil, nil, http.StatusInternalServerError, fmt.Errorf("读取报告失败")
		}
		if r == nil {
			return nil, nil, http.StatusNotFound, fmt.Errorf("关联的报告不存在")
		}
		if scope != database.RBACScopeAll && !h.db.UserCanAccessReport(uid, scope, r.ID) {
			return nil, nil, http.StatusForbidden, fmt.Errorf("无权访问该报告")
		}
		report = r
	}
	content := payload.Content
	if strings.TrimSpace(content) == "" && report != nil {
		content = report.Content
	}
	if strings.TrimSpace(content) == "" {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("报告正文不能为空")
	}
	if len(content) > edusrcContentMaxBytes {
		return nil, nil, http.StatusBadRequest, fmt.Errorf("报告正文过大（最大 4MB）")
	}

	var images []edusrc.ImageUpload
	if report != nil && !payload.SkipImages {
		content, images, _ = collectReportImages(h.cfg, report, content)
	}

	attachmentPath := ""
	attachmentName := ""
	if !payload.SkipAttach {
		var att *database.ReportAttachment
		if report != nil {
			if payload.AttachmentID != "" {
				a, err := h.db.GetReportAttachment(report.ID, payload.AttachmentID)
				if err != nil || a == nil {
					return nil, nil, http.StatusBadRequest, fmt.Errorf("选择的报告附件不存在")
				}
				att = a
			} else if atts, err := h.db.ListReportAttachments(report.ID); err == nil {
				for _, a := range atts {
					ext := strings.ToLower(filepath.Ext(a.Filename))
					if ext == ".txt" || ext == ".py" {
						att = a
						break
					}
				}
			}
		}
		if att != nil {
			abs, ok := h.reportAttachmentAbs(report, att)
			if !ok {
				return nil, nil, http.StatusBadRequest, fmt.Errorf("附件路径无效")
			}
			if _, err := os.Stat(abs); err != nil {
				return nil, nil, http.StatusBadRequest, fmt.Errorf("附件文件不存在，请重新上传")
			}
			attachmentPath = abs
			attachmentName = att.Filename
		}
	}

	cookies, _, err := h.loadCookies(uid)
	if err != nil {
		return nil, nil, http.StatusBadRequest, err
	}

	urlText := strings.TrimSpace(payload.URLText)
	if urlText == "" {
		urls := edusrc.ExtractURLs(content)
		urlText = strings.Join(urls, "\n")
	} else {
		// 规范化为每行一个 URL。
		lines := strings.Split(strings.ReplaceAll(urlText, "\r\n", "\n"), "\n")
		var clean []string
		seen := map[string]bool{}
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || seen[line] {
				continue
			}
			if utf8.RuneCountInString(line) > 2048 {
				return nil, nil, http.StatusBadRequest, fmt.Errorf("URL 过长：%s", truncateRunes(line, 60))
			}
			seen[line] = true
			clean = append(clean, line)
		}
		urlText = strings.Join(clean, "\n")
	}

	req := &edusrc.SubmitRequest{
		Mode:           mode,
		ReportID:       payload.ReportID,
		Title:          payload.Title,
		Category:       payload.Category,
		Level:          payload.Level,
		FirmID:         payload.FirmID,
		FirmName:       payload.FirmName,
		CompanyID:      payload.CompanyID,
		CompanyName:    payload.CompanyName,
		Network:        payload.Network,
		Credentials:    payload.Credentials,
		Username:       payload.Username,
		Password:       payload.Password,
		URLText:        urlText,
		Content:        content,
		AttachmentPath: attachmentPath,
		AttachmentName: attachmentName,
		Images:         images,
		Cookies:        cookies,
	}
	return req, report, http.StatusOK, nil
}

func (h *EdusrcHandler) reportAttachmentAbs(report *database.Report, att *database.ReportAttachment) (string, bool) {
	if report == nil || att == nil {
		return "", false
	}
	rel, ok := safeReportRelativePath(att.StoredPath)
	if !ok {
		return "", false
	}
	root, err := reportEnsureWorkspace(h.cfg, report.ProjectID, report.ConversationID)
	if err != nil {
		return "", false
	}
	abs, ok := workspaceAbsUnderRoot(root, rel)
	if !ok {
		return "", false
	}
	return abs, true
}

// Preview POST /api/edusrc/preview
func (h *EdusrcHandler) Preview(c *gin.Context) {
	h.runAction(c, "preview")
}

// Submit POST /api/edusrc/submit
func (h *EdusrcHandler) Submit(c *gin.Context) {
	h.runAction(c, "submit")
}

func (h *EdusrcHandler) runAction(c *gin.Context, routeMode string) {
	if !h.available() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "eduSRC 模块未初始化"})
		return
	}
	uid, scope := edusrcCaller(c, "report:submit")
	var payload edusrcActionRequest
	if err := c.ShouldBindJSON(&payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数无效"})
		return
	}
	if strings.TrimSpace(payload.Mode) == "" {
		payload.Mode = routeMode
	}
	mode := strings.ToLower(strings.TrimSpace(payload.Mode))
	if mode != routeMode {
		c.JSON(http.StatusBadRequest, gin.H{"error": "执行模式与接口不匹配"})
		return
	}
	if routeMode == "submit" {
		if !payload.Confirm {
			c.JSON(http.StatusBadRequest, gin.H{"error": "真实提交前必须确认（confirm=true），否则请使用演练预览"})
			return
		}
		if os.Getenv("EDUSRC_SUBMIT_DISABLED") == "1" {
			c.JSON(http.StatusForbidden, gin.H{"error": "当前环境已禁用 eduSRC 真实提交（EDUSRC_SUBMIT_DISABLED=1）"})
			return
		}
	}
	req, report, status, err := h.buildSubmitRequest(c, uid, scope, &payload)
	if err != nil {
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}

	sub := &database.EduSRCSubmission{
		ID:        uuid.New().String(),
		ReportID:  payload.ReportID,
		Mode:      mode,
		Status:    "running",
		Title:     req.Title,
		CreatedBy: uid,
	}
	if err := h.db.CreateEduSRCSubmission(sub); err != nil {
		h.logger.Error("创建 eduSRC 提交记录失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建提交记录失败"})
		return
	}
	actionName := mode
	startErr := h.mgr.StartAction(actionName, func(ctx context.Context) (interface{}, error) {
		res, subErr := h.mgr.Submit(ctx, req)
		// 无论成功失败都尝试刷新保存会话 cookies。
		if res != nil && len(res.Cookies) > 0 {
			if raw, merr := json.Marshal(res.Cookies); merr == nil {
				if enc, eerr := h.enc.Encrypt(string(raw)); eerr == nil {
					_ = h.db.UpdateEduSRCAccountCookies(uid, enc)
				}
			}
		}
		screenshot := ""
		if res != nil {
			screenshot = res.ScreenshotFile
		}
		if subErr != nil {
			sub.Status = "failed"
			if res == nil {
				res = &edusrc.SubmitResult{Mode: mode, Message: subErr.Error()}
			} else if strings.TrimSpace(res.Message) == "" {
				res.Message = subErr.Error()
			}
		} else if res != nil && res.Success {
			sub.Status = "success"
		} else {
			sub.Status = "failed"
		}
		if b, merr := json.Marshal(res); merr == nil {
			sub.ResultJSON = string(b)
		}
		sub.ScreenshotPath = screenshot
		if uerr := h.db.UpdateEduSRCSubmission(sub); uerr != nil {
			h.logger.Warn("更新 eduSRC 提交记录失败", zap.Error(uerr))
		}
		if subErr != nil {
			return res, subErr
		}
		return res, nil
	})
	if startErr != nil {
		sub.Status = "failed"
		sub.ResultJSON = fmt.Sprintf(`{"error":%q}`, startErr.Error())
		_ = h.db.UpdateEduSRCSubmission(sub)
		if startErr == edusrc.ErrBusy {
			c.JSON(http.StatusConflict, gin.H{"error": "已有自动化任务正在运行，请稍候或先停止当前任务", "submission_id": sub.ID})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": startErr.Error()})
		return
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "edusrc", mode, map[bool]string{true: "启动 eduSRC 真实提交", false: "启动 eduSRC 演练预览"}[mode == "submit"], "edusrc_submission", sub.ID, map[string]interface{}{
			"report_id": payload.ReportID, "title": req.Title, "images": len(req.Images), "attachment": req.AttachmentName,
		})
	}
	reportID := ""
	if report != nil {
		reportID = report.ID
	}
	c.JSON(http.StatusAccepted, gin.H{
		"started":       true,
		"action":        actionName,
		"mode":          mode,
		"submission_id": sub.ID,
		"report_id":     reportID,
		"images_count":  len(req.Images),
		"attachment":    req.AttachmentName,
	})
}

// ListSubmissions GET /api/edusrc/submissions
func (h *EdusrcHandler) ListSubmissions(c *gin.Context) {
	if !h.available() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "eduSRC 模块未初始化"})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "20"))
	items, err := h.db.ListEduSRCSubmissions(limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取提交记录失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"submissions": items})
}

// SubmissionScreenshot GET /api/edusrc/submissions/:id/screenshot
func (h *EdusrcHandler) SubmissionScreenshot(c *gin.Context) {
	if !h.available() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "eduSRC 模块未初始化"})
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	items, err := h.db.ListEduSRCSubmissions(200)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取提交记录失败"})
		return
	}
	var target *database.EduSRCSubmission
	for _, s := range items {
		if s.ID == id {
			target = s
			break
		}
	}
	if target == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "提交记录不存在"})
		return
	}
	name := strings.TrimSpace(target.ScreenshotPath)
	if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
		c.JSON(http.StatusNotFound, gin.H{"error": "截图不存在"})
		return
	}
	ext := strings.ToLower(filepath.Ext(name))
	contentType := "image/jpeg"
	if ext == ".png" {
		contentType = "image/png"
	} else if ext != ".jpg" && ext != ".jpeg" {
		c.JSON(http.StatusNotFound, gin.H{"error": "截图不存在"})
		return
	}
	dir := h.mgr.ScreenshotsDir()
	abs := filepath.Join(dir, name)
	prefix := filepath.Clean(dir) + string(filepath.Separator)
	if !strings.HasPrefix(filepath.Clean(abs), prefix) {
		c.JSON(http.StatusNotFound, gin.H{"error": "截图不存在"})
		return
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "截图不存在"})
		return
	}
	c.Header("Cache-Control", "private, max-age=60")
	c.Data(http.StatusOK, contentType, data)
}
