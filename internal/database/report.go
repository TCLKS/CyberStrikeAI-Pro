package database

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Report 漏洞报告元数据与正文。
type Report struct {
	ID                   string    `json:"id"`
	VulnerabilityID      string    `json:"vulnerability_id"`
	ProjectID            string    `json:"project_id"`
	ConversationID       string    `json:"conversation_id"`
	Title                string    `json:"title"`
	FilePath             string    `json:"file_path"`
	Format               string    `json:"format"`
	Status               string    `json:"status"` // generating | ready | failed | draft
	Source               string    `json:"source"` // generated | manual
	Content              string    `json:"content,omitempty"`
	MetaJSON             string    `json:"meta_json,omitempty"`
	CreatedBy            string    `json:"created_by,omitempty"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
	VulnerabilityTitle   string    `json:"vulnerability_title,omitempty"`
	VulnerabilitySeverity string   `json:"vulnerability_severity,omitempty"`
	VulnerabilityStatus  string    `json:"vulnerability_status,omitempty"`
	ProjectName          string    `json:"project_name,omitempty"`
	AttachmentCount      int       `json:"attachment_count"`
}

// ReportAttachment 报告附件（如 eduSRC 提交用的 txt/py 附件）。
type ReportAttachment struct {
	ID         string    `json:"id"`
	ReportID   string    `json:"report_id"`
	Filename   string    `json:"filename"`
	StoredPath string    `json:"stored_path"`
	SizeBytes  int64     `json:"size_bytes"`
	CreatedAt  time.Time `json:"created_at"`
}

// ReportListFilter 报告列表筛选条件。
type ReportListFilter struct {
	Query           string
	Status          string
	ProjectID       string
	VulnerabilityID string
	Source          string
	CreatedBy       string
}

// ReportStats 报告统计。
type ReportStats struct {
	Total             int `json:"total"`
	Ready             int `json:"ready"`
	Generating        int `json:"generating"`
	Failed            int `json:"failed"`
	Draft             int `json:"draft"`
	LinkedVulnerability int `json:"linked_vulnerability"`
}

// EduSRCAccount eduSRC 账号绑定（密码与 cookies 均为加密后的密文）。
type EduSRCAccount struct {
	ID           string     `json:"id"`
	UserID       string     `json:"user_id"`
	Username     string     `json:"username"`
	PasswordEnc  string     `json:"password_enc,omitempty"`
	CookiesEnc   string     `json:"cookies_enc,omitempty"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
	LastLoginOK  bool       `json:"last_login_ok"`
	LastError    string     `json:"last_error,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// EduSRCSubmission eduSRC 提交记录（preview 为演练拦截提交，submit 为真实提交）。
type EduSRCSubmission struct {
	ID             string    `json:"id"`
	ReportID       string    `json:"report_id"`
	Mode           string    `json:"mode"`   // preview | submit
	Status         string    `json:"status"` // running | success | failed
	Title          string    `json:"title"`
	ResultJSON     string    `json:"result_json,omitempty"`
	ScreenshotPath string    `json:"screenshot_path,omitempty"`
	CreatedBy      string    `json:"created_by,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

const reportSelectColumns = `r.id, COALESCE(r.vulnerability_id,''), COALESCE(r.project_id,''), COALESCE(r.conversation_id,''),
	COALESCE(r.title,''), COALESCE(r.file_path,''), COALESCE(r.format,'md'), COALESCE(r.status,'ready'), COALESCE(r.source,'manual'),
	COALESCE(r.meta_json,'{}'), COALESCE(r.created_by,''), r.created_at, r.updated_at,
	COALESCE(v.title,''), COALESCE(v.severity,''), COALESCE(v.status,''), COALESCE(p.name,''),
	(SELECT COUNT(*) FROM report_attachments a WHERE a.report_id = r.id)`

func scanReport(scanner interface{ Scan(...interface{}) error }, withContent bool) (*Report, error) {
	var r Report
	var createdAt, updatedAt string
	dests := []interface{}{
		&r.ID, &r.VulnerabilityID, &r.ProjectID, &r.ConversationID,
		&r.Title, &r.FilePath, &r.Format, &r.Status, &r.Source,
		&r.MetaJSON, &r.CreatedBy, &createdAt, &updatedAt,
		&r.VulnerabilityTitle, &r.VulnerabilitySeverity, &r.VulnerabilityStatus, &r.ProjectName,
		&r.AttachmentCount,
	}
	if withContent {
		dests = append(dests, &r.Content)
	}
	if err := scanner.Scan(dests...); err != nil {
		return nil, err
	}
	r.CreatedAt = parseDBTime(createdAt)
	r.UpdatedAt = parseDBTime(updatedAt)
	return &r, nil
}

// CreateReport 新增报告记录。
func (db *DB) CreateReport(r *Report) error {
	if r == nil {
		return fmt.Errorf("报告不能为空")
	}
	if strings.TrimSpace(r.ID) == "" {
		r.ID = uuid.New().String()
	}
	if strings.TrimSpace(r.Format) == "" {
		r.Format = "md"
	}
	if strings.TrimSpace(r.Status) == "" {
		r.Status = "ready"
	}
	if strings.TrimSpace(r.Source) == "" {
		r.Source = "manual"
	}
	if strings.TrimSpace(r.MetaJSON) == "" {
		r.MetaJSON = "{}"
	}
	now := time.Now()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	_, err := db.Exec(`INSERT INTO reports
		(id, vulnerability_id, project_id, conversation_id, title, file_path, format, status, source, content, meta_json, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.VulnerabilityID, r.ProjectID, r.ConversationID, r.Title, r.FilePath, r.Format, r.Status, r.Source,
		r.Content, r.MetaJSON, r.CreatedBy, formatSQLiteUTC(r.CreatedAt), formatSQLiteUTC(r.UpdatedAt))
	if err != nil {
		return fmt.Errorf("创建报告失败: %w", err)
	}
	return nil
}

// GetReport 按 ID 获取报告（含正文）。
func (db *DB) GetReport(id string) (*Report, error) {
	query := `SELECT ` + reportSelectColumns + `, COALESCE(r.content,'')
		FROM reports r
		LEFT JOIN vulnerabilities v ON v.id = r.vulnerability_id AND r.vulnerability_id != ''
		LEFT JOIN projects p ON p.id = r.project_id AND r.project_id != ''
		WHERE r.id = ?`
	r, err := scanReport(db.QueryRow(query, strings.TrimSpace(id)), true)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("获取报告失败: %w", err)
	}
	return r, nil
}

// UpdateReport 更新报告可编辑字段。
func (db *DB) UpdateReport(r *Report) error {
	if r == nil || strings.TrimSpace(r.ID) == "" {
		return fmt.Errorf("报告 ID 不能为空")
	}
	r.UpdatedAt = time.Now()
	_, err := db.Exec(`UPDATE reports SET
		title = ?, content = ?, status = ?, project_id = ?, vulnerability_id = ?, conversation_id = ?,
		file_path = ?, meta_json = ?, updated_at = ?
		WHERE id = ?`,
		r.Title, r.Content, r.Status, r.ProjectID, r.VulnerabilityID, r.ConversationID,
		r.FilePath, r.MetaJSON, formatSQLiteUTC(r.UpdatedAt), r.ID)
	if err != nil {
		return fmt.Errorf("更新报告失败: %w", err)
	}
	return nil
}

// DeleteReport 删除报告记录（附件行同步删除，由调用方清理磁盘文件）。
func (db *DB) DeleteReport(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("报告 ID 不能为空")
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM report_attachments WHERE report_id = ?`, id); err != nil {
		return fmt.Errorf("删除报告附件记录失败: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM reports WHERE id = ?`, id); err != nil {
		return fmt.Errorf("删除报告失败: %w", err)
	}
	return tx.Commit()
}

func appendReportListFilters(query string, args []interface{}, filter ReportListFilter) (string, []interface{}) {
	if q := strings.TrimSpace(filter.Query); q != "" {
		pattern := escapeVulnerabilityLikePattern(q)
		query += ` AND (r.title LIKE ? ESCAPE '\' OR r.content LIKE ? ESCAPE '\' OR r.id LIKE ? ESCAPE '\'
			OR COALESCE(v.title,'') LIKE ? ESCAPE '\' OR COALESCE(p.name,'') LIKE ? ESCAPE '\')`
		args = append(args, pattern, pattern, pattern, pattern, pattern)
	}
	if s := strings.TrimSpace(filter.Status); s != "" {
		query += " AND r.status = ?"
		args = append(args, s)
	}
	if s := strings.TrimSpace(filter.ProjectID); s != "" {
		query += " AND r.project_id = ?"
		args = append(args, s)
	}
	if s := strings.TrimSpace(filter.VulnerabilityID); s != "" {
		query += " AND r.vulnerability_id = ?"
		args = append(args, s)
	}
	if s := strings.TrimSpace(filter.Source); s != "" {
		query += " AND r.source = ?"
		args = append(args, s)
	}
	if s := strings.TrimSpace(filter.CreatedBy); s != "" {
		query += " AND r.created_by = ?"
		args = append(args, s)
	}
	return query, args
}

// canAccessReport 判定用户是否有权访问某条报告。
func (db *DB) canAccessReport(userID, scope string, r *Report) bool {
	if r == nil {
		return false
	}
	if scope == RBACScopeAll {
		return true
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return false
	}
	if r.CreatedBy != "" && r.CreatedBy == userID {
		return true
	}
	if r.ProjectID != "" && db.UserCanAccessResource(userID, scope, "project", r.ProjectID) {
		return true
	}
	if r.VulnerabilityID != "" && db.UserCanAccessResource(userID, scope, "vulnerability", r.VulnerabilityID) {
		return true
	}
	var n int
	err := db.QueryRow(`SELECT COUNT(*) FROM rbac_resource_assignments WHERE user_id = ? AND resource_type = 'report' AND resource_id = ?`, userID, r.ID).Scan(&n)
	return err == nil && n > 0
}

// UserCanAccessReport 判断用户是否有权访问指定报告。
func (db *DB) UserCanAccessReport(userID, scope, reportID string) bool {
	reportID = strings.TrimSpace(reportID)
	if reportID == "" {
		return false
	}
	if scope == RBACScopeAll {
		return true
	}
	var r Report
	err := db.QueryRow(`SELECT id, COALESCE(project_id,''), COALESCE(vulnerability_id,''), COALESCE(created_by,'') FROM reports WHERE id = ?`, reportID).
		Scan(&r.ID, &r.ProjectID, &r.VulnerabilityID, &r.CreatedBy)
	if err != nil {
		return false
	}
	return db.canAccessReport(userID, scope, &r)
}

func (db *DB) queryReportsWithContent(filter ReportListFilter, withContent bool) ([]*Report, error) {
	query := `SELECT ` + reportSelectColumns
	if withContent {
		query += `, COALESCE(r.content,'')`
	}
	query += `
		FROM reports r
		LEFT JOIN vulnerabilities v ON v.id = r.vulnerability_id AND r.vulnerability_id != ''
		LEFT JOIN projects p ON p.id = r.project_id AND r.project_id != ''
		WHERE 1=1`
	args := []interface{}{}
	query, args = appendReportListFilters(query, args, filter)
	query += " ORDER BY r.updated_at DESC, r.created_at DESC"
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("列出报告失败: %w", err)
	}
	defer rows.Close()
	var out []*Report
	for rows.Next() {
		r, err := scanReport(rows, withContent)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListReports 分页列出用户可访问的报告（不含正文）。
func (db *DB) ListReports(filter ReportListFilter, limit, offset int, userID, scope string) ([]*Report, int, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	all, err := db.queryReportsWithContent(filter, false)
	if err != nil {
		return nil, 0, err
	}
	if scope != RBACScopeAll && strings.TrimSpace(userID) != "" {
		filtered := make([]*Report, 0, len(all))
		for _, r := range all {
			if db.canAccessReport(userID, scope, r) {
				filtered = append(filtered, r)
			}
		}
		all = filtered
	}
	total := len(all)
	if offset >= total {
		return []*Report{}, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return all[offset:end], total, nil
}

// StatsForAccess 统计用户可访问报告的分布。
func (db *DB) StatsForAccess(filter ReportListFilter, userID, scope string) (*ReportStats, error) {
	all, err := db.queryReportsWithContent(filter, false)
	if err != nil {
		return nil, err
	}
	stats := &ReportStats{}
	seenVuln := map[string]struct{}{}
	for _, r := range all {
		if scope != RBACScopeAll && strings.TrimSpace(userID) != "" && !db.canAccessReport(userID, scope, r) {
			continue
		}
		stats.Total++
		switch r.Status {
		case "ready":
			stats.Ready++
		case "generating":
			stats.Generating++
		case "failed":
			stats.Failed++
		case "draft":
			stats.Draft++
		}
		if r.VulnerabilityID != "" {
			seenVuln[r.VulnerabilityID] = struct{}{}
		}
	}
	stats.LinkedVulnerability = len(seenVuln)
	return stats, nil
}

// AddReportAttachment 新增报告附件记录。
func (db *DB) AddReportAttachment(a *ReportAttachment) error {
	if a == nil {
		return fmt.Errorf("附件不能为空")
	}
	if strings.TrimSpace(a.ID) == "" {
		a.ID = uuid.New().String()
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now()
	}
	_, err := db.Exec(`INSERT INTO report_attachments (id, report_id, filename, stored_path, size_bytes, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		a.ID, a.ReportID, a.Filename, a.StoredPath, a.SizeBytes, formatSQLiteUTC(a.CreatedAt))
	if err != nil {
		return fmt.Errorf("保存附件记录失败: %w", err)
	}
	return nil
}

// ListReportAttachments 列出报告附件。
func (db *DB) ListReportAttachments(reportID string) ([]*ReportAttachment, error) {
	rows, err := db.Query(`SELECT id, report_id, filename, stored_path, size_bytes, created_at
		FROM report_attachments WHERE report_id = ? ORDER BY created_at ASC`, strings.TrimSpace(reportID))
	if err != nil {
		return nil, fmt.Errorf("列出附件失败: %w", err)
	}
	defer rows.Close()
	out := []*ReportAttachment{}
	for rows.Next() {
		var a ReportAttachment
		var createdAt string
		if err := rows.Scan(&a.ID, &a.ReportID, &a.Filename, &a.StoredPath, &a.SizeBytes, &createdAt); err != nil {
			return nil, err
		}
		a.CreatedAt = parseDBTime(createdAt)
		out = append(out, &a)
	}
	return out, rows.Err()
}

// GetReportAttachment 获取单条附件。
func (db *DB) GetReportAttachment(reportID, attachmentID string) (*ReportAttachment, error) {
	var a ReportAttachment
	var createdAt string
	err := db.QueryRow(`SELECT id, report_id, filename, stored_path, size_bytes, created_at
		FROM report_attachments WHERE report_id = ? AND id = ?`, strings.TrimSpace(reportID), strings.TrimSpace(attachmentID)).
		Scan(&a.ID, &a.ReportID, &a.Filename, &a.StoredPath, &a.SizeBytes, &createdAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("获取附件失败: %w", err)
	}
	a.CreatedAt = parseDBTime(createdAt)
	return &a, nil
}

// DeleteReportAttachment 删除单条附件记录。
func (db *DB) DeleteReportAttachment(reportID, attachmentID string) error {
	_, err := db.Exec(`DELETE FROM report_attachments WHERE report_id = ? AND id = ?`, strings.TrimSpace(reportID), strings.TrimSpace(attachmentID))
	if err != nil {
		return fmt.Errorf("删除附件失败: %w", err)
	}
	return nil
}

// GetEduSRCAccount 获取用户的 eduSRC 账号绑定，不存在时返回 nil, nil。
func (db *DB) GetEduSRCAccount(userID string) (*EduSRCAccount, error) {
	var a EduSRCAccount
	var lastLoginAt sql.NullString
	var lastOK int
	var createdAt, updatedAt string
	err := db.QueryRow(`SELECT id, user_id, COALESCE(username,''), COALESCE(password_enc,''), COALESCE(cookies_enc,''),
		last_login_at, COALESCE(last_login_ok,0), COALESCE(last_error,''), created_at, updated_at
		FROM edusrc_accounts WHERE user_id = ?`, strings.TrimSpace(userID)).
		Scan(&a.ID, &a.UserID, &a.Username, &a.PasswordEnc, &a.CookiesEnc,
			&lastLoginAt, &lastOK, &a.LastError, &createdAt, &updatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("获取 eduSRC 账号失败: %w", err)
	}
	if lastLoginAt.Valid && strings.TrimSpace(lastLoginAt.String) != "" {
		t := parseDBTime(lastLoginAt.String)
		if !t.IsZero() {
			a.LastLoginAt = &t
		}
	}
	a.LastLoginOK = lastOK != 0
	a.CreatedAt = parseDBTime(createdAt)
	a.UpdatedAt = parseDBTime(updatedAt)
	return &a, nil
}

// SaveEduSRCAccount 保存/更新 eduSRC 账号绑定。passwordEnc 为空时保留原密码；
// clearCookies 为 true 时清空已保存的 cookies。
func (db *DB) SaveEduSRCAccount(userID, username, passwordEnc string, clearCookies bool) (*EduSRCAccount, error) {
	userID = strings.TrimSpace(userID)
	username = strings.TrimSpace(username)
	if userID == "" {
		return nil, fmt.Errorf("用户 ID 不能为空")
	}
	existing, err := db.GetEduSRCAccount(userID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if existing == nil {
		id := uuid.New().String()
		_, err = db.Exec(`INSERT INTO edusrc_accounts
			(id, user_id, username, password_enc, cookies_enc, created_at, updated_at)
			VALUES (?, ?, ?, ?, '', ?, ?)`,
			id, userID, username, passwordEnc, formatSQLiteUTC(now), formatSQLiteUTC(now))
		if err != nil {
			return nil, fmt.Errorf("保存 eduSRC 账号失败: %w", err)
		}
		return db.GetEduSRCAccount(userID)
	}
	pwd := existing.PasswordEnc
	if passwordEnc != "" {
		pwd = passwordEnc
	}
	cookies := existing.CookiesEnc
	// 用户名变更或显式要求时清空 cookie，避免旧会话串号。
	if clearCookies || existing.Username != username {
		cookies = ""
	}
	_, err = db.Exec(`UPDATE edusrc_accounts SET username = ?, password_enc = ?, cookies_enc = ?, updated_at = ? WHERE user_id = ?`,
		username, pwd, cookies, formatSQLiteUTC(now), userID)
	if err != nil {
		return nil, fmt.Errorf("更新 eduSRC 账号失败: %w", err)
	}
	return db.GetEduSRCAccount(userID)
}

// UpdateEduSRCAccountCookies 更新登录会话 cookies 密文。
func (db *DB) UpdateEduSRCAccountCookies(userID, cookiesEnc string) error {
	_, err := db.Exec(`UPDATE edusrc_accounts SET cookies_enc = ?, updated_at = ? WHERE user_id = ?`,
		cookiesEnc, formatSQLiteUTC(time.Now()), strings.TrimSpace(userID))
	if err != nil {
		return fmt.Errorf("更新 eduSRC cookies 失败: %w", err)
	}
	return nil
}

// UpdateEduSRCAccountLogin 记录登录结果。
func (db *DB) UpdateEduSRCAccountLogin(userID string, ok bool, lastError string) error {
	now := time.Now()
	if ok {
		_, err := db.Exec(`UPDATE edusrc_accounts SET last_login_at = ?, last_login_ok = 1, last_error = '', updated_at = ? WHERE user_id = ?`,
			formatSQLiteUTC(now), formatSQLiteUTC(now), strings.TrimSpace(userID))
		if err != nil {
			return fmt.Errorf("更新 eduSRC 登录状态失败: %w", err)
		}
		return nil
	}
	_, err := db.Exec(`UPDATE edusrc_accounts SET last_login_ok = 0, last_error = ?, updated_at = ? WHERE user_id = ?`,
		lastError, formatSQLiteUTC(now), strings.TrimSpace(userID))
	if err != nil {
		return fmt.Errorf("更新 eduSRC 登录状态失败: %w", err)
	}
	return nil
}

// ClearEduSRCAccountCookies 清空已保存的 cookies。
func (db *DB) ClearEduSRCAccountCookies(userID string) error {
	return db.UpdateEduSRCAccountCookies(userID, "")
}

// CreateEduSRCSubmission 新增提交记录。
func (db *DB) CreateEduSRCSubmission(s *EduSRCSubmission) error {
	if s == nil {
		return fmt.Errorf("提交记录不能为空")
	}
	if strings.TrimSpace(s.ID) == "" {
		s.ID = uuid.New().String()
	}
	if strings.TrimSpace(s.Mode) == "" {
		s.Mode = "preview"
	}
	if strings.TrimSpace(s.Status) == "" {
		s.Status = "running"
	}
	if strings.TrimSpace(s.ResultJSON) == "" {
		s.ResultJSON = "{}"
	}
	now := time.Now()
	if s.CreatedAt.IsZero() {
		s.CreatedAt = now
	}
	s.UpdatedAt = now
	_, err := db.Exec(`INSERT INTO edusrc_submissions
		(id, report_id, mode, status, title, result_json, screenshot_path, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.ReportID, s.Mode, s.Status, s.Title, s.ResultJSON, s.ScreenshotPath, s.CreatedBy,
		formatSQLiteUTC(s.CreatedAt), formatSQLiteUTC(s.UpdatedAt))
	if err != nil {
		return fmt.Errorf("创建提交记录失败: %w", err)
	}
	return nil
}

// UpdateEduSRCSubmission 更新提交记录状态与结果。
func (db *DB) UpdateEduSRCSubmission(s *EduSRCSubmission) error {
	if s == nil || strings.TrimSpace(s.ID) == "" {
		return fmt.Errorf("提交记录 ID 不能为空")
	}
	s.UpdatedAt = time.Now()
	if strings.TrimSpace(s.ResultJSON) == "" {
		s.ResultJSON = "{}"
	}
	_, err := db.Exec(`UPDATE edusrc_submissions SET status = ?, title = ?, result_json = ?, screenshot_path = ?, updated_at = ? WHERE id = ?`,
		s.Status, s.Title, s.ResultJSON, s.ScreenshotPath, formatSQLiteUTC(s.UpdatedAt), s.ID)
	if err != nil {
		return fmt.Errorf("更新提交记录失败: %w", err)
	}
	return nil
}

// ListEduSRCSubmissions 列出最近的提交记录。
func (db *DB) ListEduSRCSubmissions(limit int) ([]*EduSRCSubmission, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := db.Query(`SELECT id, COALESCE(report_id,''), COALESCE(mode,'preview'), COALESCE(status,'running'),
		COALESCE(title,''), COALESCE(result_json,'{}'), COALESCE(screenshot_path,''), COALESCE(created_by,''), created_at, updated_at
		FROM edusrc_submissions ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("列出提交记录失败: %w", err)
	}
	defer rows.Close()
	out := []*EduSRCSubmission{}
	for rows.Next() {
		var s EduSRCSubmission
		var createdAt, updatedAt string
		if err := rows.Scan(&s.ID, &s.ReportID, &s.Mode, &s.Status, &s.Title, &s.ResultJSON, &s.ScreenshotPath, &s.CreatedBy, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		s.CreatedAt = parseDBTime(createdAt)
		s.UpdatedAt = parseDBTime(updatedAt)
		out = append(out, &s)
	}
	return out, rows.Err()
}
