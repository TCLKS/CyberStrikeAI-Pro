package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"cyberstrike-ai/internal/audit"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/ipallowlist"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

// NewIPAllowlistHandler runs after normal authentication and config RBAC.
// Delegated configuration access alone cannot grant network access.
func NewIPAllowlistHandler(gate *ipallowlist.Gate, auth *security.AuthManager, log *audit.Service) gin.HandlerFunc {
	csrf := http.NewCrossOriginProtection()
	checks := rate.NewLimiter(rate.Every(10*time.Second), 6)
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		session, ok := security.CurrentSession(c)
		permission := "config:read"
		if c.Request.Method == http.MethodPut {
			permission = "config:write"
		}
		if !ok || !slices.Contains(session.Roles, database.RBACSystemRoleAdmin) ||
			!session.Permissions[permission] || session.ScopeFor(permission) != database.RBACScopeAll {
			c.JSON(http.StatusForbidden, gin.H{"error": "administrator_required"})
			return
		}
		ctx := c.Request.Context()
		ip := ipallowlist.Client(ctx)
		if c.Request.Method == http.MethodPut {
			// Disallow ambient cookie credentials, even from CORS-enabled origins.
			if csrf.Check(c.Request) != nil || !strings.HasPrefix(c.GetHeader("Authorization"), "Bearer ") ||
				c.ContentType() != "application/json" {
				c.JSON(http.StatusForbidden, gin.H{"error": "invalid_request"})
				return
			}
			var body struct {
				Enabled  *bool    `json:"enabled"`
				Entries  []string `json:"entries"`
				Revision *int64   `json:"revision"`
				Password string   `json:"password"`
			}
			dec := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 32<<10))
			dec.DisallowUnknownFields()
			if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF || body.Enabled == nil ||
				body.Entries == nil || body.Revision == nil || body.Password == "" {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
				return
			}
			if !checks.Allow() {
				c.JSON(http.StatusTooManyRequests, gin.H{"error": "rate_limited"})
				return
			}
			if !auth.CheckUserPassword(session.Username, body.Password) {
				log.RecordFail(c, "auth", "ip_allowlist", "修改后台 IP 白名单失败，密码校验未通过", nil)
				c.JSON(http.StatusForbidden, gin.H{"error": "wrong_password"})
				return
			}
			if _, valid := auth.ValidateToken(session.Token); !valid {
				c.JSON(http.StatusUnauthorized, gin.H{"error": "session_expired"})
				return
			}
			p := ipallowlist.Policy{Enabled: *body.Enabled, Entries: body.Entries, Revision: *body.Revision}
			err := gate.Save(ctx, p)
			if err != nil {
				log.RecordFail(c, "auth", "ip_allowlist", "后台 IP 白名单未保存", nil)
				switch {
				case errors.Is(err, ipallowlist.ErrInvalid):
					c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_entries"})
				case errors.Is(err, ipallowlist.ErrLockout):
					c.JSON(http.StatusBadRequest, gin.H{"error": "lockout"})
				case errors.Is(err, ipallowlist.ErrStale):
					c.JSON(http.StatusConflict, gin.H{"error": "stale"})
				default:
					c.JSON(http.StatusInternalServerError, gin.H{"error": "save_failed"})
				}
				return
			}
			log.RecordOK(c, "auth", "ip_allowlist", "已更新后台 IP 白名单", "config", "ip_allowlist",
				map[string]interface{}{"enabled": p.Enabled, "revision": p.Revision + 1, "client_ip": ip.String()})
		}
		client := ""
		if ip.IsValid() {
			client = ip.String()
		}
		c.JSON(http.StatusOK, struct {
			ipallowlist.Policy
			ClientIP string `json:"client_ip"`
		}{gate.Snapshot(), client})
	}
}
