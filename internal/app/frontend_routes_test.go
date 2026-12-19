package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cyberstrike-ai/internal/config"
	"github.com/gin-gonic/gin"
)

func TestFrontendRoutes(t *testing.T) {
	t.Chdir("../..")
	router := gin.New()
	registerFrontendRoutes(router, "v1.8.0")

	for _, tc := range []struct {
		path, location string
		status         int
	}{
		{"/", "", http.StatusOK},
		{"/classic", "/", http.StatusFound},
		{"/api-docs", "", http.StatusOK},
		{"/static/favicon.ico", "", http.StatusOK},
		{"/static/logo.png", "", http.StatusOK},
		{"/static/site.webmanifest", "", http.StatusOK},
		{"/static/i18n/en-US.json", "", http.StatusOK},
		{"/static/js/chat.js", "", http.StatusOK},
		{"/static/js/chat-continuous.js", "", http.StatusOK},
		{"/static/css/design-system.css", "", http.StatusOK},
		{"/static/css/chat-continuous.css", "", http.StatusOK},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if w.Code != tc.status || w.Header().Get("Location") != tc.location {
				t.Fatalf("status %d, location %q", w.Code, w.Header().Get("Location"))
			}
			if tc.path == "/" {
				body := w.Body.String()
				if !strings.Contains(body, `id="chat-input"`) || !strings.Contains(body, `class="header-content"`) || strings.Contains(body, `<div id="root">`) {
					t.Fatal("root must preserve the original template UI")
				}
				if strings.Count(body, `id="chat-continuous-run"`) != 1 || !strings.Contains(body, `>v1.8.0</span>`) || w.Header().Get("Cache-Control") != "no-cache" {
					t.Fatal("root must contain one continuous-run switch and the configured version, without cached HTML")
				}
			}
		})
	}
}

func TestFrontendVersionFallback(t *testing.T) {
	t.Chdir("../..")
	router := gin.New()
	registerFrontendRoutes(router, "")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	want, err := config.FileVersion("config.example.yaml")
	if err != nil || want == "" || !strings.Contains(w.Body.String(), ">"+want+"</span>") {
		t.Fatalf("expected the shipped version %q, error %v", want, err)
	}
}
