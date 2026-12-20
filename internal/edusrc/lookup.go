package edusrc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// LookupItem 是 eduSRC 单位/厂商联想结果。
type LookupItem struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

func cookieHeader(cookies []Cookie) string {
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		if strings.TrimSpace(c.Name) == "" || strings.TrimSpace(c.Value) == "" {
			continue
		}
		domain := strings.ToLower(c.Domain)
		if domain != "" && !strings.Contains(domain, "sjtu.edu.cn") {
			continue
		}
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

func cookieValue(cookies []Cookie, name string) string {
	for _, c := range cookies {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// Lookup 调用 eduSRC 的单位（firm）或厂商（company）联想接口。
func Lookup(ctx context.Context, cookies []Cookie, kind, term string) ([]LookupItem, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind != "firm" && kind != "company" {
		return nil, fmt.Errorf("不支持的查询类型: %s", kind)
	}
	term = strings.TrimSpace(term)
	if len([]rune(term)) < 2 {
		return []LookupItem{}, nil
	}
	if len([]rune(term)) > 64 {
		term = string([]rune(term)[:64])
	}
	endpoint := fmt.Sprintf("%s/ajax/%s/list/?term=%s", EduSRCBaseURL, kind, url.QueryEscape(term))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Referer", EduSRCAddURL)
	if h := cookieHeader(cookies); h != "" {
		req.Header.Set("Cookie", h)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("查询失败: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("平台返回 HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Results []struct {
			ID   json.RawMessage `json:"id"`
			Text string          `json:"text"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("解析查询结果失败（可能需要先登录 eduSRC）")
	}
	out := make([]LookupItem, 0, len(parsed.Results))
	for _, r := range parsed.Results {
		id := strings.Trim(string(r.ID), `"`)
		if id == "" || id == "null" {
			continue
		}
		out = append(out, LookupItem{ID: id, Text: strings.TrimSpace(r.Text)})
	}
	return out, nil
}

func uploadImageHTTP(ctx context.Context, cookies []Cookie, filename, mime string, data []byte) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("图片为空")
	}
	if len(data) > 15*1024*1024 {
		return "", fmt.Errorf("图片超过 15MB")
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("file", filename)
	if err != nil {
		return "", err
	}
	if _, err := part.Write(data); err != nil {
		return "", err
	}
	if err := mw.Close(); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, EduSRCBaseURL+"/upload-images/", &buf)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Referer", EduSRCAddURL)
	req.Header.Set("Origin", EduSRCBaseURL)
	if h := cookieHeader(cookies); h != "" {
		req.Header.Set("Cookie", h)
	}
	if token := cookieValue(cookies, "csrftoken"); token != "" {
		req.Header.Set("X-CSRFToken", token)
	}
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("上传请求失败: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("上传返回 HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Status string `json:"status"`
		URL    string `json:"url"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("解析上传响应失败")
	}
	if parsed.Status != "success" || !validUploadedImageURL(parsed.URL) {
		return "", fmt.Errorf("平台返回上传失败")
	}
	return parsed.URL, nil
}
