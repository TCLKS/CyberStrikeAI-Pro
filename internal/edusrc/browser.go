package edusrc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

const (
	EduSRCBaseURL   = "https://src.sjtu.edu.cn"
	EduSRCLoginURL  = EduSRCBaseURL + "/login/"
	EduSRCAddURL    = EduSRCBaseURL + "/add/"
	viewportWidth   = 1440
	viewportHeight  = 1000
	screenshotScale = 0.8
	frameInterval   = 650 * time.Millisecond
	stealthScript   = `Object.defineProperty(navigator,'webdriver',{get:()=>undefined});`
)

var (
	ErrBusy          = errors.New("已有 eduSRC 自动化任务正在执行")
	ErrNoBrowser     = errors.New("未找到可用的 Chrome/Edge 浏览器")
	ErrBrowserClosed = errors.New("浏览器未启动或已关闭")
)

// Cookie 是精简后的浏览器 cookie，用于持久化登录会话。
type Cookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	Path     string `json:"path"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"httpOnly"`
	SameSite string `json:"sameSite,omitempty"`
}

// Status 描述 eduSRC 自动化工作台当前状态。
type Status struct {
	BrowserOpen      bool   `json:"browser_open"`
	BrowserPath      string `json:"browser_path,omitempty"`
	BrowserAvailable bool   `json:"browser_available"`
	Headless         bool   `json:"headless"`
	ActionRunning    bool   `json:"action_running"`
	Action           string `json:"action,omitempty"`
	URL              string `json:"url,omitempty"`
	Title            string `json:"title,omitempty"`
	ViewportWidth    int    `json:"viewport_width"`
	ViewportHeight   int    `json:"viewport_height"`
	LastError        string `json:"last_error,omitempty"`
}

// InputEvent 是从前端工作台转发到浏览器的交互事件。
type InputEvent struct {
	Type   string  `json:"type"` // click | move | text | key | scroll
	X      float64 `json:"x"`
	Y      float64 `json:"y"`
	Text   string  `json:"text"`
	Key    string  `json:"key"`
	DeltaY float64 `json:"delta_y"`
	Button string  `json:"button"`
}

type dialogRecord struct {
	Seq     int64
	Message string
	Type    string
}

// browserSession 封装单个浏览器实例与页面连接。
type browserSession struct {
	manager   *Manager
	cmd       *exec.Cmd
	port      int
	page      *cdpClient
	stopCh    chan struct{}
	closeOnce sync.Once
	closed    chan struct{}

	mu        sync.Mutex
	dialogSeq int64
	dialogs   []dialogRecord

	fetchMu      sync.Mutex
	fetchHandler func(req *fetchPausedRequest)

	mouseMu  sync.Mutex
	mouseX   float64
	mouseY   float64
	mouseSet bool
}

type fetchPausedRequest struct {
	RequestID string
	Method    string
	URL       string
	PostData  string
}

// Manager 管理 eduSRC 浏览器自动化与实时画面广播。
type Manager struct {
	baseDir string
	logger  *zap.Logger
	hub     *Hub

	mu            sync.Mutex
	actionRunning bool
	actionName    string
	currentCancel context.CancelFunc
	lastError     string
	shutdown      bool

	browserMu   sync.Mutex
	browser     *browserSession
	browserPath string

	stateMu   sync.RWMutex
	lastURL   string
	lastTitle string
}

// NewManager 创建 eduSRC 自动化管理器；baseDir 通常是 <dataDir>/edusrc。
func NewManager(baseDir string, logger *zap.Logger) *Manager {
	if logger == nil {
		logger = zap.NewNop()
	}
	if strings.TrimSpace(baseDir) == "" {
		baseDir = filepath.Join("data", "edusrc")
	}
	// Chromium/Edge 对相对路径的 --user-data-dir 会静默退出，这里统一转为绝对路径。
	if abs, err := filepath.Abs(baseDir); err == nil {
		baseDir = abs
	}
	return &Manager{
		baseDir:     baseDir,
		logger:      logger,
		hub:         NewHub(),
		browserPath: findBrowserExecutable(),
	}
}

// Hub 返回事件中心（SSE 数据源）。
func (m *Manager) Hub() *Hub {
	if m == nil {
		return nil
	}
	return m.hub
}

// BaseDir 返回 eduSRC 数据目录。
func (m *Manager) BaseDir() string {
	if m == nil {
		return ""
	}
	return m.baseDir
}

// ScreenshotsDir 返回提交截图保存目录。
func (m *Manager) ScreenshotsDir() string {
	return filepath.Join(m.baseDir, "screenshots")
}

// AttachmentsDir 返回提交附件保存目录。
func (m *Manager) AttachmentsDir() string {
	return filepath.Join(m.baseDir, "attachments")
}

// Headless 返回是否以无头模式运行浏览器（EDUSRC_HEADLESS=0 可关闭）。
func Headless() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("EDUSRC_HEADLESS")))
	return v != "0" && v != "false" && v != "no"
}

type uaBrand struct {
	Brand   string `json:"brand"`
	Version string `json:"version"`
}

// applyHeadlessUserAgent 让无头浏览器的 User-Agent / UA-CH 与有头模式一致，
// 避免 Aliyun 滑块把 "HeadlessChrome" 识别为自动化环境。
func applyHeadlessUserAgent(page *cdpClient, ua, browser string) {
	ua = strings.TrimSpace(ua)
	if ua == "" || !strings.Contains(ua, "HeadlessChrome/") {
		return
	}
	params := map[string]interface{}{
		"userAgent":      strings.ReplaceAll(ua, "HeadlessChrome/", "Chrome/"),
		"acceptLanguage": "zh-CN,zh;q=0.9,en;q=0.8",
		"platform":       "Win32",
	}
	if md := probeUserAgentMetadata(page, browser); md != nil {
		params["userAgentMetadata"] = md
	}
	_, _ = page.Call("Network.setUserAgentOverride", params, 5*time.Second)
}

func probeUserAgentMetadata(page *cdpClient, browser string) map[string]interface{} {
	js := `(() => {
		try {
			if (!navigator.userAgentData || !navigator.userAgentData.getHighEntropyValues) return Promise.resolve(null);
			const low = navigator.userAgentData;
			return low.getHighEntropyValues(['fullVersionList','platformVersion','architecture','bitness','wow64','model','uaFullVersion']).then(v => ({
				brands: low.brands, fullVersionList: v.fullVersionList, fullVersion: v.uaFullVersion,
				platform: low.platform, platformVersion: v.platformVersion, architecture: v.architecture,
				model: v.model || '', mobile: !!low.mobile, bitness: v.bitness, wow64: !!v.wow64
			}));
		} catch (e) { return Promise.resolve(null); }
	})()`
	raw, err := page.Eval(js, 5*time.Second)
	if err == nil && len(raw) > 0 && string(raw) != "null" {
		var md struct {
			Brands          []uaBrand `json:"brands"`
			FullVersionList []uaBrand `json:"fullVersionList"`
			FullVersion     string    `json:"fullVersion"`
			Platform        string    `json:"platform"`
			PlatformVersion string    `json:"platformVersion"`
			Architecture    string    `json:"architecture"`
			Model           string    `json:"model"`
			Mobile          bool      `json:"mobile"`
			Bitness         string    `json:"bitness"`
			Wow64           bool      `json:"wow64"`
		}
		if json.Unmarshal(raw, &md) == nil && len(md.Brands) > 0 {
			return map[string]interface{}{
				"brands": md.Brands, "fullVersionList": md.FullVersionList, "fullVersion": md.FullVersion,
				"platform": md.Platform, "platformVersion": md.PlatformVersion, "architecture": md.Architecture,
				"model": md.Model, "mobile": md.Mobile, "bitness": md.Bitness, "wow64": md.Wow64,
			}
		}
	}
	// 回退：基于 /json/version 的浏览器版本字符串构造基础 UA-CH 元数据。
	product, version := "", ""
	if i := strings.Index(browser, "/"); i > 0 {
		product, version = browser[:i], browser[i+1:]
	}
	major := version
	if i := strings.Index(major, "."); i > 0 {
		major = major[:i]
	}
	if major == "" {
		return nil
	}
	brands := []uaBrand{{Brand: "Not=A?Brand", Version: "99"}, {Brand: "Chromium", Version: major}}
	if product == "Edg" || product == "EdgA" {
		brands = append(brands, uaBrand{Brand: "Microsoft Edge", Version: major})
	}
	return map[string]interface{}{
		"brands": brands, "fullVersionList": brands, "fullVersion": version,
		"platform": "Windows", "platformVersion": "10.0.0", "architecture": "x86",
		"model": "", "mobile": false, "bitness": "64", "wow64": false,
	}
}

func findBrowserExecutable() string {
	if p := strings.TrimSpace(os.Getenv("EDUSRC_BROWSER_PATH")); p != "" {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		local := os.Getenv("LOCALAPPDATA")
		programFiles := os.Getenv("PROGRAMFILES")
		programFilesX86 := os.Getenv("PROGRAMFILES(X86)")
		if programFilesX86 != "" {
			candidates = append(candidates,
				filepath.Join(programFilesX86, "Microsoft", "Edge", "Application", "msedge.exe"),
				filepath.Join(programFilesX86, "Google", "Chrome", "Application", "chrome.exe"),
			)
		}
		if programFiles != "" {
			candidates = append(candidates,
				filepath.Join(programFiles, "Microsoft", "Edge", "Application", "msedge.exe"),
				filepath.Join(programFiles, "Google", "Chrome", "Application", "chrome.exe"),
			)
		}
		if local != "" {
			candidates = append(candidates,
				filepath.Join(local, "Google", "Chrome", "Application", "chrome.exe"),
				filepath.Join(local, "Microsoft", "Edge", "Application", "msedge.exe"),
				filepath.Join(local, "Chromium", "Application", "chrome.exe"),
			)
		}
		if home, err := os.UserHomeDir(); err == nil {
			candidates = append(candidates, filepath.Join(home, "AppData", "Local", "ms-playwright", "chromium-1259", "chrome-win64", "chrome.exe"))
		}
	case "darwin":
		candidates = append(candidates,
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		)
	default:
		candidates = append(candidates,
			"/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
			"/usr/bin/chromium", "/usr/bin/chromium-browser",
			"/usr/bin/microsoft-edge", "/usr/bin/microsoft-edge-stable",
		)
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser", "msedge", "chrome"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

func (m *Manager) logEvent(level, format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	action := m.currentActionName()
	m.hub.Publish(Event{Type: "log", Level: level, Message: msg, Action: action})
	if m.logger != nil {
		m.logger.Info("edusrc", zap.String("level", level), zap.String("action", action), zap.String("message", msg))
	}
}

// Log 允许外部在任务闭包中追加日志。
func (m *Manager) Log(format string, args ...interface{}) {
	m.logEvent("info", format, args...)
}

func (m *Manager) currentActionName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.actionName
}

func (m *Manager) setStateURL(url, title string) {
	m.stateMu.Lock()
	if url != "" {
		m.lastURL = url
	}
	if title != "" {
		m.lastTitle = title
	}
	m.stateMu.Unlock()
}

// Status 返回当前状态快照。
func (m *Manager) Status() Status {
	if m == nil {
		return Status{ViewportWidth: viewportWidth, ViewportHeight: viewportHeight}
	}
	st := Status{
		BrowserPath:      m.browserPath,
		BrowserAvailable: m.browserPath != "",
		Headless:         Headless(),
		ViewportWidth:    viewportWidth,
		ViewportHeight:   viewportHeight,
	}
	m.mu.Lock()
	st.ActionRunning = m.actionRunning
	st.Action = m.actionName
	st.LastError = m.lastError
	m.mu.Unlock()
	m.browserMu.Lock()
	b := m.browser
	m.browserMu.Unlock()
	if b != nil && b.alive() {
		st.BrowserOpen = true
	}
	m.stateMu.RLock()
	st.URL = m.lastURL
	st.Title = m.lastTitle
	m.stateMu.RUnlock()
	return st
}

// StartAction 串行启动一个自动化任务；任务结束通过 SSE 广播 done 事件。
func (m *Manager) StartAction(name string, fn func(ctx context.Context) (interface{}, error)) error {
	if m == nil {
		return fmt.Errorf("edusrc manager 不可用")
	}
	m.mu.Lock()
	if m.shutdown {
		m.mu.Unlock()
		return fmt.Errorf("服务正在关闭")
	}
	if m.actionRunning {
		m.mu.Unlock()
		return ErrBusy
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.actionRunning = true
	m.actionName = name
	m.currentCancel = cancel
	m.lastError = ""
	m.mu.Unlock()

	m.hub.Publish(Event{Type: "status", Action: name, Message: "开始执行", Data: map[string]interface{}{"running": true, "action": name}})

	go func() {
		defer cancel()
		var (
			result interface{}
			err    error
		)
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					err = fmt.Errorf("自动化任务异常: %v", rec)
				}
			}()
			result, err = fn(ctx)
		}()
		m.mu.Lock()
		m.actionRunning = false
		m.actionName = ""
		m.currentCancel = nil
		if err != nil {
			m.lastError = err.Error()
		}
		m.mu.Unlock()
		ok := err == nil
		done := Event{Type: "done", Action: name, OK: &ok, Message: "执行完成", Data: result}
		if err != nil {
			done.Error = err.Error()
			done.Message = "执行失败"
		}
		m.hub.Publish(Event{Type: "status", Action: name, Message: done.Message, OK: &ok, Error: done.Error})
		m.hub.Publish(done)
	}()
	return nil
}

// Stop 取消当前自动化任务并关闭浏览器。
func (m *Manager) Stop() {
	if m == nil {
		return
	}
	m.mu.Lock()
	cancel := m.currentCancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.closeBrowser()
}

// Shutdown 关闭管理器，用于应用退出。
func (m *Manager) Shutdown() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.shutdown = true
	cancel := m.currentCancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.closeBrowser()
	m.hub.Publish(Event{Type: "status", Message: "eduSRC 工作台已关闭", Data: map[string]interface{}{"closed": true}})
}

func (m *Manager) closeBrowser() {
	m.browserMu.Lock()
	b := m.browser
	m.browser = nil
	m.browserMu.Unlock()
	if b != nil {
		b.Close()
	}
}

// EnsureBrowser 确保浏览器与页面已就绪。
func (m *Manager) EnsureBrowser() (*browserSession, error) {
	m.browserMu.Lock()
	defer m.browserMu.Unlock()
	if m.browser != nil && m.browser.alive() {
		return m.browser, nil
	}
	if m.browser != nil {
		m.browser.Close()
		m.browser = nil
	}
	if m.browserPath == "" {
		m.browserPath = findBrowserExecutable()
		if m.browserPath == "" {
			return nil, ErrNoBrowser
		}
	}
	sess, err := m.launchBrowser()
	if err != nil {
		return nil, err
	}
	m.browser = sess
	return sess, nil
}

func (b *browserSession) alive() bool {
	if b == nil {
		return false
	}
	select {
	case <-b.closed:
		return false
	default:
	}
	if b.page == nil {
		return false
	}
	select {
	case <-b.page.closeCh:
		return false
	default:
		return true
	}
}

func (b *browserSession) Close() {
	if b == nil {
		return
	}
	b.closeOnce.Do(func() {
		close(b.closed)
		close(b.stopCh)
		if b.page != nil {
			_, _ = b.page.Call("Browser.close", nil, 1500*time.Millisecond)
			b.page.Close()
		}
		if b.cmd != nil && b.cmd.Process != nil {
			pid := b.cmd.Process.Pid
			_ = b.cmd.Process.Kill()
			killProcessTree(pid)
		}
	})
}

func freeLocalPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func localHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
		},
	}
}

func (m *Manager) launchBrowser() (*browserSession, error) {
	if err := os.MkdirAll(filepath.Join(m.baseDir, "profile"), 0o700); err != nil {
		return nil, fmt.Errorf("创建浏览器配置目录失败: %w", err)
	}
	port, err := freeLocalPort()
	if err != nil {
		return nil, fmt.Errorf("分配浏览器调试端口失败: %w", err)
	}
	args := []string{
		fmt.Sprintf("--remote-debugging-port=%d", port),
		"--remote-allow-origins=*",
		"--user-data-dir=" + filepath.Join(m.baseDir, "profile"),
		"--disable-gpu",
		"--no-sandbox",
		"--disable-dev-shm-usage",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-popup-blocking",
		"--disable-background-timer-throttling",
		"--disable-renderer-backgrounding",
		"--disable-backgrounding-occluded-windows",
		"--mute-audio",
		"--hide-crash-restore-bubble",
		fmt.Sprintf("--window-size=%d,%d", viewportWidth, viewportHeight),
		"--lang=zh-CN",
		"--disable-blink-features=AutomationControlled",
	}
	if Headless() {
		args = append(args, "--headless=new")
	}
	args = append(args, "about:blank")

	cmd := exec.Command(m.browserPath, args...)
	hideWindow(cmd)
	var stderr limitedBuffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动浏览器失败: %w", err)
	}

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	client := localHTTPClient(3 * time.Second)
	versionURL := fmt.Sprintf("http://127.0.0.1:%d/json/version", port)
	ready := false
	var verInfo struct {
		UserAgent string `json:"User-Agent"`
		Browser   string `json:"Browser"`
	}
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			killProcessTree(cmd.Process.Pid)
			return nil, fmt.Errorf("浏览器提前退出: %s", strings.TrimSpace(stderr.String()))
		default:
		}
		resp, err := client.Get(versionURL)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				_ = json.Unmarshal(body, &verInfo)
				ready = true
				break
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !ready {
		killProcessTree(cmd.Process.Pid)
		<-exited
		return nil, fmt.Errorf("浏览器调试端口启动超时")
	}

	// 创建新页面
	req, _ := http.NewRequest(http.MethodPut, fmt.Sprintf("http://127.0.0.1:%d/json/new?about:blank", port), nil)
	resp, err := client.Do(req)
	if err != nil {
		killProcessTree(cmd.Process.Pid)
		<-exited
		return nil, fmt.Errorf("创建浏览器页面失败: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		killProcessTree(cmd.Process.Pid)
		<-exited
		return nil, fmt.Errorf("创建浏览器页面失败: HTTP %d", resp.StatusCode)
	}
	var target struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.Unmarshal(body, &target); err != nil || target.WebSocketDebuggerURL == "" {
		killProcessTree(cmd.Process.Pid)
		<-exited
		return nil, fmt.Errorf("解析浏览器页面信息失败")
	}

	page, err := dialCDP(target.WebSocketDebuggerURL, 10*time.Second)
	if err != nil {
		killProcessTree(cmd.Process.Pid)
		<-exited
		return nil, err
	}

	sess := &browserSession{
		manager: m,
		cmd:     cmd,
		port:    port,
		page:    page,
		stopCh:  make(chan struct{}),
		closed:  make(chan struct{}),
	}
	// 若浏览器进程退出，同步关闭会话。
	go func() {
		select {
		case <-exited:
			sess.Close()
		case <-sess.closed:
		}
	}()

	if _, err := page.Call("Page.enable", nil, 5*time.Second); err != nil {
		sess.Close()
		return nil, fmt.Errorf("启用 Page 域失败: %w", err)
	}
	if _, err := page.Call("Runtime.enable", nil, 5*time.Second); err != nil {
		sess.Close()
		return nil, fmt.Errorf("启用 Runtime 域失败: %w", err)
	}
	if _, err := page.Call("Network.enable", nil, 5*time.Second); err != nil {
		sess.Close()
		return nil, fmt.Errorf("启用 Network 域失败: %w", err)
	}
	if _, err := page.Call("DOM.enable", nil, 5*time.Second); err != nil {
		sess.Close()
		return nil, fmt.Errorf("启用 DOM 域失败: %w", err)
	}
	if Headless() {
		// 无头模式下补全屏幕尺寸并去掉 UA 中的 HeadlessChrome，避免被滑块风控识别。
		_, _ = page.Call("Emulation.setDeviceMetricsOverride", map[string]interface{}{
			"width": viewportWidth, "height": viewportHeight, "deviceScaleFactor": 1, "mobile": false,
			"screenWidth": 1920, "screenHeight": 1080,
		}, 5*time.Second)
		applyHeadlessUserAgent(page, verInfo.UserAgent, verInfo.Browser)
	} else {
		_, _ = page.Call("Emulation.setDeviceMetricsOverride", map[string]interface{}{
			"width": viewportWidth, "height": viewportHeight, "deviceScaleFactor": 1, "mobile": false,
		}, 5*time.Second)
	}
	_, _ = page.Call("Page.addScriptToEvaluateOnNewDocument", map[string]interface{}{"source": stealthScript}, 5*time.Second)

	page.On("Page.javascriptDialogOpening", func(params json.RawMessage) {
		var p struct {
			Message string `json:"message"`
			Type    string `json:"type"`
		}
		_ = json.Unmarshal(params, &p)
		sess.recordDialog(p.Message, p.Type)
		m.hub.Publish(Event{Type: "dialog", Action: m.currentActionName(), Message: p.Message, Level: "warn"})
		_, _ = page.Call("Page.handleJavaScriptDialog", map[string]interface{}{"accept": true}, 3*time.Second)
	})

	page.On("Fetch.requestPaused", func(params json.RawMessage) {
		var p map[string]interface{}
		if err := json.Unmarshal(params, &p); err != nil {
			return
		}
		fr := &fetchPausedRequest{}
		if v, ok := p["requestId"].(string); ok {
			fr.RequestID = v
		}
		if req, ok := p["request"].(map[string]interface{}); ok {
			if v, ok := req["url"].(string); ok {
				fr.URL = v
			}
			if v, ok := req["method"].(string); ok {
				fr.Method = v
			}
			if v, ok := req["postData"].(string); ok {
				fr.PostData = v
			}
		}
		sess.handlePausedRequest(fr)
	})

	// 实时画面循环
	go m.frameLoop(sess)
	m.hub.Publish(Event{Type: "log", Level: "info", Message: "浏览器已启动"})
	return sess, nil
}

func (b *browserSession) recordDialog(message, typ string) {
	b.mu.Lock()
	b.dialogSeq++
	b.dialogs = append(b.dialogs, dialogRecord{Seq: b.dialogSeq, Message: message, Type: typ})
	if len(b.dialogs) > 100 {
		b.dialogs = b.dialogs[len(b.dialogs)-100:]
	}
	b.mu.Unlock()
}

func (b *browserSession) dialogBaseline() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dialogSeq
}

func (b *browserSession) dialogsSince(seq int64) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, d := range b.dialogs {
		if d.Seq > seq {
			out = append(out, d.Message)
		}
	}
	return out
}

type limitedBuffer struct {
	buf bytes.Buffer
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	const max = 8 * 1024
	if l.buf.Len() < max {
		remain := max - l.buf.Len()
		if len(p) > remain {
			l.buf.Write(p[:remain])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

func (m *Manager) frameLoop(s *browserSession) {
	for {
		select {
		case <-s.stopCh:
			return
		case <-s.closed:
			return
		default:
		}
		start := time.Now()
		m.captureAndPublishFrame(s)
		elapsed := time.Since(start)
		wait := frameInterval - elapsed
		if wait < 120*time.Millisecond {
			wait = 120 * time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-s.stopCh:
			timer.Stop()
			return
		case <-s.closed:
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (m *Manager) captureAndPublishFrame(s *browserSession) {
	if s == nil || !s.alive() {
		return
	}
	raw, err := s.page.Call("Page.captureScreenshot", map[string]interface{}{
		"format":      "jpeg",
		"quality":     55,
		"fromSurface": true,
		"clip": map[string]interface{}{
			"x": 0, "y": 0, "width": viewportWidth, "height": viewportHeight, "scale": screenshotScale,
		},
	}, 5*time.Second)
	if err != nil {
		return
	}
	var shot struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(raw, &shot); err != nil || shot.Data == "" {
		return
	}
	url, title := m.pageLocation(s)
	if url != "" || title != "" {
		m.setStateURL(url, title)
	}
	m.hub.Publish(Event{
		Type:  "frame",
		Image: "data:image/jpeg;base64," + shot.Data,
		URL:   url,
		Title: title,
	})
}

func (m *Manager) pageLocation(s *browserSession) (string, string) {
	if s == nil || !s.alive() {
		return "", ""
	}
	raw, err := s.page.Eval(`({url: String(location.href||''), title: String(document.title||'')})`, 1500*time.Millisecond)
	if err != nil || len(raw) == 0 {
		return "", ""
	}
	var info struct {
		URL   string `json:"url"`
		Title string `json:"title"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return "", ""
	}
	return info.URL, info.Title
}

// Navigate 导航到指定 URL 并等待页面加载完成。
func (s *browserSession) Navigate(ctx context.Context, url string) error {
	if s == nil || s.page == nil {
		return ErrBrowserClosed
	}
	// 在当前文档打一个标记，用来判断新文档是否已经完成提交（同源重载旧页面时 readyState 会立刻返回 complete）。
	_, _ = s.page.Eval(`window.__cbNavToken = true; true`, 1500*time.Millisecond)
	if _, err := s.page.Call("Page.navigate", map[string]interface{}{"url": url}, 20*time.Second); err != nil {
		return fmt.Errorf("打开页面失败: %w", err)
	}
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return err
		}
		// 只需等新文档解析完成（interactive/complete），子资源（统计、长轮询等）加载慢不应阻塞后续元素轮询。
		raw, err := s.page.Eval(`(() => ({ rs: document.readyState || '', fresh: typeof window.__cbNavToken === 'undefined' }))()`, 2000*time.Millisecond)
		if err == nil {
			var st struct {
				RS    string `json:"rs"`
				Fresh bool   `json:"fresh"`
			}
			if json.Unmarshal(raw, &st) == nil && st.Fresh && (st.RS == "interactive" || st.RS == "complete") {
				return nil
			}
		}
		sleepCtx(ctx, 200*time.Millisecond)
	}
	return fmt.Errorf("页面加载超时")
}

// Screenshot 保存当前画面为 JPEG 字节。
func (s *browserSession) Screenshot(quality int, scale float64) ([]byte, error) {
	if s == nil || s.page == nil {
		return nil, ErrBrowserClosed
	}
	if quality <= 0 {
		quality = 75
	}
	if scale <= 0 {
		scale = 1
	}
	raw, err := s.page.Call("Page.captureScreenshot", map[string]interface{}{
		"format":      "jpeg",
		"quality":     quality,
		"fromSurface": true,
		"clip": map[string]interface{}{
			"x": 0, "y": 0, "width": viewportWidth, "height": viewportHeight, "scale": scale,
		},
	}, 8*time.Second)
	if err != nil {
		return nil, err
	}
	var shot struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(raw, &shot); err != nil || shot.Data == "" {
		return nil, fmt.Errorf("截图结果无效")
	}
	return base64.StdEncoding.DecodeString(shot.Data)
}

func (s *browserSession) mouseEvent(typ string, x, y float64, button string, buttons int, clickCount int) error {
	params := map[string]interface{}{
		"type": typ, "x": x, "y": y,
	}
	if button != "" {
		params["button"] = button
	}
	params["buttons"] = buttons
	if clickCount > 0 {
		params["clickCount"] = clickCount
	}
	if _, err := s.page.Call("Input.dispatchMouseEvent", params, 5*time.Second); err != nil {
		return err
	}
	s.mouseMu.Lock()
	s.mouseX, s.mouseY, s.mouseSet = x, y, true
	s.mouseMu.Unlock()
	return nil
}

func (s *browserSession) mousePos() (float64, float64, bool) {
	s.mouseMu.Lock()
	defer s.mouseMu.Unlock()
	return s.mouseX, s.mouseY, s.mouseSet
}

func (s *browserSession) MouseMove(x, y float64, buttons int) error {
	button := "none"
	if buttons > 0 {
		button = "left"
	}
	return s.mouseEvent("mouseMoved", x, y, button, buttons, 0)
}

func (s *browserSession) MousePress(x, y float64) error {
	return s.mouseEvent("mousePressed", x, y, "left", 1, 1)
}

func (s *browserSession) MouseRelease(x, y float64) error {
	return s.mouseEvent("mouseReleased", x, y, "left", 0, 1)
}

func (s *browserSession) Click(x, y float64) error {
	if err := s.MouseMove(x, y, 0); err != nil {
		return err
	}
	if err := s.MousePress(x, y); err != nil {
		return err
	}
	return s.MouseRelease(x, y)
}

func (s *browserSession) InsertText(text string) error {
	_, err := s.page.Call("Input.insertText", map[string]interface{}{"text": text}, 5*time.Second)
	return err
}

func (s *browserSession) MouseWheel(x, y, deltaY float64) error {
	_, err := s.page.Call("Input.dispatchMouseEvent", map[string]interface{}{
		"type": "mouseWheel", "x": x, "y": y, "deltaX": 0, "deltaY": deltaY,
	}, 5*time.Second)
	return err
}

func (s *browserSession) PressKey(key string) error {
	code, vk := keyInfo(key)
	if code == "" {
		return fmt.Errorf("不支持的按键: %s", key)
	}
	for _, typ := range []string{"rawKeyDown", "keyUp"} {
		if _, err := s.page.Call("Input.dispatchKeyEvent", map[string]interface{}{
			"type": typ, "key": key, "code": code, "windowsVirtualKeyCode": vk, "nativeVirtualKeyCode": vk,
		}, 5*time.Second); err != nil {
			return err
		}
	}
	return nil
}

func keyInfo(key string) (string, int) {
	switch key {
	case "Enter":
		return "Enter", 13
	case "Backspace":
		return "Backspace", 8
	case "Tab":
		return "Tab", 9
	case "Escape":
		return "Escape", 27
	case "ArrowLeft":
		return "ArrowLeft", 37
	case "ArrowUp":
		return "ArrowUp", 38
	case "ArrowRight":
		return "ArrowRight", 39
	case "ArrowDown":
		return "ArrowDown", 40
	case "Delete":
		return "Delete", 46
	case "Home":
		return "Home", 36
	case "End":
		return "End", 35
	case " ":
		return "Space", 32
	default:
		if len(key) == 1 {
			upper := strings.ToUpper(key)
			if upper >= "A" && upper <= "Z" {
				return "Key" + upper, int(upper[0])
			}
			if key >= "0" && key <= "9" {
				return "Digit" + key, int(key[0])
			}
		}
		return "", 0
	}
}

func (s *browserSession) SetFileInput(selector, filePath string) error {
	objectID, err := s.page.EvalObject(fmt.Sprintf(`document.querySelector(%q)`, selector), 5000*time.Millisecond)
	if err != nil {
		return fmt.Errorf("定位文件输入框失败: %w", err)
	}
	if objectID == "" {
		return fmt.Errorf("未找到文件输入框 %s", selector)
	}
	_, err = s.page.Call("DOM.setFileInputFiles", map[string]interface{}{
		"objectId": objectID,
		"files":    []string{filePath},
	}, 8000*time.Millisecond)
	return err
}

// GetCookies 读取当前浏览器中与 eduSRC 相关的 cookies。
func (s *browserSession) GetCookies() ([]Cookie, error) {
	if s == nil || s.page == nil {
		return nil, ErrBrowserClosed
	}
	raw, err := s.page.Call("Network.getAllCookies", nil, 8000*time.Millisecond)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Cookies []struct {
			Name     string `json:"name"`
			Value    string `json:"value"`
			Domain   string `json:"domain"`
			Path     string `json:"path"`
			Secure   bool   `json:"secure"`
			HTTPOnly bool   `json:"httpOnly"`
			SameSite string `json:"sameSite"`
		} `json:"cookies"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	out := make([]Cookie, 0, len(parsed.Cookies))
	for _, c := range parsed.Cookies {
		if strings.TrimSpace(c.Name) == "" || strings.TrimSpace(c.Value) == "" {
			continue
		}
		domain := strings.ToLower(c.Domain)
		if !strings.Contains(domain, "sjtu.edu.cn") {
			continue
		}
		same := c.SameSite
		switch same {
		case "Strict", "Lax", "None":
		default:
			same = "Lax"
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		out = append(out, Cookie{
			Name: c.Name, Value: c.Value, Domain: c.Domain, Path: path,
			Secure: c.Secure, HTTPOnly: c.HTTPOnly, SameSite: same,
		})
	}
	return out, nil
}

// SetCookies 把持久化的 cookies 注入浏览器。
func (s *browserSession) SetCookies(cookies []Cookie) error {
	if s == nil || s.page == nil {
		return ErrBrowserClosed
	}
	if len(cookies) == 0 {
		return nil
	}
	params := make([]map[string]interface{}, 0, len(cookies))
	for _, c := range cookies {
		if strings.TrimSpace(c.Name) == "" || strings.TrimSpace(c.Value) == "" || strings.TrimSpace(c.Domain) == "" {
			continue
		}
		if !strings.Contains(strings.ToLower(c.Domain), "sjtu.edu.cn") {
			continue
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		same := c.SameSite
		switch same {
		case "Strict", "Lax", "None":
		default:
			same = "Lax"
		}
		entry := map[string]interface{}{
			"name": c.Name, "value": c.Value, "domain": c.Domain, "path": path,
			"secure": c.Secure, "httpOnly": c.HTTPOnly, "sameSite": same,
		}
		params = append(params, entry)
	}
	if len(params) == 0 {
		return nil
	}
	_, err := s.page.Call("Network.setCookies", map[string]interface{}{"cookies": params}, 8000*time.Millisecond)
	return err
}

// ForwardInput 将前端工作台的交互转发到浏览器页面。
func (m *Manager) ForwardInput(ev InputEvent) error {
	m.browserMu.Lock()
	b := m.browser
	m.browserMu.Unlock()
	if b == nil || !b.alive() {
		return ErrBrowserClosed
	}
	clamp := func(v, max float64) float64 {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return 0
		}
		if v > max {
			return max
		}
		return v
	}
	ev.X = clamp(ev.X, viewportWidth)
	ev.Y = clamp(ev.Y, viewportHeight)
	switch ev.Type {
	case "click":
		return b.Click(ev.X, ev.Y)
	case "move":
		return b.MouseMove(ev.X, ev.Y, 0)
	case "text":
		if len(ev.Text) > 4000 {
			return fmt.Errorf("输入文本过长")
		}
		return b.InsertText(ev.Text)
	case "key":
		if len(ev.Key) > 20 {
			return fmt.Errorf("按键无效")
		}
		return b.PressKey(ev.Key)
	case "scroll":
		delta := ev.DeltaY
		if delta > 2000 {
			delta = 2000
		} else if delta < -2000 {
			delta = -2000
		}
		return b.MouseWheel(ev.X, ev.Y, delta)
	default:
		return fmt.Errorf("不支持的输入类型: %s", ev.Type)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func randomBetween(min, max float64) float64 {
	if max <= min {
		return min
	}
	return min + randFloat()*(max-min)
}

func randomSleepCtx(ctx context.Context, minMs, maxMs float64) bool {
	return sleepCtx(ctx, time.Duration(randomBetween(minMs, maxMs)*float64(time.Millisecond)))
}

func parseIntSafe(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}
