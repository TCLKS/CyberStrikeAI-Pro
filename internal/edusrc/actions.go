package edusrc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

// LoginResult 描述登录自动化结果（不含密码）。
type LoginResult struct {
	Username     string `json:"username"`
	URL          string `json:"url"`
	Title        string `json:"title"`
	Attempts     int    `json:"attempts"`
	CookiesCount int    `json:"cookies_count"`
}

// ImageUpload 是报告 Markdown 中引用的本地图片，由后端读取后传给自动化上传。
type ImageUpload struct {
	Ref      string `json:"ref"`
	Filename string `json:"filename"`
	Mime     string `json:"mime"`
	Data     []byte `json:"-"`
}

// UploadedImage 记录已上传图片的原始引用与 OSS 地址。
type UploadedImage struct {
	Ref      string `json:"ref"`
	URL      string `json:"url"`
	Filename string `json:"filename"`
}

// SubmitRequest 是 eduSRC 表单自动填写/演练/提交所需的全部数据。
type SubmitRequest struct {
	Mode           string        `json:"mode"` // preview | submit
	ReportID       string        `json:"report_id"`
	Title          string        `json:"title"`
	Category       string        `json:"category"`
	Level          string        `json:"level"`
	FirmID         string        `json:"firm_id"`
	FirmName       string        `json:"firm_name"`
	CompanyID      string        `json:"company_id"`
	CompanyName    string        `json:"company_name"`
	Network        string        `json:"network"`
	Credentials    bool          `json:"credentials"`
	Username       string        `json:"username"`
	Password       string        `json:"password"`
	URLText        string        `json:"url_text"`
	Content        string        `json:"content"`
	AttachmentPath string        `json:"attachment_path"`
	AttachmentName string        `json:"attachment_name"`
	Images         []ImageUpload `json:"-"`
	Cookies        []Cookie      `json:"-"`
	ScreenshotName string        `json:"-"`
}

// FormSummary 是填表完成后从页面回读的字段摘要（不含 eduSRC 密码）。
type FormSummary struct {
	Title           string          `json:"title"`
	Category        string          `json:"category"`
	CategoryLabel   string          `json:"category_label"`
	Level           string          `json:"level"`
	FirmID          string          `json:"firm_id"`
	Firm            string          `json:"firm"`
	CompanyID       string          `json:"company_id"`
	Company         string          `json:"company"`
	Network         string          `json:"network"`
	Credentials     bool            `json:"credentials"`
	Username        string          `json:"username"`
	URLText         string          `json:"url_text"`
	ContentLength   int             `json:"content_length"`
	ContentPreview  string          `json:"content_preview"`
	Attachment      string          `json:"attachment"`
	ImagesUploaded  []UploadedImage `json:"images_uploaded"`
	ImagesFailed    []string        `json:"images_failed,omitempty"`
	SliderSolved    bool            `json:"slider_solved"`
	CaptchaRejected bool            `json:"captcha_rejected,omitempty"`
}

// SubmitResult 是演练或提交的最终结果。
type SubmitResult struct {
	Mode           string       `json:"mode"`
	Success        bool         `json:"success"`
	Intercepted    bool         `json:"intercepted"`
	Message        string       `json:"message"`
	FinalURL       string       `json:"final_url"`
	Fields         *FormSummary `json:"fields,omitempty"`
	Attempts       int          `json:"attempts"`
	DurationMs     int64        `json:"duration_ms"`
	DialogMessages []string     `json:"dialog_messages,omitempty"`
	ScreenshotFile string       `json:"screenshot_file,omitempty"`
	Cookies        []Cookie     `json:"-"`
	CapturedPost   string       `json:"captured_post,omitempty"`
}

type sliderGeom struct {
	X     float64 `json:"x"`
	Y     float64 `json:"y"`
	Width float64 `json:"width"`
	Right float64 `json:"right"`
	Left  float64 `json:"left"`
}

type sliderState struct {
	Text       string `json:"text"`
	Left       string `json:"left"`
	CaptchaVal string `json:"captchaVal"`
	FailTip    string `json:"failTip"`
	Present    bool   `json:"present"`
}

// solved 判断滑块是否已完成验证。页面初始的 #id_captcha 可能带有服务端占位值
// （如客户端 IP），因此需要传入进入页面时记录的基线值，只有值发生变化才算完成。
func (st sliderState) solved(baseline string) bool {
	if strings.Contains(st.Text, "滑动完成") || strings.Contains(st.Text, "验证通过") || strings.Contains(st.Text, "成功") {
		return true
	}
	v := strings.TrimSpace(st.CaptchaVal)
	return v != "" && v != strings.TrimSpace(baseline)
}

// Login 自动填写账号密码并拖动滑块完成登录，最多重试 6 次。
func (m *Manager) Login(ctx context.Context, username, password string) (*LoginResult, []Cookie, error) {
	start := time.Now()
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return nil, nil, fmt.Errorf("eduSRC 账号和密码不能为空")
	}
	sess, err := m.EnsureBrowser()
	if err != nil {
		return nil, nil, err
	}
	m.hub.Publish(Event{Type: "status", Action: "login", Message: "正在打开 eduSRC 登录页…", Data: map[string]interface{}{"running": true, "action": "login"}})

	const maxAttempts = 6
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		m.logEvent("info", "登录尝试 %d/%d：打开登录页", attempt, maxAttempts)
		baseline := sess.dialogBaseline()
		if err := sess.Navigate(ctx, EduSRCLoginURL); err != nil {
			lastErr = err
			m.logEvent("warn", "打开登录页失败：%v", err)
			if !randomSleepCtx(ctx, 1000, 2000) {
				return nil, nil, ctx.Err()
			}
			continue
		}
		if !randomSleepCtx(ctx, 3200, 4800) {
			return nil, nil, ctx.Err()
		}

		state, err := getLoginPageState(sess)
		if err != nil {
			lastErr = err
			continue
		}
		if !state.HasLoginForm {
			// 可能仍保持登录态，被重定向到首页。
			cookies, _ := sess.GetCookies()
			if hasSessionCookie(cookies) || state.HasLogout {
				m.logEvent("info", "检测到已有登录会话，无需重新登录")
				m.setStateURL(state.URL, state.Title)
				return &LoginResult{Username: username, URL: state.URL, Title: state.Title, Attempts: attempt, CookiesCount: len(cookies)}, cookies, nil
			}
			if strings.Contains(state.Path, "/identification") {
				lastErr = fmt.Errorf("账号已登录但尚未完成实名认证")
				break
			}
			lastErr = fmt.Errorf("登录页面结构异常")
			m.logEvent("warn", "未找到登录表单，准备重试")
			if !randomSleepCtx(ctx, 800, 1600) {
				return nil, nil, ctx.Err()
			}
			continue
		}

		// 等待滑块验证组件加载。
		sliderReady := false
		deadline := time.Now().Add(9 * time.Second)
		for time.Now().Before(deadline) {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			has, _ := evalHasElement(sess, "aliyunCaptcha-sliding-slider")
			if has {
				sliderReady = true
				break
			}
			if !sleepCtx(ctx, 300*time.Millisecond) {
				return nil, nil, ctx.Err()
			}
		}
		if !sliderReady {
			lastErr = fmt.Errorf("滑块验证组件加载超时")
			m.logEvent("warn", "滑块验证组件加载超时，重试登录")
			continue
		}

		// 像真人一样：先在页面上随意移动鼠标，再点选输入框逐字输入账号密码。
		_ = humanMoveCurve(ctx, sess, randomBetween(520, 1060), randomBetween(220, 520), attempt)
		if !randomSleepCtx(ctx, 220, 560) {
			return nil, nil, ctx.Err()
		}
		if _, err := sess.page.Eval(`(() => { const u=document.querySelector('#id_username'); const p=document.querySelector('#id_password'); if(u){u.value='';} if(p){p.value='';} return true; })()`, 5000*time.Millisecond); err != nil {
			lastErr = err
			continue
		}
		if err := clickElement(ctx, sess, "#id_username"); err != nil {
			lastErr = err
			continue
		}
		if !randomSleepCtx(ctx, 120, 320) {
			return nil, nil, ctx.Err()
		}
		if err := typeHuman(ctx, sess, username); err != nil {
			lastErr = err
			continue
		}
		if !randomSleepCtx(ctx, 180, 480) {
			return nil, nil, ctx.Err()
		}
		if err := clickElement(ctx, sess, "#id_password"); err != nil {
			lastErr = err
			continue
		}
		if !randomSleepCtx(ctx, 150, 400) {
			return nil, nil, ctx.Err()
		}
		if err := typeHuman(ctx, sess, password); err != nil {
			lastErr = err
			continue
		}
		if !randomSleepCtx(ctx, 300, 750) {
			return nil, nil, ctx.Err()
		}

		capBase, _ := readSliderState(sess)
		m.logEvent("info", "拖动滑块验证…")
		sliderOK := m.solveSlider(ctx, sess, attempt, 2, capBase.CaptchaVal)
		if !sliderOK {
			lastErr = fmt.Errorf("滑块验证未通过")
			m.logEvent("warn", "滑块未滑到最右端，重试登录")
			if !randomSleepCtx(ctx, 600, 1200) {
				return nil, nil, ctx.Err()
			}
			continue
		}
		if !randomSleepCtx(ctx, 300, 700) {
			return nil, nil, ctx.Err()
		}

		m.logEvent("info", "点击登录按钮…")
		if err := clickElement(ctx, sess, "#submit_button"); err != nil {
			lastErr = err
			continue
		}

		// 等待跳转或错误提示。
		success := false
		var finalState loginPageState
		for i := 0; i < 16; i++ {
			if !sleepCtx(ctx, 500*time.Millisecond) {
				return nil, nil, ctx.Err()
			}
			st, err := getLoginPageState(sess)
			if err != nil {
				continue
			}
			finalState = st
			dialogs := sess.dialogsSince(baseline)
			allText := st.Alerts + "|" + strings.Join(dialogs, "|")
			if strings.Contains(allText, "人机验证") || strings.Contains(allText, "验证不通过") || strings.Contains(allText, "滑块") {
				lastErr = fmt.Errorf("人机验证不通过")
				m.logEvent("warn", "登录滑块被人机验证拒绝，准备重试")
				break
			}
			if strings.Contains(allText, "用户名或密码错误") || strings.Contains(allText, "密码错误") || strings.Contains(allText, "账号") && strings.Contains(allText, "不存在") {
				return nil, nil, fmt.Errorf("eduSRC 账号或密码错误，请检查账号绑定")
			}
			if st.HasLogout || (!st.HasLoginForm && !strings.Contains(st.Path, "/login") && !strings.HasPrefix(st.URL, "about:")) {
				cookies, err := sess.GetCookies()
				if err == nil && (hasSessionCookie(cookies) || st.HasLogout) {
					success = true
					m.logEvent("info", "登录成功：%s", st.URL)
					m.setStateURL(st.URL, st.Title)
					return &LoginResult{Username: username, URL: st.URL, Title: st.Title, Attempts: attempt, CookiesCount: len(cookies)}, cookies, nil
				}
			}
		}
		if success {
			break
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("登录超时，未检测到跳转")
		}
		if attempt < maxAttempts {
			m.logEvent("warn", "第 %d 次登录未成功（%v），将重新打开登录页", attempt, lastErr)
			if !randomSleepCtx(ctx, 1000, 2000) {
				return nil, nil, ctx.Err()
			}
		}
		_ = finalState
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("登录失败")
	}
	m.logEvent("error", "登录失败：%v（耗时 %s）", lastErr, time.Since(start).Round(time.Millisecond))
	return nil, nil, fmt.Errorf("eduSRC 登录失败：%w", lastErr)
}

type loginPageState struct {
	URL          string `json:"url"`
	Path         string `json:"path"`
	Title        string `json:"title"`
	HasLoginForm bool   `json:"hasLoginForm"`
	HasLogout    bool   `json:"hasLogout"`
	Alerts       string `json:"alerts"`
	BodyHead     string `json:"bodyHead"`
}

func getLoginPageState(sess *browserSession) (loginPageState, error) {
	var st loginPageState
	js := `(() => {
		const alerts = [...document.querySelectorAll('.am-alert')].map(e => (e.innerText||'').trim()).filter(Boolean).join('|');
		return {
			url: String(location.href||''), path: String(location.pathname||''), title: String(document.title||''),
			hasLoginForm: !!document.querySelector('#id_username') && !!document.querySelector('#id_password'),
			hasLogout: !!document.querySelector('a[href="/logout/"]'),
			alerts: alerts,
			bodyHead: ((document.body && document.body.innerText) || '').slice(0, 600)
		};
	})()`
	if err := sess.page.EvalJSON(js, &st, 5000*time.Millisecond); err != nil {
		return st, err
	}
	return st, nil
}

func evalHasElement(sess *browserSession, id string) (bool, error) {
	js := fmt.Sprintf(`!!document.getElementById(%s)`, jsonString(id))
	raw, err := sess.page.Eval(js, 3000*time.Millisecond)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(raw)) == "true", nil
}

func hasSessionCookie(cookies []Cookie) bool {
	for _, c := range cookies {
		if c.Name == "sessionid" && strings.TrimSpace(c.Value) != "" {
			return true
		}
	}
	return false
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// measureSlider 将滑块滚动到视口中央并返回滑块/轨道几何信息。
func measureSlider(ctx context.Context, sess *browserSession) (sliderGeom, bool, error) {
	jsScroll := `(() => { const w = document.getElementById('aliyunCaptcha-sliding-wrapper'); if (w && w.scrollIntoView) w.scrollIntoView({block:'center'}); return true; })()`
	if _, err := sess.page.Eval(jsScroll, 3000*time.Millisecond); err != nil {
		return sliderGeom{}, false, err
	}
	if !sleepCtx(ctx, 350*time.Millisecond) {
		return sliderGeom{}, false, ctx.Err()
	}
	js := `(() => {
		const sl = document.getElementById('aliyunCaptcha-sliding-slider');
		const bd = document.getElementById('aliyunCaptcha-sliding-body');
		if (!sl || !bd) return null;
		const r = sl.getBoundingClientRect(); const b = bd.getBoundingClientRect();
		return {x: r.x + r.width/2, y: r.y + r.height/2, width: r.width, right: b.right, left: b.left};
	})()`
	raw, err := sess.page.Eval(js, 4000*time.Millisecond)
	if err != nil {
		return sliderGeom{}, false, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return sliderGeom{}, false, nil
	}
	var g sliderGeom
	if err := json.Unmarshal(raw, &g); err != nil {
		return sliderGeom{}, false, err
	}
	if g.Right <= g.X || g.X <= 0 || g.Y <= 0 || g.Y > viewportHeight {
		return g, false, nil
	}
	return g, true, nil
}

func readSliderState(sess *browserSession) (sliderState, error) {
	var st sliderState
	js := `(() => {
		const t = document.getElementById('aliyunCaptcha-sliding-text');
		const sl = document.getElementById('aliyunCaptcha-sliding-slider');
		const cap = document.getElementById('id_captcha');
		const fail = document.getElementById('aliyunCaptcha-sliding-failTip');
		return {
			text: t ? String(t.textContent||'').trim() : '',
			left: sl ? String(sl.style.left||'') : '',
			captchaVal: cap ? String(cap.value||'').slice(0, 120) : '',
			failTip: fail ? String(fail.textContent||'').trim() : '',
			present: !!sl
		};
	})()`
	if err := sess.page.EvalJSON(js, &st, 4000*time.Millisecond); err != nil {
		return st, err
	}
	return st, nil
}

// solveSlider 循环尝试拖动滑块直至完成；baseline 为进入页面时 #id_captcha 的初始值。
func (m *Manager) solveSlider(ctx context.Context, sess *browserSession, attemptSeed int, maxDrags int, baseline string) bool {
	if maxDrags <= 0 {
		maxDrags = 3
	}
	for i := 0; i < maxDrags; i++ {
		if ctx.Err() != nil {
			return false
		}
		st, err := readSliderState(sess)
		if err == nil && st.Present && st.solved(baseline) {
			return true
		}
		geom, ok, err := measureSlider(ctx, sess)
		if err != nil {
			m.logEvent("warn", "读取滑块位置失败：%v", err)
			if !sleepCtx(ctx, 500*time.Millisecond) {
				return false
			}
			continue
		}
		if !ok {
			if geom.Right != 0 {
				// 滑块可能已在最右端但状态未更新，稍等再检查。
				if !sleepCtx(ctx, 500*time.Millisecond) {
					return false
				}
				if st2, err2 := readSliderState(sess); err2 == nil && st2.solved(baseline) {
					return true
				}
			}
			m.logEvent("warn", "未找到可拖动的滑块")
			if !sleepCtx(ctx, 600*time.Millisecond) {
				return false
			}
			continue
		}
		if err := dragSlider(ctx, sess, geom, attemptSeed+i); err != nil {
			if ctx.Err() != nil {
				return false
			}
			m.logEvent("warn", "拖动滑块出错：%v", err)
		}
		if !sleepCtx(ctx, 650*time.Millisecond) {
			return false
		}
		if st2, err2 := readSliderState(sess); err2 == nil && st2.solved(baseline) {
			m.logEvent("info", "滑块验证通过（%s）", firstNonEmpty(st2.Text, "已验证"))
			return true
		}
		if !sleepCtx(ctx, 450*time.Millisecond) {
			return false
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// dragSlider 以拟人化轨迹拖动滑块到轨道最右端。
func dragSlider(ctx context.Context, sess *browserSession, g sliderGeom, seed int) error {
	startX, y := g.X, g.Y
	target := g.Right - 1

	// 1. 沿曲线移动到滑块圆钮附近，短暂悬停并带轻微抖动。
	if err := humanMoveCurve(ctx, sess, startX+randomBetween(-2, 2), y+randomBetween(-2, 2), seed); err != nil {
		return err
	}
	for i := 0; i < 2; i++ {
		if !randomSleepCtx(ctx, 45, 120) {
			return ctx.Err()
		}
		if err := sess.MouseMove(startX+randomBetween(-2, 2), y+randomBetween(-1.5, 1.5), 0); err != nil {
			return err
		}
	}
	if !randomSleepCtx(ctx, 90, 240) {
		return ctx.Err()
	}
	// 2. 对准圆钮按下，按下后短暂停顿（握持动作）。
	if err := sess.MouseMove(startX+randomBetween(-0.8, 0.8), y+randomBetween(-0.8, 0.8), 0); err != nil {
		return err
	}
	if !randomSleepCtx(ctx, 50, 140) {
		return ctx.Err()
	}
	if err := sess.MousePress(startX+randomBetween(-0.5, 0.5), y+randomBetween(-0.5, 0.5)); err != nil {
		return err
	}
	if !randomSleepCtx(ctx, 110, 260) {
		return ctx.Err()
	}

	curX, curY := startX, y
	move := func(x, yy float64, buttons int) error {
		if err := sess.MouseMove(x, yy, buttons); err != nil {
			return err
		}
		curX, curY = x, yy
		return nil
	}
	dist := target - startX
	if dist < 8 {
		dist = 8
	}
	drift := randomBetween(-1.1, 1.1)
	waveAmp := randomBetween(0.4, 2.2)
	waveFreq := math.Pi * randomBetween(3, 6)
	yAt := func(progress float64) float64 {
		return y + drift*progress + math.Sin(progress*waveFreq+float64(seed))*waveAmp*progress + randomBetween(-0.8, 0.8)
	}

	// 3. 分段轨迹：慢启动 → 加速巡航 → 减速并冲过轨道右端。
	over := math.Min(g.Right+randomBetween(2, 6), target+randomBetween(5, 14))
	segments := []struct {
		to    float64
		steps int
		ease  func(float64) float64
		minMs float64
		maxMs float64
	}{
		{startX + dist*randomBetween(0.12, 0.2), int(randomBetween(5, 8)), func(t float64) float64 { return t * t }, 16, 38},
		{startX + dist*randomBetween(0.55, 0.65), int(randomBetween(7, 11)), func(t float64) float64 { return 0.35*t + 0.65*t*t }, 9, 22},
		{over, int(randomBetween(16, 24)), func(t float64) float64 { return 1 - math.Pow(1-t, 2.4) }, 10, 28},
	}
	prev := startX
	hesitated := false
	for si, seg := range segments {
		span := seg.to - prev
		if span < 1 {
			continue
		}
		for i := 1; i <= seg.steps; i++ {
			u := float64(i) / float64(seg.steps)
			x := prev + span*seg.ease(u)
			if i < seg.steps {
				x += randomBetween(-1.1, 1.1)
			} else {
				x += randomBetween(-0.6, 0.6)
			}
			prog := (x - startX) / dist
			if err := move(x, yAt(prog), 1); err != nil {
				return err
			}
			delay := randomBetween(seg.minMs, seg.maxMs)
			// 中段一次明显的“犹豫”微停顿，停顿期间手指仍带细微抖动。
			if !hesitated && si >= 1 && i == seg.steps/2+1 {
				hesitated = true
				delay += randomBetween(70, 190)
				if !sleepCtx(ctx, time.Duration(delay*float64(time.Millisecond))) {
					return ctx.Err()
				}
				if err := move(curX+randomBetween(-1.4, 1.4), curY+randomBetween(-1.2, 1.2), 1); err != nil {
					return err
				}
				if !randomSleepCtx(ctx, 25, 65) {
					return ctx.Err()
				}
				continue
			}
			if !sleepCtx(ctx, time.Duration(delay*float64(time.Millisecond))) {
				return ctx.Err()
			}
		}
		prev = seg.to
	}

	// 4. 冲过终点后驻留，带轻微抖动。
	if !randomSleepCtx(ctx, 90, 210) {
		return ctx.Err()
	}
	for i := 0; i < 2; i++ {
		if err := move(curX+randomBetween(-1.2, 1.2), curY+randomBetween(-1.0, 1.0), 1); err != nil {
			return err
		}
		if !randomSleepCtx(ctx, 30, 80) {
			return ctx.Err()
		}
	}
	// 5. 回拉校准到轨道最右端内侧，模拟把手滑过头后往回找位置。
	finalX := target - randomBetween(0, 1.5)
	back := curX - finalX
	if back < 2 {
		back = 2
		finalX = curX - back
	}
	backSteps := int(math.Max(3, math.Min(8, back*1.5)))
	for i := 1; i <= backSteps; i++ {
		u := float64(i) / float64(backSteps)
		nx := curX - back*(1-math.Pow(1-u, 2)) + randomBetween(-0.5, 0.5)
		if i == backSteps {
			nx = finalX
		}
		if err := move(nx, yAt(1)+randomBetween(-0.6, 0.6), 1); err != nil {
			return err
		}
		if !randomSleepCtx(ctx, 24, 58) {
			return ctx.Err()
		}
	}
	// 半数情况下再轻微回弹一次，避免每次轨迹过于“完美”。
	if seed%2 == 0 {
		if err := move(finalX+randomBetween(0.8, 2.0), curY+randomBetween(-0.6, 0.6), 1); err != nil {
			return err
		}
		if !randomSleepCtx(ctx, 30, 70) {
			return ctx.Err()
		}
		if err := move(finalX, curY+randomBetween(-0.4, 0.4), 1); err != nil {
			return err
		}
	}
	// 6. 停顿并微调后松开。
	if !randomSleepCtx(ctx, 140, 360) {
		return ctx.Err()
	}
	if err := move(finalX+randomBetween(-0.6, 0.6), curY+randomBetween(-0.4, 0.4), 1); err != nil {
		return err
	}
	if !randomSleepCtx(ctx, 30, 90) {
		return ctx.Err()
	}
	return sess.MouseRelease(curX, curY)
}

// humanMoveCurve 沿带随机控制点的二次贝塞尔曲线把鼠标从当前位置移到目标点，
// 每一步之间带有随机间隔，模拟真人的鼠标移动。
func humanMoveCurve(ctx context.Context, sess *browserSession, toX, toY float64, seed int) error {
	fromX, fromY, ok := sess.mousePos()
	if !ok {
		fromX, fromY = toX+randomBetween(-180, 180), toY+randomBetween(-130, 130)
	}
	dx, dy := toX-fromX, toY-fromY
	dist := math.Hypot(dx, dy)
	if dist < 1.5 {
		return sess.MouseMove(toX+randomBetween(-0.8, 0.8), toY+randomBetween(-0.8, 0.8), 0)
	}
	nx, ny := -dy/dist, dx/dist
	bend := randomBetween(-0.16, 0.16) * dist
	if math.Abs(bend) < 8 {
		dir := 1.0
		if seed%2 == 0 {
			dir = -1
		}
		bend = dir * randomBetween(8, 22)
	}
	cx := (fromX+toX)/2 + nx*bend + randomBetween(-10, 10)
	cy := (fromY+toY)/2 + ny*bend + randomBetween(-10, 10)
	steps := int(math.Max(6, math.Min(26, dist/14)))
	for i := 1; i <= steps; i++ {
		t := float64(i) / float64(steps)
		e := t * t * (3 - 2*t)
		u := 1 - e
		x := u*u*fromX + 2*u*e*cx + e*e*toX
		yy := u*u*fromY + 2*u*e*cy + e*e*toY
		if i < steps {
			x += randomBetween(-1.0, 1.0)
			yy += randomBetween(-1.0, 1.0)
		}
		if err := sess.MouseMove(x, yy, 0); err != nil {
			return err
		}
		if !sleepCtx(ctx, time.Duration(randomBetween(8, 20)*float64(time.Millisecond))) {
			return ctx.Err()
		}
	}
	return nil
}

// typeHuman 逐字符输入文本，模拟真人的打字节奏（随机间隔、偶发停顿）。
func typeHuman(ctx context.Context, sess *browserSession, text string) error {
	runes := []rune(text)
	pauseAt := -1
	if len(runes) > 6 {
		pauseAt = 2 + int(randomBetween(0, float64(len(runes)-5)))
	}
	for i, r := range runes {
		if err := sess.InsertText(string(r)); err != nil {
			return err
		}
		if !randomSleepCtx(ctx, 45, 150) {
			return ctx.Err()
		}
		if i == pauseAt && !randomSleepCtx(ctx, 180, 420) {
			return ctx.Err()
		}
	}
	return nil
}

// clickElement 滚动到元素可视区域后以鼠标事件点击。
func clickElement(ctx context.Context, sess *browserSession, selector string) error {
	js := fmt.Sprintf(`(() => { const el = document.querySelector(%s); if (!el) return null; el.scrollIntoView({block:'center'}); const r = el.getBoundingClientRect(); return {x: r.x + r.width/2, y: r.y + r.height/2, w: r.width, h: r.height}; })()`, jsonString(selector))
	raw, err := sess.page.Eval(js, 4000*time.Millisecond)
	if err != nil {
		return err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return fmt.Errorf("未找到元素 %s", selector)
	}
	var rect struct {
		X float64 `json:"x"`
		Y float64 `json:"y"`
		W float64 `json:"w"`
		H float64 `json:"h"`
	}
	if err := json.Unmarshal(raw, &rect); err != nil {
		return err
	}
	if !randomSleepCtx(ctx, 280, 520) {
		return ctx.Err()
	}
	// 滚动后重新测量，避免位置变化。
	raw, err = sess.page.Eval(js, 4000*time.Millisecond)
	if err == nil && len(raw) > 0 && string(raw) != "null" {
		_ = json.Unmarshal(raw, &rect)
	}
	if rect.X <= 0 || rect.Y <= 0 || rect.X > viewportWidth || rect.Y > viewportHeight {
		return fmt.Errorf("元素 %s 不在可视区域内", selector)
	}
	hitX := rect.X + randomBetween(-6, 6)
	hitY := rect.Y + randomBetween(-3, 3)
	// 先沿曲线移到元素附近，稍微停顿后再对准落点按下。
	if err := humanMoveCurve(ctx, sess, hitX+randomBetween(-14, 14), hitY+randomBetween(-10, 10), 3); err != nil {
		return err
	}
	if !randomSleepCtx(ctx, 70, 180) {
		return ctx.Err()
	}
	if err := sess.MouseMove(hitX, hitY, 0); err != nil {
		return err
	}
	if !randomSleepCtx(ctx, 60, 150) {
		return ctx.Err()
	}
	if err := sess.MousePress(hitX, hitY); err != nil {
		return err
	}
	if !randomSleepCtx(ctx, 70, 160) {
		return ctx.Err()
	}
	return sess.MouseRelease(hitX, hitY)
}

type addPageState struct {
	URL       string `json:"url"`
	Path      string `json:"path"`
	Title     string `json:"title"`
	Ready     bool   `json:"ready"`
	HasForm   bool   `json:"hasForm"`
	HasEditor bool   `json:"hasEditor"`
	HasSlider bool   `json:"hasSlider"`
	BodyHead  string `json:"bodyHead"`
}

func getAddPageState(sess *browserSession) (addPageState, error) {
	var st addPageState
	js := `(() => {
		let hasEditor = false;
		try { hasEditor = typeof contentEditor_id_content !== 'undefined' && contentEditor_id_content && typeof contentEditor_id_content.setValue === 'function'; } catch(e) {}
		const hasForm = !!document.getElementById('postform');
		const hasSlider = !!document.getElementById('aliyunCaptcha-sliding-slider');
		return {
			url: String(location.href||''), path: String(location.pathname||''), title: String(document.title||''),
			hasForm: hasForm, hasEditor: hasEditor, hasSlider: hasSlider,
			// 只以表单、编辑器、滑块组件是否就绪为准，不等待图片/统计等子资源全部加载完成。
			ready: hasForm && hasEditor && hasSlider,
			bodyHead: ((document.body && document.body.innerText) || '').slice(0, 400)
		};
	})()`
	if err := sess.page.EvalJSON(js, &st, 4000*time.Millisecond); err != nil {
		return st, err
	}
	return st, nil
}

// waitAddPageReady 等待 /add/ 表单、Vditor 与滑块组件就绪。
func waitAddPageReady(ctx context.Context, sess *browserSession) (addPageState, error) {
	deadline := time.Now().Add(22 * time.Second)
	var last addPageState
	var lastErr error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return last, ctx.Err()
		}
		st, err := getAddPageState(sess)
		if err == nil {
			last = st
			lastErr = nil
			if strings.Contains(st.Path, "/login") || strings.Contains(st.Path, "/identification") {
				return st, nil
			}
			if st.Ready {
				return st, nil
			}
		} else {
			lastErr = err
		}
		if !sleepCtx(ctx, 350*time.Millisecond) {
			return last, ctx.Err()
		}
	}
	if lastErr != nil {
		return last, lastErr
	}
	return last, nil
}

func (m *Manager) failAddPageCheck(st addPageState, sess *browserSession, baseline int64) error {
	if strings.Contains(st.Path, "/login") {
		return fmt.Errorf("登录已失效，请先登录 eduSRC 账号")
	}
	if strings.Contains(st.Path, "/identification") {
		return fmt.Errorf("账号尚未完成实名认证，无法提交漏洞")
	}
	if strings.Contains(st.BodyHead, "实名认证") {
		return fmt.Errorf("账号尚未完成实名认证，无法提交漏洞")
	}
	for _, msg := range sess.dialogsSince(baseline) {
		if strings.Contains(msg, "实名") {
			return fmt.Errorf("账号尚未完成实名认证，无法提交漏洞")
		}
	}
	if !st.HasForm {
		return fmt.Errorf("未找到漏洞提交表单（页面：%s）", firstNonEmpty(st.Title, st.Path))
	}
	if !st.HasEditor {
		return fmt.Errorf("未找到报告内容编辑器（Vditor）")
	}
	if !st.HasSlider {
		return fmt.Errorf("未找到提交滑块验证组件")
	}
	return nil
}

type fillPayload struct {
	Title       string `json:"title"`
	Category    string `json:"category"`
	Level       string `json:"level"`
	URL         string `json:"url"`
	Network     string `json:"network"`
	Credentials bool   `json:"credentials"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	FirmID      string `json:"firm_id"`
	FirmTerm    string `json:"firm_term"`
	CompanyID   string `json:"company_id"`
	CompanyTerm string `json:"company_term"`
	Content     string `json:"content"`
}

func (m *Manager) fillForm(ctx context.Context, sess *browserSession, req *SubmitRequest, content string) error {
	payload := fillPayload{
		Title: req.Title, Category: req.Category, Level: req.Level, URL: req.URLText,
		Network: req.Network, Credentials: req.Credentials, Username: req.Username, Password: req.Password,
		FirmID: req.FirmID, FirmTerm: firstNonEmpty(req.FirmName, req.Title),
		CompanyID: req.CompanyID, CompanyTerm: firstNonEmpty(req.CompanyName, "其他"),
		Content: content,
	}
	if payload.Network == "" {
		payload.Network = "internet"
	}
	raw, _ := json.Marshal(payload)
	js := fmt.Sprintf(`(async () => {
		const req = %s;
		const setVal = (sel, v) => {
			const el = document.querySelector(sel);
			if (!el) return false;
			if (el.type === 'checkbox' || el.type === 'radio') {
				el.checked = !!v;
				el.dispatchEvent(new Event('change', {bubbles:true}));
				return true;
			}
			const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : el.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
			const desc = Object.getOwnPropertyDescriptor(proto, 'value');
			if (!desc || !desc.set) { el.value = v; } else { desc.set.call(el, v); }
			el.dispatchEvent(new Event('input', {bubbles:true}));
			el.dispatchEvent(new Event('change', {bubbles:true}));
			return true;
		};
		setVal('#id_title', req.title);
		setVal('#id_category', req.category);
		setVal('#id_level', req.level);
		setVal('#id_url', req.url);
		setVal('#id_network', req.network);
		setVal('#id_credentials', req.credentials ? 'True' : 'False');
		if (req.username) setVal('#id_username', req.username);
		if (req.password) setVal('#id_password', req.password);
		const pick = async (kind, selector, id, term) => {
			const sel = document.querySelector(selector);
			if (!sel) return false;
			if (!id) return false;
			let opt = Array.from(sel.options).find(o => String(o.value) === String(id));
			if (!opt && term) {
				try {
					const r = await fetch('/ajax/' + kind + '/list/?term=' + encodeURIComponent(term), {headers: {'X-Requested-With': 'XMLHttpRequest'}, credentials: 'same-origin'});
					const j = await r.json();
					const item = (j.results || []).find(x => String(x.id) === String(id)) || {id: id, text: term};
					opt = new Option(String(item.text), String(item.id), true, true);
					sel.add(opt);
				} catch (e) {}
			}
			if (!opt) return false;
			if (window.jQuery && window.jQuery.fn && window.jQuery.fn.select2) {
				window.jQuery(sel).val(String(opt.value)).trigger('change');
			} else {
				setVal(selector, String(opt.value));
			}
			return true;
		};
		const out = {};
		out.firm = await pick('firm', '#id_firm', req.firm_id, req.firm_term);
		out.company = await pick('company', '#id_company', req.company_id, req.company_term);
		if (typeof contentEditor_id_content !== 'undefined' && contentEditor_id_content && typeof contentEditor_id_content.setValue === 'function') {
			contentEditor_id_content.setValue(req.content);
			await new Promise(r => setTimeout(r, 450));
			out.vditorLen = contentEditor_id_content.getValue().length;
		} else {
			setVal('#id_content', req.content);
			out.vditorLen = -1;
		}
		const hidden = document.getElementById('id_content');
		if (hidden && hidden.value !== req.content) {
			setVal('#id_content', req.content);
		}
		return out;
	})()`, string(raw))
	if _, err := sess.page.Eval(js, 25*time.Second); err != nil {
		return fmt.Errorf("填写表单失败: %w", err)
	}
	if !sleepCtx(ctx, 400*time.Millisecond) {
		return ctx.Err()
	}
	return nil
}

func (m *Manager) attachFile(ctx context.Context, sess *browserSession, req *SubmitRequest) error {
	if strings.TrimSpace(req.AttachmentPath) == "" {
		return nil
	}
	if err := sess.SetFileInput("#id_attachment", req.AttachmentPath); err != nil {
		return fmt.Errorf("设置附件失败: %w", err)
	}
	if !sleepCtx(ctx, 450*time.Millisecond) {
		return ctx.Err()
	}
	var info struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
	}
	js := `(() => { const el = document.querySelector('#id_attachment'); const f = el && el.files && el.files[0]; return f ? {name: f.name, size: f.size} : null; })()`
	raw, err := sess.page.Eval(js, 3000*time.Millisecond)
	if err == nil && len(raw) > 0 && string(raw) != "null" {
		_ = json.Unmarshal(raw, &info)
	}
	if info.Name == "" {
		return fmt.Errorf("附件未能设置到上传控件")
	}
	m.logEvent("info", "已设置附件：%s（%d 字节）", info.Name, info.Size)
	return nil
}

func (m *Manager) readFormSummary(sess *browserSession) (*FormSummary, error) {
	var out struct {
		Title          string `json:"title"`
		Category       string `json:"category"`
		CategoryLabel  string `json:"categoryLabel"`
		Level          string `json:"level"`
		FirmID         string `json:"firmId"`
		Firm           string `json:"firm"`
		CompanyID      string `json:"companyId"`
		Company        string `json:"company"`
		Network        string `json:"network"`
		Credentials    string `json:"credentials"`
		Username       string `json:"username"`
		URL            string `json:"url"`
		ContentLength  int    `json:"contentLength"`
		ContentPreview string `json:"contentPreview"`
		Attachment     string `json:"attachment"`
		EditorReady    bool   `json:"editorReady"`
	}
	js := `(() => {
		const val = id => { const el = document.getElementById(id); return el ? String(el.value === undefined || el.value === null ? '' : el.value) : ''; };
		const selText = id => { const el = document.getElementById(id); if (!el) return ''; const o = el.options[el.selectedIndex]; return o ? String(o.textContent||'').trim() : ''; };
		const att = document.querySelector('#id_attachment');
		let content = val('id_content');
		let editorReady = false;
		try {
			if (typeof contentEditor_id_content !== 'undefined' && contentEditor_id_content && typeof contentEditor_id_content.getValue === 'function') {
				const v = contentEditor_id_content.getValue();
				if (!content) content = v;
				editorReady = true;
			}
		} catch(e) {}
		return {
			title: val('id_title'), category: val('id_category'), categoryLabel: selText('id_category'), level: val('id_level'),
			firmId: val('id_firm'), firm: selText('id_firm'), companyId: val('id_company'), company: selText('id_company'),
			network: val('id_network'), credentials: val('id_credentials'), username: val('id_username'), url: val('id_url'),
			contentLength: content.length, contentPreview: content.slice(0, 600),
			attachment: att && att.files && att.files[0] ? String(att.files[0].name||'') : '',
			editorReady: editorReady
		};
	})()`
	if err := sess.page.EvalJSON(js, &out, 6000*time.Millisecond); err != nil {
		return nil, err
	}
	return &FormSummary{
		Title: out.Title, Category: out.Category, CategoryLabel: out.CategoryLabel, Level: out.Level,
		FirmID: out.FirmID, Firm: out.Firm, CompanyID: out.CompanyID, Company: out.Company,
		Network: out.Network, Credentials: strings.EqualFold(out.Credentials, "true"),
		Username: out.Username, URLText: out.URL, ContentLength: out.ContentLength,
		ContentPreview: out.ContentPreview, Attachment: out.Attachment,
	}, nil
}

func (m *Manager) saveSubmitScreenshot(sess *browserSession, name string) string {
	if sess == nil || strings.TrimSpace(name) == "" {
		return ""
	}
	name = sanitizeFileBase(name)
	if name == "" {
		return ""
	}
	data, err := sess.Screenshot(75, 1.0)
	if err != nil {
		return ""
	}
	dir := m.ScreenshotsDir()
	if err := ensureDir(dir); err != nil {
		return ""
	}
	path := dir + string(filepathSeparator) + name
	if err := writeFileAtomic(path, data, 0o600); err != nil {
		return ""
	}
	return name
}

// Submit 自动填写 eduSRC 漏洞表单；preview 模式拦截提交请求，submit 模式真实提交。
func (m *Manager) Submit(ctx context.Context, req *SubmitRequest) (*SubmitResult, error) {
	start := time.Now()
	if req == nil {
		return nil, fmt.Errorf("请求不能为空")
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "preview" && mode != "submit" {
		return nil, fmt.Errorf("不支持的执行模式: %s", req.Mode)
	}
	if strings.TrimSpace(req.Title) == "" {
		return nil, fmt.Errorf("标题不能为空")
	}
	if strings.TrimSpace(req.Category) == "" {
		return nil, fmt.Errorf("漏洞分类不能为空")
	}
	if strings.TrimSpace(req.Level) == "" {
		return nil, fmt.Errorf("危害等级不能为空")
	}
	if strings.TrimSpace(req.FirmID) == "" {
		return nil, fmt.Errorf("请先选择所属单位（厂商）")
	}
	if req.Credentials && (strings.TrimSpace(req.Username) == "" || req.Password == "") {
		return nil, fmt.Errorf("已选择需要账号密码，请填写受影响系统的账号和密码")
	}

	sess, err := m.EnsureBrowser()
	if err != nil {
		return nil, err
	}
	if len(req.Cookies) > 0 {
		if err := sess.SetCookies(req.Cookies); err != nil {
			m.logEvent("warn", "注入已保存 cookies 失败：%v", err)
		}
	}
	m.hub.Publish(Event{Type: "status", Action: mode, Message: "正在打开发布漏洞页面…", Data: map[string]interface{}{"running": true, "action": mode}})

	content := req.Content
	fields := &FormSummary{}
	// 1. 上传报告内引用的本地图片到 eduSRC OSS，并替换为返回地址。
	cookies, _ := sess.GetCookies()
	if strings.TrimSpace(content) != "" && len(req.Images) > 0 {
		uploaded, failed := m.uploadImages(ctx, sess, cookies, req.Images, &content)
		fields.ImagesUploaded = uploaded
		fields.ImagesFailed = failed
	}

	// 2. 准备演练模式的请求拦截（任何发往 /add 的 POST 都会被中止，绝不真实提交）。
	var (
		previewMu       sync.Mutex
		previewCaptured string
		previewFetchOn  bool
	)
	stopPreviewFetch := func() {
		if previewFetchOn {
			sess.fetchMu.Lock()
			sess.fetchHandler = nil
			sess.fetchMu.Unlock()
			_, _ = sess.page.Call("Fetch.disable", nil, 4*time.Second)
			previewFetchOn = false
		}
	}
	if mode == "preview" {
		sess.fetchMu.Lock()
		sess.fetchHandler = func(fr *fetchPausedRequest) {
			if strings.EqualFold(fr.Method, "POST") {
				previewMu.Lock()
				if previewCaptured == "" {
					post := fr.PostData
					if len(post) > 512*1024 {
						post = post[:512*1024]
					}
					previewCaptured = post
				}
				previewMu.Unlock()
				_, _ = sess.page.Call("Fetch.failRequest", map[string]interface{}{"requestId": fr.RequestID, "errorReason": "Aborted"}, 4*time.Second)
				return
			}
			_, _ = sess.page.Call("Fetch.continueRequest", map[string]interface{}{"requestId": fr.RequestID}, 4*time.Second)
		}
		sess.fetchMu.Unlock()
		if _, err := sess.page.Call("Fetch.enable", map[string]interface{}{
			"patterns": []map[string]interface{}{{"urlPattern": "*src.sjtu.edu.cn/*", "requestStage": "Request"}},
		}, 5*time.Second); err != nil {
			sess.fetchMu.Lock()
			sess.fetchHandler = nil
			sess.fetchMu.Unlock()
			return nil, fmt.Errorf("启用演练拦截失败: %w", err)
		}
		previewFetchOn = true
		defer stopPreviewFetch()
	}

	result := &SubmitResult{Mode: mode, Fields: fields}
	var lastErr error
	const maxAttempts = 3
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		result.Attempts = attempt
		m.logEvent("info", "%s尝试 %d/%d：打开漏洞提交页", map[bool]string{true: "提交", false: "演练"}[mode == "submit"], attempt, maxAttempts)
		baseline := sess.dialogBaseline()
		if err := sess.Navigate(ctx, EduSRCAddURL); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			lastErr = err
			m.logEvent("warn", "打开提交页加载较慢，继续检测页面元素：%v", err)
		}
		if !randomSleepCtx(ctx, 1200, 2200) {
			return nil, ctx.Err()
		}
		st, err := waitAddPageReady(ctx, sess)
		if err != nil {
			lastErr = err
			continue
		}
		if err := m.failAddPageCheck(st, sess, baseline); err != nil {
			// 登录失效/未实名属于确定错误，直接返回。
			if strings.Contains(err.Error(), "登录已失效") || strings.Contains(err.Error(), "实名认证") {
				return nil, err
			}
			lastErr = err
			m.logEvent("warn", "提交页未就绪：%v", err)
			if !randomSleepCtx(ctx, 800, 1600) {
				return nil, ctx.Err()
			}
			continue
		}
		m.setStateURL(st.URL, st.Title)

		// 每次重载后重新上传图片（内容仍保留上次替换后的地址，uploadImages 对已替换地址无影响），
		// 刷新 cookies 以保证 CSRF token 有效。
		cookies, _ = sess.GetCookies()
		if attempt > 1 && len(req.Images) > 0 {
			uploaded, failed := m.uploadImages(ctx, sess, cookies, req.Images, &content)
			fields.ImagesUploaded = uploaded
			fields.ImagesFailed = failed
		}

		if err := m.fillForm(ctx, sess, req, content); err != nil {
			lastErr = err
			m.logEvent("warn", "填写表单失败：%v", err)
			continue
		}
		if err := m.attachFile(ctx, sess, req); err != nil {
			lastErr = err
			m.logEvent("warn", "设置附件失败：%v", err)
			continue
		}
		if mode == "preview" {
			if _, err := sess.page.Eval(`(() => {
				window.__edusrcPreview = {count: 0, payload: null};
				try {
					if (window.jQuery) {
						window.jQuery('#postform').on('submit', function(e) {
							e.preventDefault();
							window.__edusrcPreview.count++;
							try {
								const f = new FormData(document.getElementById('postform'));
								const out = {};
								for (const [k, v] of f.entries()) {
									if (typeof v === 'string') out[k] = v.length > 300 ? v.slice(0, 300) + '…' : v;
									else out[k] = {filename: String(v.name||''), size: Number(v.size||0)};
								}
								window.__edusrcPreview.payload = out;
							} catch(err) {}
							return false;
						});
					}
				} catch(e) {}
				return true;
			})()`, 5000*time.Millisecond); err != nil {
				m.logEvent("warn", "安装演练拦截脚本失败：%v", err)
			}
		}

		summary, err := m.readFormSummary(sess)
		if err != nil {
			lastErr = err
			continue
		}
		summary.ImagesUploaded = fields.ImagesUploaded
		summary.ImagesFailed = fields.ImagesFailed
		fields = summary

		// 点击提交前，等待滑块完成。
		capBase, _ := readSliderState(sess)
		m.logEvent("info", "拖动提交页滑块验证…")
		solved := m.solveSlider(ctx, sess, attempt+7, 4, capBase.CaptchaVal)
		if !solved {
			lastErr = fmt.Errorf("提交页滑块验证未通过")
			m.logEvent("warn", "提交页滑块未通过，重试")
			if !randomSleepCtx(ctx, 900, 1600) {
				return nil, ctx.Err()
			}
			continue
		}
		fields.SliderSolved = true
		if !randomSleepCtx(ctx, 300, 700) {
			return nil, ctx.Err()
		}

		clickBaseline := sess.dialogBaseline()
		m.logEvent("info", "点击提交按钮（%s模式）…", map[bool]string{true: "真实提交", false: "演练拦截"}[mode == "submit"])
		if err := clickElement(ctx, sess, "#submit_button"); err != nil {
			lastErr = err
			m.logEvent("warn", "点击提交按钮失败：%v", err)
			continue
		}

		if mode == "preview" {
			// 等待拦截触发。
			intercepted := false
			for i := 0; i < 24; i++ {
				if !sleepCtx(ctx, 400*time.Millisecond) {
					return nil, ctx.Err()
				}
				var iv struct {
					Count      int                    `json:"count"`
					Payload    map[string]interface{} `json:"payload"`
					SliderText string                 `json:"sliderText"`
					CaptchaVal string                 `json:"captchaVal"`
					URL        string                 `json:"url"`
				}
				raw, _ := sess.page.Eval(`(() => ({
					count: (window.__edusrcPreview && window.__edusrcPreview.count) || 0,
					payload: (window.__edusrcPreview && window.__edusrcPreview.payload) || null,
					sliderText: (document.getElementById('aliyunCaptcha-sliding-text')||{}).textContent || '',
					captchaVal: (document.getElementById('id_captcha')||{}).value || '',
					url: location.href
				}))()`, 3000*time.Millisecond)
				if len(raw) > 0 {
					_ = json.Unmarshal(raw, &iv)
				}
				previewMu.Lock()
				captured := previewCaptured
				previewMu.Unlock()
				dialogs := sess.dialogsSince(clickBaseline)
				allMsg := strings.Join(dialogs, "|")
				if strings.Contains(allMsg, "人机验证") || strings.Contains(allMsg, "验证不通过") {
					fields.CaptchaRejected = true
					lastErr = fmt.Errorf("提交时人机验证不通过")
					m.logEvent("warn", "提交滑块被人机验证拒绝，重载页面后重试")
					break
				}
				if iv.Count > 0 || captured != "" {
					intercepted = true
					// 稍等确保 Fetch.failRequest 完成，绝不产生真实提交。
					sleepCtx(ctx, 600*time.Millisecond)
					previewMu.Lock()
					captured = previewCaptured
					previewMu.Unlock()
					if captured != "" {
						result.CapturedPost = truncateString(captured, 4000)
					}
					break
				}
				if strings.Contains(iv.URL, "/login") {
					return nil, fmt.Errorf("登录已失效，请先登录 eduSRC 账号")
				}
			}
			if intercepted {
				result.Success = true
				result.Intercepted = true
				result.FinalURL = ivURL(sess)
				result.Message = "演练完成：表单已自动填写、图片已上传、滑块已通过，提交请求已被拦截（未真实提交）"
				result.Fields = fields
				result.DialogMessages = sess.dialogsSince(clickBaseline)
				result.DurationMs = time.Since(start).Milliseconds()
				m.logEvent("info", "演练拦截成功，未产生真实提交")
				if mode == "preview" {
					stopPreviewFetch()
					result.ScreenshotFile = m.saveSubmitScreenshot(sess, req.ScreenshotName)
				}
				if c, err := sess.GetCookies(); err == nil {
					result.Cookies = c
				}
				return result, nil
			}
			if lastErr == nil {
				lastErr = fmt.Errorf("等待演练拦截超时")
			}
			if !randomSleepCtx(ctx, 800, 1500) {
				return nil, ctx.Err()
			}
			continue
		}

		// 真实提交模式：等待成功/失败反馈。
		submitted := false
		var successMsg string
		for i := 0; i < 60; i++ {
			if !sleepCtx(ctx, 500*time.Millisecond) {
				return nil, ctx.Err()
			}
			var ps struct {
				URL        string `json:"url"`
				Path       string `json:"path"`
				Title      string `json:"title"`
				HasForm    bool   `json:"hasForm"`
				Alerts     string `json:"alerts"`
				BodyHead   string `json:"bodyHead"`
				SliderText string `json:"sliderText"`
			}
			raw, err := sess.page.Eval(`(() => ({
				url: location.href, path: location.pathname, title: document.title,
				hasForm: !!document.getElementById('postform'),
				alerts: [...document.querySelectorAll('.am-alert')].map(e => (e.innerText||'').trim()).filter(Boolean).join('|'),
				bodyHead: ((document.body && document.body.innerText) || '').slice(0, 1500),
				sliderText: (document.getElementById('aliyunCaptcha-sliding-text')||{}).textContent || ''
			}))()`, 3000*time.Millisecond)
			if err == nil && len(raw) > 0 {
				_ = json.Unmarshal(raw, &ps)
			}
			dialogs := sess.dialogsSince(clickBaseline)
			allMsg := strings.Join(dialogs, "|") + "|" + ps.Alerts
			body := ps.BodyHead
			if strings.Contains(allMsg, "人机验证") || strings.Contains(allMsg, "验证不通过") || strings.Contains(body, "人机验证不通过") {
				fields.CaptchaRejected = true
				lastErr = fmt.Errorf("提交时人机验证不通过")
				m.logEvent("warn", "提交滑块被人机验证拒绝（第 %d 次）", attempt)
				break
			}
			if strings.Contains(allMsg, "实名") || strings.Contains(body, "实名认证") || strings.Contains(ps.Path, "/identification") {
				return nil, fmt.Errorf("账号尚未完成实名认证，无法提交漏洞")
			}
			if strings.Contains(ps.Path, "/login") {
				return nil, fmt.Errorf("登录已失效，请先登录 eduSRC 账号")
			}
			successSignals := []string{"提交成功", "投递成功", "感谢提交", "感谢您的提交", "等待审核"}
			for _, sig := range successSignals {
				if strings.Contains(allMsg, sig) || strings.Contains(body, sig) {
					submitted = true
					successMsg = sig
					break
				}
			}
			if !submitted && !ps.HasForm && ps.Path != "" && !strings.Contains(ps.Path, "/add") {
				submitted = true
				successMsg = "页面已跳转：" + ps.Path
			}
			if submitted {
				result.FinalURL = ps.URL
				result.Message = "提交成功（" + successMsg + "）"
				m.logEvent("info", "eduSRC 提交成功：%s", firstNonEmpty(ps.URL, ps.Path))
				break
			}
			failSignals := []string{"提交失败", "错误", "不能为空", "请填写", "请选择"}
			for _, sig := range failSignals {
				if strings.Contains(allMsg, sig) {
					lastErr = fmt.Errorf("平台提示：%s", truncateString(firstNonEmpty(allMsg, body), 200))
					m.logEvent("warn", "平台反馈：%v", lastErr)
					break
				}
			}
			if lastErr != nil && strings.Contains(lastErr.Error(), "平台提示") {
				break
			}
		}
		if submitted {
			result.Success = true
			result.FinalURL = ivURL(sess)
			result.Fields = fields
			result.DialogMessages = sess.dialogsSince(clickBaseline)
			result.DurationMs = time.Since(start).Milliseconds()
			result.ScreenshotFile = m.saveSubmitScreenshot(sess, req.ScreenshotName)
			if c, err := sess.GetCookies(); err == nil {
				result.Cookies = c
			}
			return result, nil
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("等待提交结果超时，请查看浏览器画面确认是否已提交")
		}
		if strings.Contains(lastErr.Error(), "平台提示") {
			break
		}
		if !randomSleepCtx(ctx, 900, 1600) {
			return nil, ctx.Err()
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("提交未完成")
	}
	result.FinalURL = ivURL(sess)
	result.Fields = fields
	result.DurationMs = time.Since(start).Milliseconds()
	result.Message = lastErr.Error()
	if mode == "preview" {
		stopPreviewFetch()
	}
	result.ScreenshotFile = m.saveSubmitScreenshot(sess, req.ScreenshotName)
	if c, err := sess.GetCookies(); err == nil {
		result.Cookies = c
	}
	return result, lastErr
}

func ivURL(sess *browserSession) string {
	if sess == nil || sess.page == nil {
		return ""
	}
	raw, err := sess.page.Eval(`location.href`, 2000*time.Millisecond)
	if err != nil {
		return ""
	}
	var url string
	_ = json.Unmarshal(raw, &url)
	return url
}

func truncateString(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	// 避免截断 UTF-8 多字节字符
	cut := max
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}

func (m *Manager) uploadImages(ctx context.Context, sess *browserSession, cookies []Cookie, images []ImageUpload, content *string) ([]UploadedImage, []string) {
	var uploaded []UploadedImage
	var failed []string
	seen := map[string]string{}
	for i, img := range images {
		if ctx.Err() != nil {
			break
		}
		ref := strings.TrimSpace(img.Ref)
		if ref == "" || len(img.Data) == 0 {
			continue
		}
		if _, ok := seen[ref]; ok {
			continue
		}
		// 如果 content 中已不存在该引用（已被替换），跳过重复上传。
		if !strings.Contains(*content, ref) {
			continue
		}
		filename := sanitizeUploadFilename(img.Filename, i)
		m.logEvent("info", "上传报告图片 %d/%d：%s", i+1, len(images), filename)
		url, err := uploadImageHTTP(ctx, cookies, filename, img.Mime, img.Data)
		if err != nil || url == "" {
			// 回退到页面上下文上传（与 Vditor 一致）。
			url2, err2 := uploadImageInPage(sess, filename, img.Mime, img.Data)
			if err2 == nil && url2 != "" {
				url = url2
				err = nil
			} else if err == nil {
				err = err2
			}
		}
		if err != nil || url == "" {
			msg := filename
			if err != nil {
				msg += "（" + err.Error() + "）"
			}
			failed = append(failed, msg)
			m.logEvent("warn", "图片上传失败：%s", msg)
			continue
		}
		seen[ref] = url
		*content = strings.ReplaceAll(*content, ref, url)
		uploaded = append(uploaded, UploadedImage{Ref: ref, URL: url, Filename: filename})
		m.logEvent("info", "图片已上传：%s → %s", filename, url)
	}
	return uploaded, failed
}

func sanitizeUploadFilename(name string, idx int) string {
	name = strings.TrimSpace(name)
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	if name == "" || name == "." || name == ".." {
		name = fmt.Sprintf("image-%d.png", idx+1)
	}
	if len(name) > 80 {
		ext := ""
		if dot := strings.LastIndex(name, "."); dot > 0 {
			ext = name[dot:]
		}
		name = fmt.Sprintf("image-%d%s", idx+1, ext)
	}
	return name
}

func sanitizeFileBase(name string) string {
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
	if name == "" || name == "." || name == ".." {
		return ""
	}
	if len(name) > 120 {
		name = name[len(name)-120:]
	}
	return name
}

func uploadImageInPage(sess *browserSession, filename, mime string, data []byte) (string, error) {
	if sess == nil || sess.page == nil {
		return "", ErrBrowserClosed
	}
	if len(data) > 6*1024*1024 {
		return "", fmt.Errorf("图片过大，无法通过页面脚本上传")
	}
	if mime == "" {
		mime = "application/octet-stream"
	}
	b64 := base64.StdEncoding.EncodeToString(data)
	js := fmt.Sprintf(`(async () => {
		const bin = atob(%s);
		const arr = new Uint8Array(bin.length);
		for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
		const fd = new FormData();
		fd.append('file', new File([arr], %s, {type: %s}));
		let token = '';
		try { token = jQuery.cookie('csrftoken') || ''; } catch(e) {}
		const r = await fetch('/upload-images/', {method: 'POST', body: fd, headers: {'X-CSRFToken': token, 'X-Requested-With': 'XMLHttpRequest'}, credentials: 'same-origin'});
		const text = await r.text();
		return {status: r.status, text: text};
	})()`, jsonString(b64), jsonString(filename), jsonString(mime))
	raw, err := sess.page.Eval(js, 40*time.Second)
	if err != nil {
		return "", err
	}
	var out struct {
		Status int    `json:"status"`
		Text   string `json:"text"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", err
	}
	var parsed struct {
		Status string `json:"status"`
		URL    string `json:"url"`
	}
	if err := json.Unmarshal([]byte(out.Text), &parsed); err != nil {
		return "", fmt.Errorf("解析上传响应失败")
	}
	if parsed.Status != "success" || !validUploadedImageURL(parsed.URL) {
		return "", fmt.Errorf("平台返回上传失败")
	}
	return parsed.URL, nil
}

func validUploadedImageURL(u string) bool {
	u = strings.TrimSpace(u)
	if u == "" {
		return false
	}
	if strings.HasPrefix(u, "/media/") {
		return !strings.Contains(u, "..") && !strings.ContainsAny(u, " \t\r\n\"'<>\\")
	}
	if strings.HasPrefix(u, "https://src.sjtu.edu.cn/media/") {
		return !strings.Contains(u, "..")
	}
	return false
}

// pageDialogHandler 在 launchBrowser 中挂载到 Fetch.requestPaused；此文件提供辅助方法。
func (s *browserSession) handlePausedRequest(fr *fetchPausedRequest) {
	if s == nil || s.page == nil {
		return
	}
	s.fetchMu.Lock()
	h := s.fetchHandler
	s.fetchMu.Unlock()
	if h != nil {
		h(fr)
		return
	}
	_, _ = s.page.Call("Fetch.continueRequest", map[string]interface{}{"requestId": fr.RequestID}, 4*time.Second)
}
