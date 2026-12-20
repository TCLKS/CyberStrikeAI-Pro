package edusrc

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

var errCDPClosed = errors.New("浏览器调试连接已关闭")

type cdpResponse struct {
	ID     int64           `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    string `json:"data,omitempty"`
	} `json:"error,omitempty"`
}

type cdpEvent struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type cdpEnvelope struct {
	ID     int64           `json:"id,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    string `json:"data,omitempty"`
	} `json:"error,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
}

type cdpHandler func(params json.RawMessage)

// cdpClient 是极简的 Chrome DevTools Protocol 客户端（基于 websocket）。
type cdpClient struct {
	conn *websocket.Conn

	writeMu sync.Mutex
	nextID  atomic.Int64

	mu      sync.Mutex
	pending map[int64]chan cdpResponse
	closed  bool
	closeCh chan struct{}

	handlersMu sync.RWMutex
	handlers   map[string][]cdpHandler

	eventCh chan cdpEvent
	doneCh  chan struct{}
}

func dialCDP(wsURL string, timeout time.Duration) (*cdpClient, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := websocket.Dialer{HandshakeTimeout: timeout}
	conn, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("连接浏览器调试端口失败: %w", err)
	}
	conn.SetReadLimit(32 * 1024 * 1024)
	c := &cdpClient{
		conn:     conn,
		pending:  make(map[int64]chan cdpResponse),
		closeCh:  make(chan struct{}),
		handlers: make(map[string][]cdpHandler),
		eventCh:  make(chan cdpEvent, 512),
		doneCh:   make(chan struct{}),
	}
	go c.readLoop()
	go c.eventLoop()
	return c, nil
}

func (c *cdpClient) readLoop() {
	defer func() {
		c.closeWithError(errCDPClosed)
		close(c.doneCh)
	}()
	for {
		_, data, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		var env cdpEnvelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		if env.ID != 0 {
			c.mu.Lock()
			ch, ok := c.pending[env.ID]
			if ok {
				delete(c.pending, env.ID)
			}
			c.mu.Unlock()
			if ok {
				resp := cdpResponse{ID: env.ID, Result: env.Result, Error: env.Error}
				select {
				case ch <- resp:
				default:
				}
			}
			continue
		}
		if env.Method != "" {
			select {
			case c.eventCh <- cdpEvent{Method: env.Method, Params: env.Params}:
			default:
				// 事件队列满时丢弃非关键事件，避免阻塞读循环。
			}
		}
	}
}

func (c *cdpClient) eventLoop() {
	for {
		select {
		case <-c.closeCh:
			return
		case ev := <-c.eventCh:
			c.handlersMu.RLock()
			list := c.handlers[ev.Method]
			copied := make([]cdpHandler, len(list))
			copy(copied, list)
			c.handlersMu.RUnlock()
			for _, fn := range copied {
				fn(ev.Params)
			}
		}
	}
}

func (c *cdpClient) closeWithError(err error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	close(c.closeCh)
	pend := c.pending
	c.pending = make(map[int64]chan cdpResponse)
	c.mu.Unlock()
	for _, ch := range pend {
		select {
		case ch <- cdpResponse{Error: &struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    string `json:"data,omitempty"`
		}{Code: -1, Message: err.Error()}}:
		default:
		}
	}
	_ = c.conn.Close()
}

// Close 关闭调试连接。
func (c *cdpClient) Close() {
	if c == nil {
		return
	}
	c.closeWithError(errCDPClosed)
}

// On 注册 CDP 事件处理器；处理器在独立事件循环中执行，可安全调用 Call。
func (c *cdpClient) On(method string, fn cdpHandler) {
	c.handlersMu.Lock()
	c.handlers[method] = append(c.handlers[method], fn)
	c.handlersMu.Unlock()
}

// Call 发送 CDP 命令并等待结果。
func (c *cdpClient) Call(method string, params interface{}, timeout time.Duration) (json.RawMessage, error) {
	if c == nil {
		return nil, errCDPClosed
	}
	if params == nil {
		params = map[string]interface{}{}
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	id := c.nextID.Add(1)
	respCh := make(chan cdpResponse, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errCDPClosed
	}
	c.pending[id] = respCh
	c.mu.Unlock()

	payload, err := json.Marshal(map[string]interface{}{"id": id, "method": method, "params": params})
	if err != nil {
		c.removePending(id)
		return nil, err
	}
	c.writeMu.Lock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	werr := c.conn.WriteMessage(websocket.TextMessage, payload)
	c.writeMu.Unlock()
	if werr != nil {
		c.removePending(id)
		return nil, fmt.Errorf("CDP 写入失败: %w", werr)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp := <-respCh:
		if resp.Error != nil {
			return nil, fmt.Errorf("CDP %s 失败: %s", method, resp.Error.Message)
		}
		return resp.Result, nil
	case <-timer.C:
		c.removePending(id)
		return nil, fmt.Errorf("CDP %s 超时", method)
	case <-c.closeCh:
		return nil, errCDPClosed
	}
}

func (c *cdpClient) removePending(id int64) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

type evalOutcome struct {
	value    json.RawMessage
	objectID string
}

// Eval 在页面上下文执行 JS 表达式并返回值（returnByValue）。timeout 默认 15s。
func (c *cdpClient) Eval(expression string, timeout time.Duration) (json.RawMessage, error) {
	out, err := c.evalInternal(expression, true, timeout)
	if err != nil {
		return nil, err
	}
	return out.value, nil
}

// EvalObject 在页面上下文执行 JS 并返回远程对象 ID（用于 DOM.setFileInputFiles 等）。
func (c *cdpClient) EvalObject(expression string, timeout time.Duration) (string, error) {
	out, err := c.evalInternal(expression, false, timeout)
	if err != nil {
		return "", err
	}
	return out.objectID, nil
}

func (c *cdpClient) evalInternal(expression string, byValue bool, timeout time.Duration) (*evalOutcome, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	raw, err := c.Call("Runtime.evaluate", map[string]interface{}{
		"expression":    expression,
		"returnByValue": byValue,
		"awaitPromise":  true,
		"userGesture":   true,
	}, timeout)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Result struct {
			Value               json.RawMessage `json:"value"`
			ObjectID            string          `json:"objectId"`
			Type                string          `json:"type"`
			Subtype             string          `json:"subtype"`
			UnserializableValue string          `json:"unserializableValue"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text      string `json:"text"`
			Exception *struct {
				Description string          `json:"description"`
				Value       json.RawMessage `json:"value"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("解析 JS 执行结果失败: %w", err)
	}
	if parsed.ExceptionDetails != nil {
		msg := parsed.ExceptionDetails.Text
		if parsed.ExceptionDetails.Exception != nil {
			if parsed.ExceptionDetails.Exception.Description != "" {
				msg = parsed.ExceptionDetails.Exception.Description
			} else if len(parsed.ExceptionDetails.Exception.Value) > 0 {
				msg = string(parsed.ExceptionDetails.Exception.Value)
			}
		}
		return nil, fmt.Errorf("页面脚本执行失败: %s", msg)
	}
	if byValue && parsed.Result.Type == "undefined" {
		return &evalOutcome{}, nil
	}
	return &evalOutcome{value: parsed.Result.Value, objectID: parsed.Result.ObjectID}, nil
}

// EvalJSON 执行 JS 并把结果反序列化到 out。
func (c *cdpClient) EvalJSON(expression string, out interface{}, timeout time.Duration) error {
	raw, err := c.Eval(expression, timeout)
	if err != nil {
		return err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return fmt.Errorf("页面返回空结果")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("解析页面结果失败: %w", err)
	}
	return nil
}
