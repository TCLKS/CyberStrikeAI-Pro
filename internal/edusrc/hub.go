package edusrc

import (
	"encoding/json"
	"sync"
	"time"
)

// Event 是推送给前端 eduSRC 工作台（SSE）的事件。
type Event struct {
	Type    string      `json:"type"` // frame | log | status | done | dialog
	Action  string      `json:"action,omitempty"`
	Level   string      `json:"level,omitempty"`
	Message string      `json:"message,omitempty"`
	OK      *bool       `json:"ok,omitempty"`
	Error   string      `json:"error,omitempty"`
	Data    interface{} `json:"data,omitempty"`
	Image   string      `json:"image,omitempty"` // data:image/jpeg;base64,...
	URL     string      `json:"url,omitempty"`
	Title   string      `json:"title,omitempty"`
	TS      int64       `json:"ts"`
}

type hubSub struct {
	ch chan []byte
}

// Hub 维护教育 SRC 自动化过程中产生的日志、状态与实时浏览器画面帧。
type Hub struct {
	mu      sync.Mutex
	nextID  int
	subs    map[int]*hubSub
	recent  []Event
	latest  *Event
	closed  bool
	recentN int
}

func NewHub() *Hub {
	return &Hub{subs: make(map[int]*hubSub), recentN: 200}
}

func (h *Hub) encode(ev Event) []byte {
	if ev.TS == 0 {
		ev.TS = time.Now().UnixMilli()
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return nil
	}
	return []byte("data: " + string(b) + "\n\n")
}

// Publish 广播事件；帧事件只保留最新一帧，其它事件保留最近日志用于重连回放。
func (h *Hub) Publish(ev Event) {
	if h == nil {
		return
	}
	if ev.TS == 0 {
		ev.TS = time.Now().UnixMilli()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	if ev.Type == "frame" {
		copied := ev
		h.latest = &copied
	} else {
		h.recent = append(h.recent, ev)
		if len(h.recent) > h.recentN {
			h.recent = h.recent[len(h.recent)-h.recentN:]
		}
	}
	line := h.encode(ev)
	if len(line) == 0 {
		return
	}
	for _, sub := range h.subs {
		if ev.Type == "frame" {
			// 慢客户端只保留最新画面帧。
			for len(sub.ch) >= cap(sub.ch) {
				select {
				case <-sub.ch:
				default:
				}
				break
			}
		}
		select {
		case sub.ch <- line:
		default:
			// 非帧事件允许丢弃，避免阻塞自动化流程。
		}
	}
}

// Subscribe 订阅事件流，返回订阅 ID、事件通道（完整 SSE data 行）以及当前最新画面。
func (h *Hub) Subscribe() (int, <-chan []byte, []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	id := h.nextID
	h.nextID++
	sub := &hubSub{ch: make(chan []byte, 128)}
	if h.closed {
		close(sub.ch)
		return id, sub.ch, nil
	}
	var frameLine []byte
	if h.latest != nil {
		frameLine = h.encode(*h.latest)
	}
	h.subs[id] = sub
	// 回放最近日志（跳过旧帧），让新连接/刷新页面能恢复上下文。
	for _, ev := range h.recent {
		if ev.Type == "frame" {
			continue
		}
		if line := h.encode(ev); len(line) > 0 {
			select {
			case sub.ch <- line:
			default:
			}
		}
	}
	return id, sub.ch, frameLine
}

func (h *Hub) Unsubscribe(id int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if sub, ok := h.subs[id]; ok {
		delete(h.subs, id)
		close(sub.ch)
	}
}

// LatestFrame 返回最新画面事件（可能为 nil）。
func (h *Hub) LatestFrame() *Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.latest == nil {
		return nil
	}
	copied := *h.latest
	return &copied
}

// Recent 返回最近的非帧事件副本。
func (h *Hub) Recent() []Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Event, len(h.recent))
	copy(out, h.recent)
	return out
}
