// Command aimy-tools exposes the aimy-skill toolkit over stdio MCP.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	maxFrame  = 256 << 10
	maxDepth  = 16
	maxOutput = 2 << 20
	serverVer = "1.0.0"
)

// frames rejects malformed, ambiguous, deeply nested, or oversized JSON-RPC
// frames before the SDK sees them and keeps each frame bounded in memory.
type frames struct {
	io.ReadCloser
	reader *bufio.Reader
	rest   []byte
}

func bounded(r io.ReadCloser) *frames {
	return &frames{ReadCloser: r, reader: bufio.NewReaderSize(r, maxFrame)}
}

func (f *frames) Read(p []byte) (int, error) {
	if len(f.rest) == 0 {
		line, err := f.reader.ReadSlice('\n')
		if err != nil {
			return 0, err
		}
		if !validFrame(line) {
			return 0, errors.New("invalid MCP frame")
		}
		f.rest = line
	}
	n := copy(p, f.rest)
	f.rest = f.rest[n:]
	return n, nil
}

func validFrame(line []byte) bool {
	if len(line) > maxFrame || !utf8.Valid(line) || !json.Valid(line) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var value func(int) bool
	value = func(depth int) bool {
		if depth > maxDepth {
			return false
		}
		token, err := dec.Token()
		if err != nil {
			return false
		}
		open, ok := token.(json.Delim)
		if !ok {
			return depth > 0
		}
		if depth == 0 && open != '{' {
			return false
		}
		if open != '{' && open != '[' {
			return false
		}
		seen := map[string]bool{}
		for dec.More() {
			if open == '{' {
				k, err := dec.Token()
				key, ok := k.(string)
				if err != nil || !ok || seen[key] {
					return false
				}
				seen[key] = true
			}
			if !value(depth + 1) {
				return false
			}
		}
		_, err = dec.Token()
		return err == nil
	}
	return value(0)
}

type argSpec struct {
	name     string
	kind     string
	desc     string
	required bool
	enum     []string
	itemKind string
	minimum  *float64
	maximum  *float64
}

type callArgs map[string]any

type toolDef struct {
	name        string
	description string
	args        []argSpec
	readOnly    bool
	idempotent  bool
	openWorld   bool
	run         func(context.Context, callArgs) (any, error)
}

func strArg(name, desc string, required bool) argSpec {
	return argSpec{name: name, kind: "string", desc: desc, required: required}
}

func enumArg(name, desc string, required bool, values ...string) argSpec {
	return argSpec{name: name, kind: "string", desc: desc, required: required, enum: values}
}

func optStr(name, desc string) argSpec { return strArg(name, desc, false) }

func urlArg() argSpec { return strArg("url", "目标 URL（http/https）", true) }

func paramArg(def string) argSpec {
	s := optStr("param", "注入参数名")
	s.desc = "注入参数名（默认 " + def + "）"
	// default is applied in str(), schema stays optional
	return s
}

func intArg(name, desc string, required bool, min, max int) argSpec {
	lo, hi := float64(min), float64(max)
	return argSpec{name: name, kind: "integer", desc: desc, required: required, minimum: &lo, maximum: &hi}
}

func numArg(name, desc string, required bool, min, max float64) argSpec {
	lo, hi := min, max
	return argSpec{name: name, kind: "number", desc: desc, required: required, minimum: &lo, maximum: &hi}
}

func boolArg(name, desc string) argSpec {
	return argSpec{name: name, kind: "boolean", desc: desc}
}

func strArrayArg(name, desc string) argSpec {
	return argSpec{name: name, kind: "array", itemKind: "string", desc: desc}
}

func objectArg(name, desc string) argSpec {
	return argSpec{name: name, kind: "object", desc: desc}
}

func commonHTTPArgs() []argSpec {
	return []argSpec{
		numArg("timeout", "单次请求超时秒数（默认 10，范围 0.5-30）", false, 0.5, 30),
		boolArg("ssl_verify", "是否校验 TLS 证书（默认 false，兼容自签靶场）"),
		numArg("delay", "每次请求间隔秒数（0-10）", false, 0, 10),
		optStr("session_id", "复用 login 返回的会话 ID"),
		objectArg("headers", "附加请求头（字符串键值）"),
		objectArg("cookies", "附加 Cookie（字符串键值）"),
	}
}

func withArgs(base []argSpec, extra ...argSpec) []argSpec {
	out := append([]argSpec{}, base...)
	out = append(out, extra...)
	return out
}

func (a argSpec) schema() map[string]any {
	s := map[string]any{"type": a.kind, "description": a.desc}
	if len(a.enum) > 0 {
		vals := make([]any, len(a.enum))
		for i, v := range a.enum {
			vals[i] = v
		}
		s["enum"] = vals
	}
	if a.kind == "array" {
		item := a.itemKind
		if item == "" {
			item = "string"
		}
		s["items"] = map[string]any{"type": item}
		s["maxItems"] = 5000
	}
	if a.minimum != nil {
		s["minimum"] = *a.minimum
	}
	if a.maximum != nil {
		s["maximum"] = *a.maximum
	}
	return s
}

func (t toolDef) schema() map[string]any {
	props := map[string]any{}
	var required []string
	for _, a := range t.args {
		props[a.name] = a.schema()
		if a.required {
			required = append(required, a.name)
		}
	}
	slices.Sort(required)
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties":           props,
		"required":             required,
	}
}

func (t toolDef) validate(raw json.RawMessage) (callArgs, error) {
	if len(raw) > maxFrame {
		return nil, errors.New("参数过大")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, errors.New("参数必须是 JSON 对象")
	}
	if dec.More() {
		return nil, errors.New("参数必须是单个 JSON 对象")
	}
	if extra := dec.Decode(&struct{}{}); extra != io.EOF {
		return nil, errors.New("参数必须是单个 JSON 对象")
	}
	specs := make(map[string]argSpec, len(t.args))
	for _, a := range t.args {
		specs[a.name] = a
	}
	for k := range obj {
		spec, ok := specs[k]
		if !ok {
			return nil, fmt.Errorf("未知参数")
		}
		v := obj[k]
		if v == nil {
			delete(obj, k)
			continue
		}
		if !spec.accepts(v) {
			return nil, fmt.Errorf("参数 %s 类型或取值无效", k)
		}
	}
	for _, a := range t.args {
		if a.required {
			if _, ok := obj[a.name]; !ok {
				return nil, fmt.Errorf("缺少必填参数 %s", a.name)
			}
		}
	}
	return callArgs(obj), nil
}

func (a argSpec) accepts(v any) bool {
	switch a.kind {
	case "string":
		s, ok := v.(string)
		if !ok || len(s) > 8192 {
			return false
		}
		if len(a.enum) > 0 && !slices.Contains(a.enum, s) {
			return false
		}
		return true
	case "integer":
		n, ok := toFloat(v)
		if !ok || n != float64(int64(n)) {
			return false
		}
		if a.minimum != nil && n < *a.minimum {
			return false
		}
		if a.maximum != nil && n > *a.maximum {
			return false
		}
		return true
	case "number":
		n, ok := toFloat(v)
		if !ok || n < -1e12 || n > 1e12 {
			return false
		}
		if a.minimum != nil && n < *a.minimum {
			return false
		}
		if a.maximum != nil && n > *a.maximum {
			return false
		}
		return true
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "array":
		arr, ok := v.([]any)
		if !ok || len(arr) > 5000 {
			return false
		}
		for _, item := range arr {
			switch a.itemKind {
			case "", "string":
				s, ok := item.(string)
				if !ok || len(s) > 4096 {
					return false
				}
			case "integer":
				n, ok := toFloat(item)
				if !ok || n != float64(int64(n)) {
					return false
				}
			}
		}
		return true
	case "object":
		// Objects arrive as map[string]any; nested scalars are validated by helpers.
		_, ok := v.(map[string]any)
		if !ok {
			return false
		}
		b, _ := json.Marshal(v)
		return len(b) <= maxFrame
	default:
		return false
	}
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	default:
		return 0, false
	}
}

func (c callArgs) has(name string) bool {
	_, ok := c[name]
	return ok
}

func (c callArgs) str(name, def string) string {
	if v, ok := c[name]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return def
}

func (c callArgs) reqStr(name string) (string, error) {
	s := c.str(name, "")
	if strings.TrimSpace(s) == "" {
		return "", fmt.Errorf("参数 %s 不能为空", name)
	}
	return s, nil
}

func (c callArgs) intv(name string, def int64) int64 {
	if v, ok := c[name]; ok {
		if f, ok := toFloat(v); ok {
			return int64(f)
		}
	}
	return def
}

func (c callArgs) floatv(name string, def float64) float64 {
	if v, ok := c[name]; ok {
		if f, ok := toFloat(v); ok {
			return f
		}
	}
	return def
}

func (c callArgs) boolv(name string) bool {
	if v, ok := c[name]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func (c callArgs) list(name string) []string {
	v, ok := c[name]
	if !ok {
		return nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func (c callArgs) obj(name string) map[string]any {
	if v, ok := c[name]; ok {
		if m, ok := v.(map[string]any); ok {
			return m
		}
	}
	return nil
}

func (c callArgs) strMap(name string) map[string]string {
	m := c.obj(name)
	if len(m) == 0 {
		return nil
	}
	out := map[string]string{}
	for k, v := range m {
		if s, ok := v.(string); ok && len(k) <= 256 && len(s) <= 8192 {
			out[k] = s
		}
	}
	return out
}

// splitCSV parses a comma-separated argument; blank input returns nil.
func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func (t toolDef) call(ctx context.Context) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (res *mcp.CallToolResult, err error) {
		start := time.Now()
		reqID := randomID(12)
		fail := func(msg, code string, args any) *mcp.CallToolResult {
			meta := map[string]any{
				"schema_version": 1,
				"status":         "error",
				"tool":           t.name,
				"request_id":     reqID,
				"duration_ms":    time.Since(start).Milliseconds(),
				"error":          msg,
			}
			payload := map[string]any{"ok": false, "error": msg, "code": code, "_meta": meta}
			if args != nil {
				payload["arguments"] = args
			}
			data, _ := json.Marshal(payload)
			return &mcp.CallToolResult{
				IsError:           true,
				StructuredContent: payload,
				Content:           []mcp.Content{&mcp.TextContent{Text: string(data)}},
			}
		}
		args, verr := t.validate(req.Params.Arguments)
		if verr != nil {
			return fail(verr.Error(), "invalid_args", nil), nil
		}
		defer func() {
			if p := recover(); p != nil {
				res = fail("工具执行失败", "command_failed", nil)
				err = nil
			}
		}()
		result, rerr := t.run(withToolContext(ctx, t.name), args)
		if rerr != nil {
			return fail(rerr.Error(), errorCode(rerr), nil), nil
		}
		if result == nil {
			result = map[string]any{}
		}
		if m, ok := result.(map[string]any); ok {
			m["_meta"] = map[string]any{
				"schema_version": 1,
				"status":         "ok",
				"tool":           t.name,
				"request_id":     reqID,
				"duration_ms":    time.Since(start).Milliseconds(),
			}
			result = m
		}
		data, merr := json.Marshal(result)
		if merr != nil || len(data) > maxOutput {
			return fail("无法生成结果", "command_failed", nil), nil
		}
		return &mcp.CallToolResult{
			StructuredContent: result,
			Content:           []mcp.Content{&mcp.TextContent{Text: string(data)}},
		}, nil
	}
}

type codedError struct {
	msg  string
	code string
}

func (e codedError) Error() string { return e.msg }

func errorCode(err error) string {
	var ce codedError
	if errors.As(err, &ce) {
		return ce.code
	}
	return "command_failed"
}

func invalidArgs(msg string) error { return codedError{msg: msg, code: "invalid_args"} }

func randomID(n int) string {
	buf := make([]byte, (n+1)/2)
	if _, err := rand.Read(buf); err != nil {
		return "000000000000"
	}
	return hex.EncodeToString(buf)[:n]
}

var serverContextKey = struct{}{}

func withToolContext(ctx context.Context, tool string) context.Context {
	return context.WithValue(ctx, serverContextKey, tool)
}

func tools() []toolDef {
	var all []toolDef
	all = append(all, reconTools()...)
	all = append(all, injectionTools()...)
	all = append(all, authTools()...)
	all = append(all, logicTools()...)
	all = append(all, weaponTools()...)
	all = append(all, wafTools()...)
	all = append(all, orchestrationTools()...)
	all = append(all, utilityTools()...)
	nameSeen := map[string]bool{}
	for _, t := range all {
		if nameSeen[t.name] {
			panic("duplicate tool " + t.name)
		}
		nameSeen[t.name] = true
	}
	return all
}

func newServer() *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "aimy-tools", Version: serverVer}, nil)
	for _, t := range tools() {
		def := t
		closedOpen := def.openWorld
		notDestructive := false
		annotations := &mcp.ToolAnnotations{
			ReadOnlyHint:    def.readOnly,
			IdempotentHint:  def.idempotent,
			OpenWorldHint:   &closedOpen,
			DestructiveHint: &notDestructive,
		}
		s.AddTool(&mcp.Tool{
			Name:        def.name,
			Description: def.description,
			InputSchema: def.schema(),
			Annotations: annotations,
		}, def.call(context.Background()))
	}
	return s
}

func main() {
	if err := newServer().Run(context.Background(), &mcp.IOTransport{Reader: bounded(os.Stdin), Writer: os.Stdout}); err != nil {
		os.Exit(1)
	}
}
