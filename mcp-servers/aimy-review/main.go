// Command aimy-review summarizes redacted assessment records over stdio.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const maxFrame = 64 << 10
const maxRows = 100

// Limit the complete JSON-RPC frame before handing it to the SDK. Close the
// transport on ambiguous JSON, invalid UTF-8, or oversized input.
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
	if !utf8.Valid(line) || !json.Valid(line) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 12 {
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

type object = map[string]any
type row = map[string]any

// One field definition drives both discovery and runtime validation.
type field struct {
	pattern  *regexp.Regexp
	values   []string
	optional bool
}

func alias(prefix string) field {
	return field{pattern: regexp.MustCompile("^" + prefix + "[1-9][0-9]{0,5}$")}
}
func choice(v ...string) field { return field{values: v} }
func (f field) schema() object {
	switch {
	case f.pattern != nil:
		return object{"type": "string", "pattern": f.pattern.String()}
	case f.values != nil:
		return object{"type": "string", "enum": f.values}
	default:
		return object{"type": "boolean"}
	}
}
func (f field) accepts(v any) bool {
	s, isString := v.(string)
	switch {
	case f.pattern != nil:
		return isString && f.pattern.MatchString(s)
	case f.values != nil:
		return isString && slices.Contains(f.values, s)
	default:
		_, ok := v.(bool)
		return ok
	}
}

type tool struct {
	name, description string
	fields            map[string]field
	summarize         func([]row) (object, error)
}

func (t tool) schema() object {
	props := object{}
	var required []string
	for name, f := range t.fields {
		props[name] = f.schema()
		if !f.optional {
			required = append(required, name)
		}
	}
	slices.Sort(required)
	item := object{"type": "object", "additionalProperties": false, "properties": props, "required": required}
	records := object{"type": "array", "minItems": 1, "maxItems": maxRows, "items": item}
	return object{"type": "object", "additionalProperties": false, "properties": object{"records": records}, "required": []string{"records"}}
}

var invalid = errors.New("仅接受 1 至 100 条脱敏记录，请检查必填字段、编号格式与状态。")

func (t tool) run(raw json.RawMessage) (object, error) {
	var input map[string][]row
	if len(raw) > maxFrame || json.Unmarshal(raw, &input) != nil || len(input) != 1 {
		return nil, invalid
	}
	rows := input["records"]
	if len(rows) == 0 || len(rows) > maxRows {
		return nil, invalid
	}
	for _, r := range rows {
		for k := range r {
			if _, ok := t.fields[k]; !ok {
				return nil, invalid
			}
		}
		for k, f := range t.fields {
			v, ok := r[k]
			if !ok && f.optional {
				continue
			}
			if !ok || !f.accepts(v) {
				return nil, invalid
			}
		}
	}
	return t.summarize(rows)
}

type operation func(json.RawMessage) (object, error)

func (run operation) call(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	result, err := run(req.Params.Arguments)
	if err != nil {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}}}, nil
	}
	data, err := json.Marshal(result)
	if err != nil {
		return nil, errors.New("无法生成统计结果")
	}
	return &mcp.CallToolResult{StructuredContent: result, Content: []mcp.Content{&mcp.TextContent{Text: string(data)}}}, nil
}

func newServer() *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "aimy-review", Version: "1.0.0"}, nil)
	closed := false
	register := func(name, desc string, schema object, run operation) {
		s.AddTool(&mcp.Tool{Name: name, Description: desc, InputSchema: schema,
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: &closed}}, run.call)
	}
	register("review_aimy_export", "仅汇总脱敏的 aimy JSON v1 信封。保留 _meta 的 schema_version 和 status，vulnerabilities 内仅留布尔标志及可选置信分数。", exportSchema(), reviewExport)
	for _, t := range tools {
		register(t.name, t.description, t.schema(), t.run)
	}
	return s
}

func main() {
	if err := newServer().Run(context.Background(), &mcp.IOTransport{Reader: bounded(os.Stdin), Writer: os.Stdout}); err != nil {
		os.Exit(1)
	}
}
