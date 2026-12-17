package main

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestTransportLimits(t *testing.T) {
	for _, s := range []string{"[]", `{"k":1,"\u006b":2}`, `{"k":{"nested":1,"nested":2}}`, `{"x":` + strings.Repeat("[", 14) + "1" + strings.Repeat("]", 14) + "}", "{\"x\":\"\xff\"}", strings.Repeat(" ", maxFrame) + "{}"} {
		_, err := io.ReadAll(bounded(io.NopCloser(strings.NewReader(s + "\n"))))
		if err == nil {
			t.Fatalf("accepted invalid frame of size %d", len(s))
		}
	}
	lines := "{\"a\":1}\n{\"b\":2}\n"
	b, err := io.ReadAll(bounded(io.NopCloser(strings.NewReader(lines))))
	if err != nil || string(b) != lines {
		t.Fatal(err, string(b))
	}
}

func TestReviewSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	a, b := mcp.NewInMemoryTransports()
	server, err := newServer().Connect(ctx, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := mcp.NewClient(&mcp.Implementation{Name: "review-test", Version: "1"}, nil).Connect(ctx, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	catalog, err := client.ListTools(ctx, nil)
	if err != nil || len(catalog.Tools) != 5 {
		t.Fatalf("unexpected tool list %v %v", catalog, err)
	}
	for _, x := range catalog.Tools {
		if x.Annotations == nil || !x.Annotations.ReadOnlyHint || x.Annotations.OpenWorldHint == nil || *x.Annotations.OpenWorldHint {
			t.Fatal(x.Name)
		}
	}
	call := func(name, raw string, expectError bool) string {
		t.Helper()
		res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: json.RawMessage(raw)})
		if err != nil || res.IsError != expectError || len(res.Content) != 1 {
			t.Fatalf("%s: %v %+v", name, err, res)
		}
		body := res.Content[0].(*mcp.TextContent).Text
		if strings.Contains(body, "PRIVATE_MARKER") {
			t.Fatal("reflected private input")
		}
		if !expectError && (!json.Valid([]byte(body)) || res.StructuredContent == nil) {
			t.Fatal(body)
		}
		return body
	}
	check := func(s string, fragments ...string) {
		t.Helper()
		for _, fragment := range fragments {
			if !strings.Contains(s, fragment) {
				t.Fatalf("%s missing from %s", fragment, s)
			}
		}
	}
	env := `{"_meta":{"schema_version":1,"status":"ok"},"vulnerabilities":[{"confirmed":true,"vulnerable":false},{"vulnerable":true},{"vulnerable":false},{"confidence_score":0.98}]}`
	check(call("review_aimy_export", env, false), `"unknown":1`, `"conflict":1`, `"positive":1`, `"negative":1`)
	check(call("review_aimy_export", strings.Replace(env, "ok", "timeout", 1), false), `"blocked":4`, `"positive":0`)
	for _, bad := range []string{strings.Replace(env, "0.98", "1.2", 1), strings.Replace(env, `"schema_version":1`, `"schema_version":2`, 1), strings.Replace(env, `"confirmed":true`, `"private":"PRIVATE_MARKER"`, 1), `{"_meta":{},"vulnerabilities":[]}`} {
		call("review_aimy_export", bad, true)
	}
	first := `{"source":"R1","asset":"A1","control":"C1","revision":"B1","status":"ok","vulnerable":true,"evidence":"E1"}`
	other := `{"source":"R2","asset":"A1","control":"C1","revision":"B1","status":"ok","vulnerable":false,"evidence":"E1"}`
	failed := `{"source":"R3","asset":"A1","control":"C1","revision":"B2","status":"timeout","vulnerable":false}`
	batch := func(r ...string) string { return `{"records":[` + strings.Join(r, ",") + `]}` }
	check(call("review_results", batch(first, first, other, failed), false), `"input":4`, `"sources":3`, `"groups":2`, `"evidence":["E1"]`, `"decision":"conflict"`, `"decision":"blocked"`)
	check(call("review_results", batch(other), false), `"decision":"pending"`)
	for _, bad := range []string{batch(first, strings.Replace(first, "true", "false", 1)), batch(strings.Replace(first, "A1", "PRIVATE_MARKER", 1)), batch(strings.Replace(first, "true", `"true"`, 1)), batch(strings.Replace(first, "true", "null", 1)), batch(), batch("null"), `{"records":[{}],"extra":true}`, batch(strings.Repeat(first+",", 100) + first)} {
		call("review_results", bad, true)
	}
	check(call("review_coverage", `{"records":[{"unit":"U1","state":"pass"},{"unit":"U1","state":"pass"},{"unit":"U2","state":"blocked"},{"unit":"U3","state":"excluded","approval":"P1"}]}`, false), `"units":3`, `"coverage":0.5`, `"pass_rate":1`)
	check(call("review_coverage", `{"records":[{"unit":"U1","state":"excluded","approval":"P1"}]}`, false), `"coverage":null`, `"pass_rate":null`)
	call("review_coverage", `{"records":[{"unit":"U1","state":"excluded"}]}`, true)
	check(call("review_quality", `{"records":[{"sample":"S1","expected":"positive","observed":"unknown"}]}`, false), `"unknown":1`, `"tn":0`, `"recall":null`)
	check(call("review_quality", `{"records":[{"sample":"S1","expected":"positive","observed":"positive"},{"sample":"S2","expected":"positive","observed":"negative"},{"sample":"S3","expected":"negative","observed":"positive"},{"sample":"S4","expected":"negative","observed":"negative"}]}`, false), `"precision":0.5`, `"recall":0.5`, `"f1":0.5`, `"false_positive_rate":0.5`)
	check(call("review_changes", `{"records":[{"snapshot":"before","id":"F1","revision":"B1","decision":"pending"},{"snapshot":"after","id":"F1","revision":"B2","decision":"pending"},{"snapshot":"before","id":"F2","revision":"B1","decision":"refuted"},{"snapshot":"after","id":"F3","revision":"B2","decision":"supported"}]}`, false), `"added":["F3"]`, `"missing":["F2"]`, `"changed":["F1"]`)
	call("review_changes", `{"records":[{"snapshot":"before","id":"F1","revision":"B1","decision":"pending"}]}`, true)
}
