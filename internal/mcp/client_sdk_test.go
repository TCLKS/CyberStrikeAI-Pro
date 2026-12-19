package mcp

import (
	"context"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestSDKClientPaginationAndStructuredResult(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	impl := &sdk.Implementation{Name: "fixture", Version: "1"}
	server := sdk.NewServer(impl, &sdk.ServerOptions{PageSize: 2})
	names := []string{"a", "b", "c", "d", "e"}
	for _, name := range names {
		server.AddTool(&sdk.Tool{Name: name, InputSchema: map[string]any{"type": "object"}}, func(context.Context, *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
			return &sdk.CallToolResult{Content: []sdk.Content{}, StructuredContent: map[string]any{"answer": 42}}, nil
		})
	}
	left, right := sdk.NewInMemoryTransports()
	session, err := server.Connect(ctx, left, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	client, err := sdk.NewClient(impl, nil).Connect(ctx, right, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &sdkClient{session: client}
	defer c.Close()
	tools, err := c.ListTools(ctx)
	if err != nil || len(tools) != len(names) {
		t.Fatalf("tools %d, err %v", len(tools), err)
	}
	seen := map[string]bool{}
	for _, tool := range tools {
		seen[tool.Name] = true
	}
	for _, name := range names {
		if !seen[name] {
			t.Errorf("missing %q", name)
		}
	}
	got, err := c.CallTool(ctx, "e", map[string]any{})
	if err != nil || got == nil || got.IsError || ToolResultPlainText(got) != `{"answer":42}` {
		t.Fatalf("got %+v, err %v", got, err)
	}
}

func TestSDKStructuredResultKeepsTextAndError(t *testing.T) {
	result := sdkCallToolResultToOurs(&sdk.CallToolResult{
		Content:           []sdk.Content{&sdk.TextContent{Text: "declined"}},
		StructuredContent: map[string]any{"error": true}, IsError: true,
	})
	if !result.IsError || ToolResultPlainText(result) != "declined" {
		t.Fatalf("unexpected result %+v", result)
	}
}
