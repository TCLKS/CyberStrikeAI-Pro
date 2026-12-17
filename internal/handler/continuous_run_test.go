package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cyberstrike-ai/internal/agent"
	"cyberstrike-ai/internal/agentfinalizer"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/multiagent"
	"go.uber.org/zap"
)

func TestContinuousRunOverridesConfiguredDeadlineAndRemainsCancellable(t *testing.T) {
	minutes := 600
	h := &AgentHandler{config: &config.Config{Agent: config.AgentConfig{TaskTimeoutMinutes: &minutes}}}
	ctx, cancel := h.newTaskContext(context.Background(), &ChatRequest{ContinuousRun: true})
	if _, ok := ctx.Deadline(); ok {
		t.Fatal("continuous task has the old ten-hour deadline")
	}
	if !multiagent.ContinuousRun(context.WithoutCancel(ctx)) {
		t.Fatal("policy lost on detachment")
	}
	cancel()
	if ctx.Err() != context.Canceled {
		t.Fatal("manual cancellation lost")
	}
	ctx, cancel = h.newTaskContext(context.Background(), &ChatRequest{})
	defer cancel()
	if _, ok := ctx.Deadline(); !ok {
		t.Fatal("explicit normal-mode budget ignored")
	}
}

func TestContinuousRunContinuationPolicy(t *testing.T) {
	for _, reason := range []string{multiagent.ReasonUnfinishedPlan, multiagent.ReasonModelOutputTruncated, multiagent.ReasonContinuousIncomplete, "iteration_limit", "planning_iteration_limit", agentfinalizer.ReasonPendingTools, agentfinalizer.ReasonEmptyResponse} {
		d := agentfinalizer.Decision{Status: "blocked", CompletionReason: reason}
		if !shouldAutoContinueAfterFinalization(d, 10000, true) {
			t.Errorf("continuation stopped: %s", reason)
		}
		if finalizationAutoContinueBackoff(10000) > 5*time.Second {
			t.Fatal("unbounded backoff")
		}
	}
	for _, status := range []string{"failed", "cancelled", "awaiting_hitl"} {
		if shouldAutoContinueAfterFinalization(agentfinalizer.Decision{Status: status, CompletionReason: multiagent.ReasonUnfinishedPlan}, 0, true) {
			t.Errorf("must respect %s", status)
		}
	}
}

func TestIncompletePlanPreservesCandidateInDatabase(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "delivery.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conv, _ := db.CreateConversation("results", database.ConversationCreateMeta{})
	msg, _ := db.AddMessage(conv.ID, "assistant", "", nil)
	h := &AgentHandler{db: db, logger: zap.NewNop()}
	d := agentfinalizer.Decision{Status: "blocked", CompletionReason: multiagent.ReasonUnfinishedPlan, FinalText: "已验证结果：fixture evidence", MissingChecks: []string{"agent run status is blocked"}}
	h.persistFinalizationDecision(conv.ID, msg.ID, "single", nil, "", d)
	messages, err := db.GetMessages(conv.ID)
	if err != nil || len(messages) != 1 || !strings.Contains(messages[0].Content, d.FinalText) || strings.Contains(messages[0].Content, "unfinished_plan") || strings.Contains(messages[0].Content, "agent run status") {
		t.Fatalf("candidate lost: %+v err=%v", messages, err)
	}
}

func TestContinuousRunWaitsForToolsAndHonorsCancellation(t *testing.T) {
	for _, cancelWhileWaiting := range []bool{false, true} {
		t.Run(fmt.Sprint(cancelWhileWaiting), func(t *testing.T) {
			db, err := database.NewDB(filepath.Join(t.TempDir(), "tools.db"), zap.NewNop())
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			server := mcp.NewServerWithStorage(zap.NewNop(), db)
			server.ConfigureToolWaitTimeoutSeconds(1)
			release := make(chan struct{})
			server.RegisterTool(mcp.Tool{Name: "wait_fixture", InputSchema: map[string]any{"type": "object"}}, func(ctx context.Context, _ map[string]any) (*mcp.ToolResult, error) {
				select {
				case <-release:
					return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "saved evidence"}}}, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			})
			base, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			ctx, cancel := context.WithCancel(multiagent.WithRunPolicy(base, true))
			defer cancel()
			ctx = mcp.WithMCPConversationID(ctx, "wait-fixture")
			_, id, err := server.CallTool(ctx, "wait_fixture", nil)
			if err != nil || id == "" {
				t.Fatalf("background tool: id=%s err=%v", id, err)
			}
			h := &AgentHandler{db: db, logger: zap.NewNop()}
			run := &multiagent.RunResult{Response: "candidate", MCPExecutionIDs: []string{id}}
			done := make(chan agentfinalizer.Decision, 1)
			go func() {
				d, killed := h.decideAgentRunForDeliveryAndCleanup(ctx, "wait-fixture", "", "single", run, run.MCPExecutionIDs, false, nil)
				if len(killed) != 0 {
					t.Error("continuous mode killed a pending tool")
				}
				done <- d
			}()
			select {
			case <-done:
				t.Fatal("returned before pending tool settled")
			case <-time.After(100 * time.Millisecond):
			}
			if cancelWhileWaiting {
				cancel()
			} else {
				close(release)
			}
			select {
			case d := <-done:
				if cancelWhileWaiting && d.Status != "cancelled" {
					t.Fatalf("cancellation ignored: %+v", d)
				}
				if !cancelWhileWaiting {
					execution, _ := db.GetToolExecution(id)
					if d.CompletionReason != agentfinalizer.ReasonPendingTools || d.Finalizable || execution.Status != mcp.ToolExecutionStatusCompleted {
						t.Fatalf("tool not consumed correctly: %+v %+v", d, execution)
					}
				}
			case <-time.After(2 * time.Second):
				t.Fatal("wait did not respond to completion/cancellation")
			}
		})
	}
}

func continuousFixtureReply(w http.ResponseWriter, tool string, args map[string]any, text string) {
	w.Header().Set("Content-Type", "text/event-stream")
	delta := map[string]any{"role": "assistant", "content": text}
	reason := "stop"
	if tool != "" {
		body, _ := json.Marshal(args)
		delta["tool_calls"] = []any{map[string]any{"index": 0, "id": "fixture-call", "type": "function", "function": map[string]any{"name": tool, "arguments": string(body)}}}
		reason = "tool_calls"
	}
	for _, choice := range []any{map[string]any{"index": 0, "delta": delta, "finish_reason": nil}, map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": reason}} {
		b, _ := json.Marshal(map[string]any{"id": "fixture", "object": "chat.completion.chunk", "model": "fixture", "choices": []any{choice}, "usage": map[string]int{"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30}})
		fmt.Fprintf(w, "data: %s\n\n", b)
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
}

// Exercise the real Pi worker and Go delivery loop against a local model. No
// external target or model API is used. Each tool is harmless fixture data.
func TestContinuousRunRealWorkerToDatabase(t *testing.T) {
	for _, mode := range []string{"single", "deep", "plan_execute", "supervisor"} {
		t.Run(mode, func(t *testing.T) {
			worker, _ := filepath.Abs("../../runtime/pi/dist/worker.js")
			if _, err := os.Stat(worker); err != nil {
				t.Fatal("build runtime/pi before running integration tests")
			}
			cfg := &config.Config{AgentRuntime: config.AgentRuntimeConfig{Engine: "pi", WorkerPath: worker, SessionDir: t.TempDir()}, SkillsDir: t.TempDir(), OpenAI: config.OpenAIConfig{Provider: "openai", Model: "fixture", APIKey: "fixture", MaxTotalTokens: 32000, MaxCompletionTokens: 1024}}
			cfg.Agent.WorkspaceRootDir = t.TempDir()
			cfg.Agent.MaxIterations = 2
			cfg.MultiAgent.Enabled = true
			cfg.MultiAgent.Runtime.PlantaskEnable = true
			cfg.MultiAgent.Skills.FilesystemTools = new(bool)
			cfg.MultiAgent.SubAgents = []config.MultiAgentSubConfig{{ID: "fixture", Description: "fixture", Instruction: "Return observed results"}}
			var calls atomic.Int32
			var writes atomic.Int32
			model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				var body map[string]any
				_ = json.NewDecoder(req.Body).Decode(&body)
				raw, _ := json.Marshal(body)
				if !strings.Contains(string(raw), "持续运行模式") {
					t.Error("policy missing from model prompt")
				}
				switch n := calls.Add(1); n {
				case 1:
					continuousFixtureReply(w, "TaskCreate", map[string]any{"subject": "verify fixture"}, "")
				case 2:
					continuousFixtureReply(w, "echo", map[string]any{"text": "evidence-one"}, "") // forces a segment boundary
				case 3:
					continuousFixtureReply(w, "finish_task", map[string]any{"final_result": "PREMATURE"}, "") // plan must survive that boundary
				case 4:
					continuousFixtureReply(w, "TaskUpdate", map[string]any{"taskId": "1", "status": "completed"}, "")
				case 5:
					continuousFixtureReply(w, "", nil, "阶段性汇报，接下来继续") // must not be delivered as final
				case 6:
					continuousFixtureReply(w, "finish_task", map[string]any{"final_result": "最终结果：fixture evidence 已保存"}, "")
				default:
					t.Errorf("unexpected model call %d", n)
					http.Error(w, "unexpected", 400)
				}
			}))
			defer model.Close()
			cfg.OpenAI.BaseURL = model.URL + "/v1"
			db, err := database.NewDB(filepath.Join(t.TempDir(), "run.db"), zap.NewNop())
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			conv, _ := db.CreateConversation("fixture", database.ConversationCreateMeta{})
			msg, _ := db.AddMessage(conv.ID, "assistant", "", nil)
			server := mcp.NewServerWithStorage(zap.NewNop(), db)
			server.RegisterTool(mcp.Tool{Name: "echo", Description: "fixture", InputSchema: map[string]any{"type": "object", "properties": map[string]any{"text": map[string]any{"type": "string"}}}}, func(ctx context.Context, args map[string]any) (*mcp.ToolResult, error) {
				writes.Add(1)
				return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: fmt.Sprint(args["text"])}}}, nil
			})
			ag := agent.NewAgent(&cfg.OpenAI, &cfg.Agent, server, nil, zap.NewNop(), 2)
			h := &AgentHandler{agent: ag, db: db, config: cfg, tasks: NewAgentTaskManager(), logger: zap.NewNop(), hitlManager: NewHITLManager(db, zap.NewNop())}
			defer h.tasks.Shutdown()
			base, stop := context.WithCancelCause(context.Background())
			defer stop(nil)
			parent, timeout := context.WithTimeout(base, 40*time.Second)
			defer timeout()
			req := &ChatRequest{Message: "complete fixture", ContinuousRun: true, Orchestration: mode}
			ctx, cancel := h.newTaskContext(parent, req)
			defer cancel()
			ctx = mcp.WithMCPConversationID(ctx, conv.ID)
			prep := &multiAgentPrepared{ConversationID: conv.ID, AssistantMessageID: msg.ID, FinalMessage: req.Message}
			status := "running"
			var response string
			respond := func(code int, value interface{}) {
				b, _ := json.Marshal(value)
				response = string(b)
				if code != 200 {
					t.Errorf("HTTP %d: %s", code, response)
				}
			}
			if mode == "single" {
				h.runSingleJSON(ctx, base, stop, req, prep, &status, respond)
			} else {
				h.runMultiJSON(ctx, base, stop, req, prep, &status, respond)
			}
			if status != "completed" || calls.Load() != 6 || writes.Load() != 1 || !strings.Contains(response, "最终结果：fixture evidence 已保存") || strings.Contains(response, "PREMATURE") {
				t.Fatalf("status=%s calls=%d writes=%d response=%s", status, calls.Load(), writes.Load(), response)
			}
			var payload map[string]any
			_ = json.Unmarshal([]byte(response), &payload)
			ids, _ := payload["mcpExecutionIds"].([]any)
			if len(ids) != 1 || payload["finalized"] != true {
				t.Fatalf("cumulative evidence/finalization lost: %s", response)
			}
			messages, _ := db.GetMessages(conv.ID)
			if len(messages) != 1 || messages[0].Content != "最终结果：fixture evidence 已保存" {
				t.Fatalf("delivery not persisted: %+v", messages)
			}
		})
	}
}
