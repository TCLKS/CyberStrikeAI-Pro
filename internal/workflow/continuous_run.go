package workflow

import (
	"context"
	"fmt"
	"strings"
	"time"

	"cyberstrike-ai/internal/agent"
	"cyberstrike-ai/internal/agentfinalizer"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/multiagent"
)

// A workflow node is one delegated objective. Its segments share a plan, but
// later graph nodes must not inherit that plan or replay completed graph nodes.
func runWorkflowAgentSegments(ctx context.Context, args RunArgs, node graphNode, state *WorkflowLocalState, message string,
	run func(context.Context, string, []agent.ChatMessage) (*multiagent.RunResult, error),
) (*multiagent.RunResult, error) {
	continuous := multiagent.ContinuousRun(ctx)
	ctx = multiagent.WithRunPolicy(ctx, continuous)
	history := args.History
	var ids []string
	seen := make(map[string]bool)
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		state.SegmentMaxIteration = 0
		result, err := run(ctx, message, history)
		state.MainIterationOffset += state.SegmentMaxIteration
		if err != nil || !continuous {
			return result, err
		}
		if result == nil {
			return nil, fmt.Errorf("workflow agent returned no result")
		}
		for _, id := range result.MCPExecutionIDs {
			if id != "" && !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		result.MCPExecutionIDs = append([]string(nil), ids...)
		decision := agentfinalizer.FromRunResult(args.DB, result, agentfinalizer.Input{MCPExecutionIDs: ids})
		switch decision.Status {
		case agentfinalizer.StatusCancelled, agentfinalizer.StatusFailed, agentfinalizer.StatusAwaitingHITL:
			return result, fmt.Errorf("workflow agent stopped (%s): %s", decision.Status, decision.FinalText)
		}
		pending := func() bool {
			if args.DB == nil {
				return false
			}
			for _, id := range ids {
				execution, err := args.DB.GetToolExecution(id)
				if err == nil && execution != nil && (execution.Status == mcp.ToolExecutionStatusQueued || execution.Status == mcp.ToolExecutionStatusRunning) {
					return true
				}
			}
			return false
		}
		if pending() {
			// Do not advance the graph or cancel a tool at a segment boundary.
			ticker := time.NewTicker(200 * time.Millisecond)
			for pending() {
				select {
				case <-ctx.Done():
					ticker.Stop()
					return result, ctx.Err()
				case <-ticker.C:
				}
			}
			ticker.Stop()
			decision.Finalizable = false
			decision.CompletionReason = agentfinalizer.ReasonPendingTools
		}
		if decision.Finalizable {
			return result, nil
		}
		switch decision.CompletionReason {
		case multiagent.ReasonUnfinishedPlan, multiagent.ReasonModelOutputTruncated, multiagent.ReasonContinuousIncomplete,
			agentfinalizer.ReasonEmptyResponse, agentfinalizer.ReasonPendingTools, agentfinalizer.ReasonMissingEvidence,
			"iteration_limit", "planning_iteration_limit":
		default:
			return result, fmt.Errorf("workflow agent incomplete (%s): %s", decision.CompletionReason, decision.FinalText)
		}
		if !multiagent.HasResumeTrace(result) {
			return result, fmt.Errorf("workflow agent cannot continue without a saved trace: %s", decision.FinalText)
		}
		trace, err := agent.ParseTraceMessages(result.LastAgentTraceInput)
		if err != nil {
			return result, fmt.Errorf("restore workflow node trace: %w", err)
		}
		history = agent.TraceMessagesForResume(trace)
		if args.Agent != nil {
			args.Agent.RepairOrphanToolMessages(&history)
		}
		message = fmt.Sprintf("继续当前工作流节点 %q 的原任务，收尾原因：%s。沿用已有轨迹和证据，只执行本节点剩余步骤，不重复已完成操作，不执行其他图节点。后台执行 ID：%s。核对并更新计划，及时保存事实和已验证漏洞；不要中间汇报。完成本节点或确有无法恢复的阻碍后，用 finish_task/exit 提交完整 final_result。", node.ID, decision.CompletionReason, strings.Join(ids, ", "))
		if args.Progress != nil {
			args.Progress("finalization_auto_continue", "工作流节点继续执行…", map[string]any{"nodeId": node.ID, "attempt": attempt + 1, "maxAttempts": 0, "completionReason": decision.CompletionReason})
		}
		delay := time.Duration(min(attempt+1, 5)) * 500 * time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return result, ctx.Err()
		case <-timer.C:
		}
	}
}
