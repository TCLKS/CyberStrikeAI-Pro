package handler

import (
	"context"
	"strings"
	"time"

	"cyberstrike-ai/internal/agent"
	"cyberstrike-ai/internal/agentfinalizer"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/multiagent"

	"go.uber.org/zap"
)

const finalizationAutoContinueMaxAttempts = 2
const finalizationPendingToolCancelWait = 2 * time.Second
const finalizationPendingToolCancelPoll = 50 * time.Millisecond
const finalizationPendingToolCancelNote = "Agent 迭代已结束，最终回复前自动终止未完成的工具执行"

func shouldAutoContinueAfterFinalization(d agentfinalizer.Decision, attempt int, continuous ...bool) bool {
	if d.Finalizable || d.Finalized {
		return false
	}
	if d.Status == agentfinalizer.StatusCancelled || d.Status == agentfinalizer.StatusFailed || d.Status == agentfinalizer.StatusAwaitingHITL {
		return false
	}
	keepRunning := len(continuous) > 0 && continuous[0]
	if !keepRunning && attempt >= finalizationAutoContinueMaxAttempts {
		return false
	}
	switch d.CompletionReason {
	case agentfinalizer.ReasonMissingEvidence, multiagent.ReasonUnfinishedPlan, multiagent.ReasonModelOutputTruncated:
		return true
	case agentfinalizer.ReasonEmptyResponse, agentfinalizer.ReasonPendingTools, "iteration_limit", "planning_iteration_limit", multiagent.ReasonContinuousIncomplete:
		return keepRunning
	}
	return false
}

func (h *AgentHandler) tryAutoContinueAfterFinalization(
	taskCtx context.Context,
	conversationID string,
	result *multiagent.RunResult,
	decision agentfinalizer.Decision,
	attempt *int,
	curHistory *[]agent.ChatMessage,
	curFinalMessage *string,
	progressCallback func(eventType, message string, data interface{}),
) bool {
	continuous := multiagent.ContinuousRun(taskCtx)
	if taskCtx.Err() != nil || !shouldAutoContinueAfterFinalization(decision, *attempt, continuous) || result == nil || !multiagent.HasResumeTrace(result) {
		return false
	}
	*attempt++
	h.persistAgentAgentTraceForResume(conversationID, result)
	if hist, err := h.loadHistoryFromAgentTrace(conversationID); err == nil && len(hist) > 0 {
		*curHistory = hist
	} else if h.logger != nil {
		h.logger.Warn("finalization auto-continue could not restore trace",
			zap.String("conversationId", conversationID),
			zap.Error(err))
		return false
	}
	// Give the model actionable feedback. Replaying the same trace with an empty
	// prompt can reproduce the same incomplete answer indefinitely.
	*curFinalMessage = finalizationContinuationMessage(decision, continuous)
	if progressCallback != nil {
		maxAttempts := finalizationAutoContinueMaxAttempts
		if continuous {
			maxAttempts = 0
		}
		progressCallback("finalization_auto_continue", "最终回复检查尚未收敛，正在基于已有轨迹继续执行…", map[string]interface{}{
			"conversationId":      conversationID,
			"source":              "finalizer",
			"attempt":             *attempt,
			"maxAttempts":         maxAttempts,
			"status":              decision.Status,
			"completionReason":    decision.CompletionReason,
			"missingChecks":       decision.MissingChecks,
			"pendingExecutionIds": decision.PendingExecutionIDs,
			"contextInjection":    true,
		})
	}
	select {
	case <-taskCtx.Done():
		return false
	case <-time.After(finalizationAutoContinueBackoff(*attempt)):
		return true
	}
}

func finalizationAutoContinueBackoff(attempt int) time.Duration {
	if attempt <= 1 {
		return 500 * time.Millisecond
	}
	if attempt > 5 {
		attempt = 5
	}
	return time.Duration(attempt) * time.Second
}

func finalizationContinuationMessage(d agentfinalizer.Decision, continuous bool) string {
	message := "继续原任务，沿用已有证据和上下文，不要重新执行已完成的操作。"
	switch d.CompletionReason {
	case multiagent.ReasonUnfinishedPlan:
		message += "计划仍有 pending/in_progress 步骤：核对任务板，执行剩余步骤；已完成的按证据更新为 completed，无法执行的如实说明原因并移除。不要仅重复总结。"
	case multiagent.ReasonModelOutputTruncated:
		message += "上次输出达到模型长度上限，请继续未完成内容；最终结果应独立完整，较长证据保存为文件并给出位置。"
	case agentfinalizer.ReasonPendingTools:
		message += "后台工具现已结束，请读取并核实执行结果后继续，勿重复启动。执行 ID：" + strings.Join(d.PendingExecutionIDs, ", ")
	case agentfinalizer.ReasonMissingEvidence:
		message += "本任务要求工具执行证据，请补齐实际验证，不能只用文字声称完成。"
	case "iteration_limit", "planning_iteration_limit":
		message += "仅当前执行分段达到轮数上限，整项任务仍在运行，请从未完成步骤接着执行。"
	default:
		message += "上一段只有阶段性回复或空回复，继续完成剩余工作。"
	}
	if continuous {
		message += "及时保存事实及已验证漏洞，避免中间汇报；全部完成或确有无法恢复的阻碍时，核对计划后调用 finish_task/exit 提交完整 final_result，准确说明完成情况。"
	} else {
		message += "最后交付完整结果，并如实列出未完成事项。"
	}
	return message
}

func (h *AgentHandler) cleanupPendingToolExecutionsAfterIteration(
	taskCtx context.Context,
	conversationID string,
	decision agentfinalizer.Decision,
	progressCallback func(eventType, message string, data interface{}),
) []string {
	if h == nil || h.agent == nil || decision.CompletionReason != agentfinalizer.ReasonPendingTools {
		return nil
	}
	pending := uniqueNonEmptyStrings(decision.PendingExecutionIDs)
	if len(pending) == 0 {
		return nil
	}
	cancelled := make([]string, 0, len(pending))
	for _, executionID := range pending {
		if h.agent.CancelMCPToolExecutionWithNote(executionID, finalizationPendingToolCancelNote) {
			cancelled = append(cancelled, executionID)
		} else if h.logger != nil {
			h.logger.Warn("finalization pending tool cleanup could not cancel execution",
				zap.String("conversationId", conversationID),
				zap.String("executionId", executionID))
		}
	}
	if len(cancelled) == 0 {
		return nil
	}
	if progressCallback != nil {
		progressCallback("finalization_pending_tools_cancelled", "迭代结束，已自动终止仍在运行的工具执行。", map[string]interface{}{
			"conversationId":                   conversationID,
			"source":                           "finalizer",
			"autoCancelledPendingExecutionIds": cancelled,
			"pendingExecutionIds":              pending,
			"reason":                           agentfinalizer.ReasonPendingTools,
		})
	}
	h.waitForToolExecutionsToLeavePending(taskCtx, cancelled, finalizationPendingToolCancelWait)
	return cancelled
}

func (h *AgentHandler) waitForToolExecutionsToLeavePending(ctx context.Context, executionIDs []string, wait time.Duration) {
	if h == nil || h.db == nil || len(executionIDs) == 0 || wait <= 0 {
		return
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	ticker := time.NewTicker(finalizationPendingToolCancelPoll)
	defer ticker.Stop()
	for {
		if !h.hasPendingToolExecutions(executionIDs) {
			return
		}
		select {
		case <-contextDone(ctx):
			return
		case <-timer.C:
			return
		case <-ticker.C:
		}
	}
}

func (h *AgentHandler) hasPendingToolExecutions(executionIDs []string) bool {
	if h == nil || h.db == nil {
		return false
	}
	for _, executionID := range uniqueNonEmptyStrings(executionIDs) {
		exec, err := h.db.GetToolExecution(executionID)
		if err != nil || exec == nil {
			continue
		}
		switch strings.TrimSpace(exec.Status) {
		case mcp.ToolExecutionStatusQueued, mcp.ToolExecutionStatusRunning:
			return true
		}
	}
	return false
}

func uniqueNonEmptyStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func contextDone(ctx context.Context) <-chan struct{} {
	if ctx == nil {
		return nil
	}
	return ctx.Done()
}
