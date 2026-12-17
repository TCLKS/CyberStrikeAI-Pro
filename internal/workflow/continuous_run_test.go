package workflow

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"cyberstrike-ai/internal/agent"
	"cyberstrike-ai/internal/multiagent"
)

func TestContinuousWorkflowNodeContinuesWithoutReplayingGraph(t *testing.T) {
	parent, cancel := context.WithTimeout(multiagent.WithRunPolicy(context.Background(), true), 10*time.Second)
	defer cancel()
	state := &WorkflowLocalState{}
	var firstNodeContext context.Context
	for _, name := range []string{"first", "second"} {
		calls := 0
		var segmentContext context.Context
		result, err := runWorkflowAgentSegments(parent, RunArgs{}, graphNode{ID: name}, state, "node input", func(ctx context.Context, message string, history []agent.ChatMessage) (*multiagent.RunResult, error) {
			calls++
			if !multiagent.ContinuousRun(ctx) || ctx == parent || (firstNodeContext != nil && ctx == firstNodeContext) {
				t.Fatal("node did not receive an independent continuous policy")
			}
			if segmentContext != nil && segmentContext != ctx {
				t.Fatal("node segments lost shared policy")
			}
			segmentContext = ctx
			state.SegmentMaxIteration = 1
			if calls == 1 {
				return &multiagent.RunResult{Response: "interim", RuntimeStatus: "blocked", RuntimeCompletionReason: "iteration_limit", LastAgentTraceInput: `[{"role":"assistant","content":"existing evidence"}]`}, nil
			}
			if len(history) == 0 || !strings.Contains(message, name) {
				t.Fatal("continuation lost node objective or evidence")
			}
			return &multiagent.RunResult{Response: "final:" + name, RuntimeStatus: "completed"}, nil
		})
		if err != nil || calls != 2 || result.Response != "final:"+name {
			t.Fatalf("node did not finish exactly once: %+v calls=%d err=%v", result, calls, err)
		}
		firstNodeContext = segmentContext
	}
	if state.MainIterationOffset != 4 {
		t.Fatalf("iteration accounting lost segments: %d", state.MainIterationOffset)
	}
}

func TestContinuousWorkflowCancellationStopsContinuation(t *testing.T) {
	ctx, cancel := context.WithCancel(multiagent.WithRunPolicy(context.Background(), true))
	defer cancel()
	calls := 0
	_, err := runWorkflowAgentSegments(ctx, RunArgs{}, graphNode{ID: "cancel"}, &WorkflowLocalState{}, "node input", func(context.Context, string, []agent.ChatMessage) (*multiagent.RunResult, error) {
		calls++
		cancel()
		return &multiagent.RunResult{Response: "interim", RuntimeStatus: "blocked", RuntimeCompletionReason: "iteration_limit", LastAgentTraceInput: `[{"role":"assistant","content":"evidence"}]`}, nil
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("cancellation ignored: calls=%d err=%v", calls, err)
	}
}
