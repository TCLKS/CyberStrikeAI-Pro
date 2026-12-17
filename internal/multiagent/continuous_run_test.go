package multiagent

import (
	"context"
	"go.uber.org/zap"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestContinuousFinishAtIterationBoundary(t *testing.T) {
	cfg := piTestConfig(t)
	cfg.Agent.MaxIterations = 1
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		piReply(w, "finish_task", "final", map[string]any{"final_result": "complete at boundary"}, "")
	}))
	defer server.Close()
	cfg.OpenAI.BaseURL = server.URL + "/v1"
	ctx, cancel := context.WithTimeout(WithRunPolicy(context.Background(), true), 10*time.Second)
	defer cancel()
	result, err := RunSingleAgent(ctx, cfg, &cfg.MultiAgent, piTestAgent(cfg, nil), nil, zap.NewNop(), "boundary", "", "complete", nil, nil, nil, nil, "")
	if err != nil || result.RuntimeStatus != "completed" || result.Response != "complete at boundary" {
		t.Fatalf("explicit final delivery lost at segment boundary: %+v %v", result, err)
	}
}

func TestRunPlanIsScopedToOneRequest(t *testing.T) {
	ctx := WithRunPolicy(context.Background(), false)
	saveRunPlan(ctx, piRunPlan{"1": "in_progress"})
	if !loadRunPlan(context.WithoutCancel(ctx)).unfinished() {
		t.Fatal("automatic continuation lost plan")
	}
	if loadRunPlan(WithRunPolicy(ctx, true)).unfinished() {
		t.Fatal("new request inherited old plan")
	}
	childCopy := loadRunPlan(ctx)
	childCopy["1"] = "completed"
	if !loadRunPlan(ctx).unfinished() {
		t.Fatal("uncommitted state leaked")
	}
}
