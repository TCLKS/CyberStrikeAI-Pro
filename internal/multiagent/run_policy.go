package multiagent

import (
	"context"
	"sync"
)

const ReasonContinuousIncomplete = "continuous_completion_required"

type runPolicyKey struct{}

// A policy belongs to one user request. It survives automatic continuation, but
// never carries unfinished plans into an unrelated user turn or child agent.
type runPolicy struct {
	continuous bool
	mu         sync.Mutex
	plan       piRunPlan
}

func WithRunPolicy(ctx context.Context, continuous bool) context.Context {
	return context.WithValue(ctx, runPolicyKey{}, &runPolicy{continuous: continuous})
}

func ContinuousRun(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	p, _ := ctx.Value(runPolicyKey{}).(*runPolicy)
	return p != nil && p.continuous
}

func loadRunPlan(ctx context.Context) piRunPlan {
	plan := make(piRunPlan)
	if p, _ := ctx.Value(runPolicyKey{}).(*runPolicy); p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		for id, status := range p.plan {
			plan[id] = status
		}
	}
	return plan
}

func saveRunPlan(ctx context.Context, plan piRunPlan) {
	if p, _ := ctx.Value(runPolicyKey{}).(*runPolicy); p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.plan = make(piRunPlan, len(plan))
		for id, status := range plan {
			p.plan[id] = status
		}
	}
}

const continuousRunInstruction = `
持续运行模式已开启：在用户给定的范围内完成整项任务，不以阶段性说明、后续计划或等待用户说“继续”结束。
将计划保持为少量可验证步骤；已完成的步骤及时更新，无法执行的步骤如实记录原因。不要虚构完成、证据或扩大范围。
每获得可复用事实，及时调用可用的 upsert_project_fact；每确认一项漏洞，及时调用可用的 record_vulnerability，记录证据和复现信息，不要等最终总结才入库。检查工具成功返回后再声明保存成功，候选问题不得冒充已验证漏洞。没有项目或相关工具权限时明确记录限制。
避免中间汇报；继续调用工具完成工作。工具仍在运行时等待并检查结果，不重复启动相同操作。
主代理完成全部可执行步骤、保存证据并核对计划后，调用 finish_task（或 exit）提交完整 final_result。确实需要用户提供必需信息或存在无法恢复的阻碍时，也应通过该工具明确交付已完成结果和未完成原因，不得声称全部测试成功。
子代理完成被委派步骤后返回真实结果，由主代理继续整体任务。
`
