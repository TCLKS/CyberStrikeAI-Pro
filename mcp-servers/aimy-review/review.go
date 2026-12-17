package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
)

var tools = []tool{
	{"review_results", "合并同一项目的脱敏 aimy 结果。每条使用唯一来源 R、资产 A、控制 C、版本 B、可选证据 E 加正整数编号。仅给出待复核状态。", map[string]field{
		"source": alias("R"), "asset": alias("A"), "control": alias("C"), "revision": alias("B"),
		"status": choice("ok", "unknown", "error", "timeout"), "vulnerable": {optional: true},
		"evidence": {pattern: alias("E").pattern, optional: true},
	}, results},
	{"review_coverage", "对一份已确定范围的台账按唯一单元 U 编号核算覆盖率。excluded 需要批准记录 P 编号。", map[string]field{
		"unit": alias("U"), "state": choice("pass", "fail", "pending", "conflict", "blocked", "unassessed", "excluded"),
		"approval": {pattern: alias("P").pattern, optional: true},
	}, coverage},
	{"review_quality", "统计已标注离线样本的 TP、FP、FN、TN、F1 与判定覆盖率。sample 为 S 编号。", map[string]field{
		"sample": alias("S"), "expected": choice("positive", "negative"), "observed": choice("positive", "negative", "unknown"),
	}, quality},
	{"review_changes", "比较同一项目两份交接快照。按稳定 F 编号统计新增、缺失、变更与不变。缺失不代表关闭。", map[string]field{
		"id": alias("F"), "snapshot": choice("before", "after"), "revision": alias("B"),
		"decision": choice("pending", "blocked", "conflict", "supported", "refuted"),
	}, changes},
}

var duplicate = errors.New("同一编号存在不同记录，请先核对材料或拆分批次。")

// Collapse exact copies only. Conflicting copies must not silently win by order.
func unique(rows []row, key string) ([]row, error) {
	seen := map[string]row{}
	var out []row
	for _, r := range rows {
		id := r[key].(string)
		if old, ok := seen[id]; ok {
			if !maps.Equal(old, r) {
				return nil, duplicate
			}
			continue
		}
		seen[id] = r
		out = append(out, r)
	}
	return out, nil
}

func results(rows []row) (object, error) {
	distinct, err := unique(rows, "source")
	if err != nil {
		return nil, err
	}
	type identity struct{ asset, control, revision string }
	byKey := map[identity][]row{}
	var keys []identity
	for _, r := range distinct {
		k := identity{r["asset"].(string), r["control"].(string), r["revision"].(string)}
		if _, ok := byKey[k]; !ok {
			keys = append(keys, k)
		}
		byKey[k] = append(byKey[k], r)
	}
	var items []object
	for i, k := range keys {
		sources, evidence := []string{}, []string{}
		var blocked int
		positive, negative := false, false
		for _, r := range byKey[k] {
			sources = append(sources, r["source"].(string))
			if e, ok := r["evidence"].(string); ok && !slices.Contains(evidence, e) {
				evidence = append(evidence, e)
			}
			switch r["status"] {
			case "error", "timeout":
				blocked++
			case "ok":
				if flag, ok := r["vulnerable"].(bool); ok {
					positive = positive || flag
					negative = negative || !flag
				}
			}
		}
		state, reason := "pending", "材料不足，不能判定"
		switch {
		case positive && negative:
			state, reason = "conflict", "同一条件的工具结论相反"
		case blocked == len(sources):
			state, reason = "blocked", "全部来源失败或超时"
		case blocked > 0:
			reason = "部分来源失败，需复核完整性"
		case positive:
			reason = "有阳性提示，需人工复核"
		case negative:
			reason = "仅有阴性提示，不能证明已通过"
		}
		items = append(items, object{"id": fmt.Sprintf("F%d", i+1), "asset": k.asset, "control": k.control, "revision": k.revision,
			"sources": sources, "evidence": evidence, "decision": state, "impact": "unknown", "reason": reason})
	}
	return object{"input": len(rows), "sources": len(distinct), "groups": len(items), "items": items}, nil
}

// Ratios are fractions, not percentages. A zero denominator is undefined.
func ratio(n, d int) any {
	if d == 0 {
		return nil
	}
	return float64(n) / float64(d)
}

func coverage(rows []row) (object, error) {
	units, err := unique(rows, "unit")
	if err != nil {
		return nil, err
	}
	counts := map[string]int{"pass": 0, "fail": 0, "pending": 0, "conflict": 0, "blocked": 0, "unassessed": 0, "excluded": 0}
	for _, r := range units {
		state := r["state"].(string)
		_, approved := r["approval"]
		if (state == "excluded") != approved {
			return nil, errors.New("仅排除项必须附批准编号，其他状态不得附此字段。")
		}
		counts[state]++
	}
	n := len(units) - counts["excluded"]
	done := counts["pass"] + counts["fail"]
	return object{"units": len(units), "counts": counts, "applicable": n, "assessed": done, "coverage": ratio(done, n), "pass_rate": ratio(counts["pass"], done)}, nil
}

func quality(rows []row) (object, error) {
	samples, err := unique(rows, "sample")
	if err != nil {
		return nil, err
	}
	tp, fp, fn, tn, unknown := 0, 0, 0, 0, 0
	for _, r := range samples {
		switch {
		case r["observed"] == "unknown":
			unknown++
		case r["observed"] == "positive" && r["expected"] == "positive":
			tp++
		case r["observed"] == "positive":
			fp++
		case r["expected"] == "positive":
			fn++
		default:
			tn++
		}
	}
	return object{"samples": len(samples), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "unknown": unknown,
		"precision": ratio(tp, tp+fp), "recall": ratio(tp, tp+fn), "f1": ratio(2*tp, 2*tp+fp+fn),
		"false_positive_rate": ratio(fp, fp+tn), "judged_fraction": ratio(len(samples)-unknown, len(samples))}, nil
}

func changes(rows []row) (object, error) {
	snapshots := map[string]map[string]row{"before": {}, "after": {}}
	ids := map[string]bool{}
	for _, r := range rows {
		side, id := r["snapshot"].(string), r["id"].(string)
		if old, ok := snapshots[side][id]; ok && !maps.Equal(old, r) {
			return nil, duplicate
		}
		snapshots[side][id] = r
		ids[id] = true
	}
	if len(snapshots["before"]) == 0 || len(snapshots["after"]) == 0 {
		return nil, errors.New("前后快照均需提供记录。")
	}
	out := map[string][]string{"added": {}, "missing": {}, "changed": {}, "unchanged": {}}
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		a, b := snapshots["before"][id], snapshots["after"][id]
		kind := "unchanged"
		switch {
		case a == nil:
			kind = "added"
		case b == nil:
			kind = "missing"
		case a["revision"] != b["revision"] || a["decision"] != b["decision"]:
			kind = "changed"
		}
		out[kind] = append(out[kind], id)
	}
	return object{"items": len(ids), "groups": out}, nil
}
