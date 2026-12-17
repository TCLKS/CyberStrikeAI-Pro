package main

import (
	"encoding/json"
	"errors"
)

var invalidExport = errors.New("只接受脱敏后的 aimy v1 信封，请检查状态、字段和数量。")

// Only a redacted subset of aimy-skill's JSON envelope is accepted. Ignore
// confidence when counting signals. It cannot establish impact or severity.
func exportSchema() object {
	meta := object{"type": "object", "additionalProperties": false, "required": []string{"schema_version", "status"},
		"properties": object{"schema_version": object{"type": "integer", "enum": []int{1}}, "status": choice("ok", "error", "timeout").schema()}}
	item := object{"type": "object", "additionalProperties": false,
		"properties": object{"vulnerable": object{"type": "boolean"}, "confirmed": object{"type": "boolean"},
			"confidence_score": object{"type": "number", "minimum": 0, "maximum": 1}}}
	return object{"type": "object", "additionalProperties": false, "required": []string{"_meta", "vulnerabilities"},
		"properties": object{"_meta": meta, "vulnerabilities": object{"type": "array", "maxItems": maxRows, "items": item}}}
}

func reviewExport(raw json.RawMessage) (object, error) {
	var data object
	if len(raw) > maxFrame || json.Unmarshal(raw, &data) != nil || len(data) != 2 {
		return nil, invalidExport
	}
	meta, ok := data["_meta"].(map[string]any)
	if !ok || len(meta) != 2 || meta["schema_version"] != float64(1) || !choice("ok", "error", "timeout").accepts(meta["status"]) {
		return nil, invalidExport
	}
	items, ok := data["vulnerabilities"].([]any)
	if !ok || len(items) > maxRows {
		return nil, invalidExport
	}
	counts := map[string]int{"positive": 0, "negative": 0, "unknown": 0, "conflict": 0, "blocked": 0}
	for _, v := range items {
		item, ok := v.(map[string]any)
		if !ok {
			return nil, invalidExport
		}
		for name, value := range item {
			switch name {
			case "vulnerable", "confirmed":
				if _, ok := value.(bool); !ok {
					return nil, invalidExport
				}
			case "confidence_score":
				n, ok := value.(float64)
				if !ok || n < 0 || n > 1 {
					return nil, invalidExport
				}
			default:
				return nil, invalidExport
			}
		}
		flag, known := item["vulnerable"].(bool)
		if meta["status"] != "ok" {
			counts["blocked"]++
			continue
		}
		switch {
		case !known:
			counts["unknown"]++
		case !flag && item["confirmed"] == true:
			counts["conflict"]++
		case flag:
			counts["positive"]++
		default:
			counts["negative"]++
		}
	}
	// An empty successful export does not establish a passing control.
	return object{"records": len(items), "signals": counts, "blocked": meta["status"] != "ok", "needs_review": true}, nil
}
