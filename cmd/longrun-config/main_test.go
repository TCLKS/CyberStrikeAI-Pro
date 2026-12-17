package main

import (
	"gopkg.in/yaml.v3"
	"reflect"
	"testing"
)

func TestUnlimitedConfigPreservesOtherSettings(t *testing.T) {
	for _, input := range []string{
		"openai:\n  api_key: '${FIXTURE_API_KEY}'\nagent:\n  task_timeout_minutes: 600\n  max_iterations: 123\nroles:\n  custom: {}\n",
		"agent: {task_timeout_minutes: 1440, tool_timeout_minutes: 60}\ndatabase: {path: data/kept.db}\n",
		"agent: {task_timeout_minutes: 0}\n",
		"{}\n",
	} {
		out, err := unlimitedConfig([]byte(input))
		if err != nil {
			t.Fatal(err)
		}
		var before, after map[string]any
		_ = yaml.Unmarshal([]byte(input), &before)
		_ = yaml.Unmarshal(out, &after)
		if before["agent"] == nil {
			before["agent"] = map[string]any{}
		}
		before["agent"].(map[string]any)["task_timeout_minutes"] = 0
		if !reflect.DeepEqual(before, after) {
			t.Fatalf("other settings changed: %s", out)
		}
	}
	for _, input := range []string{"agent: []", "agent: {}\nagent: {}", "- item"} {
		if _, err := unlimitedConfig([]byte(input)); err == nil {
			t.Fatalf("accepted invalid config: %s", input)
		}
	}
}
