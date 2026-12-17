// longrun-config prepares an unlimited-task configuration without changing API
// credentials, data paths, tools, roles or other existing settings.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

func unlimitedConfig(data []byte) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	var checked map[string]any
	if err := yaml.Unmarshal(data, &checked); err != nil {
		return nil, err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("config must be a YAML mapping")
	}
	root := document.Content[0]
	var agent *yaml.Node
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == "agent" {
			agent = root.Content[i+1]
			break
		}
	}
	if agent == nil {
		agent = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "agent"}, agent)
	}
	if agent.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("agent must be an explicit YAML mapping")
	}
	var budget *yaml.Node
	for i := 0; i < len(agent.Content); i += 2 {
		if agent.Content[i].Value == "task_timeout_minutes" {
			budget = agent.Content[i+1]
			break
		}
	}
	if budget == nil {
		budget = &yaml.Node{}
		agent.Content = append(agent.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "task_timeout_minutes"}, budget)
	}
	*budget = yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "0", LineComment: "0 = unlimited task duration"}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&document); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func main() {
	input := flag.String("input", "config.yaml", "existing configuration")
	output := flag.String("output", "", "new configuration path (must not already exist)")
	flag.Parse()
	err := func() error {
		if *output == "" {
			return fmt.Errorf("-output is required; the original config is never overwritten")
		}
		data, err := os.ReadFile(*input)
		if err != nil {
			return err
		}
		data, err = unlimitedConfig(data)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Prepared config: agent.task_timeout_minutes = 0")
}
