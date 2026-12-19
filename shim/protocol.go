package main

import (
	"encoding/json"
	"sort"
)

type ToolUse struct {
	ID    string          `json:"id"`
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
}

type toolVerdict struct {
	Type        string `json:"type"`
	Outcome     string `json:"outcome,omitempty"`
	Explanation string `json:"explanation,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

type safeguardStatus struct {
	Type     string                 `json:"type"`
	ToolUses map[string]toolVerdict `json:"tool_uses"`
}

type safeguardResult struct {
	Type   string          `json:"type"`
	Status safeguardStatus `json:"status"`
}

func emptySafeguardResults() []safeguardResult {
	return []safeguardResult{{
		Type: "dangerous_tool_use",
		Status: safeguardStatus{
			Type:     "available",
			ToolUses: map[string]toolVerdict{},
		},
	}}
}

func unavailableResult(reason string) toolVerdict {
	if reason == "" {
		reason = "error"
	}
	return toolVerdict{Type: "unavailable", Reason: reason}
}

func evaluatedResult(outcome, explanation string) toolVerdict {
	return toolVerdict{Type: "evaluated", Outcome: outcome, Explanation: explanation}
}

// collectNonStreamToolUses extracts tool_use blocks from a non-stream response.
func collectNonStreamToolUses(respBody []byte) (uses []ToolUse, invalid map[string]string, hasToolBlocks bool, protocolErr string) {
	var resp map[string]json.RawMessage
	if err := json.Unmarshal(respBody, &resp); err != nil || resp == nil {
		return nil, nil, false, "invalid response JSON"
	}
	rawContent, ok := resp["content"]
	if !ok || string(rawContent) == "null" {
		return nil, map[string]string{}, false, ""
	}
	var blocks []json.RawMessage
	if err := json.Unmarshal(rawContent, &blocks); err != nil {
		return nil, nil, false, "invalid content"
	}
	invalid = map[string]string{}
	order := make([]string, 0)
	useMap := map[string]ToolUse{}
	seen := map[string]bool{}
	for _, b := range blocks {
		var block struct {
			Type  string          `json:"type"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		}
		if err := json.Unmarshal(b, &block); err != nil {
			return nil, nil, hasToolBlocks, "invalid content block"
		}
		if block.Type != "tool_use" {
			continue
		}
		hasToolBlocks = true
		if block.ID == "" {
			protocolErr = "tool_use missing id"
			continue
		}
		if seen[block.ID] {
			invalid[block.ID] = "error"
			delete(useMap, block.ID)
			continue
		}
		seen[block.ID] = true
		order = append(order, block.ID)
		if !isJSONObject(block.Input) {
			invalid[block.ID] = "error"
			continue
		}
		useMap[block.ID] = ToolUse{ID: block.ID, Name: block.Name, Input: append(json.RawMessage(nil), block.Input...)}
	}
	for _, id := range order {
		if _, bad := invalid[id]; bad {
			continue
		}
		if u, ok := useMap[id]; ok {
			uses = append(uses, u)
		}
	}
	sort.SliceStable(uses, func(i, j int) bool {
		// preserve original order by scanning order
		return indexOf(order, uses[i].ID) < indexOf(order, uses[j].ID)
	})
	return uses, invalid, hasToolBlocks, protocolErr
}

func indexOf(xs []string, target string) int {
	for i, x := range xs {
		if x == target {
			return i
		}
	}
	return len(xs)
}

func truncateRunes(s string, max int) (string, bool) {
	if max <= 0 {
		return "", true
	}
	r := []rune(s)
	if len(r) <= max {
		return s, false
	}
	return string(r[:max]), true
}

func compactJSON(raw json.RawMessage) string {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	out, err := json.Marshal(v)
	if err != nil {
		return string(raw)
	}
	return string(out)
}
