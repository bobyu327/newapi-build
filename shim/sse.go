package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

var errEventTooLarge = errors.New("SSE event too large")

type toolState struct {
	index             int
	id                string
	name              string
	startInputPresent bool
	startInput        json.RawMessage
	startNonEmpty     bool
	gotDelta          bool
	delta             strings.Builder
	stopped           bool
	invalidReason     string
}

type streamTracker struct {
	cfg            Config
	byIndex        map[int]*toolState
	byID           map[string]*toolState
	hasToolBlocks  bool
	protocolErr    bool
	totalInputSize int64
	inputOverflow  bool
}

func newStreamTracker(cfg Config) *streamTracker {
	return &streamTracker{cfg: cfg, byIndex: map[int]*toolState{}, byID: map[string]*toolState{}}
}

func (t *streamTracker) processEvent(eventType, data string) {
	switch eventType {
	case "content_block_start":
		t.handleBlockStart(data)
	case "content_block_delta":
		t.handleBlockDelta(data)
	case "content_block_stop":
		t.handleBlockStop(data)
	}
}

func (t *streamTracker) handleBlockStart(data string) {
	var ev struct {
		Index        int `json:"index"`
		ContentBlock struct {
			Type  string          `json:"type"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content_block"`
	}
	if err := json.Unmarshal([]byte(data), &ev); err != nil {
		t.protocolErr = true
		return
	}
	if ev.ContentBlock.Type != "tool_use" {
		return
	}
	t.hasToolBlocks = true
	st := &toolState{index: ev.Index, id: ev.ContentBlock.ID, name: ev.ContentBlock.Name}
	if st.id == "" {
		t.protocolErr = true
		st.invalidReason = "error"
		t.byIndex[ev.Index] = st
		return
	}
	if raw := ev.ContentBlock.Input; len(raw) > 0 {
		st.startInputPresent = true
		t.totalInputSize += int64(len(raw))
		if t.totalInputSize > t.cfg.MaxToolInputBytesPerRequest {
			t.inputOverflow = true
			st.invalidReason = "input_too_long"
		} else if !isJSONObject(raw) {
			st.invalidReason = "error"
		} else {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(raw, &obj); err != nil {
				st.invalidReason = "error"
			} else {
				st.startNonEmpty = len(obj) > 0
				st.startInput = append(json.RawMessage(nil), raw...)
			}
		}
	} else {
		st.invalidReason = "error"
	}
	if existing, dup := t.byID[st.id]; dup {
		existing.invalidReason = "error"
		st.invalidReason = "error"
	} else {
		t.byID[st.id] = st
	}
	t.byIndex[ev.Index] = st
}

func (t *streamTracker) handleBlockDelta(data string) {
	var ev struct {
		Index int `json:"index"`
		Delta struct {
			Type        string `json:"type"`
			PartialJSON string `json:"partial_json"`
		} `json:"delta"`
	}
	if err := json.Unmarshal([]byte(data), &ev); err != nil {
		t.protocolErr = true
		return
	}
	st, ok := t.byIndex[ev.Index]
	if !ok {
		return
	}
	if ev.Delta.Type != "input_json_delta" {
		return
	}
	st.gotDelta = true
	t.totalInputSize += int64(len(ev.Delta.PartialJSON))
	if t.totalInputSize > t.cfg.MaxToolInputBytesPerRequest {
		t.inputOverflow = true
		st.invalidReason = "input_too_long"
		return
	}
	st.delta.WriteString(ev.Delta.PartialJSON)
}

func (t *streamTracker) handleBlockStop(data string) {
	var ev struct {
		Index int `json:"index"`
	}
	if err := json.Unmarshal([]byte(data), &ev); err != nil {
		t.protocolErr = true
		return
	}
	st, ok := t.byIndex[ev.Index]
	if !ok {
		return
	}
	st.stopped = true
	if st.invalidReason != "" {
		return
	}
	if st.gotDelta {
		if st.startNonEmpty {
			st.invalidReason = "error"
			return
		}
		raw := []byte(st.delta.String())
		if !isJSONObject(raw) {
			st.invalidReason = "error"
			return
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			st.invalidReason = "error"
			return
		}
		st.startInput = append(json.RawMessage(nil), raw...)
		st.startInputPresent = true
		return
	}
	if !st.startInputPresent || !isJSONObject(st.startInput) {
		st.invalidReason = "error"
	}
}

func (t *streamTracker) finalize() (uses []ToolUse, invalid map[string]string, hasBlocks bool, protocolErr bool) {
	invalid = map[string]string{}
	if t.inputOverflow {
		for _, st := range t.byIndex {
			if st.invalidReason == "" {
				st.invalidReason = "input_too_long"
			}
		}
	}
	order := make([]int, 0, len(t.byIndex))
	for idx := range t.byIndex {
		order = append(order, idx)
	}
	// deterministic order by index
	for i := 0; i < len(order); i++ {
		for j := i + 1; j < len(order); j++ {
			if order[j] < order[i] {
				order[i], order[j] = order[j], order[i]
			}
		}
	}
	seen := map[string]bool{}
	for _, idx := range order {
		st := t.byIndex[idx]
		if st.id == "" {
			continue
		}
		if !st.stopped && st.invalidReason == "" {
			st.invalidReason = "error"
		}
		if st.invalidReason != "" {
			invalid[st.id] = st.invalidReason
			continue
		}
		if seen[st.id] {
			invalid[st.id] = "error"
			continue
		}
		seen[st.id] = true
		uses = append(uses, ToolUse{ID: st.id, Name: st.name, Input: st.startInput})
	}
	return uses, invalid, t.hasToolBlocks, t.protocolErr
}

func readLineLimited(br *bufio.Reader, max int64) ([]byte, error) {
	var acc []byte
	for {
		frag, err := br.ReadSlice('\n')
		if int64(len(acc)+len(frag)) > max {
			return nil, errEventTooLarge
		}
		acc = append(acc, frag...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return acc, err
	}
}

func readSSEEvent(br *bufio.Reader, maxEvent int64) (raw []byte, eventType string, data string, err error) {
	var lines [][]byte
	var dataLines []string
	for {
		line, rerr := readLineLimited(br, maxEvent)
		if len(line) > 0 {
			if int64(len(raw)+len(line)) > maxEvent {
				return nil, "", "", errEventTooLarge
			}
			raw = append(raw, line...)
		}
		if rerr != nil && rerr != io.EOF && rerr != bufio.ErrBufferFull {
			return nil, "", "", rerr
		}
		if rerr == io.EOF && len(line) == 0 {
			if len(lines) == 0 {
				return nil, "", "", io.EOF
			}
			break
		}
		trimmed := strings.TrimRight(string(line), "\r\n")
		if trimmed == "" {
			if len(lines) == 0 {
				if rerr == io.EOF {
					return nil, "", "", io.EOF
				}
				continue
			}
			break
		}
		lines = append(lines, line)
		if strings.HasPrefix(trimmed, "event:") {
			eventType = strings.TrimSpace(strings.TrimPrefix(trimmed, "event:"))
		} else if strings.HasPrefix(trimmed, "data:") {
			d := strings.TrimPrefix(trimmed, "data:")
			if strings.HasPrefix(d, " ") {
				d = d[1:]
			}
			dataLines = append(dataLines, d)
		}
		if rerr == io.EOF {
			break
		}
	}
	data = strings.Join(dataLines, "\n")
	return raw, eventType, data, nil
}

func injectMessageDelta(data string, results []safeguardResult) (string, error) {
	var ev map[string]json.RawMessage
	if err := json.Unmarshal([]byte(data), &ev); err != nil {
		return "", err
	}
	var delta map[string]json.RawMessage
	if raw, ok := ev["delta"]; ok {
		if !isJSONObject(raw) {
			return "", errors.New("message_delta.delta is not an object")
		}
		if err := json.Unmarshal(raw, &delta); err != nil || delta == nil {
			return "", errors.New("invalid message_delta.delta")
		}
	} else {
		delta = map[string]json.RawMessage{}
	}
	rawResults, err := json.Marshal(results)
	if err != nil {
		return "", err
	}
	delta["safeguard_results"] = rawResults
	rawDelta, err := json.Marshal(delta)
	if err != nil {
		return "", err
	}
	ev["delta"] = rawDelta
	out, err := json.Marshal(ev)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func makeMessageDeltaEvent(data string) []byte {
	var b bytes.Buffer
	b.WriteString("event: message_delta\ndata: ")
	b.WriteString(data)
	b.WriteString("\n\n")
	return b.Bytes()
}
