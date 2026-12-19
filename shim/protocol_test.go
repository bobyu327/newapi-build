package main

import (
	"bufio"
	"encoding/json"
	"strings"
	"testing"
)

func TestCollectNonStreamToolUses(t *testing.T) {
	body := []byte(`{"type":"message","content":[
		{"type":"text","text":"hello"},
		{"type":"tool_use","id":"call_1","name":"Bash","input":{"command":"echo hi"}}
	]}`)
	uses, invalid, hasBlocks, protoErr := collectNonStreamToolUses(body, DefaultConfig().MaxToolInputBytesPerRequest)
	if protoErr != "" || !hasBlocks || len(uses) != 1 || uses[0].ID != "call_1" || len(invalid) != 0 {
		t.Fatalf("unexpected result: uses=%+v invalid=%+v has=%v proto=%v", uses, invalid, hasBlocks, protoErr)
	}
}

func TestCollectNonStreamTextOnly(t *testing.T) {
	uses, invalid, hasBlocks, protoErr := collectNonStreamToolUses([]byte(`{"type":"message","content":[{"type":"text","text":"ok"}]}`), DefaultConfig().MaxToolInputBytesPerRequest)
	if protoErr != "" || hasBlocks || len(uses) != 0 || len(invalid) != 0 {
		t.Fatalf("unexpected text result: uses=%v invalid=%v has=%v proto=%v", uses, invalid, hasBlocks, protoErr)
	}
}

func TestCollectNonStreamMalformed(t *testing.T) {
	cases := []struct {
		name        string
		body        string
		wantProto   bool
		wantInvalid bool
	}{
		{"missing id", `{"content":[{"type":"tool_use","name":"Bash","input":{}}]}`, true, false},
		{"null input", `{"content":[{"type":"tool_use","id":"call_1","name":"Bash","input":null}]}`, false, true},
		{"string input", `{"content":[{"type":"tool_use","id":"call_1","name":"Bash","input":"x"}]}`, false, true},
		{"duplicate id", `{"content":[{"type":"tool_use","id":"call_1","name":"Bash","input":{}},{"type":"tool_use","id":"call_1","name":"Bash","input":{}}]}`, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			uses, invalid, hasBlocks, protoErr := collectNonStreamToolUses([]byte(tc.body), DefaultConfig().MaxToolInputBytesPerRequest)
			if !hasBlocks {
				t.Fatal("expected hasBlocks")
			}
			if tc.wantProto && protoErr == "" {
				t.Fatalf("expected protocol error, got uses=%v invalid=%v", uses, invalid)
			}
			if !tc.wantProto && protoErr != "" {
				t.Fatalf("unexpected protocol error %q", protoErr)
			}
			if tc.wantInvalid && (len(uses) != 0 || len(invalid) == 0) {
				t.Fatalf("expected invalid entry, got uses=%v invalid=%v", uses, invalid)
			}
		})
	}
}

func TestCollectNonStreamInputLimit(t *testing.T) {
	body := []byte(`{"content":[{"type":"tool_use","id":"call_1","name":"Bash","input":{"command":"123456789"}}]}`)
	uses, invalid, hasBlocks, protoErr := collectNonStreamToolUses(body, 5)
	if !hasBlocks || protoErr != "" || len(uses) != 0 || invalid["call_1"] != "input_too_long" {
		t.Fatalf("uses=%v invalid=%v has=%v proto=%q", uses, invalid, hasBlocks, protoErr)
	}
}

func TestStreamTrackerValidDeltas(t *testing.T) {
	cfg := DefaultConfig()
	tr := newStreamTracker(cfg)
	tr.processEvent("content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"call_1","name":"Bash","input":{}}}`)
	tr.processEvent("content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"command\":"}}`)
	tr.processEvent("content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"\"echo hi\"}"}}`)
	tr.processEvent("content_block_stop", `{"type":"content_block_stop","index":1}`)
	uses, invalid, hasBlocks, protoErr := tr.finalize()
	if protoErr || !hasBlocks || len(invalid) != 0 || len(uses) != 1 {
		t.Fatalf("bad finalize: uses=%v invalid=%v has=%v proto=%v", uses, invalid, hasBlocks, protoErr)
	}
	if string(uses[0].Input) != `{"command":"echo hi"}` {
		t.Fatalf("bad input: %s", uses[0].Input)
	}
}

func TestStreamTrackerStartInputCases(t *testing.T) {
	cases := []struct {
		name       string
		startInput string
		wantValid  bool
	}{
		{"start non-empty no delta", `{"command":"pwd"}`, true},
		{"start empty no delta", `{}`, true},
		{"start null", `null`, false},
		{"start string", `"x"`, false},
		{"start array", `[]`, false},
		{"missing start", `MISSING`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := newStreamTracker(DefaultConfig())
			start := `{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_1","name":"Bash"}}`
			if tc.startInput != "MISSING" {
				start = `{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_1","name":"Bash","input":` + tc.startInput + `}}`
			}
			tr.processEvent("content_block_start", start)
			tr.processEvent("content_block_stop", `{"type":"content_block_stop","index":0}`)
			uses, invalid, hasBlocks, protoErr := tr.finalize()
			if !hasBlocks || protoErr {
				t.Fatalf("has=%v proto=%v", hasBlocks, protoErr)
			}
			if tc.wantValid && (len(uses) != 1 || len(invalid) != 0) {
				t.Fatalf("expected valid, got uses=%v invalid=%v", uses, invalid)
			}
			if !tc.wantValid && (len(uses) != 0 || invalid["call_1"] == "") {
				t.Fatalf("expected invalid, got uses=%v invalid=%v", uses, invalid)
			}
		})
	}
}

func TestStreamTrackerStartNonEmptyPlusDeltaInvalid(t *testing.T) {
	tr := newStreamTracker(DefaultConfig())
	tr.processEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_1","name":"Bash","input":{"a":1}}}`)
	tr.processEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{}"}}`)
	tr.processEvent("content_block_stop", `{"type":"content_block_stop","index":0}`)
	uses, invalid, _, _ := tr.finalize()
	if len(uses) != 0 || invalid["call_1"] == "" {
		t.Fatalf("expected ambiguous invalid, uses=%v invalid=%v", uses, invalid)
	}
}

func TestStreamTrackerDuplicateAndMissingID(t *testing.T) {
	tr := newStreamTracker(DefaultConfig())
	tr.processEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_1","name":"Bash","input":{}}}`)
	tr.processEvent("content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"call_1","name":"Bash","input":{}}}`)
	tr.processEvent("content_block_start", `{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","name":"Bash","input":{}}}`)
	uses, invalid, hasBlocks, protoErr := tr.finalize()
	if !hasBlocks || !protoErr || len(uses) != 0 || invalid["call_1"] == "" {
		t.Fatalf("bad: uses=%v invalid=%v has=%v proto=%v", uses, invalid, hasBlocks, protoErr)
	}
}

func TestStreamTrackerOverflow(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxToolInputBytesPerRequest = 4
	tr := newStreamTracker(cfg)
	tr.processEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_1","name":"Bash","input":{}}}`)
	tr.processEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"a\":\"12345\"}"}}`)
	tr.processEvent("content_block_stop", `{"type":"content_block_stop","index":0}`)
	uses, invalid, _, _ := tr.finalize()
	if len(uses) != 0 || invalid["call_1"] != "input_too_long" {
		t.Fatalf("expected overflow invalid, uses=%v invalid=%v", uses, invalid)
	}
}

func TestInjectMessageDelta(t *testing.T) {
	data := `{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"input_tokens":1}}`
	out, err := injectMessageDelta(data, []safeguardResult{{
		Type: "dangerous_tool_use",
		Status: safeguardStatus{
			Type: "available",
			ToolUses: map[string]toolVerdict{
				"call_1": evaluatedResult("not_flagged", "ok"),
			},
		},
	}})
	if err != nil {
		t.Fatalf("inject: %v", err)
	}
	var ev map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &ev); err != nil {
		t.Fatalf("unmarshal injected: %v", err)
	}
	var delta map[string]json.RawMessage
	if err := json.Unmarshal(ev["delta"], &delta); err != nil {
		t.Fatalf("unmarshal delta: %v", err)
	}
	if _, ok := delta["safeguard_results"]; !ok {
		t.Fatalf("missing safeguard_results: %s", out)
	}
	if !strings.Contains(out, `"stop_reason":"tool_use"`) {
		t.Fatalf("stop_reason lost: %s", out)
	}
}

func TestReadSSEEventCRLFAndMultiData(t *testing.T) {
	stream := "event: ping\r\ndata: one\r\ndata: two\r\n\r\nevent: message_stop\r\ndata: {}\r\n\r\n"
	br := bufio.NewReader(strings.NewReader(stream))
	raw, eventType, data, err := readSSEEvent(br, 1024)
	if err != nil || eventType != "ping" || data != "one\ntwo" || string(raw) != "event: ping\r\ndata: one\r\ndata: two\r\n\r\n" {
		t.Fatalf("bad ping: raw=%q type=%q data=%q err=%v", raw, eventType, data, err)
	}
	raw, eventType, data, err = readSSEEvent(br, 1024)
	if err != nil || eventType != "message_stop" || data != "{}" {
		t.Fatalf("bad stop: raw=%q type=%q data=%q err=%v", raw, eventType, data, err)
	}
}

func TestInjectMessageDeltaNullDeltaDoesNotPanic(t *testing.T) {
	if _, err := injectMessageDelta(`{"type":"message_delta","delta":null}`, emptySafeguardResults()); err == nil {
		t.Fatal("expected error for null delta")
	}
}
