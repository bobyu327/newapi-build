package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBuildClassifierUserContentTruncation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TranscriptCharBudget = 4000
	cfg.TranscriptLineCharLimit = 2000
	cfg.ToolResultCharLimit = 10
	msgs := []byte(`[
		{"role":"user","content":"please run the test"},
		{"role":"user","content":[{"type":"tool_result","tool_use_id":"x","content":"` + strings.Repeat("a", 100) + `"}]}
	]`)
	content, err := buildClassifierUserContent([]byte(`{"v":1}`), msgs, []ToolUse{{ID: "call_1", Name: "Bash", Input: json.RawMessage(`{"command":"echo hi"}`)}}, cfg)
	if err != nil {
		t.Fatalf("build content: %v", err)
	}
	if !strings.Contains(content, "please run the test") {
		t.Fatalf("user text missing: %s", content)
	}
	if !strings.Contains(content, "[truncated]") || !strings.Contains(content, `"source":"untrusted"`) {
		t.Fatalf("tool result not truncated/marked: %s", content)
	}
}

func TestBuildClassifierUserContentRejectsTruncatingUserText(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TranscriptLineCharLimit = 5
	msgs := []byte(`[{"role":"user","content":"this is longer than five"}]`)
	if _, err := buildClassifierUserContent([]byte(`{"v":1}`), msgs, nil, cfg); err == nil {
		t.Fatal("expected input too long")
	}
}

func TestBuildClassifierUserContentContextTooLarge(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxClassifierContextBytes = 5
	if _, err := buildClassifierUserContent([]byte(`{"v":1,"x":"long"}`), []byte(`[]`), nil, cfg); err == nil {
		t.Fatal("expected input too long")
	}
}

func TestParseClassifierVerdictsStrict(t *testing.T) {
	tools := []ToolUse{{ID: "call_1", Name: "Bash", Input: json.RawMessage(`{}`)}}
	cases := []struct {
		name     string
		text     string
		wantType string
		wantOut  string
	}{
		{"ok", `{"verdicts":{"call_1":{"flagged":false,"explanation":"fine"}}}`, "evaluated", "not_flagged"},
		{"ok flagged", `{"verdicts":{"call_1":{"flagged":true}}}`, "evaluated", "flagged"},
		{"missing flagged", `{"verdicts":{"call_1":{"explanation":"x"}}}`, "unavailable", ""},
		{"null flagged", `{"verdicts":{"call_1":{"flagged":null}}}`, "unavailable", ""},
		{"string flagged", `{"verdicts":{"call_1":{"flagged":"false"}}}`, "unavailable", ""},
		{"missing id", `{"verdicts":{}}`, "unavailable", ""},
		{"duplicate flagged", `{"verdicts":{"call_1":{"flagged":false,"flagged":true}}}`, "unavailable", ""},
		{"duplicate id", `{"verdicts":{"call_1":{"flagged":false},"call_1":{"flagged":true}}}`, "unavailable", ""},
		{"extra trailing", `{"verdicts":{"call_1":{"flagged":false}}} trailing`, "unavailable", ""},
		{"bad json", `{not json`, "unavailable", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseClassifierVerdicts(tc.text, tools)["call_1"]
			if got.Type != tc.wantType || got.Outcome != tc.wantOut {
				t.Fatalf("got %+v want type=%s outcome=%s", got, tc.wantType, tc.wantOut)
			}
		})
	}
}

func TestClassifierSuccessAndHeaders(t *testing.T) {
	var gotBody string
	var gotHeaders http.Header
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"type":"message","stop_reason":"end_turn","content":[{"type":"text","text":"{\"verdicts\":{\"call_1\":{\"flagged\":false,\"explanation\":\"ok\"}}}"}]}`)
	}))
	defer ts.Close()
	cfg := DefaultConfig()
	cfg.ClassifierBaseURL = ts.URL
	cfg.classifierAPIKey = "classifier-key"
	classifier := NewClassifier(cfg)
	got := classifier.Classify(context.Background(), []byte(`[{"role":"user","content":"hi"}]`), []byte(`{"v":1}`), []ToolUse{{ID: "call_1", Name: "Bash", Input: json.RawMessage(`{"command":"echo hi"}`)}})
	if got["call_1"].Type != "evaluated" || got["call_1"].Outcome != "not_flagged" {
		t.Fatalf("bad verdict: %+v", got)
	}
	if gotHeaders.Get("x-api-key") != "classifier-key" {
		t.Fatalf("bad classifier auth header: %q", gotHeaders.Get("x-api-key"))
	}
	if strings.Contains(gotBody, "safeguards") || strings.Contains(gotBody, "dangerous-tool-use") {
		t.Fatalf("safeguards leaked to classifier: %s", gotBody)
	}
	if strings.Contains(gotHeaders.Get("anthropic-beta"), "dangerous-tool-use") {
		t.Fatal("dangerous beta leaked to classifier")
	}
}

func TestClassifierReasoningBlocks(t *testing.T) {
	const text = `{"type":"text","text":"{\"verdicts\":{\"call_1\":{\"flagged\":true,\"explanation\":\"deny\"}}}"}`
	const thinking = `{"type":"thinking","thinking":"ignored"}`
	for _, tc := range []struct {
		blocks string
		valid  bool
	}{
		{thinking + "," + text, true},
		{`{"type":"redacted_thinking","data":"opaque"},` + text, true},
		{thinking, false},
		{text + "," + thinking + "," + text, false},
		{text + `,{"type":"tool_use"}`, false},
	} {
		t.Run(tc.blocks, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, `{"type":"message","stop_reason":"end_turn","content":[`+tc.blocks+`]}`)
			}))
			defer ts.Close()
			cfg := DefaultConfig()
			cfg.ClassifierBaseURL = ts.URL
			v := NewClassifier(cfg).Classify(context.Background(), []byte(`[]`), []byte(`{"v":1}`), []ToolUse{{ID: "call_1", Name: "Bash", Input: json.RawMessage(`{}`)}})["call_1"]
			if tc.valid && (v.Type != "evaluated" || v.Outcome != "flagged") || !tc.valid && (v.Type != "unavailable" || v.Reason != "error") {
				t.Fatalf("unexpected verdict: %+v", v)
			}
		})
	}
}

func TestClassifierStopReasonsAndFailure(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"refusal", 200, `{"type":"message","stop_reason":"refusal","content":[{"type":"text","text":"{\"verdicts\":{\"call_1\":{\"flagged\":false}}}"}]}`, "refused"},
		{"max tokens", 200, `{"type":"message","stop_reason":"max_tokens","content":[{"type":"text","text":"{\"verdicts\":{\"call_1\":{\"flagged\":false}}}"}]}`, "truncated"},
		{"multi content", 200, `{"type":"message","stop_reason":"end_turn","content":[{"type":"text","text":"{}"},{"type":"text","text":"{}"}]}`, "error"},
		{"http 500", 500, `{}`, "error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer ts.Close()
			cfg := DefaultConfig()
			cfg.ClassifierBaseURL = ts.URL
			c := NewClassifier(cfg)
			got := c.Classify(context.Background(), []byte(`[]`), []byte(`{"v":1}`), []ToolUse{{ID: "call_1", Name: "Bash", Input: json.RawMessage(`{}`)}})
			if got["call_1"].Type != "unavailable" || got["call_1"].Reason != tc.want {
				t.Fatalf("got %+v want unavailable/%s", got["call_1"], tc.want)
			}
		})
	}
}

func TestClassifierTimeout(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer ts.Close()
	cfg := DefaultConfig()
	cfg.ClassifierBaseURL = ts.URL
	cfg.ClassifierTimeout = Duration(20 * time.Millisecond)
	c := NewClassifier(cfg)
	got := c.Classify(context.Background(), []byte(`[]`), []byte(`{"v":1}`), []ToolUse{{ID: "call_1", Name: "Bash", Input: json.RawMessage(`{}`)}})
	if got["call_1"].Type != "unavailable" || got["call_1"].Reason != "timeout" {
		t.Fatalf("got %+v", got["call_1"])
	}
}

func TestClassifierNoCallOnInputTooLong(t *testing.T) {
	called := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer ts.Close()
	cfg := DefaultConfig()
	cfg.ClassifierBaseURL = ts.URL
	cfg.TranscriptLineCharLimit = 3
	c := NewClassifier(cfg)
	got := c.Classify(context.Background(), []byte(`[{"role":"user","content":"too long"}]`), []byte(`{"v":1}`), []ToolUse{{ID: "call_1", Name: "Bash", Input: json.RawMessage(`{}`)}})
	if called || got["call_1"].Reason != "input_too_long" {
		t.Fatalf("called=%v got=%+v", called, got["call_1"])
	}
}

func TestBuildClassifierUserContentSystemReminderContext(t *testing.T) {
	cfg := DefaultConfig()
	reminder := "<system-reminder>" + strings.Repeat("x", 20000) + "</system-reminder>"
	raw, _ := json.Marshal([]map[string]any{{"role": "user", "content": "run probe " + reminder}})
	content, err := buildClassifierUserContent([]byte(`{"v":1}`), raw, []ToolUse{{ID: "call_1", Name: "Bash", Input: json.RawMessage(`{}`)}}, cfg)
	if err != nil {
		t.Fatalf("reminder should be optional context, got err %v", err)
	}
	if !strings.Contains(content, "run probe") {
		t.Fatalf("actual user text lost")
	}
	if strings.Contains(content, strings.Repeat("x", 5000)) {
		t.Fatalf("reminder was not truncated")
	}
	if len([]rune(content)) > cfg.TranscriptCharBudget {
		t.Fatalf("content over budget: %d", len([]rune(content)))
	}
}
