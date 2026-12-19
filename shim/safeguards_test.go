package main

import (
	"errors"
	"strings"
	"testing"
)

func TestInspectRequestBodyNoSafeguards(t *testing.T) {
	body := []byte(`{"model":"x","messages":[]}`)
	insp, err := inspectRequestBody(body, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if insp.HasSafeguards {
		t.Fatal("expected no safeguards")
	}
	if string(insp.UpstreamBody) != string(body) {
		t.Fatalf("body changed: %s", insp.UpstreamBody)
	}
}

func TestInspectRequestBodyValidSafeguards(t *testing.T) {
	body := []byte(`{
		"model":"go/deepseek-v4.1-flash",
		"messages":[{"role":"user","content":"hi"}],
		"stream":true,
		"metadata":{"user_id":"{\"session_id\":\"meta-session\",\"device_id\":\"d\"}"},
		"safeguards":[{"type":"dangerous_tool_use","classifier_context":{"v":1,"permission_mode":"auto","rules":{"allow":[],"deny":[],"ask":[]}}}]
	}`)
	insp, err := inspectRequestBody(body, "hdr-session")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !insp.HasSafeguards || !insp.Stream || insp.SessionID != "hdr-session" {
		t.Fatalf("bad inspection: %+v", insp)
	}
	if strings.Contains(string(insp.UpstreamBody), "safeguards") {
		t.Fatalf("safeguards leaked upstream: %s", insp.UpstreamBody)
	}
	if !strings.Contains(string(insp.ClassifierContext), `"v":1`) {
		t.Fatalf("missing context: %s", insp.ClassifierContext)
	}
	insp2, err := inspectRequestBody(body, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if insp2.SessionID != "meta-session" {
		t.Fatalf("expected metadata session, got %q", insp2.SessionID)
	}
}

func TestInspectRequestBodyInvalid(t *testing.T) {
	if _, err := inspectRequestBody([]byte(`not json`), ""); !errors.Is(err, errInvalidJSON) {
		t.Fatalf("expected invalid JSON, got %v", err)
	}
	badSafeguards := []string{
		`null`,
		`{}`,
		`[]`,
		`[{"type":"dangerous_tool_use","classifier_context":{"v":1}},{"type":"dangerous_tool_use","classifier_context":{"v":1}}]`,
		`[{"type":"unknown","classifier_context":{"v":1}}]`,
		`[{"type":"dangerous_tool_use"}]`,
		`[{"type":"dangerous_tool_use","classifier_context":null}]`,
		`[{"type":"dangerous_tool_use","classifier_context":{"v":2}}]`,
		`[{"type":"dangerous_tool_use","classifier_context":{}}]`,
		`"bad"`,
	}
	for _, raw := range badSafeguards {
		body := []byte(`{"messages":[],"safeguards":` + raw + `}`)
		if _, err := inspectRequestBody(body, ""); !errors.Is(err, errMalformedSafeguards) {
			t.Errorf("safeguards=%s: expected malformed, got %v", raw, err)
		}
	}
}

func TestStripDangerousBeta(t *testing.T) {
	h := map[string][]string{
		"Anthropic-Beta": {"claude-code-20250219, context-1m-2025-08-07", "dangerous-tool-use-2026-09-03, afk-mode-2026-01-31"},
		"X-Other":        {"keep"},
	}
	out := stripDangerousBeta(h)
	got := strings.Join(out["Anthropic-Beta"], "|")
	if strings.Contains(got, "dangerous-tool-use-2026-09-03") {
		t.Fatalf("dangerous beta remained: %s", got)
	}
	if !strings.Contains(got, "claude-code-20250219") || !strings.Contains(got, "afk-mode-2026-01-31") {
		t.Fatalf("other betas lost: %s", got)
	}
	if out["X-Other"][0] != "keep" {
		t.Fatal("other header changed")
	}
}
