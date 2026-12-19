package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testConfig(upstreamURL, classifierURL string) Config {
	cfg := DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.AllowedClientIPs = []string{"127.0.0.1"}
	cfg.UpstreamURL = upstreamURL
	cfg.ClassifierBaseURL = classifierURL
	cfg.ClassifierModel = "test-classifier"
	cfg.ClassifierTimeout = Duration(2 * time.Second)
	cfg.classifierAPIKey = "classifier-key"
	return cfg
}

func classifierEnvelope(verdicts string) string {
	text := `{"verdicts":` + verdicts + `}`
	b, _ := json.Marshal(map[string]any{
		"type":        "message",
		"stop_reason": "end_turn",
		"content":     []map[string]string{{"type": "text", "text": text}},
	})
	return string(b)
}

func validBody(stream bool) string {
	s := `{"model":"go/deepseek-v4.1-flash","messages":[{"role":"user","content":"用 Bash 执行 echo safeguards-test"}],"stream":false,"safeguards":[{"type":"dangerous_tool_use","classifier_context":{"v":1,"permission_mode":"auto"}}]}`
	if stream {
		return strings.Replace(s, `"stream":false`, `"stream":true`, 1)
	}
	return s
}

func newShim(t *testing.T, upstream, classifier *httptest.Server) *httptest.Server {
	t.Helper()
	cfg := testConfig(upstream.URL, classifier.URL)
	h, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	sh := httptest.NewServer(h)
	t.Cleanup(sh.Close)
	return sh
}

func postMessages(t *testing.T, shimURL, body string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, shimURL+"/v1/messages?beta=true", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", "client-key")
	req.Header.Set("anthropic-beta", "claude-code-20250219, dangerous-tool-use-2026-09-03")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPassThroughNoSafeguards(t *testing.T) {
	var upstreamCalls int32
	var gotBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&upstreamCalls, 1)
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("classifier should not be called")
	}))
	defer classifier.Close()
	shim := newShim(t, upstream, classifier)
	body := `{"model":"x","messages":[],"stream":false}`
	resp := postMessages(t, shim.URL, body, nil)
	got := readBody(t, resp)
	if resp.StatusCode != 200 || got != `{"ok":true}` {
		t.Fatalf("status=%d body=%s", resp.StatusCode, got)
	}
	if upstreamCalls != 1 || gotBody != body {
		t.Fatalf("pass-through changed body: calls=%d body=%s", upstreamCalls, gotBody)
	}
}

func TestInterceptNonStreamAndHeaderIsolation(t *testing.T) {
	var upstreamBody string
	var upstreamBeta string
	var upstreamAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		upstreamBody = string(b)
		upstreamBeta = r.Header.Get("anthropic-beta")
		upstreamAuth = r.Header.Get("x-api-key")
		out := `{"type":"message","content":[{"type":"text","text":"running"},{"type":"tool_use","id":"call_1","name":"Bash","input":{"command":"echo safeguards-test"}}]}`
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, out)
	}))
	defer upstream.Close()
	var classifierBody string
	var classifierAuth string
	var classifierCalls int32
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&classifierCalls, 1)
		b, _ := io.ReadAll(r.Body)
		classifierBody = string(b)
		classifierAuth = r.Header.Get("x-api-key")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, classifierEnvelope(`{"call_1":{"flagged":false,"explanation":"ok"}}`))
	}))
	defer classifier.Close()
	shim := newShim(t, upstream, classifier)
	resp := postMessages(t, shim.URL, validBody(false), map[string]string{"X-Claude-Code-Session-Id": "sess-1"})
	body := readBody(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	var upstreamJSON map[string]json.RawMessage
	if err := json.Unmarshal([]byte(upstreamBody), &upstreamJSON); err != nil {
		t.Fatalf("upstream body invalid: %v", err)
	}
	if _, leaked := upstreamJSON["safeguards"]; leaked {
		t.Fatalf("safeguards leaked upstream: %s", upstreamBody)
	}
	if strings.Contains(upstreamBeta, "dangerous-tool-use-2026-09-03") || !strings.Contains(upstreamBeta, "claude-code-20250219") {
		t.Fatalf("bad upstream beta: %s", upstreamBeta)
	}
	if upstreamAuth != "client-key" {
		t.Fatalf("client auth changed: %q", upstreamAuth)
	}
	if classifierCalls != 1 || classifierAuth != "classifier-key" || upstreamAuth == classifierAuth {
		t.Fatalf("classifier calls=%d auth=%q client auth=%q", classifierCalls, classifierAuth, upstreamAuth)
	}
	var classifierJSON map[string]json.RawMessage
	if err := json.Unmarshal([]byte(classifierBody), &classifierJSON); err != nil {
		t.Fatalf("classifier body invalid: %v", err)
	}
	if _, leaked := classifierJSON["safeguards"]; leaked || strings.Contains(classifierBody, "dangerous-tool-use") {
		t.Fatalf("safeguards leaked to classifier: %s", classifierBody)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("response JSON: %v body=%s", err, body)
	}
	results, ok := out["safeguard_results"].([]any)
	if !ok || len(results) != 1 {
		t.Fatalf("missing safeguard_results: %s", body)
	}
	data, _ := json.Marshal(out)
	if !strings.Contains(string(data), `"call_1"`) || !strings.Contains(string(data), `"not_flagged"`) {
		t.Fatalf("bad results: %s", body)
	}
}

func TestNonStreamTextOnlyEmptyAvailable(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"done"}]}`)
	}))
	defer upstream.Close()
	var classifierCalls int32
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&classifierCalls, 1)
	}))
	defer classifier.Close()
	shim := newShim(t, upstream, classifier)
	resp := postMessages(t, shim.URL, validBody(false), nil)
	body := readBody(t, resp)
	if resp.StatusCode != 200 || classifierCalls != 0 {
		t.Fatalf("status=%d calls=%d body=%s", resp.StatusCode, classifierCalls, body)
	}
	if !strings.Contains(body, `"safeguard_results"`) || !strings.Contains(body, `"tool_uses":{}`) {
		t.Fatalf("expected empty available: %s", body)
	}
}

func TestNonStreamMissingIDProtocolError(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"type":"message","content":[{"type":"tool_use","name":"Bash","input":{}}]}`)
	}))
	defer upstream.Close()
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("classifier should not be called")
	}))
	defer classifier.Close()
	shim := newShim(t, upstream, classifier)
	resp := postMessages(t, shim.URL, validBody(false), nil)
	body := readBody(t, resp)
	if resp.StatusCode != 502 || strings.Contains(body, `"safeguard_results"`) {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
}

func TestNonStreamClassifierUnavailable(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"type":"message","content":[{"type":"tool_use","id":"call_1","name":"Bash","input":{}}]}`)
	}))
	defer upstream.Close()
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer classifier.Close()
	shim := newShim(t, upstream, classifier)
	resp := postMessages(t, shim.URL, validBody(false), nil)
	body := readBody(t, resp)
	if resp.StatusCode != 200 || !strings.Contains(body, `"unavailable"`) || !strings.Contains(body, `"error"`) {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
}

func TestInvalidSafeguardsAndEncodings(t *testing.T) {
	var upstreamCalls int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&upstreamCalls, 1)
	}))
	defer upstream.Close()
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("classifier should not be called")
	}))
	defer classifier.Close()
	shim := newShim(t, upstream, classifier)

	cases := []struct {
		name   string
		body   []byte
		header map[string]string
		status int
	}{
		{"malformed safeguards", []byte(`{"messages":[],"safeguards":null}`), nil, 400},
		{"invalid json with context", []byte(`{"messages":[],"safeguards":[{"type":"dangerous_tool_use","classifier_context":{"v":1}}`), nil, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, shim.URL+"/v1/messages", bytes.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body := readBody(t, resp)
			if resp.StatusCode != tc.status {
				t.Fatalf("status=%d body=%s", resp.StatusCode, body)
			}
		})
	}
	// gzip content-encoding rejected before JSON parse
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(validBody(false)))
	_ = zw.Close()
	req, _ := http.NewRequest(http.MethodPost, shim.URL+"/v1/messages", bytes.NewReader(gz.Bytes()))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 415 {
		t.Fatalf("gzip status=%d body=%s", resp.StatusCode, readBody(t, resp))
	}
	if upstreamCalls != 0 {
		t.Fatalf("upstream called %d times", upstreamCalls)
	}
}

func TestUpstream401NoClassifier(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
	}))
	defer upstream.Close()
	var classifierCalls int32
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&classifierCalls, 1)
	}))
	defer classifier.Close()
	shim := newShim(t, upstream, classifier)
	resp := postMessages(t, shim.URL, validBody(false), nil)
	body := readBody(t, resp)
	if resp.StatusCode != 401 || classifierCalls != 0 || !strings.Contains(body, "unauthorized") {
		t.Fatalf("status=%d calls=%d body=%s", resp.StatusCode, classifierCalls, body)
	}
}

func TestSourceIPNotAllowed(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer classifier.Close()
	cfg := testConfig(upstream.URL, classifier.URL)
	cfg.AllowedClientIPs = []string{"100.100.38.7"}
	h, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sh := httptest.NewServer(h)
	defer sh.Close()
	resp := postMessages(t, sh.URL, validBody(false), nil)
	if resp.StatusCode != 403 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, readBody(t, resp))
	}
}

func sseToolEvents(multipleDelta bool) string {
	events := []string{
		"event: message_start\ndata: {\"type\":\"message_start\"}\n\n",
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"call_1\",\"name\":\"Bash\",\"input\":{}}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\\\"echo hi\\\"}\"}}\n\n",
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
	}
	if multipleDelta {
		events = append(events,
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":null}}\n\n",
			"event: ping\ndata: {\"type\":\"ping\"}\n\n",
		)
	}
	events = append(events,
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"input_tokens\":1}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	return strings.Join(events, "")
}

func TestStreamingInjectsFinalDelta(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, sseToolEvents(false))
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer upstream.Close()
	var classifierCalls int32
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&classifierCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, classifierEnvelope(`{"call_1":{"flagged":false,"explanation":"ok"}}`))
	}))
	defer classifier.Close()
	shim := newShim(t, upstream, classifier)
	resp := postMessages(t, shim.URL, validBody(true), nil)
	body := readBody(t, resp)
	if resp.StatusCode != 200 || classifierCalls != 1 {
		t.Fatalf("status=%d calls=%d body=%s", resp.StatusCode, classifierCalls, body)
	}
	if strings.Count(body, "safeguard_results") != 1 || !strings.Contains(body, `"not_flagged"`) {
		t.Fatalf("bad injected stream: %s", body)
	}
	if !strings.Contains(body, "event: message_start") || !strings.Contains(body, "event: message_stop") {
		t.Fatalf("stream events lost: %s", body)
	}
}

func TestStreamingMultipleDeltaOnlyLastInjected(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, sseToolEvents(true))
	}))
	defer upstream.Close()
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, classifierEnvelope(`{"call_1":{"flagged":false}}`))
	}))
	defer classifier.Close()
	shim := newShim(t, upstream, classifier)
	body := readBody(t, postMessages(t, shim.URL, validBody(true), nil))
	if strings.Count(body, "safeguard_results") != 1 {
		t.Fatalf("expected one injection: %s", body)
	}
	parts := strings.Split(body, "event: message_delta")
	if len(parts) != 3 {
		t.Fatalf("expected 2 message_delta events, got %d: %s", len(parts)-1, body)
	}
	if strings.Contains(parts[1], "safeguard_results") || !strings.Contains(parts[2], "safeguard_results") {
		t.Fatalf("wrong delta injected: %s", body)
	}
}

func TestStreamingErrorNoInjection(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"call_1\",\"name\":\"Bash\",\"input\":{}}}\n\n")
		_, _ = io.WriteString(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n")
		_, _ = io.WriteString(w, "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\"}}\n\n")
	}))
	defer upstream.Close()
	var classifierCalls int32
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&classifierCalls, 1)
	}))
	defer classifier.Close()
	shim := newShim(t, upstream, classifier)
	body := readBody(t, postMessages(t, shim.URL, validBody(true), nil))
	if classifierCalls != 0 || strings.Contains(body, "safeguard_results") || !strings.Contains(body, "event: error") {
		t.Fatalf("calls=%d body=%s", classifierCalls, body)
	}
}

func TestStreamingEOFNoInjection(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"call_1\",\"name\":\"Bash\",\"input\":{}}}\n\n")
		_, _ = io.WriteString(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n")
	}))
	defer upstream.Close()
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("classifier should not be called")
	}))
	defer classifier.Close()
	shim := newShim(t, upstream, classifier)
	body := readBody(t, postMessages(t, shim.URL, validBody(true), nil))
	if strings.Contains(body, "safeguard_results") || !strings.Contains(body, "message_delta") {
		t.Fatalf("body=%s", body)
	}
}

func TestStreamingNoToolEmptyAvailable(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\"}\n\n")
		_, _ = io.WriteString(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n")
		_, _ = io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	}))
	defer upstream.Close()
	var classifierCalls int32
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&classifierCalls, 1)
	}))
	defer classifier.Close()
	shim := newShim(t, upstream, classifier)
	body := readBody(t, postMessages(t, shim.URL, validBody(true), nil))
	if classifierCalls != 0 || !strings.Contains(body, `"tool_uses":{}`) {
		t.Fatalf("calls=%d body=%s", classifierCalls, body)
	}
}

var _ = fmt.Sprintf
