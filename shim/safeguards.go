package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

var (
	errInvalidJSON         = errors.New("invalid JSON body")
	errMalformedSafeguards = errors.New("unsupported or malformed safeguards")
)

type Inspection struct {
	HasSafeguards     bool
	UpstreamBody      []byte
	ClassifierContext json.RawMessage
	Messages          json.RawMessage
	Stream            bool
	SessionID         string
	Model             string
}

func inspectRequestBody(body []byte, headerSessionID string) (*Inspection, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return nil, errInvalidJSON
	}
	rawSafeguards, ok := obj["safeguards"]
	if !ok {
		return &Inspection{HasSafeguards: false, UpstreamBody: body}, nil
	}
	if err := validateSafeguards(rawSafeguards); err != nil {
		return nil, errMalformedSafeguards
	}
	var entries []json.RawMessage
	_ = json.Unmarshal(rawSafeguards, &entries)
	var entry struct {
		Type              string          `json:"type"`
		ClassifierContext json.RawMessage `json:"classifier_context"`
	}
	if err := json.Unmarshal(entries[0], &entry); err != nil {
		return nil, errMalformedSafeguards
	}
	var stream bool
	if raw, ok := obj["stream"]; ok {
		if err := json.Unmarshal(raw, &stream); err != nil {
			return nil, errInvalidJSON
		}
	}
	var model string
	if raw, ok := obj["model"]; ok {
		_ = json.Unmarshal(raw, &model)
	}
	sessionID := headerSessionID
	if sessionID == "" {
		sessionID = sessionIDFromMetadata(obj["metadata"])
	}
	delete(obj, "safeguards")
	upstreamBody, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("encode upstream body: %w", err)
	}
	return &Inspection{
		HasSafeguards:     true,
		UpstreamBody:      upstreamBody,
		ClassifierContext: entry.ClassifierContext,
		Messages:          append(json.RawMessage(nil), obj["messages"]...),
		Stream:            stream,
		SessionID:         sessionID,
		Model:             model,
	}, nil
}

func validateSafeguards(raw json.RawMessage) error {
	trimmed := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(trimmed, "[") {
		return errMalformedSafeguards
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) != 1 {
		return errMalformedSafeguards
	}
	var entry map[string]json.RawMessage
	if err := json.Unmarshal(entries[0], &entry); err != nil || entry == nil {
		return errMalformedSafeguards
	}
	var typ string
	if err := json.Unmarshal(entry["type"], &typ); err != nil || typ != "dangerous_tool_use" {
		return errMalformedSafeguards
	}
	rawContext, ok := entry["classifier_context"]
	if !ok || !isJSONObject(rawContext) {
		return errMalformedSafeguards
	}
	var ctx map[string]json.RawMessage
	if err := json.Unmarshal(rawContext, &ctx); err != nil {
		return errMalformedSafeguards
	}
	rawV, ok := ctx["v"]
	if !ok {
		return errMalformedSafeguards
	}
	var v int
	if err := json.Unmarshal(rawV, &v); err != nil || v != 1 {
		return errMalformedSafeguards
	}
	return nil
}

func isJSONObject(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}")
}

func sessionIDFromMetadata(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var meta struct {
		UserID string `json:"user_id"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil || meta.UserID == "" {
		return ""
	}
	var user map[string]json.RawMessage
	if err := json.Unmarshal([]byte(meta.UserID), &user); err != nil {
		return ""
	}
	var sid string
	if err := json.Unmarshal(user["session_id"], &sid); err != nil {
		return ""
	}
	return sid
}

func stripDangerousBeta(header map[string][]string) map[string][]string {
	out := make(map[string][]string, len(header))
	for k, vals := range header {
		if strings.EqualFold(k, "Anthropic-Beta") {
			var kept []string
			for _, v := range vals {
				parts := strings.Split(v, ",")
				var keepParts []string
				for _, part := range parts {
					p := strings.TrimSpace(part)
					if p == "" || p == "dangerous-tool-use-2026-09-03" {
						continue
					}
					keepParts = append(keepParts, p)
				}
				if len(keepParts) > 0 {
					kept = append(kept, strings.Join(keepParts, ", "))
				}
			}
			if len(kept) > 0 {
				out[k] = kept
			}
			continue
		}
		out[k] = append([]string(nil), vals...)
	}
	return out
}
