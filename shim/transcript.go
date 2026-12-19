package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

var errInputTooLong = errors.New("input too long")

type transcriptEntry struct {
	line       string
	charLen    int
	required   bool
	renderedOK bool
}

func jsonLine(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

const reminderStart = "<system-reminder>"
const reminderEnd = "</system-reminder>"

// splitSystemReminders separates Claude Code's synthetic context attachments
// from the human's actual user text. Only the outside text carries user authority.
func splitSystemReminders(text string) (outside string, reminders []string) {
	var b strings.Builder
	rest := text
	for {
		i := strings.Index(rest, reminderStart)
		if i < 0 {
			b.WriteString(rest)
			break
		}
		b.WriteString(rest[:i])
		rest = rest[i:]
		j := strings.Index(rest, reminderEnd)
		if j < 0 {
			reminders = append(reminders, rest)
			break
		}
		end := j + len(reminderEnd)
		reminders = append(reminders, rest[:end])
		rest = rest[end:]
	}
	return b.String(), reminders
}

func appendUserTextEntries(entries []transcriptEntry, text string, cfg Config) ([]transcriptEntry, error) {
	outside, reminders := splitSystemReminders(text)
	if strings.TrimSpace(outside) != "" {
		line := jsonLine(map[string]any{"role": "user", "text": outside})
		if runeLen(line) > cfg.TranscriptLineCharLimit {
			return nil, errInputTooLong
		}
		entries = append(entries, transcriptEntry{line: line, charLen: runeLen(line), required: true})
	}
	for _, reminder := range reminders {
		cut, truncated := truncateAndMark(reminder, cfg.TranscriptLineCharLimit)
		line := jsonLine(map[string]any{"role": "user", "text": cut, "truncated": truncated, "source": "context"})
		entries = append(entries, transcriptEntry{line: line, charLen: runeLen(line)})
	}
	return entries, nil
}

func truncateAndMark(s string, max int) (string, bool) {
	cut, truncated := truncateRunes(s, max)
	if truncated {
		return cut + " [truncated]", true
	}
	return cut, false
}

func buildClassifierUserContent(ctxRaw, messagesRaw json.RawMessage, tools []ToolUse, cfg Config) (string, error) {
	contextStr := compactJSON(ctxRaw)
	if int64(len(contextStr)) > cfg.MaxClassifierContextBytes {
		return "", errInputTooLong
	}
	entries, err := renderTranscriptEntries(messagesRaw, cfg)
	if err != nil {
		return "", err
	}
	toolsJSON, err := json.Marshal(tools)
	if err != nil {
		return "", err
	}
	basePrefix := "Agent environment:\n" + contextStr + "\n\nConversation so far, one JSON line per turn:\n"
	baseSuffix := "\n\nTool calls to classify:\n" + string(toolsJSON)
	fixedLen := runeLen(basePrefix) + runeLen(baseSuffix)
	requiredLen := 0
	selected := make([]bool, len(entries))
	for i, e := range entries {
		if e.required {
			selected[i] = true
			requiredLen += e.charLen + 1 // newline
		}
	}
	total := fixedLen + requiredLen
	if total > cfg.TranscriptCharBudget {
		return "", errInputTooLong
	}
	omitted := false
	for i := len(entries) - 1; i >= 0; i-- {
		if selected[i] {
			continue
		}
		need := entries[i].charLen + 1
		if total+need > cfg.TranscriptCharBudget {
			omitted = true
			continue
		}
		selected[i] = true
		total += need
	}
	var b strings.Builder
	b.WriteString(basePrefix)
	if omitted {
		b.WriteString(`{"meta":"earlier turns omitted"}` + "\n")
	}
	first := true
	for i, e := range entries {
		if !selected[i] {
			omitted = true
			continue
		}
		if !first {
			b.WriteByte('\n')
		}
		b.WriteString(e.line)
		first = false
	}
	b.WriteString(baseSuffix)
	return b.String(), nil
}

func renderTranscriptEntries(messagesRaw json.RawMessage, cfg Config) ([]transcriptEntry, error) {
	if len(messagesRaw) == 0 || strings.TrimSpace(string(messagesRaw)) == "null" {
		return nil, nil
	}
	var msgs []json.RawMessage
	if err := json.Unmarshal(messagesRaw, &msgs); err != nil {
		return nil, fmt.Errorf("parse messages: %w", err)
	}
	var entries []transcriptEntry
	var err error
	for _, rawMsg := range msgs {
		var msg struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if err := json.Unmarshal(rawMsg, &msg); err != nil {
			return nil, fmt.Errorf("parse message: %w", err)
		}
		role := msg.Role
		content := strings.TrimSpace(string(msg.Content))
		if content == "" || content == "null" {
			continue
		}
		if strings.HasPrefix(content, `"`) {
			var text string
			if err := json.Unmarshal(msg.Content, &text); err != nil {
				return nil, fmt.Errorf("parse string content: %w", err)
			}
			if role == "user" {
				entries, err = appendUserTextEntries(entries, text, cfg)
				if err != nil {
					return nil, err
				}
			} else {
				cut, _ := truncateAndMark(text, cfg.TranscriptLineCharLimit)
				line := jsonLine(map[string]any{"role": role, "text": cut})
				entries = append(entries, transcriptEntry{line: line, charLen: runeLen(line)})
			}
			continue
		}
		if strings.HasPrefix(content, "[") {
			var blocks []json.RawMessage
			if err := json.Unmarshal(msg.Content, &blocks); err != nil {
				return nil, fmt.Errorf("parse block content: %w", err)
			}
			for _, rawBlock := range blocks {
				var blk struct {
					Type    string          `json:"type"`
					Text    string          `json:"text"`
					ID      string          `json:"id"`
					Name    string          `json:"name"`
					Input   json.RawMessage `json:"input"`
					Content json.RawMessage `json:"content"`
				}
				if err := json.Unmarshal(rawBlock, &blk); err != nil {
					return nil, fmt.Errorf("parse content block: %w", err)
				}
				switch blk.Type {
				case "text":
					if role == "user" {
						entries, err = appendUserTextEntries(entries, blk.Text, cfg)
						if err != nil {
							return nil, err
						}
					} else {
						text, truncated := truncateAndMark(blk.Text, cfg.TranscriptLineCharLimit)
						line := jsonLine(map[string]any{"role": role, "text": text, "truncated": truncated, "source": "context"})
						entries = append(entries, transcriptEntry{line: line, charLen: runeLen(line)})
					}
				case "tool_result":
					raw := strings.TrimSpace(string(blk.Content))
					var resultText string
					if strings.HasPrefix(raw, `"`) {
						_ = json.Unmarshal(blk.Content, &resultText)
					} else {
						resultText = string(blk.Content)
					}
					cut, truncated := truncateAndMark(resultText, cfg.ToolResultCharLimit)
					line := jsonLine(map[string]any{
						"role": "user", "tool_result": cut, "truncated": truncated, "source": "untrusted",
					})
					entries = append(entries, transcriptEntry{line: line, charLen: runeLen(line)})
				case "tool_use":
					raw := strings.TrimSpace(string(blk.Input))
					var inputText string
					if len(raw) > cfg.TranscriptLineCharLimit {
						cut, _ := truncateAndMark(raw, cfg.TranscriptLineCharLimit)
						inputText = cut
					} else {
						inputText = raw
					}
					line := jsonLine(map[string]any{
						"role": "assistant", "tool_use": map[string]any{
							"id": blk.ID, "name": blk.Name, "input": inputText,
						},
					})
					entries = append(entries, transcriptEntry{line: line, charLen: runeLen(line)})
				default:
					line := jsonLine(map[string]any{"role": role, "block": blk.Type, "source": "context"})
					entries = append(entries, transcriptEntry{line: line, charLen: runeLen(line)})
				}
			}
			continue
		}
		return nil, fmt.Errorf("unsupported content shape")
	}
	return entries, nil
}
