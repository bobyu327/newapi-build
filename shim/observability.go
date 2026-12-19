package main

import (
	"fmt"
	"log"
	"sort"
	"strings"
)

func summarizeResults(results []safeguardResult) (tools, evaluated, flagged, unavailable int, reasons string) {
	counts := map[string]int{}
	for _, r := range results {
		for _, v := range r.Status.ToolUses {
			tools++
			switch v.Type {
			case "evaluated":
				evaluated++
				if v.Outcome == "flagged" {
					flagged++
				}
			case "unavailable":
				unavailable++
				reason := v.Reason
				if reason == "" {
					reason = "unknown"
				}
				counts[reason]++
			}
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, counts[k]))
	}
	reasons = strings.Join(parts, ",")
	return
}

func (s *Server) logReview(mode string, insp *Inspection, results []safeguardResult, classifyMS, tailMS int64, outcome string) {
	tools, evaluated, flagged, unavailable, reasons := summarizeResults(results)
	log.Printf("[shim] event=review mode=%s session=%q model=%q tools=%d evaluated=%d flagged=%d unavailable=%d reasons=%q classify_ms=%d tail_ms=%d outcome=%s",
		mode, insp.SessionID, insp.Model, tools, evaluated, flagged, unavailable, reasons, classifyMS, tailMS, outcome)
}
