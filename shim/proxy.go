package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var errBodyTooLarge = errors.New("request body too large")

type Server struct {
	cfg        Config
	classifier *Classifier
	client     *http.Client
}

func NewServer(cfg Config) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   cfg.UpstreamConnectTimeout.Std(),
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ResponseHeaderTimeout: cfg.UpstreamHeaderTimeout.Std(),
		IdleConnTimeout:       90 * time.Second,
		DisableCompression:    true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
	}
	return &Server{
		cfg: cfg,
		client: &http.Client{
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		classifier: NewClassifier(cfg),
	}, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.isAllowedClient(r.RemoteAddr) {
		writeError(w, http.StatusForbidden, "invalid_request_error", "client address not allowed")
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/v1/messages" {
		if !isIdentityContentEncoding(r.Header.Values("Content-Encoding")) {
			writeError(w, http.StatusUnsupportedMediaType, "invalid_request_error", "Content-Encoding must be identity")
			return
		}
		body, err := readLimited(r.Body, s.cfg.MaxRequestBodyBytes)
		if errors.Is(err, errBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "request body too large")
			return
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request_error", "cannot read request body")
			return
		}
		insp, err := inspectRequestBody(body, r.Header.Get("X-Claude-Code-Session-Id"))
		if errors.Is(err, errInvalidJSON) {
			writeError(w, http.StatusBadRequest, "invalid_request_error", "invalid JSON body")
			return
		}
		if errors.Is(err, errMalformedSafeguards) {
			writeError(w, http.StatusBadRequest, "invalid_request_error", "unsupported or malformed safeguards")
			return
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request_error", "invalid request")
			return
		}
		if !insp.HasSafeguards {
			s.passThrough(w, r, body)
			return
		}
		s.handleIntercept(w, r, insp)
		return
	}
	s.passThrough(w, r, nil)
}

func (s *Server) isAllowedClient(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false
	}
	_, ok := s.cfg.allowedClientIPSet[ip.String()]
	return ok
}

func isIdentityContentEncoding(values []string) bool {
	if len(values) == 0 {
		return true
	}
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			p := strings.ToLower(strings.TrimSpace(part))
			if p != "" && p != "identity" {
				return false
			}
		}
	}
	return true
}

func readLimited(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errBodyTooLarge
	}
	return b, nil
}

func (s *Server) upstreamURL(r *http.Request) string {
	return strings.TrimRight(s.cfg.UpstreamURL, "/") + r.URL.RequestURI()
}

func copyRequestHeaders(dst http.Header, src http.Header) {
	hop := map[string]bool{
		"connection": true, "proxy-connection": true, "keep-alive": true,
		"proxy-authenticate": true, "proxy-authorization": true,
		"te": true, "trailer": true, "transfer-encoding": true,
		"upgrade": true, "content-length": true, "host": true,
	}
	for k, vals := range src {
		if hop[strings.ToLower(k)] {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(w http.ResponseWriter, src http.Header) {
	hop := map[string]bool{
		"connection": true, "proxy-connection": true, "keep-alive": true,
		"proxy-authenticate": true, "proxy-authorization": true,
		"te": true, "trailer": true, "transfer-encoding": true,
		"upgrade": true,
	}
	for k, vals := range src {
		if hop[strings.ToLower(k)] {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
}

func writeError(w http.ResponseWriter, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{"type": typ, "message": msg},
	})
}

func (s *Server) passThrough(w http.ResponseWriter, r *http.Request, body []byte) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	} else {
		reader = r.Body
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, s.upstreamURL(r), reader)
	if err != nil {
		writeError(w, http.StatusBadGateway, "api_error", "cannot build upstream request")
		return
	}
	copyRequestHeaders(req.Header, r.Header)
	if body != nil {
		req.ContentLength = int64(len(body))
	} else if r.ContentLength >= 0 {
		req.ContentLength = r.ContentLength
	}
	resp, err := s.client.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway, "api_error", "upstream request failed")
		return
	}
	defer resp.Body.Close()
	copyResponseHeaders(w, resp.Header)
	if resp.ContentLength >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	w.WriteHeader(resp.StatusCode)
	streamCopy(w, resp.Body)
}

func streamCopy(w http.ResponseWriter, r io.Reader) {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			_, werr := w.Write(buf[:n])
			if werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) handleIntercept(w http.ResponseWriter, r *http.Request, insp *Inspection) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.upstreamURL(r), bytes.NewReader(insp.UpstreamBody))
	if err != nil {
		writeError(w, http.StatusBadGateway, "api_error", "cannot build upstream request")
		return
	}
	cleanHeaders := make(http.Header)
	copyRequestHeaders(cleanHeaders, r.Header)
	headers := stripDangerousBeta(httpHeaderMap(cleanHeaders))
	for k, vals := range headers {
		if strings.EqualFold(k, "Accept-Encoding") {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.ContentLength = int64(len(insp.UpstreamBody))

	resp, err := s.client.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway, "api_error", "upstream request failed")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		copyResponseHeaders(w, resp.Header)
		if resp.ContentLength >= 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
		}
		w.WriteHeader(resp.StatusCode)
		streamCopy(w, resp.Body)
		return
	}
	if enc := strings.TrimSpace(resp.Header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
		writeError(w, http.StatusBadGateway, "api_error", "upstream returned encoded response")
		return
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		s.handleStreamResponse(w, r, insp, resp)
		return
	}
	s.handleNonStreamResponse(w, r, insp, resp)
}

func httpHeaderMap(h http.Header) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func (s *Server) handleNonStreamResponse(w http.ResponseWriter, r *http.Request, insp *Inspection, resp *http.Response) {
	body, err := readLimited(resp.Body, s.cfg.MaxNonstreamResponseBytes)
	if errors.Is(err, errBodyTooLarge) {
		writeError(w, http.StatusBadGateway, "api_error", "upstream response too large")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "api_error", "cannot read upstream response")
		return
	}
	uses, invalid, hasBlocks, protocolErr := collectNonStreamToolUses(body)
	if protocolErr != "" {
		writeError(w, http.StatusBadGateway, "api_error", "invalid upstream response: "+protocolErr)
		return
	}
	var results []safeguardResult
	if !hasBlocks {
		results = emptySafeguardResults()
	} else {
		verdicts := map[string]toolVerdict{}
		if len(uses) > 0 {
			verdicts = s.classifier.Classify(r.Context(), insp.Messages, insp.ClassifierContext, uses)
		}
		results = buildSafeguardResults(uses, invalid, verdicts)
	}
	var respObj map[string]json.RawMessage
	if err := json.Unmarshal(body, &respObj); err != nil || respObj == nil {
		writeError(w, http.StatusBadGateway, "api_error", "invalid upstream response JSON")
		return
	}
	rawResults, err := json.Marshal(results)
	if err != nil {
		writeError(w, http.StatusBadGateway, "api_error", "cannot encode safeguard results")
		return
	}
	respObj["safeguard_results"] = rawResults
	out, err := json.Marshal(respObj)
	if err != nil {
		writeError(w, http.StatusBadGateway, "api_error", "cannot encode response")
		return
	}
	copyResponseHeaders(w, resp.Header)
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func buildSafeguardResults(uses []ToolUse, invalid map[string]string, verdicts map[string]toolVerdict) []safeguardResult {
	toolUses := map[string]toolVerdict{}
	for id, reason := range invalid {
		toolUses[id] = unavailableResult(reason)
	}
	for _, u := range uses {
		if _, bad := toolUses[u.ID]; bad {
			continue
		}
		if v, ok := verdicts[u.ID]; ok {
			toolUses[u.ID] = v
		} else {
			toolUses[u.ID] = unavailableResult("error")
		}
	}
	return []safeguardResult{{
		Type: "dangerous_tool_use",
		Status: safeguardStatus{
			Type:     "available",
			ToolUses: toolUses,
		},
	}}
}

type streamCandidate struct {
	raw      []byte
	data     string
	trailing [][]byte
	bytes    int64
}

func (c *streamCandidate) release(w http.ResponseWriter, flusher http.Flusher) {
	if c.raw != nil {
		_, _ = w.Write(c.raw)
	}
	for _, t := range c.trailing {
		_, _ = w.Write(t)
	}
	if flusher != nil {
		flusher.Flush()
	}
	c.raw = nil
	c.trailing = nil
	c.bytes = 0
}

func (s *Server) handleStreamResponse(w http.ResponseWriter, r *http.Request, insp *Inspection, resp *http.Response) {
	copyResponseHeaders(w, resp.Header)
	w.Header().Del("Content-Length")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	timeout := s.cfg.StreamIdleTimeout.Std()
	idleTimer := time.AfterFunc(timeout, func() { _ = resp.Body.Close() })
	defer idleTimer.Stop()

	br := bufio.NewReaderSize(resp.Body, 64*1024)
	tracker := newStreamTracker(s.cfg)
	var candidate *streamCandidate
	aborted := false
	writeRaw := func(raw []byte) {
		_, _ = w.Write(raw)
		if flusher != nil {
			flusher.Flush()
		}
	}
	releaseCandidate := func() {
		if candidate != nil {
			candidate.release(w, flusher)
			candidate = nil
		}
	}
	for {
		raw, eventType, data, err := readSSEEvent(br, s.cfg.MaxSSEEventBytes)
		if err == io.EOF {
			releaseCandidate()
			return
		}
		if err != nil {
			if errors.Is(err, errEventTooLarge) {
				log.Printf("[shim] SSE event exceeds limit")
			}
			releaseCandidate()
			return
		}
		idleTimer.Reset(timeout)
		if len(raw) == 0 {
			continue
		}
		if eventType == "" && data == "" {
			if candidate != nil {
				candidate.trailing = append(candidate.trailing, raw)
				candidate.bytes += int64(len(raw))
				if candidate.bytes > s.cfg.MaxStreamTailBufferBytes {
					releaseCandidate()
					aborted = true
				}
			} else {
				writeRaw(raw)
			}
			continue
		}
		if eventType == "error" {
			releaseCandidate()
			writeRaw(raw)
			return
		}
		if eventType == "message_delta" {
			releaseCandidate()
			if !aborted {
				candidate = &streamCandidate{raw: raw, data: data, bytes: int64(len(raw))}
				if candidate.bytes > s.cfg.MaxStreamTailBufferBytes {
					releaseCandidate()
					aborted = true
				}
			} else {
				writeRaw(raw)
			}
			continue
		}
		if eventType == "message_stop" {
			if candidate != nil && !aborted {
				uses, invalid, hasBlocks, protocolErr := tracker.finalize()
				if protocolErr {
					releaseCandidate()
				} else {
					var results []safeguardResult
					if !hasBlocks {
						results = emptySafeguardResults()
					} else {
						verdicts := map[string]toolVerdict{}
						if len(uses) > 0 {
							verdicts = s.classifier.Classify(r.Context(), insp.Messages, insp.ClassifierContext, uses)
						}
						results = buildSafeguardResults(uses, invalid, verdicts)
					}
					if injected, ierr := injectMessageDelta(candidate.data, results); ierr == nil {
						writeRaw(makeMessageDeltaEvent(injected))
					} else {
						writeRaw(candidate.raw)
					}
					for _, t := range candidate.trailing {
						writeRaw(t)
					}
					candidate = nil
				}
			} else {
				releaseCandidate()
			}
			writeRaw(raw)
			return
		}
		tracker.processEvent(eventType, data)
		if candidate != nil {
			candidate.trailing = append(candidate.trailing, raw)
			candidate.bytes += int64(len(raw))
			if candidate.bytes > s.cfg.MaxStreamTailBufferBytes {
				releaseCandidate()
				aborted = true
			}
		} else {
			writeRaw(raw)
		}
	}
}
