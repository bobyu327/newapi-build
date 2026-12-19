package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// Duration is a JSON-friendly time.Duration ("30s", "180s", ...).
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d Duration) Std() time.Duration { return time.Duration(d) }

type Config struct {
	ListenAddr                  string   `json:"listen_addr"`
	AllowedClientIPs            []string `json:"allowed_client_ips"`
	UpstreamURL                 string   `json:"upstream_url"`
	ClassifierModel             string   `json:"classifier_model"`
	ClassifierBaseURL           string   `json:"classifier_base_url"`
	ClassifierAPIKeyFile        string   `json:"classifier_api_key_file"`
	ClassifierTimeout           Duration `json:"classifier_timeout"`
	MaxConcurrentClassifiers    int      `json:"max_concurrent_classifiers"`
	MaxQueuedClassifiers        int      `json:"max_queued_classifiers"`
	TranscriptCharBudget        int      `json:"transcript_char_budget"`
	TranscriptLineCharLimit     int      `json:"transcript_line_char_limit"`
	ToolResultCharLimit         int      `json:"tool_result_char_limit"`
	MaxRequestBodyBytes         int64    `json:"max_request_body_bytes"`
	MaxSSEEventBytes            int64    `json:"max_sse_event_bytes"`
	MaxNonstreamResponseBytes   int64    `json:"max_nonstream_response_bytes"`
	MaxStreamTailBufferBytes    int64    `json:"max_stream_tail_buffer_bytes"`
	MaxToolInputBytesPerRequest int64    `json:"max_tool_input_bytes_per_request"`
	MaxClassifierContextBytes   int64    `json:"max_classifier_context_bytes"`
	MaxClassifierResponseBytes  int64    `json:"max_classifier_response_bytes"`
	UpstreamConnectTimeout      Duration `json:"upstream_connect_timeout"`
	UpstreamHeaderTimeout       Duration `json:"upstream_header_timeout"`
	StreamIdleTimeout           Duration `json:"stream_idle_timeout"`
	LogLevel                    string   `json:"log_level"`
	allowedClientIPSet          map[string]struct{}
	classifierAPIKey            string
}

func DefaultConfig() Config {
	return Config{
		ListenAddr:                  "100.100.38.1:3100",
		AllowedClientIPs:            []string{"100.100.38.7", "100.100.38.1", "127.0.0.1", "::1"},
		UpstreamURL:                 "http://127.0.0.1:3000",
		ClassifierModel:             "go/hy4-flash",
		ClassifierBaseURL:           "http://127.0.0.1:3000",
		ClassifierAPIKeyFile:        "/opt/newapi-shim/classifier.key",
		ClassifierTimeout:           Duration(30 * time.Second),
		MaxConcurrentClassifiers:    8,
		MaxQueuedClassifiers:        32,
		TranscriptCharBudget:        24000,
		TranscriptLineCharLimit:     2000,
		ToolResultCharLimit:         500,
		MaxRequestBodyBytes:         16 << 20,
		MaxSSEEventBytes:            2 << 20,
		MaxNonstreamResponseBytes:   16 << 20,
		MaxStreamTailBufferBytes:    4 << 20,
		MaxToolInputBytesPerRequest: 1 << 20,
		MaxClassifierContextBytes:   256 << 10,
		MaxClassifierResponseBytes:  256 << 10,
		UpstreamConnectTimeout:      Duration(5 * time.Second),
		UpstreamHeaderTimeout:       Duration(180 * time.Second),
		StreamIdleTimeout:           Duration(300 * time.Second),
		LogLevel:                    "info",
	}
}

func LoadConfig(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	cfg := DefaultConfig()
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c *Config) Validate() error {
	host, _, err := net.SplitHostPort(c.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen_addr: %w", err)
	}
	switch host {
	case "100.100.38.1", "127.0.0.1", "::1":
	default:
		return fmt.Errorf("listen_addr host %q is not allowed", host)
	}
	if len(c.AllowedClientIPs) == 0 {
		return errors.New("allowed_client_ips is empty")
	}
	c.allowedClientIPSet = make(map[string]struct{}, len(c.AllowedClientIPs))
	for _, raw := range c.AllowedClientIPs {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			return fmt.Errorf("allowed_client_ips contains invalid IP %q", raw)
		}
		c.allowedClientIPSet[ip.String()] = struct{}{}
	}
	for _, raw := range []string{c.UpstreamURL, c.ClassifierBaseURL} {
		u, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("invalid url %q: %w", raw, err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("url %q has unsupported scheme", raw)
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return fmt.Errorf("url %q must not contain userinfo/path/query/fragment", raw)
		}
		host := u.Hostname()
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("url %q must target loopback", raw)
		}
	}
	if strings.TrimSpace(c.ClassifierModel) == "" {
		return errors.New("classifier_model is empty")
	}
	if c.ClassifierTimeout <= 0 || c.MaxConcurrentClassifiers <= 0 || c.MaxQueuedClassifiers < 0 ||
		c.TranscriptCharBudget <= 0 || c.TranscriptLineCharLimit <= 0 || c.ToolResultCharLimit <= 0 ||
		c.MaxRequestBodyBytes <= 0 || c.MaxSSEEventBytes <= 0 || c.MaxNonstreamResponseBytes <= 0 ||
		c.MaxStreamTailBufferBytes <= 0 || c.MaxToolInputBytesPerRequest <= 0 ||
		c.MaxClassifierContextBytes <= 0 || c.MaxClassifierResponseBytes <= 0 ||
		c.UpstreamConnectTimeout <= 0 || c.UpstreamHeaderTimeout <= 0 || c.StreamIdleTimeout <= 0 {
		return errors.New("numeric limits must be positive")
	}
	return nil
}

func (c *Config) loadClassifierKey() error {
	if strings.TrimSpace(c.ClassifierAPIKeyFile) == "" {
		return nil
	}
	b, err := os.ReadFile(c.ClassifierAPIKeyFile)
	if err != nil {
		return err
	}
	key := strings.TrimSpace(string(b))
	if key == "" {
		return errors.New("classifier key file is empty")
	}
	c.classifierAPIKey = key
	return nil
}
