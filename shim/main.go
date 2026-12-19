package main

import (
	"flag"
	"log"
	"net/http"
	"time"
)

func main() {
	configPath := flag.String("config", "/opt/newapi-shim/config.json", "path to shim config JSON")
	flag.Parse()

	cfg, err := LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("invalid config: %v", err)
	}
	if err := cfg.loadClassifierKey(); err != nil {
		log.Fatalf("load classifier key: %v", err)
	}
	if cfg.classifierAPIKey == "" {
		log.Fatal("classifier api key is required")
	}
	srv, err := NewServer(cfg)
	if err != nil {
		log.Fatalf("init server: %v", err)
	}
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("[shim] listening on %s upstream=%s classifier_model=%s", cfg.ListenAddr, cfg.UpstreamURL, cfg.ClassifierModel)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve: %v", err)
	}
}
