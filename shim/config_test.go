package main

import "testing"

func TestLoadExampleConfig(t *testing.T) {
	cfg, err := LoadConfig("config.example.json")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.ClassifierTimeout.Std().Seconds() != 30 {
		t.Fatalf("bad timeout: %v", cfg.ClassifierTimeout.Std())
	}
}
