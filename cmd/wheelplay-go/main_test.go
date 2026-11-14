package main

import (
	"testing"

	"wheelplay-go/internal/config"
)

func TestChooseDisplaySize(t *testing.T) {
	cfg := config.Default()
	if width, height := chooseDisplaySize(&cfg); width != 1182 || height != 920 {
		t.Fatalf("default display size = %dx%d, want 1182x920", width, height)
	}
	cfg.DisplayLastWidth, cfg.DisplayLastHeight = 1600, 900
	if width, height := chooseDisplaySize(&cfg); width != 1600 || height != 900 {
		t.Fatalf("saved display size = %dx%d, want 1600x900", width, height)
	}
}
