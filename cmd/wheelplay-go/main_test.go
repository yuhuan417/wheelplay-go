package main

import (
	"testing"

	"wheelplay-go/internal/config"
)

func TestChooseDisplaySize(t *testing.T) {
	cfg := config.Default()
	if width, height := chooseDisplaySize(&cfg); width != 960 || height != 748 {
		t.Fatalf("default display size = %dx%d, want 960x748", width, height)
	}
	cfg.DisplayLastWidth, cfg.DisplayLastHeight = 1600, 900
	if width, height := chooseDisplaySize(&cfg); width != 960 || height != 540 {
		t.Fatalf("saved display size = %dx%d, want 960x540", width, height)
	}
	cfg.DisplayLastWidth, cfg.DisplayLastHeight = 1182, 920
	if width, height := chooseDisplaySize(&cfg); width != 960 || height != 748 {
		t.Fatalf("Tesla display size = %dx%d, want 960x748", width, height)
	}
}
