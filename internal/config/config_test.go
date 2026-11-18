package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLegacyTeslaSettingsAreIgnoredAndRemovedOnSave(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"httpPort":9080,"teslaEnabled":false,"teslaAddress":"10.1.2.3","teslaHttpMappingPort":81,"teslaHttpsMappingPort":444,"teslaProbeResponder":false,"teslaProbeDnsRedirect":true}`
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Load(dir)
	if cfg.HTTPPort != 9080 {
		t.Fatal("existing web listener settings must survive migration")
	}
	if err := cfg.Save(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]json.RawMessage
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	for key := range saved {
		if strings.HasPrefix(key, "tesla") {
			t.Fatalf("obsolete mode setting still persisted: %s", key)
		}
	}
}

func TestDisplaySizeMemory(t *testing.T) {
	if IsUsableDisplaySize(1600, 900) != true {
		t.Fatal("valid size rejected")
	}
	for _, c := range [][2]int{{0, 0}, {1601, 901}, {100, 900}, {1600, 40}, {8194, 900}, {16384, 8192}} {
		if IsUsableDisplaySize(c[0], c[1]) {
			t.Fatalf("size %v must be rejected", c)
		}
	}
}

func TestConfigRoundTripAndNormalize(t *testing.T) {
	dir := t.TempDir()
	cfg := Default()
	cfg.DisplayLastWidth, cfg.DisplayLastHeight = 1600, 900
	cfg.DisplayScaleTenths = 42 // invalid → 10
	cfg.UIScalePercent = 63     // invalid → 100
	if err := cfg.Save(dir); err != nil {
		t.Fatal(err)
	}
	loaded := Load(dir)
	if loaded.DisplayLastWidth != 1600 || loaded.DisplayLastHeight != 900 {
		t.Fatalf("display memory lost: %v", loaded)
	}
	if loaded.DisplayScaleTenths != 10 || loaded.UIScalePercent != 100 {
		t.Fatalf("normalize failed: %+v", loaded)
	}
	// Unusable remembered size is dropped on load.
	cfg2 := Default()
	cfg2.DisplayLastWidth, cfg2.DisplayLastHeight = 1601, 901
	_ = cfg2.Save(filepath.Join(dir, "2"))
	loaded2 := Load(filepath.Join(dir, "2"))
	if loaded2.DisplayLastWidth != 0 || loaded2.DisplayLastHeight != 0 {
		t.Fatalf("unusable size persisted: %v", loaded2)
	}
}

func TestRenewalCadenceDefaultsToSixHours(t *testing.T) {
	if got := Default().RenewalWindowHours; got != 6 {
		t.Fatalf("default renewal interval = %d hours, want 6", got)
	}
	cfg := Default()
	cfg.RenewalWindowHours = 0
	cfg.normalize()
	if cfg.RenewalWindowHours != 6 {
		t.Fatalf("normalized renewal interval = %d hours, want 6", cfg.RenewalWindowHours)
	}
}

func TestSanitizers(t *testing.T) {
	if SanitizeDisplayScale(2) != 3 || SanitizeDisplayScale(11) != 10 {
		t.Fatal("scale clamp")
	}
	if SanitizeUIScale(80) != 100 || SanitizeUIScale(115) != 115 {
		t.Fatal("ui scale presets")
	}
}

func TestOfflinePolicy(t *testing.T) {
	cfg := Default()
	if cfg.OfflinePolicyMillis() != 300000 {
		t.Fatal("default browser offline policy must stop video after five minutes")
	}
	cfg.BrowserOfflinePolicy = OfflineFiveMinutes
	if cfg.OfflinePolicyMillis() != 300000 {
		t.Fatal("5min policy")
	}
	cfg.BrowserOfflinePolicy = "bogus"
	if cfg.OfflinePolicyMillis() != 0 {
		t.Fatal("unknown policy must fall back to keep")
	}
}
