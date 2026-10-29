package radio

import (
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRunner records executed scripts.
type fakeRunner struct {
	mu      sync.Mutex
	scripts []string
	avail   bool
}

func (f *fakeRunner) Run(script string) (string, error) {
	f.mu.Lock()
	f.scripts = append(f.scripts, script)
	f.mu.Unlock()
	return "", nil
}

func (f *fakeRunner) Available() bool { return f.avail }

func (f *fakeRunner) all() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.scripts...)
}

func TestStandbyBlocksRadios(t *testing.T) {
	runner := &fakeRunner{avail: true}
	p := NewPower(runner, NewUplink(), nil)
	btEnabled := true
	var btStates []bool
	p.SetSeams(
		func() bool { return btEnabled },
		func(on bool) error { btStates = append(btStates, on); btEnabled = on; return nil },
		func() bool { return true },
	)
	p.EnterStandby()
	scripts := runner.all()
	if len(scripts) != 1 {
		t.Fatalf("expected 1 standby script, got %d", len(scripts))
	}
	if !strings.Contains(scripts[0], "rfkill block bluetooth") || !strings.Contains(scripts[0], "rfkill block wifi") {
		t.Fatalf("standby script must block radios: %s", scripts[0])
	}
	if !strings.Contains(scripts[0], "pkill -9 hostapd") {
		t.Fatal("standby must stop hostapd")
	}
	if len(btStates) != 1 || btStates[0] {
		t.Fatalf("bluetooth must be disabled: %v", btStates)
	}
	if !p.Suspended() {
		t.Fatal("suspended flag")
	}
}

func TestWakeSequenceTwoPhase(t *testing.T) {
	runner := &fakeRunner{avail: true}
	uplink := NewUplink()
	associated := true
	uplink.SetOverride(&associated)
	p := NewPower(runner, uplink, nil)
	p.AssociationTimeout = 100 * time.Millisecond
	p.SetSeams(nil, func(bool) error { return nil }, func() bool { return true })
	p.HotspotStart = "HOTSPOT_START_COMMAND"

	p.EnterStandby()
	runner.mu.Lock()
	runner.scripts = nil
	runner.mu.Unlock()
	p.WakeFromStandby()
	scripts := runner.all()

	// Phase 1: wifi+bluetooth unblock, no hotspot start.
	var wifiScripts, hotspotScripts []string
	for _, s := range scripts {
		switch {
		case strings.Contains(s, "rfkill unblock wifi"):
			wifiScripts = append(wifiScripts, s)
			if strings.Contains(s, "hostapd") || strings.Contains(s, "nmcli") {
				t.Fatalf("wifi phase must not start the hotspot: %s", s)
			}
		case strings.Contains(s, "hostapd") || strings.Contains(s, "nmcli") || strings.Contains(s, "HOTSPOT_START_COMMAND"):
			hotspotScripts = append(hotspotScripts, s)
		}
	}
	if len(wifiScripts) != 1 {
		t.Fatalf("expected exactly one wifi phase script: %d", len(wifiScripts))
	}
	if len(hotspotScripts) != 1 {
		t.Fatalf("expected exactly one hotspot phase script: %d", len(hotspotScripts))
	}
	// The wifi script index must precede the hotspot script index.
	if !strings.Contains(hotspotScripts[0], "HOTSPOT_START") && !strings.Contains(wifiScripts[0], "rfkill") {
		t.Fatal("phase sanity")
	}
	wifiIdx, hotspotIdx := -1, -1
	for i, s := range scripts {
		if s == wifiScripts[0] && wifiIdx < 0 {
			wifiIdx = i
		}
		if s == hotspotScripts[0] && hotspotIdx < 0 {
			hotspotIdx = i
		}
	}
	if wifiIdx >= hotspotIdx {
		t.Fatalf("hotspot must start after wifi: wifi=%d hotspot=%d", wifiIdx, hotspotIdx)
	}
}

func TestHotspotStartsEvenWithoutAssociation(t *testing.T) {
	runner := &fakeRunner{avail: true}
	uplink := NewUplink()
	neverAssociated := false
	uplink.SetOverride(&neverAssociated)
	p := NewPower(runner, uplink, nil)
	p.AssociationTimeout = 100 * time.Millisecond
	p.SetSeams(nil, func(bool) error { return nil }, func() bool { return true })
	p.HotspotStart = "HOTSPOT_START_COMMAND"

	done := make(chan struct{})
	go func() { p.WakeFromStandby(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("wake did not finish")
	}
	found := false
	for _, s := range runner.all() {
		if strings.Contains(s, "HOTSPOT_START_COMMAND") {
			found = true
		}
	}
	if !found {
		t.Fatal("the hotspot must start even when the STA never associates")
	}
}

func TestStandbyDebounce(t *testing.T) {
	runner := &fakeRunner{avail: true}
	p := NewPower(runner, NewUplink(), nil)
	p.SetSeams(nil, func(bool) error { return nil }, func() bool { return true })
	p.EnterStandby()
	p.EnterStandby() // within debounce window
	if got := len(runner.all()); got != 1 {
		t.Fatalf("debounce must suppress the second standby, scripts=%d", got)
	}
}
