package radio

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// gateRunner blocks the standby script until the test releases it.
type gateRunner struct {
	fakeRunner
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *gateRunner) Run(script string) (string, error) {
	if strings.Contains(script, "rfkill block wifi") {
		g.once.Do(func() { close(g.started) })
		<-g.release
	}
	return g.fakeRunner.Run(script)
}

func newPowerForTest(t *testing.T) (*Power, *fakeRunner) {
	t.Helper()
	runner := &fakeRunner{avail: true}
	p := NewPower(runner, nil, nil)
	p.HotspotStart = "true"
	p.SetSeams(
		func() bool { return true },
		func(bool) error { return nil },
		func() bool { return true },
	)
	return p, runner
}

func hasStandby(scripts []string) bool {
	for _, script := range scripts {
		if strings.Contains(script, "rfkill block wifi") {
			return true
		}
	}
	return false
}

func TestEnterStandbyRestoresRadiosWhenWakeRaced(t *testing.T) {
	runner := &gateRunner{started: make(chan struct{}), release: make(chan struct{})}
	runner.avail = true
	p := NewPower(runner, nil, nil)
	p.HotspotStart = "true"
	p.SetSeams(func() bool { return true }, func(bool) error { return nil }, func() bool { return true })

	result := make(chan bool, 1)
	go func() { result <- p.EnterStandby() }()
	select {
	case <-runner.started:
	case <-time.After(2 * time.Second):
		t.Fatal("standby script never ran")
	}
	// The device wakes while the power-off script is still running.
	p.WakeFromStandby()
	close(runner.release)

	select {
	case verified := <-result:
		if verified {
			t.Fatal("a raced standby must not report success")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("standby did not return")
	}
	if p.Suspended() {
		t.Fatal("the device woke, so it must not be left suspended")
	}
	woke := false
	for _, script := range runner.all() {
		if strings.Contains(script, "rfkill unblock wifi") {
			woke = true
		}
	}
	if !woke {
		t.Fatal("the radios must be restored after the race")
	}
}

func TestScheduledStandbyIsCancelledWhenPowerReturns(t *testing.T) {
	p, runner := newPowerForTest(t)
	p.ScheduleStandbyAfter(40 * time.Millisecond)
	time.Sleep(10 * time.Millisecond)
	p.CancelPendingStandby()
	time.Sleep(80 * time.Millisecond)
	if hasStandby(runner.all()) {
		t.Fatal("a cancelled standby must not run")
	}
	if p.Suspended() {
		t.Fatal("device must not be suspended")
	}
}

func TestScheduledStandbyFires(t *testing.T) {
	p, runner := newPowerForTest(t)
	p.ScheduleStandbyAfter(20 * time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !hasStandby(runner.all()) {
		time.Sleep(5 * time.Millisecond)
	}
	if !hasStandby(runner.all()) {
		t.Fatal("the scheduled standby must run")
	}
}

func TestPowerWatchDebouncesAndWakes(t *testing.T) {
	p, runner := newPowerForTest(t)
	watch := NewPowerWatch(p, nil)
	watch.Debounce = 20 * time.Millisecond
	online := true
	watch.Read = func() (bool, bool) { return online, true }

	watch.poll() // baseline: power present
	if hasStandby(runner.all()) {
		t.Fatal("the first sample must only establish the baseline")
	}

	online = false
	watch.poll()
	time.Sleep(100 * time.Millisecond)
	if !hasStandby(runner.all()) {
		t.Fatal("power loss must schedule a standby")
	}
	if !p.Suspended() {
		t.Fatal("standby should have suspended the device")
	}

	online = true
	watch.poll()
	if p.Suspended() {
		t.Fatal("power return must wake the device")
	}
	woke := false
	for _, script := range runner.all() {
		if strings.Contains(script, "rfkill unblock wifi") {
			woke = true
		}
	}
	if !woke {
		t.Fatal("power return must restore the radios")
	}
}

func TestExternalPowerWithoutSuppliesIsUnknown(t *testing.T) {
	dir := t.TempDir()
	if _, known := externalPower(dir); known {
		t.Fatal("an empty power_supply directory must be unknown")
	}
	mains := filepath.Join(dir, "AC")
	if err := os.MkdirAll(mains, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mains, "type"), []byte("Mains\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mains, "online"), []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	online, known := externalPower(dir)
	if !known || online {
		t.Fatalf("offline mains: online=%v known=%v", online, known)
	}
	if err := os.WriteFile(filepath.Join(mains, "online"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if online, known := externalPower(dir); !known || !online {
		t.Fatalf("online mains: online=%v known=%v", online, known)
	}
}
