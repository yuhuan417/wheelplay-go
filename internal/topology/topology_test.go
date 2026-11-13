package topology

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// fakeTether records connect/disconnect calls and serves as the BlueZ seam.
type fakeTether struct {
	mu          sync.Mutex
	connects    int
	disconnects int
	iface       string
	connectErr  error
}

func (f *fakeTether) ConnectNAP(mac string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.connectErr != nil {
		return "", f.connectErr
	}
	f.connects++
	return f.iface, nil
}

func (f *fakeTether) DisconnectNAP(mac string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disconnects++
	return nil
}

func newTestTether(bt *fakeTether) *BtTether {
	return &BtTether{
		MAC: "AA:BB:CC:DD:EE:FF", Bluez: bt,
		DHCPFunc:      func(context.Context, string) error { return nil },
		InternetCheck: func() bool { return true },
	}
}

func TestSchedulerConnectRenewDisconnect(t *testing.T) {
	bt := &fakeTether{iface: "bnep0"}
	tether := newTestTether(bt)
	renewed := 0
	s := NewRenewScheduler(tether, time.Hour, false, nil, func() error {
		renewed++
		return nil
	}, func(msg string) { t.Log(msg) })

	s.runRenewal()

	if renewed != 1 {
		t.Fatalf("renew must run once, ran %d", renewed)
	}
	if bt.connects != 1 || bt.disconnects != 1 {
		t.Fatalf("connect=%d disconnect=%d", bt.connects, bt.disconnects)
	}
}

func TestSchedulerRunsImmediately(t *testing.T) {
	bt := &fakeTether{iface: "bnep0"}
	tether := newTestTether(bt)
	renewed := make(chan struct{}, 1)
	s := NewRenewScheduler(tether, time.Hour, false, nil, func() error {
		renewed <- struct{}{}
		return nil
	}, func(string) {})
	s.NextInterval = func() time.Duration { return 5 * time.Minute }
	done := make(chan struct{})
	go func() {
		s.Run()
		close(done)
	}()
	select {
	case <-renewed:
	case <-time.After(time.Second):
		t.Fatal("scheduler did not check immediately")
	}
	s.Stop()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("scheduler did not stop")
	}
}

func TestBtTetherReusesSystemInterfaceWithoutDisconnecting(t *testing.T) {
	bt := &fakeTether{iface: "bnep1"}
	tether := newTestTether(bt)
	tether.ExistingInterface = func() string { return "bnep0" }
	iface, err := tether.Connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if iface != "bnep0" || bt.connects != 0 {
		t.Fatalf("iface=%q direct-connects=%d", iface, bt.connects)
	}
	tether.Disconnect()
	if bt.disconnects != 0 {
		t.Fatal("reused system tether must not be disconnected")
	}
}

func TestBtTetherNeedsMACOnlyWhenNoSystemInterfaceExists(t *testing.T) {
	tether := newTestTether(&fakeTether{iface: "bnep1"})
	tether.MAC = ""
	tether.ExistingInterface = func() string { return "" }
	if _, err := tether.Connect(context.Background()); err == nil {
		t.Fatal("connecting a new PAN without a device MAC must fail")
	}
}

func TestSchedulerRenewErrorStillDisconnects(t *testing.T) {
	bt := &fakeTether{iface: "bnep0"}
	tether := newTestTether(bt)
	s := NewRenewScheduler(tether, time.Hour, false, nil, func() error {
		return errors.New("acme down")
	}, func(string) {})
	s.runRenewal()
	if bt.disconnects != 1 {
		t.Fatal("tether must disconnect even when renewal fails")
	}
	_, lastErr := s.Status()
	if lastErr == "" {
		t.Fatal("failure must be recorded")
	}
}

func TestSchedulerNoInternet(t *testing.T) {
	bt := &fakeTether{iface: "bnep0"}
	tether := newTestTether(bt)
	tether.InternetCheck = func() bool { return false }
	renewed := 0
	s := NewRenewScheduler(tether, time.Hour, false, nil, func() error {
		renewed++
		return nil
	}, func(string) {})
	s.runRenewal()
	if renewed != 0 {
		t.Fatal("renew must not run without internet")
	}
	if bt.disconnects != 1 {
		t.Fatal("tether must disconnect after the internet check fails")
	}
	_, lastErr := s.Status()
	if lastErr == "" {
		t.Fatal("no-internet failure must be recorded")
	}
}

func TestSchedulerSkipsWhenBusy(t *testing.T) {
	bt := &fakeTether{iface: "bnep0"}
	tether := newTestTether(bt)
	s := NewRenewScheduler(tether, time.Hour, true, func() bool { return true }, func() error {
		t.Fatal("renew must not run while busy")
		return nil
	}, func(string) {})
	s.runRenewal()
	if bt.connects != 0 {
		t.Fatal("tether must not connect while busy")
	}
}

func TestSchedulerConnectFailure(t *testing.T) {
	bt := &fakeTether{connectErr: errors.New("no pairing")}
	tether := newTestTether(bt)
	s := NewRenewScheduler(tether, time.Hour, false, nil, func() error {
		t.Fatal("renew must not run without a tether")
		return nil
	}, func(string) {})
	s.runRenewal()
	if bt.disconnects != 0 {
		t.Fatal("nothing to disconnect after a failed connect")
	}
	_, lastErr := s.Status()
	if lastErr == "" {
		t.Fatal("connect failure must be recorded")
	}
}

func TestReadHostapdIdentity(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "hostapd.conf")
	_ = os.WriteFile(conf, []byte(`
interface=uap0
ssid=WheelPlay-AP
channel=6
wpa=2
wpa_passphrase=carplay-secret
`), 0o600)
	id, err := ReadHostapdIdentity(conf)
	if err != nil {
		t.Fatal(err)
	}
	if id.SSID != "WheelPlay-AP" || id.Passphrase != "carplay-secret" || id.Channel != 6 {
		t.Fatalf("identity: %+v", id)
	}
	if _, err := ReadHostapdIdentity(filepath.Join(t.TempDir(), "missing.conf")); err == nil {
		t.Fatal("missing config must fail")
	}
}
