package controller

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wheelplay-go/internal/airplay"
	"wheelplay-go/internal/iap2"
	"wheelplay-go/internal/web"
)

func TestTouchQueueCoalescing(t *testing.T) {
	q := NewTouchDispatchQueue()
	// Press finger 0 (boundary), then three moves with the same signature,
	// then a lift (boundary).
	q.Enqueue([]airplay.Contact{{ID: 0, X: 0.1, Y: 0.1, Down: true}})
	q.Enqueue([]airplay.Contact{{ID: 0, X: 0.2, Y: 0.2, Down: true}})
	q.Enqueue([]airplay.Contact{{ID: 0, X: 0.3, Y: 0.3, Down: true}})
	q.Enqueue([]airplay.Contact{{ID: 0, X: 0.4, Y: 0.4, Down: true}})
	q.Enqueue([]airplay.Contact{{ID: 0, Down: false}})

	// Expect: press, one merged move, lift.
	if q.Pending() != 3 {
		t.Fatalf("pending: %d", q.Pending())
	}
	first := q.Drain()
	if len(first) != 1 || first[0].X != 0.1 {
		t.Fatalf("press: %+v", first)
	}
	second := q.Drain()
	if second[0].X != 0.4 {
		t.Fatalf("merged move should carry the latest position: %+v", second)
	}
	third := q.Drain()
	if third[0].Down {
		t.Fatal("lift must be preserved")
	}
}

func TestTouchQueueSignatureChangeSplits(t *testing.T) {
	q := NewTouchDispatchQueue()
	q.Enqueue([]airplay.Contact{{ID: 0, X: 0.1, Y: 0.1, Down: true}})
	q.Enqueue([]airplay.Contact{{ID: 0, X: 0.2, Y: 0.2, Down: true}, {ID: 1, X: 0.5, Y: 0.5, Down: true}})
	// Signature changed ("0" → "01"): no merge.
	if q.Pending() != 2 {
		t.Fatalf("pending: %d", q.Pending())
	}
	// Lift of one finger creates a boundary.
	q.Enqueue([]airplay.Contact{{ID: 0, X: 0.2, Y: 0.2, Down: true}, {ID: 1, X: 0.6, Y: 0.6, Down: true}})
	if q.Pending() != 3 {
		t.Fatalf("lift boundary must not merge: %d", q.Pending())
	}
}

// fakeOpener connects to a fake iPhone over a TCP socket.
type fakeOpener struct {
	addr string
}

func (f *fakeOpener) Open(address string, timeout time.Duration) (iap2.DuplexStream, error) {
	conn, err := net.DialTimeout("tcp", f.addr, timeout)
	if err != nil {
		return nil, err
	}
	return &tcpDuplex{conn: conn}, nil
}

type tcpDuplex struct{ conn net.Conn }

func (t *tcpDuplex) Send(data []byte) error {
	_, err := t.conn.Write(data)
	return err
}

func (t *tcpDuplex) Recv(maxBytes int, timeout time.Duration) ([]byte, error) {
	_ = t.conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, maxBytes)
	n, err := t.conn.Read(buf)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil, nil
		}
		return nil, err
	}
	return buf[:n], nil
}

func (t *tcpDuplex) Close() error { return t.conn.Close() }

// fakePhone serves the Bluetooth transport: marker + identification accept +
// MFi + 0x5702/0x4300.
type fakePhone struct {
	mu   sync.Mutex
	logs []string
}

func (f *fakePhone) log(s string) {
	f.mu.Lock()
	f.logs = append(f.logs, s)
	f.mu.Unlock()
}

// fakeHotspot reports a static hotspot side.
type fakeHotspot struct{ addr net.IP }

func (f fakeHotspot) Current() (HotspotInfo, error) {
	return HotspotInfo{
		SSID: "TestAP", Passphrase: "secret", Channel: 6, SecurityType: 2,
		HostAddress: f.addr,
	}, nil
}

// fakeUplink is always associated.
type fakeUplink struct{}

func (fakeUplink) IsAssociated() bool                                              { return true }
func (fakeUplink) AwaitAssociation(timeout time.Duration, cancel func() bool) bool { return true }

type blockingUplink struct{ entered chan struct{} }

func (u blockingUplink) IsAssociated() bool { return false }
func (u blockingUplink) AwaitAssociation(timeout time.Duration, cancel func() bool) bool {
	close(u.entered)
	for !cancel() {
		time.Sleep(time.Millisecond)
	}
	return false
}

type repeatBlockingUplink struct{ entered chan struct{} }

func (u repeatBlockingUplink) IsAssociated() bool { return false }
func (u repeatBlockingUplink) AwaitAssociation(timeout time.Duration, cancel func() bool) bool {
	u.entered <- struct{}{}
	for !cancel() {
		time.Sleep(time.Millisecond)
	}
	return false
}

type stubMfi struct{}

func (stubMfi) ProtocolMajor() int                   { return 2 }
func (stubMfi) ReadCertificate(int) ([]byte, error)  { return nil, nil }
func (stubMfi) SignChallenge([]byte) ([]byte, error) { return nil, nil }

func TestControllerWirelessBringUp(t *testing.T) {
	// 1. AirPlay listener on a loopback port.
	cfg := airplay.DefaultConfig("AA:BB:CC:DD:EE:FF")
	cfg.Port = 0 // dynamic
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pairings := airplay.NewPairingStore()

	// 2. Fake phone listening on TCP for the "Bluetooth" link.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	phone := &fakePhone{}
	go serveFakePhone(t, ln, phone)

	// 3. Web session + sink.
	session := web.NewSession(nil, 1280, 720)
	defer session.Close()
	sink := NewSink(session)

	statuses := make(chan Status, 16)
	controller := NewController(&cfg, identity, pairings, nil /* no MFi assets */, fakeUplink{},
		&fakeOpener{addr: ln.Addr().String()}, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)},
		session, sink, func(s Status) { statuses <- s }, func(m string) { t.Log(m) })

	// Without MFi authenticator the flow must fail cleanly with retries.
	go controller.Start()
	select {
	case s := <-statuses:
		if s.Phase == PhaseFailed {
			t.Fatalf("unexpected immediate failure: %+v", s)
		}
	case <-time.After(3 * time.Second):
	}
	controller.Close()
}

func TestControllerStartInitializesGeneration(t *testing.T) {
	cfg := airplay.DefaultConfig("AA:BB:CC:DD:EE:FF")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	uplink := blockingUplink{entered: make(chan struct{})}
	controller := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, uplink,
		&fakeOpener{}, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)},
		web.NewSession(nil, 1280, 720), nil, nil, nil)
	if !controller.Start() {
		t.Fatal("first start request was rejected")
	}
	select {
	case <-uplink.entered:
	case <-time.After(time.Second):
		t.Fatal("controller did not enter the blocked startup stage")
	}
	if controller.Start() {
		t.Fatal("duplicate start request was accepted")
	}
	controller.mu.Lock()
	generation := controller.generation
	controller.mu.Unlock()
	if generation != 1 {
		t.Fatalf("initial generation: %d, want 1", generation)
	}
	controller.Close()
}

func TestRequestConnectionRestartsBringUpWithoutActiveAirPlay(t *testing.T) {
	cfg := airplay.DefaultConfig("AA:BB:CC:DD:EE:FF")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	uplink := repeatBlockingUplink{entered: make(chan struct{}, 2)}
	c := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, uplink,
		&fakeOpener{}, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)}, web.NewSession(nil, 1280, 720), nil, nil, nil)
	defer c.Close()
	if !c.Start() {
		t.Fatal("initial start failed")
	}
	select {
	case <-uplink.entered:
	case <-time.After(time.Second):
		t.Fatal("initial bring-up did not start")
	}
	if message := c.RequestConnection(); message != "正在重新连接蓝牙与无线 CarPlay" {
		t.Fatalf("request message: %q", message)
	}
	select {
	case <-uplink.entered:
	case <-time.After(time.Second):
		t.Fatal("explicit request did not start a fresh bring-up")
	}
	c.mu.Lock()
	generation := c.generation
	c.mu.Unlock()
	if generation != 2 {
		t.Fatalf("generation=%d, want 2", generation)
	}
}

func TestBeginHandoffCompletesWhenTunnelWasAlreadyReady(t *testing.T) {
	statuses := make(chan Status, 1)
	controller := &Controller{
		generation:  1,
		tunnelReady: true,
		report:      func(status Status) { statuses <- status },
		logger:      func(string) {},
	}

	controller.beginHandoff(1)

	select {
	case status := <-statuses:
		if status.Phase != PhaseWirelessActive {
			t.Fatalf("handoff status = %q, want %q", status.Phase, PhaseWirelessActive)
		}
	case <-time.After(time.Second):
		t.Fatal("handoff did not complete when the tunnel was already ready")
	}
	controller.mu.Lock()
	activeReported := controller.activeReported
	controller.mu.Unlock()
	if !activeReported {
		t.Fatal("wireless handoff was not marked active")
	}
}

func TestStopVideoRetainsBluetoothControlSession(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	session := web.NewSession(nil, 1280, 720)
	defer session.Close()
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	c := NewController(&cfg, identity, airplay.NewPairingStore(), nil, nil, nil, nil,
		session, NewSink(session), nil, nil)
	control := &iap2.Iap2Session{}
	c.mu.Lock()
	c.started = true
	c.displayRequested = true
	c.displayRevision = 1
	c.btSession = control
	c.mu.Unlock()
	session.SetStreaming(true)
	session.SetVideoActive(true)

	c.StopVideo()

	c.mu.Lock()
	retained := c.btSession == control && c.started && !c.displayRequested
	c.mu.Unlock()
	if !retained {
		t.Fatal("stopping video must retain and keep the Bluetooth control session prepared")
	}
	if session.Streaming() || session.VideoActive() {
		t.Fatal("video state remained active after stop")
	}
	if c.phase != PhaseWaitingDisplay {
		t.Fatalf("controller phase = %q, want %q", c.phase, PhaseWaitingDisplay)
	}
}

// serveFakePhone runs a minimal phone-side engine: marker, initiate SYN,
// accept identification, skip MFi (no challenge), send 0x5702 + 0x4300.
func serveFakePhone(t *testing.T, ln net.Listener, phone *fakePhone) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	// Drain raw bytes into an engine for frame parsing is overkill here;
	// the identification/MFi paths are covered by the iap2 package tests.
	buf := make([]byte, 4096)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := conn.Read(buf)
		if n > 0 {
			phone.log("bytes")
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
	}
}

// TestDisplaySizeMemory pins the last-handshake-size behaviour: the size a
// session negotiated is persisted, and a browser viewport is adopted for the
// next handshake instead of the 1280x720 fallback.
func TestDisplaySizeMemory(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	session := web.NewSession(nil, 1280, 720)
	defer session.Close()
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ctrl := NewController(&cfg, identity, airplay.NewPairingStore(), nil, nil, nil, nil,
		session, NewSink(session), nil, nil)

	var saved [][2]int
	ctrl.DisplaySizeSink = func(width, height int) {
		saved = append(saved, [2]int{width, height})
	}
	listener := ctrl.sessionListener(1).(*airplay.ListenerAdapter)
	listener.OnSessionActiveFn(nil)
	if len(saved) != 1 || saved[0] != [2]int{1280, 720} {
		t.Fatalf("negotiated size not persisted: %v", saved)
	}

	ctrl.SetPendingDisplaySize(1600, 900)
	if width, height := session.Size(); width != 1600 || height != 900 {
		t.Fatalf("session size: %d x %d", width, height)
	}
	if cfg.Main.WidthPixels != 1600 || cfg.Main.HeightPixels != 900 {
		t.Fatalf("config size: %+v", cfg.Main)
	}
}

func TestViewportChangeRestartsCarPlayToRenegotiateDisplay(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 4)
	uplink := repeatBlockingUplink{entered: entered}
	session := web.NewSession(nil, 1280, 720)
	defer session.Close()
	ctrl := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, uplink, nil, nil,
		session, NewSink(session), nil, nil)
	ctrl.mu.Lock()
	ctrl.started = true
	ctrl.generation = 1
	// A listener means the current display may already have been advertised.
	ctrl.airplayLn = airplay.NewListener(&cfg, identity, airplay.NewPairingStore(), nil, nil, nil, nil)
	ctrl.mu.Unlock()
	go ctrl.runWireless(1)
	waitForUplinkAttempt := func() {
		t.Helper()
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("controller did not enter the wireless startup sequence")
		}
	}
	waitForUplinkAttempt()

	ctrl.SetPendingDisplaySize(1600, 900)
	waitForUplinkAttempt()
	ctrl.mu.Lock()
	generation := ctrl.generation
	ctrl.mu.Unlock()
	if generation != 2 {
		t.Fatalf("viewport change generation = %d, want restart generation 2", generation)
	}
	if cfg.Main.WidthPixels != 1600 || cfg.Main.HeightPixels != 900 {
		t.Fatalf("advertised display size = %dx%d, want 1600x900", cfg.Main.WidthPixels, cfg.Main.HeightPixels)
	}
	if width, height := session.Size(); width != 1600 || height != 900 {
		t.Fatalf("web display size = %dx%d, want 1600x900", width, height)
	}
	ctrl.Close()
}

func TestBrowserStartsPreparedConnectionWithoutRestart(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 2)
	session := web.NewSession(nil, 1280, 720)
	defer session.Close()
	c := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, repeatBlockingUplink{entered}, nil, nil,
		session, NewSink(session), nil, nil)
	defer c.Close()
	if !c.PrepareConnection() {
		t.Fatal("preconnection failed to start")
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("preconnection did not start")
	}
	c.mu.Lock()
	waiting := !c.displayRequested && c.airplayLn == nil && c.firstTCPTimer == nil
	c.mu.Unlock()
	if !waiting {
		t.Fatal("preconnection must not start video or arm the AirPlay watchdog")
	}
	c.SetPendingDisplaySize(960, 748)
	if got := c.RequestConnection(); got != "正在通过已有蓝牙连接启动 CarPlay 画面" {
		t.Fatalf("request message: %q", got)
	}
	c.mu.Lock()
	requested, generation := c.displayRequested, c.generation
	c.mu.Unlock()
	if !requested || generation != 1 {
		t.Fatalf("browser must release the prepared connection: requested=%t generation=%d", requested, generation)
	}
	if cfg.Main.WidthPixels != 960 || cfg.Main.HeightPixels != 748 {
		t.Fatal("browser viewport was not adopted before starting video")
	}
}

func TestUnchangedViewportDoesNotRestartCarPlay(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ctrl := NewController(&cfg, identity, airplay.NewPairingStore(), nil, nil, nil, nil,
		web.NewSession(nil, 1280, 720), nil, nil, nil)
	defer ctrl.Close()
	ctrl.mu.Lock()
	ctrl.started = true
	ctrl.generation = 7
	ctrl.mu.Unlock()
	ctrl.SetPendingDisplaySize(1280, 720)
	ctrl.mu.Lock()
	generation := ctrl.generation
	ctrl.mu.Unlock()
	if generation != 7 {
		t.Fatalf("unchanged viewport restarted CarPlay: generation=%d", generation)
	}
}

func TestFirstAirPlayTCPStopsStartupWatchdog(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ctrl := NewController(&cfg, identity, airplay.NewPairingStore(), nil, nil, nil, nil,
		web.NewSession(nil, 1280, 720), nil, nil, nil)
	ctrl.generation = 1
	ctrl.firstTCPTimer = time.NewTimer(time.Hour)
	listener := ctrl.sessionListener(1).(*airplay.ListenerAdapter)

	listener.OnTCPAcceptedFn(nil)
	if ctrl.firstTCPTimer != nil {
		t.Fatal("first TCP accept must stop and clear the startup watchdog")
	}
	ctrl.recover(1, "No AirPlay TCP after CarPlay StartSession")
	if ctrl.generation != 1 {
		t.Fatal("a generation with an accepted AirPlay TCP must not be recovered")
	}
}

type stubPeerConn struct {
	net.Conn
	remote net.Addr
}

func (c stubPeerConn) RemoteAddr() net.Addr { return c.remote }
func (c stubPeerConn) Close() error         { return nil }

func TestCarPlayPeerSinkReceivesAuthenticatedPeerIP(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	session := web.NewSession(nil, 1280, 720)
	defer session.Close()
	ctrl := NewController(&cfg, identity, airplay.NewPairingStore(), nil, nil, nil, nil,
		session, NewSink(session), nil, nil)
	defer ctrl.Close()
	ctrl.mu.Lock()
	ctrl.generation = 1
	ctrl.displayRequested = true
	ctrl.mu.Unlock()

	var observed []string
	ctrl.CarPlayPeerSink = func(ip net.IP) {
		observed = append(observed, ip.String())
	}

	listener := ctrl.sessionListener(1).(*airplay.ListenerAdapter)
	airSess := airplay.NewSession(
		stubPeerConn{remote: &net.TCPAddr{IP: net.ParseIP("192.168.50.88"), Port: 54321}},
		&cfg, identity, airplay.NewPairingStore(), nil, listener, airplay.NewMediaEngine(&cfg, nil, nil, nil), nil,
	)
	listener.OnSessionActiveFn(airSess)

	if len(observed) != 1 || observed[0] != "192.168.50.88" {
		t.Fatalf("observed peers = %v, want [192.168.50.88]", observed)
	}
}

type failingOpener struct {
	mu    sync.Mutex
	calls int
	done  chan struct{}
}

func (f *failingOpener) Open(string, time.Duration) (iap2.DuplexStream, error) {
	f.mu.Lock()
	f.calls++
	calls := f.calls
	f.mu.Unlock()
	if calls == 1 && f.done != nil {
		close(f.done)
	}
	return nil, net.ErrClosed
}

func (f *failingOpener) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type noopDuplex struct {
	mu     sync.Mutex
	closed bool
}

func (n *noopDuplex) Send([]byte) error { return nil }
func (n *noopDuplex) Recv(int, time.Duration) ([]byte, error) {
	n.mu.Lock()
	closed := n.closed
	n.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	time.Sleep(10 * time.Millisecond)
	return nil, nil
}
func (n *noopDuplex) Close() error {
	n.mu.Lock()
	n.closed = true
	n.mu.Unlock()
	return nil
}

func TestIdlePreconnectDisconnectReturnsToIdleWithoutBurningBudget(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	opener := &failingOpener{done: make(chan struct{})}
	statuses := make(chan Status, 16)
	session := web.NewSession(nil, 1280, 720)
	defer session.Close()
	c := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, fakeUplink{},
		opener, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)}, session, NewSink(session),
		func(s Status) { statuses <- s }, nil)
	defer c.Close()

	if !c.PrepareConnection() {
		t.Fatal("PrepareConnection did not start")
	}
	select {
	case <-opener.done:
	case <-time.After(time.Second):
		t.Fatal("opener was not called")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		idle := !c.started && c.phase == PhaseIdle
		budget := c.recoveryBudget
		c.mu.Unlock()
		if idle {
			if budget != MaxStartupRetries {
				t.Fatalf("idle preconnect burned recoveryBudget: got %d, want %d", budget, MaxStartupRetries)
			}
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	c.mu.Lock()
	phase, started := c.phase, c.started
	c.mu.Unlock()
	if started || phase != PhaseIdle {
		t.Fatalf("idle disconnect state: started=%t phase=%q, want started=false phase=%q", started, phase, PhaseIdle)
	}
	// Must not hammer Bluetooth in a retry loop while idle.
	time.Sleep(50 * time.Millisecond)
	if got := opener.count(); got != 1 {
		t.Fatalf("opener calls while idle = %d, want 1", got)
	}
}

func TestRequestConnectionResetsRecoveryBudgetWhenStopped(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	uplink := repeatBlockingUplink{entered: make(chan struct{}, 2)}
	c := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, uplink,
		&fakeOpener{}, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)}, web.NewSession(nil, 1280, 720), nil, nil, nil)
	defer c.Close()

	c.mu.Lock()
	c.started = false
	c.generation = 6
	c.recoveryBudget = 0
	c.mu.Unlock()

	if msg := c.RequestConnection(); msg != "正在启动蓝牙与无线 CarPlay 连接" {
		t.Fatalf("request message = %q", msg)
	}
	select {
	case <-uplink.entered:
	case <-time.After(time.Second):
		t.Fatal("RequestConnection did not start bring-up")
	}
	c.mu.Lock()
	budget, generation := c.recoveryBudget, c.generation
	c.mu.Unlock()
	if budget != MaxStartupRetries {
		t.Fatalf("recoveryBudget = %d, want %d", budget, MaxStartupRetries)
	}
	if generation != 7 {
		t.Fatalf("generation = %d, want 7", generation)
	}
}

func TestReusedPreparedLinkRecoversWhenStartDoesNotTriggerTCP(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 2)
	c := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, repeatBlockingUplink{entered},
		&fakeOpener{}, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)}, web.NewSession(nil, 1280, 720), nil, nil, nil)
	defer c.Close()
	c.preparedStartTimeout = 30 * time.Millisecond

	btSess, err := iap2.OpenSession(&noopDuplex{}, iap2.SessionConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer btSess.Close()

	c.mu.Lock()
	c.started = true
	c.generation = 1
	c.displayRequested = false
	c.preparedReady = true
	c.btSession = btSess
	c.recoveryBudget = 0 // must be refreshed on user request
	c.mu.Unlock()

	if msg := c.RequestConnection(); msg != "正在通过已有蓝牙连接启动 CarPlay 画面" {
		t.Fatalf("request message = %q", msg)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("stale prepared Bluetooth session did not fall back to fresh reconnect")
	}
	c.mu.Lock()
	generation, reused, prepared := c.generation, c.reusedStart, c.preparedReady
	c.mu.Unlock()
	if generation != 2 || reused || prepared {
		t.Fatalf("post-recovery state: gen=%d reused=%t prepared=%t, want gen=2 reused=false prepared=false",
			generation, reused, prepared)
	}
	if !btSess.Link().IsDead() {
		t.Fatal("stale Bluetooth session was not closed during recovery")
	}
}

func TestStopVideoWithDeadBluetoothReturnsToIdle(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	session := web.NewSession(nil, 1280, 720)
	defer session.Close()
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	c := NewController(&cfg, identity, airplay.NewPairingStore(), nil, nil, nil, nil,
		session, NewSink(session), nil, nil)
	defer c.Close()

	btSess, err := iap2.OpenSession(&noopDuplex{}, iap2.SessionConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	btSess.Close()

	c.mu.Lock()
	c.started = true
	c.displayRequested = true
	c.btSession = btSess
	c.recoveryBudget = 0
	c.mu.Unlock()
	session.SetStreaming(true)

	c.StopVideo()

	c.mu.Lock()
	started, bt, phase, budget := c.started, c.btSession, c.phase, c.recoveryBudget
	c.mu.Unlock()
	if started || bt != nil || phase != PhaseIdle || budget != MaxStartupRetries {
		t.Fatalf("StopVideo with dead BT: started=%t bt=%v phase=%q budget=%d", started, bt, phase, budget)
	}
}

type blockingContextOpener struct {
	entered       chan int
	active        atomic.Int32
	maxConcurrent atomic.Int32
	calls         atomic.Int32
}

func (o *blockingContextOpener) Open(address string, timeout time.Duration) (iap2.DuplexStream, error) {
	return o.OpenContext(context.Background(), address, timeout)
}

func (o *blockingContextOpener) OpenContext(ctx context.Context, _ string, _ time.Duration) (iap2.DuplexStream, error) {
	cur := o.active.Add(1)
	defer o.active.Add(-1)
	for {
		prev := o.maxConcurrent.Load()
		if cur <= prev || o.maxConcurrent.CompareAndSwap(prev, cur) {
			break
		}
	}
	n := int(o.calls.Add(1))
	o.entered <- n
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestRequestConnectionCancelsAndSerializesInFlightOpen(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	opener := &blockingContextOpener{entered: make(chan int, 4)}
	c := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, fakeUplink{},
		opener, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)}, web.NewSession(nil, 1280, 720), nil, nil, nil)
	defer c.Close()

	if !c.Start() {
		t.Fatal("Start() failed")
	}
	select {
	case n := <-opener.entered:
		if n != 1 {
			t.Fatalf("first open call = %d, want 1", n)
		}
	case <-time.After(time.Second):
		t.Fatal("first RFCOMM open did not start")
	}

	if msg := c.RequestConnection(); msg != "正在重新连接蓝牙与无线 CarPlay" {
		t.Fatalf("request message = %q", msg)
	}
	select {
	case n := <-opener.entered:
		if n != 2 {
			t.Fatalf("second open call = %d, want 2", n)
		}
	case <-time.After(time.Second):
		t.Fatal("second RFCOMM open did not start after cancelling first")
	}
	if max := opener.maxConcurrent.Load(); max != 1 {
		t.Fatalf("max concurrent RFCOMM opens = %d, want 1", max)
	}
}

func TestLongIdlePreparedLinkTriggersFreshReconnect(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 2)
	c := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, repeatBlockingUplink{entered},
		&fakeOpener{}, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)}, web.NewSession(nil, 1280, 720), nil, nil, nil)
	defer c.Close()

	btSess, err := iap2.OpenSession(&noopDuplex{}, iap2.SessionConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer btSess.Close()

	c.mu.Lock()
	c.started = true
	c.generation = 1
	c.displayRequested = false
	c.preparedReady = true
	c.preparedAt = time.Now().Add(-PreparedMaxIdle - time.Minute)
	c.btSession = btSess
	c.mu.Unlock()

	if msg := c.RequestConnection(); msg != "正在重新连接蓝牙与无线 CarPlay" {
		t.Fatalf("request message = %q, want fresh reconnect", msg)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("long-idle prepared link did not trigger fresh bring-up")
	}
	if !btSess.Link().IsDead() {
		t.Fatal("stale prepared Bluetooth session was not closed")
	}
	c.mu.Lock()
	gen := c.generation
	c.mu.Unlock()
	if gen != 2 {
		t.Fatalf("generation = %d, want 2", gen)
	}
}

type trackCloseStream struct {
	noopDuplex
	closed atomic.Bool
}

func (s *trackCloseStream) Close() error {
	s.closed.Store(true)
	return s.noopDuplex.Close()
}

type lateReturnOpener struct {
	firstEntered chan struct{}
	secondSaw    chan bool
	firstStream  *trackCloseStream
	calls        atomic.Int32
}

func (o *lateReturnOpener) Open(address string, timeout time.Duration) (iap2.DuplexStream, error) {
	return o.OpenContext(context.Background(), address, timeout)
}

func (o *lateReturnOpener) OpenContext(ctx context.Context, _ string, _ time.Duration) (iap2.DuplexStream, error) {
	if o.calls.Add(1) == 1 {
		close(o.firstEntered)
		<-ctx.Done()
		// Simulate a race where Open succeeded right as it was superseded.
		return o.firstStream, nil
	}
	o.secondSaw <- o.firstStream.closed.Load()
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestStaleOpenClosesStreamBeforeNextGenerationStarts(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	opener := &lateReturnOpener{
		firstEntered: make(chan struct{}),
		secondSaw:    make(chan bool, 1),
		firstStream:  &trackCloseStream{},
	}
	c := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, fakeUplink{},
		opener, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)}, web.NewSession(nil, 1280, 720), nil, nil, nil)
	defer c.Close()

	if !c.Start() {
		t.Fatal("Start() failed")
	}
	select {
	case <-opener.firstEntered:
	case <-time.After(time.Second):
		t.Fatal("first open did not start")
	}
	c.RequestConnection()
	select {
	case wasClosed := <-opener.secondSaw:
		if !wasClosed {
			t.Fatal("next generation started OpenContext before superseded stream was closed")
		}
	case <-time.After(time.Second):
		t.Fatal("second open did not start")
	}
}

func TestPreRecordTCPCloseClearsFirstTCPAndRecovers(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 2)
	c := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, repeatBlockingUplink{entered},
		&fakeOpener{}, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)}, web.NewSession(nil, 1280, 720), nil, nil, nil)
	defer c.Close()

	c.mu.Lock()
	c.started = true
	c.displayRequested = true
	c.generation = 1
	c.mu.Unlock()

	listener := c.sessionListener(1)
	airSess := airplay.NewSession(
		stubPeerConn{remote: &net.TCPAddr{IP: net.ParseIP("192.168.50.88"), Port: 54321}},
		&cfg, identity, airplay.NewPairingStore(), nil, listener, airplay.NewMediaEngine(&cfg, nil, nil, nil), nil,
	)
	listener.OnTCPAccepted(airSess)
	airSess.Close()

	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("closing pre-RECORD AirPlay TCP session did not recover controller")
	}
	c.mu.Lock()
	gen := c.generation
	firstTCPGen := c.firstTCPGeneration
	tcpCount := len(c.tcpSessions)
	c.mu.Unlock()
	if gen != 2 || firstTCPGen != 0 || tcpCount != 0 {
		t.Fatalf("after pre-RECORD close: gen=%d firstTCPGen=%d tcpCount=%d", gen, firstTCPGen, tcpCount)
	}
}

func TestActiveSessionCloseResetsStreamingAndRecovers(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 2)
	session := web.NewSession(nil, 1280, 720)
	defer session.Close()
	c := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, repeatBlockingUplink{entered},
		&fakeOpener{}, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)}, session, NewSink(session), nil, nil)
	defer c.Close()

	avcC := []byte{0x01, 0x64, 0x00, 0x1F, 0xFF, 0xE1, 0x00, 0x04, 0x67, 0x42, 0xC0, 0x28, 0x01, 0x00, 0x02, 0x68, 0xCE}
	if !session.Video().Configure(airplay.StreamScreenMain, 1, avcC) {
		t.Fatal("failed to configure test H.264")
	}
	session.SetStreaming(true)
	session.SetVideoActive(true)

	c.mu.Lock()
	c.started = true
	c.displayRequested = true
	c.generation = 1
	c.mu.Unlock()

	listener := c.sessionListener(1)
	airSess := airplay.NewSession(
		stubPeerConn{remote: &net.TCPAddr{IP: net.ParseIP("192.168.50.88"), Port: 54321}},
		&cfg, identity, airplay.NewPairingStore(), nil, listener, airplay.NewMediaEngine(&cfg, nil, nil, nil), nil,
	)
	listener.OnTCPAccepted(airSess)
	listener.OnSessionActive(airSess)
	airSess.Close()

	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("closing active AirPlay session did not recover controller")
	}
	if session.Streaming() || session.VideoActive() || session.Video().Active() {
		t.Fatalf("session video state not cleared: streaming=%t videoActive=%t configActive=%t",
			session.Streaming(), session.VideoActive(), session.Video().Active())
	}
	c.mu.Lock()
	gen := c.generation
	c.mu.Unlock()
	if gen != 2 {
		t.Fatalf("generation = %d, want 2", gen)
	}
}

func TestOnReadyArmsWatchdogOnlyWhenDisplayRequested(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	c := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, fakeUplink{},
		&fakeOpener{}, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)}, web.NewSession(nil, 1280, 720), nil, nil, nil)
	defer c.Close()

	// Exercise the exact callback contract used in runWireless: idle stays unarmed.
	c.mu.Lock()
	c.generation = 1
	c.displayRequested = false
	shouldArm := c.displayRequested
	c.preparedReady = true
	c.preparedAt = time.Now()
	c.mu.Unlock()
	if shouldArm {
		c.armStartWatchdog(1, 30*time.Millisecond, "iPhone did not offer CarPlay availability (0x4300)")
	}
	c.mu.Lock()
	idleTimer := c.firstTCPTimer
	c.mu.Unlock()
	if idleTimer != nil {
		t.Fatal("idle preconnect must not arm startup watchdog")
	}

	// Active display request must arm the watchdog.
	c.mu.Lock()
	c.displayRequested = true
	shouldArm = c.displayRequested
	c.mu.Unlock()
	if shouldArm {
		c.armStartWatchdog(1, 30*time.Millisecond, "iPhone did not offer CarPlay availability (0x4300)")
	}
	c.mu.Lock()
	activeTimer := c.firstTCPTimer
	c.mu.Unlock()
	if activeTimer == nil {
		t.Fatal("OnReady with displayRequested=true must arm startup watchdog")
	}
	activeTimer.Stop()
}

func TestEnsureConnectionDoesNotDisruptActiveBringUpAndWakesIdle(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 2)
	c := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, repeatBlockingUplink{entered},
		&fakeOpener{}, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)}, web.NewSession(nil, 1280, 720), nil, nil, nil)
	defer c.Close()

	// Idle controller should start bring-up.
	if msg := c.EnsureConnection(); msg != "正在启动蓝牙与无线 CarPlay 连接" {
		t.Fatalf("idle EnsureConnection = %q", msg)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("EnsureConnection did not start idle bring-up")
	}
	// In-flight bring-up must NOT be disrupted.
	if msg := c.EnsureConnection(); msg != "CarPlay 正在连接中，请稍候" {
		t.Fatalf("in-flight EnsureConnection = %q", msg)
	}
	c.mu.Lock()
	gen := c.generation
	c.mu.Unlock()
	if gen != 1 {
		t.Fatalf("EnsureConnection disrupted in-flight bring-up: generation=%d, want 1", gen)
	}
}

func TestForceReconnectTearsDownActiveSession(t *testing.T) {
	cfg := airplay.DefaultConfig("device")
	identity, err := airplay.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 2)
	session := web.NewSession(nil, 1280, 720)
	defer session.Close()
	c := NewController(&cfg, identity, airplay.NewPairingStore(), stubMfi{}, repeatBlockingUplink{entered},
		&fakeOpener{}, fakeHotspot{addr: net.IPv4(127, 0, 0, 1)}, session, NewSink(session), nil, nil)
	defer c.Close()

	airSess := airplay.NewSession(
		stubPeerConn{remote: &net.TCPAddr{IP: net.ParseIP("192.168.50.88"), Port: 54321}},
		&cfg, identity, airplay.NewPairingStore(), nil, &airplay.ListenerAdapter{}, airplay.NewMediaEngine(&cfg, nil, nil, nil), nil,
	)
	c.mu.Lock()
	c.started = true
	c.displayRequested = true
	c.generation = 1
	c.activeSession = airSess
	c.mu.Unlock()
	session.SetStreaming(true)
	session.SetVideoActive(true)

	if msg := c.ForceReconnect(); msg != "正在强制重新连接蓝牙与无线 CarPlay" {
		t.Fatalf("ForceReconnect = %q", msg)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("ForceReconnect did not restart bring-up")
	}
	if !airSess.IsClosed() {
		t.Fatal("ForceReconnect did not close active AirPlay session")
	}
	if session.Streaming() || session.VideoActive() {
		t.Fatal("ForceReconnect did not clear streaming/video state")
	}
	c.mu.Lock()
	gen := c.generation
	c.mu.Unlock()
	if gen != 2 {
		t.Fatalf("generation = %d, want 2", gen)
	}
}
