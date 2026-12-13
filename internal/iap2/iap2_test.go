package iap2

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pipeStream is an in-memory DuplexStream pair for tests.
type pipeStream struct {
	mu     sync.Mutex
	inbox  [][]byte
	peer   *pipeStream
	closed bool
}

func pipePair() (*pipeStream, *pipeStream) {
	a := &pipeStream{}
	b := &pipeStream{}
	a.peer = b
	b.peer = a
	return a, b
}

func (p *pipeStream) Send(data []byte) error {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return errPipeClosed
	}
	p.peer.mu.Lock()
	p.peer.inbox = append(p.peer.inbox, append([]byte{}, data...))
	p.peer.mu.Unlock()
	return nil
}

func (p *pipeStream) Recv(maxBytes int, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		p.mu.Lock()
		if len(p.inbox) > 0 {
			first := p.inbox[0]
			if len(first) <= maxBytes {
				p.inbox = p.inbox[1:]
				p.mu.Unlock()
				return first, nil
			}
			out := first[:maxBytes]
			p.inbox[0] = first[maxBytes:]
			p.mu.Unlock()
			return append([]byte{}, out...), nil
		}
		closed := p.closed
		p.mu.Unlock()
		if closed {
			return nil, errPipeClosed
		}
		if time.Now().After(deadline) {
			return nil, nil
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (p *pipeStream) Close() error {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	return nil
}

var errPipeClosed = &pipeError{}

type pipeError struct{}

func (e *pipeError) Error() string { return "pipe closed" }

// pump moves queued transport bytes into the engine (emulating the worker).
func pumpEngine(e *LinkEngine, s *pipeStream) {
	for {
		data, err := s.Recv(8192, time.Millisecond)
		if err != nil || len(data) == 0 {
			return
		}
		e.HandleInput(data)
	}
}

func TestLinkHandshakeBothDirections(t *testing.T) {
	a, b := pipePair()
	cfgA, cfgB := WirelessLinkConfig(), WirelessLinkConfig()
	cfgB.InitiateNegotiation = true // the phone initiates the SYN
	engineA := NewLinkEngine(cfgA, a)
	engineB := NewLinkEngine(cfgB, b)
	if err := engineA.Start(); err != nil {
		t.Fatal(err)
	}
	if err := engineB.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		pumpEngine(engineA, a)
		pumpEngine(engineB, b)
		engineA.AdvanceTime(time.Now())
		engineB.AdvanceTime(time.Now())
		if engineA.Negotiated() && engineB.Negotiated() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !engineA.Negotiated() || !engineB.Negotiated() {
		t.Fatalf("handshake failed")
	}
	if engineA.PeerMaxControlPayloadBytes() <= 0 {
		t.Fatal("peer max payload not learned")
	}
	// Data sent from A must arrive at B's control-session queue.
	if err := engineA.Send([]byte("payload-1")); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	got := []byte(nil)
	for time.Now().Before(deadline) && got == nil {
		pumpEngine(engineB, b)
		engineB.AdvanceTime(time.Now())
		for _, ev := range engineB.TakeEvents() {
			if ev.Kind == EventData {
				got = ev.Payload
			}
		}
	}
	if !bytes.Equal(got, []byte("payload-1")) {
		t.Fatalf("data did not traverse the link: %q", got)
	}
}

func TestLinkAcknowledgeExactSequencePreventsIdleDeath(t *testing.T) {
	a, b := pipePair()
	cfgA, cfgB := WirelessLinkConfig(), WirelessLinkConfig()
	cfgB.InitiateNegotiation = true
	engineA := NewLinkEngine(cfgA, a)
	engineB := NewLinkEngine(cfgB, b)
	if err := engineA.Start(); err != nil {
		t.Fatal(err)
	}
	if err := engineB.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !(engineA.Negotiated() && engineB.Negotiated()) {
		pumpEngine(engineA, a)
		pumpEngine(engineB, b)
		engineA.AdvanceTime(time.Now())
		engineB.AdvanceTime(time.Now())
		time.Sleep(2 * time.Millisecond)
	}
	if !engineA.Negotiated() || !engineB.Negotiated() {
		t.Fatal("handshake failed")
	}

	if err := engineA.Send([]byte("last-packet")); err != nil {
		t.Fatal(err)
	}
	// Deliver packet to B (which sends inclusive ACK with ack == seq) and pump ACK back to A.
	pumpEngine(engineB, b)
	pumpEngine(engineA, a)

	engineA.mu.Lock()
	unacked := len(engineA.unacked)
	engineA.mu.Unlock()
	if unacked != 0 {
		t.Fatalf("last packet remained unacked after peer inclusive ACK: unacked=%d", unacked)
	}

	// Simulate an idle period well beyond RetransmissionTimeoutMillis * MaxRetransmissions.
	base := time.Now()
	for i := 1; i <= 10; i++ {
		engineA.AdvanceTime(base.Add(time.Duration(i*5) * time.Second))
	}
	if engineA.IsDead() {
		t.Fatalf("idle acknowledged link died: %v", engineA.DeadError())
	}
	if extra, err := b.Recv(8192, 20*time.Millisecond); err != nil || len(extra) != 0 {
		t.Fatalf("unexpected retransmission during idle: len=%d err=%v", len(extra), err)
	}

	// Verify wrap-around and non-acknowledgement of a preceding ACK.
	engineA.mu.Lock()
	engineA.unacked = []*pendingPacket{{sequence: 255}, {sequence: 0}}
	engineA.acknowledgeLocked(254)
	if len(engineA.unacked) != 2 {
		engineA.mu.Unlock()
		t.Fatalf("preceding ack 254 must not clear 255/0: len=%d", len(engineA.unacked))
	}
	engineA.acknowledgeLocked(255)
	if len(engineA.unacked) != 1 || engineA.unacked[0].sequence != 0 {
		engineA.mu.Unlock()
		t.Fatalf("inclusive ack 255 must clear only 255: %+v", engineA.unacked)
	}
	engineA.acknowledgeLocked(0)
	if len(engineA.unacked) != 0 {
		engineA.mu.Unlock()
		t.Fatalf("inclusive ack 0 must clear 0: len=%d", len(engineA.unacked))
	}
	engineA.mu.Unlock()
}

func TestSessionClosesTransportOnPeerReset(t *testing.T) {
	acc, phone := pipePair()
	session, err := OpenSession(acc, SessionConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	reset := session.Link().buildFrame(controlReset, 0, 1, 0, nil)
	if err := phone.Send(append(append([]byte{}, IAP2Marker...), reset...)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		acc.mu.Lock()
		closed := acc.closed
		acc.mu.Unlock()
		if closed {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	acc.mu.Lock()
	closed := acc.closed
	acc.mu.Unlock()
	if !closed {
		t.Fatal("Iap2Session did not close underlying transport when link entered EventDead")
	}
	if err := session.Link().DeadError(); err == nil || err.Error() != "iap2: link reset by peer" {
		t.Fatalf("DeadError() = %v, want link reset by peer", err)
	}
}

// TestDuplicateSynAfterNegotiationIsIgnored pins the fix for the SYN storm:
// once negotiated, a retransmitted SYN must not be answered with another SYN,
// or both peers bounce SYNs forever and the data channel starves.
func TestDuplicateSynAfterNegotiationIsIgnored(t *testing.T) {
	a, b := pipePair()
	engineA := NewLinkEngine(WirelessLinkConfig(), a)
	cfgB := WirelessLinkConfig()
	cfgB.InitiateNegotiation = true
	engineB := NewLinkEngine(cfgB, b)
	if err := engineA.Start(); err != nil {
		t.Fatal(err)
	}
	if err := engineB.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !(engineA.Negotiated() && engineB.Negotiated()) {
		pumpEngine(engineA, a)
		pumpEngine(engineB, b)
		engineA.AdvanceTime(time.Now())
		engineB.AdvanceTime(time.Now())
		time.Sleep(2 * time.Millisecond)
	}
	if !engineA.Negotiated() || !engineB.Negotiated() {
		t.Fatal("link did not negotiate")
	}

	// Drain anything the handshake left queued so only the injected SYN is
	// measured.
	for {
		data, err := a.Recv(8192, 20*time.Millisecond)
		if err != nil || len(data) == 0 {
			break
		}
	}

	// Inject a stale SYN into B after negotiation.
	stale := engineA.buildFrame(controlSync, 0, 1, 1, engineA.localSync.encode())
	if err := a.Send(stale); err != nil {
		t.Fatal(err)
	}
	pumpEngine(engineB, b)

	for {
		data, err := a.Recv(8192, 50*time.Millisecond)
		if err != nil || len(data) == 0 {
			break
		}
		if len(data) >= 5 && data[4]&controlSync != 0 {
			t.Fatal("a duplicate SYN must not be answered with another SYN")
		}
	}
}

func TestCSMFramerResync(t *testing.T) {
	f := &CsmFramer{}
	garbage := []byte{0x01, 0x02, 0x40, 0x00}
	body := EncodeParameters(Parameter{ID: 0, Value: []byte{1}})
	frame := EncodeFrame(0x5702, body)
	f.Offer(garbage)
	f.Offer(frame)
	f.Offer(frame)
	frames := f.Drain()
	if len(frames) != 2 {
		t.Fatalf("expected 2 frames, got %d", len(frames))
	}
	if frames[0].MessageID != 0x5702 || !bytes.Equal(frames[0].Body, body) {
		t.Fatalf("frame body mismatch: %+v", frames[0])
	}
}

func TestSplitForLink(t *testing.T) {
	frame := bytes.Repeat([]byte{0xAB}, 100)
	parts := SplitForLink(frame, 30)
	if len(parts) != 4 {
		t.Fatalf("parts: %d", len(parts))
	}
	if !bytes.Equal(bytes.Join(parts, nil), frame) {
		t.Fatal("split lost bytes")
	}
	if parts := SplitForLink(frame, 0); len(parts) != 1 {
		t.Fatal("zero max payload must keep the frame whole")
	}
}

func TestParameterRoundTrip(t *testing.T) {
	body := EncodeParameters(
		Parameter{ID: 1, Value: StringParam("hello")},
		Parameter{ID: 2, Value: u16be(0x1234)},
		Parameter{ID: 1, Value: StringParam("again")},
	)
	params, err := DecodeParameters(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(params) != 3 {
		t.Fatalf("params: %d", len(params))
	}
	if ParamString(params[0].Value) != "hello" || ParamString(params[2].Value) != "again" {
		t.Fatalf("strings: %q %q", params[0].Value, params[2].Value)
	}
	if binary.BigEndian.Uint16(params[1].Value) != 0x1234 {
		t.Fatal("u16 param")
	}
	if got := U16ListParam(U16List(1, 2, 0x5703)); len(got) != 3 || got[2] != 0x5703 {
		t.Fatal("u16 list round trip")
	}
	if _, err := DecodeParameters([]byte{0x00, 0x02}); err == nil {
		t.Fatal("truncated parameters must fail")
	}
}

func TestCarPlayStartSessionBody(t *testing.T) {
	body := CarPlayStartSession("MyAP", "secret", 6, []string{"192.168.50.1"}, 2, 7000, "device-1", "pk-hex", "950.7.1")
	params, err := DecodeParameters(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(params) != 5 {
		t.Fatalf("params: %d", len(params))
	}
	if params[0].ID != ParamGroupWireless {
		t.Fatalf("first param id %d", params[0].ID)
	}
	wireless, err := DecodeParameters(params[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	if ParamString(wireless[0].Value) != "MyAP" || ParamString(wireless[1].Value) != "secret" {
		t.Fatalf("ssid/passphrase: %q %q", wireless[0].Value, wireless[1].Value)
	}
	if wireless[2].Value[0] != 6 {
		t.Fatal("channel")
	}
	if params[2].ID != 3 || ParamString(params[2].Value) != "device-1" {
		t.Fatalf("device id: %+v", params[2])
	}
	if binary.BigEndian.Uint32(params[1].Value) != 7000 {
		t.Fatal("airplay port")
	}
	if avail, err := ParseWirelessCarPlayAvailability(EncodeParameters(Parameter{ID: 0, Value: []byte{1}})); err != nil || !avail {
		t.Fatalf("availability parse: %v %v", avail, err)
	}
}

func TestSessionEndToEndWirelessControl(t *testing.T) {
	acc, phone := pipePair()

	// Shared MFi credential: the accessory signs, the fake phone verifies.
	mfiKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDER, err := makeSelfSignedCert(mfiKey)
	if err != nil {
		t.Fatal(err)
	}
	mfi := &LocalMfiAuth{Private: mfiKey, CertDER: certDER}

	var accLog []string
	session, err := OpenSession(acc, SessionConfig{}, func(m string) { accLog = append(accLog, m) })
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	fake := newFakePhone(t, phone, mfiKey)
	fake.trace = true

	identification := IdentificationInfo{
		Name:            "WheelPlay",
		Model:           "WheelPlay",
		Manufacturer:    "NIO",
		SerialNumber:    "SN001",
		FirmwareVersion: "1.0",
		HardwareVersion: "1.0",
		BluetoothMac:    "AA:BB:CC:DD:EE:FF",
		WirelessSSID:    "Hotspot",
	}
	endpoint := &WirelessCarPlayEndpoint{
		SSID: "Hotspot", Passphrase: "secret", Channel: 6,
		IPAddresses:  []string{"192.168.50.1"},
		SecurityType: 2, AirPlayPort: 7000,
		DeviceID: "device-1", PublicKey: "pk-hex", SourceVersion: "950.7.1",
	}
	if err := endpoint.Validate(); err != nil {
		t.Fatal(err)
	}

	done := make(chan ControlResult, 1)
	go func() {
		done <- RunWirelessControl(session, identification, mfi, endpoint, 30*time.Second, ControlCallbacks{})
	}()

	var startFrame *CsmFrame
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		fake.pump()
		if f := fake.waitFor(MsgCarPlayStartSession, 200*time.Millisecond); f != nil {
			startFrame = f
			break
		}
	}
	if startFrame == nil {
		fake.stream.mu.Lock()
		inboxN := len(fake.stream.inbox)
		fake.stream.mu.Unlock()
		t.Logf("accessory log: %v", accLog)
		t.Logf("phone engine state=%v dead=%v negotiated=%v inbox=%d rxbuf=%d",
			fake.engine.state, fake.engine.dead, fake.engine.Negotiated(), inboxN, len(fake.engine.rxBuffer))
		t.Fatalf("0x4301 never sent; phone log: %v", fake.logLines)
	}
	params, err := DecodeParameters(startFrame.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(params) < 4 {
		t.Fatalf("0x4301 params: %d", len(params))
	}
	wireless, _ := DecodeParameters(params[0].Value)
	if ParamString(wireless[0].Value) != "Hotspot" {
		t.Fatalf("ssid: %q", wireless[0].Value)
	}
	if binary.BigEndian.Uint32(params[1].Value) != 7000 {
		t.Fatal("airplay port mismatch")
	}
	select {
	case result := <-done:
		if result.Error != nil {
			t.Fatalf("control loop ended with error: %v", result.Error)
		}
		if result.CarPlayStartSessionSent != 1 {
			t.Fatalf("start sessions sent: %d", result.CarPlayStartSessionSent)
		}
		if result.WiFiConfigurationsSent < 1 {
			t.Fatalf("wifi configurations sent: %d", result.WiFiConfigurationsSent)
		}
	default:
		// Still running is fine; the protocol steps were exercised.
	}
}

func TestDeferredStartKeepsWiFiControlAliveAndUsesExistingLink(t *testing.T) {
	acc, phone := pipePair()
	mfiKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDER, err := makeSelfSignedCert(mfiKey)
	if err != nil {
		t.Fatal(err)
	}
	session, err := OpenSession(acc, SessionConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	fake := newFakePhone(t, phone, mfiKey)
	var allowed atomic.Bool
	var starts atomic.Int32
	var revision atomic.Uint64
	done := make(chan ControlResult, 1)
	go func() {
		done <- RunWirelessControl(session, IdentificationInfo{
			Name: "WheelPlay", Model: "WheelPlay", Manufacturer: "NIO", SerialNumber: "SN001",
			FirmwareVersion: "1.0", HardwareVersion: "1.0", BluetoothMac: "AA:BB:CC:DD:EE:FF",
		}, &LocalMfiAuth{Private: mfiKey, CertDER: certDER}, &WirelessCarPlayEndpoint{
			SSID: "Hotspot", Passphrase: "secret", Channel: 6, SecurityType: 2,
			IPAddresses: []string{"192.168.50.1"}, AirPlayPort: 7000,
			DeviceID: "device", PublicKey: "key", SourceVersion: "950.7.1",
		}, 5*time.Second, ControlCallbacks{
			StartSessionAllowed:  allowed.Load,
			StartSessionRevision: revision.Load,
			BeforeStartSession:   func() error { starts.Add(1); return nil },
		})
	}()
	if fake.waitFor(MsgAccessoryWiFiConfiguration, 5*time.Second) == nil {
		t.Fatal("Wi-Fi credentials were not sent while video was deferred")
	}
	// Waiting for a browser must not send 0x4301 or block incoming requests.
	if fake.waitFor(MsgCarPlayStartSession, 1200*time.Millisecond) != nil || starts.Load() != 0 {
		t.Fatal("video started before the browser requested it")
	}
	fake.send(MsgRequestAccessoryWiFiConfig, nil)
	if fake.waitFor(MsgAccessoryWiFiConfiguration, time.Second) == nil {
		t.Fatal("Wi-Fi requests stopped being serviced while waiting for the browser")
	}
	select {
	case result := <-done:
		t.Fatalf("waiting for a browser ended the control loop: %+v", result)
	default:
	}
	// No new availability message or Bluetooth connection is needed.
	revision.Add(1)
	allowed.Store(true)
	if fake.waitFor(MsgCarPlayStartSession, 2*time.Second) == nil {
		t.Fatal("browser request did not release the deferred 0x4301")
	}
	if starts.Load() != 1 {
		t.Fatalf("startup callback count = %d", starts.Load())
	}
	allowed.Store(false)
	time.Sleep(150 * time.Millisecond)
	revision.Add(1)
	allowed.Store(true)
	if fake.waitFor(MsgCarPlayStartSession, 2*time.Second) == nil || starts.Load() != 2 {
		t.Fatal("resuming video did not send a fresh 0x4301 over the existing control link")
	}
	session.Close()
	select {
	case result := <-done:
		if result.CarPlayStartSessionSent != 2 || result.WiFiConfigurationsSent < 2 {
			t.Fatalf("unexpected control result: %+v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("control loop did not stop when the session closed")
	}
}

func TestBluetoothResponderSendsSynAfterPeerMarker(t *testing.T) {
	stream, peer := pipePair()
	engine := NewLinkEngine(WirelessLinkConfig(), stream)
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	// Drain the local marker; the peer marker starts Bluetooth synchronization.
	if _, err := peer.Recv(64, time.Second); err != nil {
		t.Fatal(err)
	}
	engine.HandleInput(IAP2Marker)

	frame, err := peer.Recv(128, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) < 10 || frame[0] != linkStartHigh || frame[1] != linkStartLow || frame[4]&controlSync == 0 {
		t.Fatalf("peer marker must trigger an iAP2 SYN, got %x", frame)
	}
	peerSyn := engine.buildFrame(controlSync, 0, 100, 0, engine.localSync.encode())
	engine.HandleInput(peerSyn)
	response, err := peer.Recv(128, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(response) != 9 || response[4]&controlAck == 0 || response[4]&controlSync != 0 {
		t.Fatalf("peer SYN must receive a payloadless ACK, got %x", response)
	}
	if engine.Negotiated() {
		t.Fatal("link must wait until the peer acknowledges our SYN")
	}
	peerAck := engine.buildFrame(controlAck, 0, 100, initialSequence, nil)
	engine.HandleInput(peerAck)
	if !engine.Negotiated() {
		t.Fatal("link must become normal after the peer ACKs our SYN")
	}
}

func TestHandlePayloadlessAcknowledgement(t *testing.T) {
	stream, _ := pipePair()
	engine := NewLinkEngine(WirelessLinkConfig(), stream)
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	frame := []byte{linkStartHigh, linkStartLow, 0, 9, controlAck, 0, 0, 0, 0}
	for _, b := range frame[:8] {
		frame[8] -= b
	}
	engine.HandleInput(append(append([]byte{}, IAP2Marker...), frame...))
	if engine.IsDead() {
		t.Fatalf("payloadless ACK must be accepted: %v", engine.DeadError())
	}
}

// fakePhone simulates the iPhone side: marker → SYN → identification →
// MFi cert/challenge → 0x5702 / 0x4300 requests.
type fakePhone struct {
	t                     *testing.T
	stream                *pipeStream
	engine                *LinkEngine
	framer                *CsmFramer
	cert                  *x509.Certificate
	challenge             []byte
	identificationStarted bool
	trace                 bool
	sent5702              int
	received5703          int
	postAuthMessages      []uint16
	// skipWifiRequest simulates a phone that never sends 0x5702.
	skipWifiRequest bool
	logLines        []string
}

func newFakePhone(t *testing.T, stream *pipeStream, accessoryKey *ecdsa.PrivateKey) *fakePhone {
	t.Helper()
	_ = accessoryKey
	// The phone initiates the SYN over the Bluetooth link (Kotlin:
	// initiateNegotiation=false on the accessory side).
	cfg := WirelessLinkConfig()
	cfg.InitiateNegotiation = true
	engine := NewLinkEngine(cfg, stream)
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	return &fakePhone{t: t, stream: stream, engine: engine, framer: &CsmFramer{}}
}

func (f *fakePhone) logf(format string, args ...any) {
	f.logLines = append(f.logLines, sprintf(format, args...))
}

func (f *fakePhone) pump() {
	for {
		data, err := f.stream.Recv(8192, time.Millisecond)
		if err != nil || len(data) == 0 {
			break
		}
		// The engine scans for the peer marker itself.
		f.engine.HandleInput(data)
	}
	// The phone kicks off identification once the link is up.
	if f.engine.Negotiated() && !f.identificationStarted {
		f.identificationStarted = true
		f.send(MsgStartIdentification, nil)
	}
}

func (f *fakePhone) waitFor(id uint16, timeout time.Duration) *CsmFrame {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		f.engine.AdvanceTime(time.Now())
		f.pump()
		for _, ev := range f.engine.TakeEvents() {
			switch ev.Kind {
			case EventData:
				f.framer.Offer(ev.Payload)
			case EventDead:
				f.logf("link dead: %s", ev.DeadReason)
			}
		}
		for _, frame := range f.framer.Drain() {
			f.handle(frame)
			if frame.MessageID == id {
				return &frame
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	return nil
}

func (f *fakePhone) handle(frame CsmFrame) {
	if f.trace {
		f.logf("phone got frame %#x bodylen=%d", frame.MessageID, len(frame.Body))
	}
	switch frame.MessageID {
	case MsgIdentificationInformation:
		params, _ := DecodeParameters(frame.Body)
		if len(params) < 10 {
			f.t.Fatalf("identification too short: %d params", len(params))
		}
		if ParamString(params[0].Value) != "WheelPlay" {
			f.t.Fatalf("identification name: %q", params[0].Value)
		}
		f.send(MsgIdentificationAccepted, nil)
		f.send(MsgRequestAuthCertificate, nil)
	case MsgAuthCertificate:
		params, _ := DecodeParameters(frame.Body)
		cert, err := x509.ParseCertificate(params[0].Value)
		if err != nil {
			f.t.Fatalf("accessory certificate invalid: %v", err)
		}
		f.cert = cert
		challenge := make([]byte, 32)
		if _, err := rand.Read(challenge); err != nil {
			f.t.Fatal(err)
		}
		f.challenge = challenge
		f.send(MsgRequestAuthChallenge, EncodeParameters(Parameter{ID: 0, Value: challenge}))
	case MsgAuthResponse:
		params, _ := DecodeParameters(frame.Body)
		sig := params[0].Value
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if ecdsa.Verify(f.cert.PublicKey.(*ecdsa.PublicKey), f.challenge, r, s) {
			f.send(MsgAuthSucceeded, nil)
			// Drive the wireless requests.
			if !f.skipWifiRequest {
				f.send(MsgRequestAccessoryWiFiConfig, nil)
				f.sent5702++
			}
			f.send(MsgCarPlayAvailability, EncodeParameters(
				Parameter{ID: ParamGroupWireless, Value: EncodeParameters(Parameter{ID: 0, Value: []byte{1}})},
			))
			for _, id := range f.postAuthMessages {
				f.send(id, nil)
			}
		} else {
			f.send(MsgAuthFailed, nil)
		}
	case MsgAccessoryWiFiConfiguration:
		f.received5703++
	}
}

func (f *fakePhone) send(id uint16, body []byte) {
	if f.trace {
		f.logf("phone sends %#x", id)
	}
	frame := EncodeFrame(id, body)
	for _, chunk := range SplitForLink(frame, f.engine.PeerMaxControlPayloadBytes()) {
		if err := f.engine.Send(chunk); err != nil {
			f.t.Fatal(err)
		}
	}
}

func makeSelfSignedCert(key *ecdsa.PrivateKey) ([]byte, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fake-mfi"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
}

func TestLoadLocalMfiPreservesPKCS7CertificatePayload(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDER, err := makeSelfSignedCert(key)
	if err != nil {
		t.Fatal(err)
	}
	der := func(tag byte, content []byte) []byte {
		out := []byte{tag}
		if len(content) < 128 {
			out = append(out, byte(len(content)))
		} else {
			var encoded [4]byte
			i := len(encoded)
			for n := len(content); n > 0; n >>= 8 {
				i--
				encoded[i] = byte(n)
			}
			out = append(out, 0x80|byte(len(encoded)-i))
			out = append(out, encoded[i:]...)
		}
		return append(out, content...)
	}
	oidData, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1})
	oidSignedData, _ := asn1.Marshal(pkcs7SignedDataOID)
	innerContentInfo := der(0x30, oidData)
	signedContent := append([]byte{0x02, 0x01, 0x01}, der(0x31, nil)...)
	signedContent = append(signedContent, innerContentInfo...)
	signedContent = append(signedContent, der(0xa0, certDER)...)
	signedContent = append(signedContent, der(0x31, nil)...)
	signedDER := der(0x30, signedContent)
	p7b := der(0x30, append(append([]byte{}, oidSignedData...), der(0xa0, signedDER)...))
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	local, err := LoadLocalMfi(pkcs8, p7b)
	if err != nil {
		t.Fatalf("load PKCS#7 MFi asset: %v", err)
	}
	got, err := local.ReadCertificate(1024)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, p7b) {
		t.Fatal("MFi certificate wire payload was normalized instead of preserved")
	}
}
