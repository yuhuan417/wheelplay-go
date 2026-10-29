package iap2

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"sync"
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
	logLines              []string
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
			f.send(MsgRequestAccessoryWiFiConfig, nil)
			f.send(MsgCarPlayAvailability, EncodeParameters(
				Parameter{ID: ParamGroupWireless, Value: EncodeParameters(Parameter{ID: 0, Value: []byte{1}})},
			))
			f.sent5702++
		} else {
			f.send(MsgAuthFailed, nil)
		}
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
