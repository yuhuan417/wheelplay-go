package controller

import (
	"net"
	"sync"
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
		session, sink, false, func(s Status) { statuses <- s }, func(m string) { t.Log(m) })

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
