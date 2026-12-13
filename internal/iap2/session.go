package iap2

import (
	"fmt"
	"sync"
	"time"
)

// Iap2Session is the facade over one link engine + CSM channel
// (Iap2Session.kt). It runs the worker loop that pumps the transport, drives
// link timers and dispatches events.
const (
	defaultSendTimeout   = 5 * time.Second
	linkWorkerPollPeriod = 100 * time.Millisecond
	linkRecvChunkBytes   = 8192
	linkRecvPollTimeout  = 100 * time.Millisecond
)

// SessionConfig selects the transport profile.
type SessionConfig struct {
	// Tunnel selects the Wi-Fi data-stream profile (accessory-initiated SYN,
	// zero acknowledgements); otherwise the Bluetooth RFCOMM profile.
	Tunnel bool
}

// Iap2Session exposes control-session send/recv plus file transfer.
type Iap2Session struct {
	link   *LinkEngine
	csm    *CsmChannel
	stream DuplexStream
	stop   chan struct{}
	once   sync.Once
	logger func(string)
}

// OpenSession builds a session over a byte transport.
func OpenSession(stream DuplexStream, cfg SessionConfig, logger func(string)) (*Iap2Session, error) {
	if logger == nil {
		logger = func(string) {}
	}
	var linkCfg LinkConfig
	if cfg.Tunnel {
		linkCfg = TunnelLinkConfig()
	} else {
		linkCfg = WirelessLinkConfig()
	}
	link := NewLinkEngine(linkCfg, stream)
	session := &Iap2Session{
		link:   link,
		csm:    NewCsmChannel(link),
		stream: stream,
		stop:   make(chan struct{}),
		logger: logger,
	}
	if err := link.Start(); err != nil {
		return nil, err
	}
	go session.run()
	return session, nil
}

// run is the worker loop (Iap2LinkChannel.kt): pump transport input into the
// link engine, advance timers, drain events into the CSM queues.
func (s *Iap2Session) run() {
	ticker := time.NewTicker(linkWorkerPollPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		default:
		}
		data, err := s.stream.Recv(linkRecvChunkBytes, linkRecvPollTimeout)
		if err != nil {
			// Peer EOF or transport failure: mark the link dead.
			s.link.HandleInput(nil)
			s.link.Close()
			s.logger("iap2 transport ended: " + err.Error())
			return
		}
		if len(data) > 0 {
			s.link.HandleInput(data)
		}
		s.link.AdvanceTime(time.Now())
		for _, ev := range s.link.TakeEvents() {
			switch ev.Kind {
			case EventData:
				s.csm.Ingest(ev.Payload)
			case EventFileTransfer:
				s.csm.IngestFileTransfer(ev.Payload)
			case EventDead:
				s.logger("iap2 link dead: " + ev.DeadReason)
				s.link.Close()
				return
			case EventNegotiated:
				s.logger(fmt.Sprintf("iap2 link negotiated, control payload max %d bytes", s.link.PeerMaxControlPayloadBytes()))
			}
		}
	}
}

// AwaitReady blocks until the link reaches NORMAL state or the timeout elapses.
func (s *Iap2Session) AwaitReady(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if s.link.Negotiated() {
			return true
		}
		if s.link.IsDead() {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// Send transmits one control-session message.
func (s *Iap2Session) Send(id uint16, body []byte) error {
	return s.csm.Send(id, body)
}

// Recv waits for the next control-session frame.
func (s *Iap2Session) Recv(timeout time.Duration) (*CsmFrame, error) {
	return s.csm.Recv(timeout)
}

// SendFileTransfer sends a raw session-12 packet.
func (s *Iap2Session) SendFileTransfer(packet []byte) error {
	return s.csm.SendFileTransfer(packet)
}

// RecvFileTransfer waits for a session-12 packet.
func (s *Iap2Session) RecvFileTransfer(timeout time.Duration) ([]byte, error) {
	return s.csm.RecvFileTransfer(timeout)
}

// FileTransferSupported reports whether the peer advertised session 12.
func (s *Iap2Session) FileTransferSupported() bool { return s.csm.FileTransferSupported() }

// Link exposes the underlying engine (for tests and diagnostics).
func (s *Iap2Session) Link() *LinkEngine { return s.link }

// Close terminates the session.
func (s *Iap2Session) Close() {
	s.once.Do(func() {
		close(s.stop)
		_ = s.stream.Close()
		s.link.Close()
	})
}
