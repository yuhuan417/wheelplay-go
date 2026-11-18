package airplay

import (
	"fmt"
	"net"
	"sync"
)

// Listener is the AirPlay RTSP accept loop (CarPlayVpnService.kt): a plain
// TCP listener on the hotspot address; one Session per connection.
type Listener struct {
	cfg      *Config
	identity *Identity
	pairings *PairingStore
	mfi      MfiAuthenticator
	listener SessionListener
	media    MediaHandler
	logger   func(string)

	mu       sync.Mutex
	ln       net.Listener
	sessions map[*Session]struct{}
	closed   bool
}

// NewListener builds the AirPlay listener.
func NewListener(cfg *Config, identity *Identity, pairings *PairingStore, mfi MfiAuthenticator, listener SessionListener, media MediaHandler, logger func(string)) *Listener {
	if logger == nil {
		logger = func(string) {}
	}
	return &Listener{
		cfg:      cfg,
		identity: identity,
		pairings: pairings,
		mfi:      mfi,
		listener: listener,
		media:    media,
		logger:   logger,
		sessions: make(map[*Session]struct{}),
	}
}

// Listen binds synchronously so CarPlay StartSession can be sent only after
// the advertised RTSP endpoint is ready. Serve reuses this listener.
func (l *Listener) Listen(bind net.IP, port int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return fmt.Errorf("airplay listener closed")
	}
	if l.ln != nil {
		return nil
	}
	addr := &net.TCPAddr{IP: bind, Port: port}
	ln, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return fmt.Errorf("airplay listen: %w", err)
	}
	l.ln = ln
	return nil
}

// Serve binds the address (unless already listening) and accepts until Close.
func (l *Listener) Serve(bind net.IP, port int) error {
	if err := l.Listen(bind, port); err != nil {
		return err
	}
	l.mu.Lock()
	ln := l.ln
	l.mu.Unlock()
	l.logger(fmt.Sprintf("airplay listening on %s:%d", bind, port))
	for {
		conn, err := ln.Accept()
		if err != nil {
			l.mu.Lock()
			closed := l.closed
			l.mu.Unlock()
			if !closed {
				l.logger("airplay accept: " + err.Error())
			}
			return err
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
		}
		l.logger(fmt.Sprintf("airplay tcp accepted from %s", conn.RemoteAddr()))
		session := NewSession(conn, l.cfg, l.identity, l.pairings, l.mfi, l.listener, l.media, l.logger)
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			_ = conn.Close()
			return nil
		}
		l.sessions[session] = struct{}{}
		l.mu.Unlock()
		l.listener.OnTCPAccepted(session)
		go func() {
			defer func() {
				l.mu.Lock()
				delete(l.sessions, session)
				l.mu.Unlock()
			}()
			session.Start()
		}()
	}
}

// ActiveSessions reports the number of live sessions.
func (l *Listener) ActiveSessions() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sessions)
}

// Close shuts the listener and all live sessions down.
func (l *Listener) Close() {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	ln := l.ln
	sessions := l.sessions
	l.sessions = make(map[*Session]struct{})
	l.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for s := range sessions {
		s.Close()
	}
}
