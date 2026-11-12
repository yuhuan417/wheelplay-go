package airplay

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"wheelplay-go/internal/bplist"
)

// SessionListener mirrors AirPlaySessionListener.kt.
type SessionListener interface {
	OnTCPAccepted(s *Session)
	OnSessionActive(s *Session)
	OnSessionEnded(s *Session)
	OnVideoFrameRendered(s *Session)
	OnTransportError(message string)
	OnDeviceInfo(s *Session, info DeviceInfo)
	OnHostUiRequested(s *Session)
	OnCommand(s *Session, typ string, params *bplist.Dict)
	OnDebugLog(message string)
}

// DeviceInfo carries the phone's self-reported identity.
type DeviceInfo struct {
	Name          string
	DeviceID      string
	WifiMac       string
	Model         string
	OsVersion     string
	SourceVersion string
}

// Session is one RTSP control connection from the phone (AirPlaySession.kt).
type Session struct {
	id       string
	conn     net.Conn
	cfg      *Config
	identity *Identity
	pairings *PairingStore
	mfi      MfiAuthenticator
	listener SessionListener
	media    MediaHandler
	logger   func(string)

	mu            sync.Mutex
	sharedSecret  []byte
	pairSetup     *PairSetup
	pairVerify    *PairVerify
	controlRead   *ControlCipher
	controlWrite  *ControlCipher
	eventRead     *ControlCipher
	eventWrite    *ControlCipher
	eventConn     net.Conn
	eventReady    bool
	eventCseq     int
	pendingNight  *bool
	screenConnIDs map[int]string
	device        DeviceInfo
	ntp           *NtpClock
	eventLn       net.Listener
	keepaliveConn *net.UDPConn
	closed        bool
	videoRendered bool
	closeOnce     sync.Once
	sendLock      sync.Mutex
}

// NewSession wraps an accepted control connection.
func NewSession(conn net.Conn, cfg *Config, identity *Identity, pairings *PairingStore, mfi MfiAuthenticator, listener SessionListener, media MediaHandler, logger func(string)) *Session {
	if logger == nil {
		logger = func(string) {}
	}
	return &Session{
		id:            fmt.Sprintf("airplay-%p", conn),
		conn:          conn,
		cfg:           cfg,
		identity:      identity,
		pairings:      pairings,
		mfi:           mfi,
		listener:      listener,
		media:         media,
		logger:        logger,
		screenConnIDs: make(map[int]string),
	}
}

// ID returns the session identifier.
func (s *Session) ID() string { return s.id }

// Config returns the accessory configuration.
func (s *Session) Config() *Config { return s.cfg }

// SharedSecret returns the pair-verify shared secret once verified.
func (s *Session) SharedSecret() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sharedSecret
}

// ScreenConnectionID returns the stream connection id for a screen type.
func (s *Session) ScreenConnectionID(streamType int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.screenConnIDs[streamType]
}

// Ntp exposes the session clock.
func (s *Session) Ntp() *NtpClock {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ntp
}

// Start runs the control loop on the caller's goroutine.
func (s *Session) Start() {
	if tc, ok := s.conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
	}
	defer s.Close()
	buf := make([]byte, readChunkSize)
	var parseBuf []byte
	for {
		n, err := s.conn.Read(buf)
		if n > 0 {
			var plain []byte
			s.mu.Lock()
			cipher := s.controlRead
			s.mu.Unlock()
			if cipher != nil {
				plain, err = cipher.Offer(buf[:n])
				if err != nil {
					s.logger("control decrypt failed: " + err.Error())
					return
				}
			} else {
				plain = append([]byte{}, buf[:n]...)
			}
			parseBuf = append(parseBuf, plain...)
			for {
				req, consumed, perr := ParseRequest(parseBuf)
				if perr != nil {
					s.logger("rtsp parse error: " + perr.Error())
					return
				}
				if req == nil {
					break
				}
				parseBuf = parseBuf[consumed:]
				if !s.handle(req) {
					return
				}
			}
			if len(parseBuf) > 0 {
				parseBuf = append([]byte{}, parseBuf...)
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.logger("control read: " + err.Error())
			}
			return
		}
	}
}

const readChunkSize = 16 * 1024

// handle dispatches one RTSP request; false terminates the session.
func (s *Session) handle(req *Request) bool {
	method := req.Method
	path := ""
	if len(req.Path) > 0 {
		path = req.Path
	}
	s.logger(fmt.Sprintf("airplay rtsp: %s %s", method, path))
	lowerPath := lower(path)
	switch {
	case method == "SETUP":
		return s.handleSetup(req)
	case method == "RECORD":
		s.listener.OnSessionActive(s)
		s.writeResponse(req, 200, "")
	case method == "TEARDOWN":
		s.handleTeardown(req)
	case endsWith(lowerPath, "/pair-setup"):
		s.handlePairSetup(req)
	case endsWith(lowerPath, "/pair-verify"):
		return s.handlePairVerify(req)
	case endsWith(lowerPath, "/auth-setup"):
		s.handleAuthSetup(req)
	case endsWith(lowerPath, "/info"):
		s.handleInfo(req)
	case method == "POST" && endsWith(lowerPath, "/command"):
		s.handleCommand(req)
	case method == "POST" && endsWith(lowerPath, "/feedback"):
		s.handleFeedback(req)
	default:
		s.writeResponse(req, 200, "")
	}
	return true
}

func endsWith(s, suffix string) bool {
	return len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix
}

func lower(s string) string {
	out := []byte(s)
	for i := range out {
		if out[i] >= 'A' && out[i] <= 'Z' {
			out[i] += 32
		}
	}
	return string(out)
}

func (s *Session) writeResponse(req *Request, status int, contentType string, body ...[]byte) {
	var payload []byte
	if len(body) > 0 {
		payload = body[0]
	}
	resp := BuildResponse(req, status, StatusText(status), contentType, payload)
	s.mu.Lock()
	writeCipher := s.controlWrite
	s.mu.Unlock()
	if writeCipher != nil {
		_ = writeCipher.Seal(s.conn, resp)
	} else {
		_, _ = s.conn.Write(resp)
	}
	s.media.OnSetupResponseSent(s)
}

// handleSetup negotiates the session or one stream.
func (s *Session) handleSetup(req *Request) bool {
	if len(req.Body) == 0 {
		s.writeResponse(req, 400, "")
		return true
	}
	v, err := bplist.Decode(req.Body)
	if err != nil {
		s.logger("setup body: " + err.Error())
		s.writeResponse(req, 400, "")
		return true
	}
	body, ok := v.(*bplist.Dict)
	if !ok {
		s.writeResponse(req, 400, "")
		return true
	}
	streams := body.Array("streams")
	if len(streams) == 0 {
		return s.handleSessionSetup(req, body)
	}
	respStreams := make([]any, 0, len(streams))
	for _, raw := range streams {
		entry, ok := raw.(*bplist.Dict)
		if !ok {
			continue
		}
		streamType := int(entry.Uint("type"))
		s.logger(fmt.Sprintf("airplay setup stream type=%d audioType=%q audioFormat=0x%x",
			streamType, entry.String("audioType"), entry.Uint("audioFormat")))
		switch streamType {
		case StreamScreenMain, StreamScreenCluster:
			port, ok2 := s.media.OnScreen(s, streamType, entry)
			if !ok2 {
				s.writeResponse(req, 500, "")
				return true
			}
			if connID := unsignedPlistDecimal(entry, "streamConnectionID"); connID != "" {
				s.mu.Lock()
				s.screenConnIDs[streamType] = connID
				s.mu.Unlock()
			}
			rd := bplist.NewDict()
			rd.Set("type", uint64(streamType))
			rd.Set("dataPort", uint64(port))
			respStreams = append(respStreams, rd)
		case StreamAudioMain, StreamAudioAlt, StreamAudioHQ:
			resp, ok2 := s.media.OnAudio(s, streamType, entry)
			if !ok2 {
				s.writeResponse(req, 500, "")
				return true
			}
			respStreams = append(respStreams, resp)
		case StreamData:
			resp, ok2 := s.media.OnDataStream(s, entry)
			if !ok2 {
				s.writeResponse(req, 500, "")
				return true
			}
			respStreams = append(respStreams, resp)
		default:
			// Unknown stream types are accepted with an empty entry.
			rd := bplist.NewDict()
			rd.Set("type", uint64(streamType))
			respStreams = append(respStreams, rd)
		}
	}
	resp := bplist.NewDict()
	resp.Set("streams", respStreams)
	out, err := bplist.Encode(resp)
	if err != nil {
		s.writeResponse(req, 500, "")
		return true
	}
	s.writeResponse(req, 200, ContentTypeBinaryPlist, out)
	return true
}

// handleSessionSetup allocates timing/event/keepalive endpoints.
func (s *Session) handleSessionSetup(req *Request, body *bplist.Dict) bool {
	info := DeviceInfo{
		Name:          body.String("name"),
		DeviceID:      body.String("deviceID"),
		WifiMac:       lower(body.String("macAddress")),
		Model:         body.String("model"),
		OsVersion:     body.String("osVersion"),
		SourceVersion: body.String("sourceVersion"),
	}
	s.mu.Lock()
	s.device = info
	timingPort := int(body.Uint("timingPort"))
	keepAlive := body.Bool("keepAliveLowPower") || body.Uint("keepAliveLowPower") == 1
	s.mu.Unlock()
	s.listener.OnDeviceInfo(s, info)

	ntp, err := NewNtpClock()
	if err != nil {
		s.logger("ntp bind: " + err.Error())
		s.writeResponse(req, 500, "")
		return true
	}
	s.mu.Lock()
	s.ntp = ntp
	s.mu.Unlock()

	eventLn, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv6unspecified})
	if err != nil {
		ntp.Close()
		s.writeResponse(req, 500, "")
		return true
	}
	eventPort := eventLn.Addr().(*net.TCPAddr).Port
	s.mu.Lock()
	s.eventLn = eventLn
	s.mu.Unlock()
	go s.acceptEvent(eventLn)

	resp := bplist.NewDict()
	resp.Set("timingPort", uint64(ntp.Port()))
	resp.Set("eventPort", uint64(eventPort))
	if keepAlive {
		ka, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified})
		if err == nil {
			s.mu.Lock()
			s.keepaliveConn = ka
			s.mu.Unlock()
			resp.Set("keepAlivePort", uint64(ka.LocalAddr().(*net.UDPAddr).Port))
			go drainKeepalive(ka)
		}
	}
	features := []any{"iAPChannel", "viewAreas"}
	if s.cfg.Hevc {
		features = []any{"hevc", "iAPChannel", "viewAreas"}
	}
	if s.cfg.Cluster != nil {
		features = append(features, "altScreen")
	}
	resp.Set("enabledFeatures", features)
	if timingPort > 0 {
		ntp.Start(&net.UDPAddr{IP: net.IPv6unspecified, Port: timingPort})
	}
	out, err := bplist.Encode(resp)
	if err != nil {
		s.writeResponse(req, 500, "")
		return true
	}
	s.writeResponse(req, 200, ContentTypeBinaryPlist, out)
	return true
}

func drainKeepalive(conn *net.UDPConn) {
	buf := make([]byte, 512)
	for {
		if _, err := conn.Read(buf); err != nil {
			return
		}
	}
}

func (s *Session) acceptEvent(ln net.Listener) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	shared := s.SharedSecret()
	if shared == nil {
		s.logger("event connection refused: no shared secret")
		_ = conn.Close()
		s.Close()
		return
	}
	writeKey, err := DeriveKey(shared, EventsSalt, EventsWriteKey)
	if err != nil {
		return
	}
	readKey, err := DeriveKey(shared, EventsSalt, EventsReadKey)
	if err != nil {
		return
	}
	eventWrite, err := NewControlCipher(writeKey)
	if err != nil {
		return
	}
	eventRead, err := NewControlCipher(readKey)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.eventConn = conn
	s.eventWrite = eventWrite
	s.eventRead = eventRead
	pending := s.pendingNight
	s.pendingNight = nil
	s.eventReady = true
	s.mu.Unlock()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if pending != nil {
		_ = s.SetNightMode(*pending)
	}
	s.runEventRead(conn, eventRead)
}

func (s *Session) runEventRead(conn net.Conn, reader *ControlCipher) {
	defer func() {
		s.logger("event channel ended")
		s.Close()
	}()
	buf := make([]byte, readChunkSize)
	var parseBuf []byte
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			plain, derr := reader.Offer(buf[:n])
			if derr != nil {
				s.logger("event decrypt failed: " + derr.Error())
				return
			}
			parseBuf = append(parseBuf, plain...)
			for {
				req, consumed, perr := ParseRequest(parseBuf)
				if perr != nil {
					return
				}
				if req == nil {
					break
				}
				parseBuf = parseBuf[consumed:]
				if len(req.Method) >= 4 && (req.Method[:4] == "RTSP" || req.Method[:4] == "HTTP") {
					// Response to our own command; skip.
					continue
				}
				resp := BuildResponse(req, 200, StatusText(200), "", nil)
				s.mu.Lock()
				writer := s.eventWrite
				s.mu.Unlock()
				if writer != nil {
					s.sendLock.Lock()
					_ = writer.Seal(conn, resp)
					s.sendLock.Unlock()
				}
			}
			if len(parseBuf) > 0 {
				parseBuf = append([]byte{}, parseBuf...)
			}
		}
		if err != nil {
			s.logger("event channel read ended: " + err.Error())
			return
		}
	}
}

// SendEventCommand writes one encrypted event command; returns when written.
func (s *Session) SendEventCommand(typ string, build func(d *bplist.Dict)) error {
	// Event commands share one AEAD nonce counter and CSeq. Serialize the full
	// write so concurrent video recovery, HID, and tunnel commands stay ordered.
	s.sendLock.Lock()
	defer s.sendLock.Unlock()

	d := bplist.NewDict()
	d.Set("type", typ)
	if build != nil {
		build(d)
	}
	out, err := bplist.Encode(d)
	if err != nil {
		return err
	}
	// Wait (bounded) until the event channel is ready, 25 ms polls.
	deadline := time.Now().Add(eventReadyTimeout)
	for {
		s.mu.Lock()
		ready := s.eventReady
		writer := s.eventWrite
		conn := s.eventConn
		cseq := s.eventCseq + 1
		s.mu.Unlock()
		if !ready {
			if time.Now().After(deadline) {
				return errors.New("event channel not ready")
			}
			time.Sleep(eventReadyPoll)
			continue
		}
		frame := EventCommand(cseq, out)
		if err := writer.Seal(conn, frame); err != nil {
			s.Close()
			return err
		}
		s.mu.Lock()
		s.eventCseq = cseq
		s.mu.Unlock()
		return nil
	}
}

const (
	eventReadyPoll    = 25 * time.Millisecond
	eventReadyTimeout = 10 * time.Second
)

// SendIapMessage forwards raw iAP2 bytes over the event channel.
func (s *Session) SendIapMessage(data []byte) error {
	return s.SendEventCommand("iAPSendMessage", func(d *bplist.Dict) {
		params := bplist.NewDict()
		params.Set("data", data)
		d.Set("params", params)
	})
}

// SetNightMode queues or sends the night-mode command.
func (s *Session) SetNightMode(night bool) error {
	s.mu.Lock()
	if !s.eventReady {
		s.pendingNight = &night
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	return s.SendEventCommand("setNightMode", func(d *bplist.Dict) {
		params := bplist.NewDict()
		params.Set("nightMode", night)
		d.Set("params", params)
	})
}

// RequestSiri presses or releases the Siri button (action 2 = press, 3 = release).
func (s *Session) RequestSiri(press bool) error {
	action := 3
	if press {
		action = 2
	}
	return s.SendEventCommand("requestSiri", func(d *bplist.Dict) {
		params := bplist.NewDict()
		params.Set("siriAction", uint64(action))
		d.Set("params", params)
	})
}

// SendTouch scales normalized contacts into pixels and sends the HID report.
func (s *Session) SendTouch(contacts []Contact) bool {
	report, err := TouchReport(contacts, s.cfg.Main.WidthPixels, s.cfg.Main.HeightPixels)
	if err != nil {
		return false
	}
	return s.sendHidReport(TouchHidUID, report)
}

// SendKnob sends a knob state followed by the all-zero momentary release.
func (s *Session) SendKnob(selectBtn, home, back bool, x, y, wheel int) bool {
	report := KnobReport(selectBtn, home, back, x, y, wheel)
	if !s.sendHidReport(KnobHidUID, report) {
		return false
	}
	return s.sendHidReport(KnobHidUID, KnobReport(false, false, false, 0, 0, 0))
}

// SendMedia sends a press+release pair for a media key.
func (s *Session) SendMedia(index byte) bool {
	if !s.sendHidReport(MediaHidUID, MediaReport(index)) {
		return false
	}
	return s.sendHidReport(MediaHidUID, MediaReport(0))
}

// SendTelephony sends a press+release pair for a telephony key.
func (s *Session) SendTelephony(index byte) bool {
	if !s.sendHidReport(TelephonyHidUID, TelephonyReport(index)) {
		return false
	}
	return s.sendHidReport(TelephonyHidUID, TelephonyReport(0))
}

func (s *Session) sendHidReport(uid uint64, report []byte) bool {
	err := s.SendEventCommand("hidSendReport", func(d *bplist.Dict) {
		d.Set("uuid", fmtHexUID(uid))
		d.Set("hidReport", report)
	})
	return err == nil
}

// RequestKeyFrame asks the phone to re-emit an IDR frame.
func (s *Session) RequestKeyFrame() error {
	return s.SendEventCommand("forceKeyFrame", nil)
}

// MarkVideoRendered records the first rendered frame.
func (s *Session) MarkVideoRendered() {
	s.mu.Lock()
	first := !s.videoRendered
	s.videoRendered = true
	s.mu.Unlock()
	if first {
		s.listener.OnVideoFrameRendered(s)
	}
}

func (s *Session) handleTeardown(req *Request) {
	types := []int{}
	if len(req.Body) > 0 {
		if v, err := bplist.Decode(req.Body); err == nil {
			if d, ok := v.(*bplist.Dict); ok {
				for _, raw := range d.Array("streams") {
					if e, ok := raw.(*bplist.Dict); ok {
						types = append(types, int(e.Uint("type")))
					}
				}
			}
		}
	}
	if len(types) == 0 {
		s.media.OnTeardown(s, -1) // all streams of this session
	} else {
		for _, t := range types {
			s.media.OnTeardown(s, t)
		}
	}
	s.writeResponse(req, 200, "")
}

func (s *Session) handlePairSetup(req *Request) {
	s.mu.Lock()
	setup := s.pairSetup
	if setup == nil {
		var err error
		setup, err = NewPairSetup(s.identity, s.pairings)
		if err != nil {
			s.mu.Unlock()
			s.writeResponse(req, 500, "")
			return
		}
		s.pairSetup = setup
	}
	s.mu.Unlock()
	state := byte(0)
	if items, err := tlv8Decode(req.Body); err == nil && len(items[tlv8State]) == 1 {
		state = items[tlv8State][0]
	}
	s.logger(fmt.Sprintf("pair-setup state %d", state))
	out, err := setup.Handle(req.Body)
	if err != nil {
		s.logger("pair-setup: " + err.Error())
		s.writeResponse(req, 500, "")
		return
	}
	if values, err := tlv8Decode(out); err == nil && len(values[tlv8State]) == 1 {
		s.logger(fmt.Sprintf("pair-setup state %d response %d authError=%t",
			state, values[tlv8State][0], len(values[tlv8Error]) != 0))
	}
	if setup.Complete() {
		s.mu.Lock()
		if s.pairSetup == setup {
			s.pairSetup = nil
		}
		s.mu.Unlock()
	}
	s.writeResponse(req, 200, ContentTypePairingTLV8, out)
}

// handlePairVerify returns false when the session must terminate.
func (s *Session) handlePairVerify(req *Request) bool {
	s.mu.Lock()
	verify := s.pairVerify
	if verify == nil {
		var err error
		verify, err = NewPairVerify(s.identity, s.pairings)
		if err != nil {
			s.mu.Unlock()
			s.writeResponse(req, 500, "")
			return true
		}
		s.pairVerify = verify
	}
	s.mu.Unlock()
	state := byte(0)
	if items, err := tlv8Decode(req.Body); err == nil && len(items[tlv8State]) == 1 {
		state = items[tlv8State][0]
	}
	s.logger(fmt.Sprintf("pair-verify state %d", state))
	out, err := verify.Handle(req.Body)
	if err != nil {
		s.logger("pair-verify: " + err.Error())
		s.writeResponse(req, 500, "")
		return true
	}
	if values, err := tlv8Decode(out); err == nil && len(values[tlv8State]) == 1 {
		s.logger(fmt.Sprintf("pair-verify state %d response %d authError=%t",
			state, values[tlv8State][0], len(values[tlv8Error]) != 0))
	}
	s.writeResponse(req, 200, ContentTypePairingTLV8, out)
	if verify.IsVerified() {
		read, write := verify.ControlKeys()
		rc, err1 := NewControlCipher(read)
		wc, err2 := NewControlCipher(write)
		if err1 != nil || err2 != nil {
			return false
		}
		s.mu.Lock()
		s.sharedSecret = append([]byte{}, verify.Shared()...)
		s.controlRead = rc
		s.controlWrite = wc
		if s.pairVerify == verify {
			s.pairVerify = nil
		}
		s.mu.Unlock()
		s.logger("pair-verify complete; control channel encrypted")
	}
	return true
}

func (s *Session) handleAuthSetup(req *Request) {
	out, err := HandleMfiAuthSetup(req.Body, s.mfi)
	if err != nil {
		s.logger("auth-setup: " + err.Error())
		s.writeResponse(req, 400, "")
		return
	}
	s.writeResponse(req, 200, ContentTypeOctetStream, out)
}

func (s *Session) handleInfo(req *Request) {
	if len(req.Body) > 0 {
		if v, err := bplist.Decode(req.Body); err == nil {
			if d, ok := v.(*bplist.Dict); ok {
				s.logger("info request: " + d.String("name") + " " + d.String("model"))
			}
		}
	}
	out, err := BuildInfoPlist(s.cfg)
	if err != nil {
		s.writeResponse(req, 500, "")
		return
	}
	formats := 0
	if s.cfg.AudioEnabled {
		formats = len(buildAudioFormats(s.cfg))
	}
	s.logger(fmt.Sprintf("airplay /info audioEnabled=%t audioFormats=%d", s.cfg.AudioEnabled, formats))
	s.writeResponse(req, 200, ContentTypeBinaryPlist, out)
}

func (s *Session) handleCommand(req *Request) {
	v, err := bplist.Decode(req.Body)
	if err == nil {
		if d, ok := v.(*bplist.Dict); ok {
			typ := d.String("type")
			params, _ := d.Get("params")
			pd, _ := params.(*bplist.Dict)
			if typ == "requestUI" {
				s.listener.OnHostUiRequested(s)
			}
			s.listener.OnCommand(s, typ, pd)
		}
	}
	s.writeResponse(req, 200, "")
}

func (s *Session) handleFeedback(req *Request) {
	feedback := s.media.OnFeedback(s)
	if feedback == nil {
		s.writeResponse(req, 200, "")
		return
	}
	out, err := bplist.Encode(feedback)
	if err != nil {
		s.writeResponse(req, 500, "")
		return
	}
	s.writeResponse(req, 200, ContentTypeBinaryPlist, out)
}

// EventReady reports whether the event channel is established.
func (s *Session) EventReady() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.eventReady
}

// Close tears down everything exactly once.
func (s *Session) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		ntp := s.ntp
		eventLn := s.eventLn
		eventConn := s.eventConn
		keepalive := s.keepaliveConn
		s.mu.Unlock()
		_ = s.conn.Close()
		if eventLn != nil {
			_ = eventLn.Close()
		}
		if eventConn != nil {
			_ = eventConn.Close()
		}
		if keepalive != nil {
			_ = keepalive.Close()
		}
		if ntp != nil {
			ntp.Close()
		}
		s.media.OnSessionClosed(s)
		s.listener.OnSessionEnded(s)
	})
}

// IsClosed reports termination.
func (s *Session) IsClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// ListenerAdapter lets embedders implement only part of SessionListener.
type ListenerAdapter struct {
	OnTCPAcceptedFn    func(s *Session)
	OnSessionActiveFn  func(s *Session)
	OnSessionEndedFn   func(s *Session)
	OnVideoFrameFn     func(s *Session)
	OnTransportErrorFn func(message string)
	OnDeviceInfoFn     func(s *Session, info DeviceInfo)
	OnHostUiFn         func(s *Session)
	OnCommandFn        func(s *Session, typ string, params *bplist.Dict)
	OnDebugLogFn       func(message string)
}

// OnTCPAccepted implements SessionListener.
func (a *ListenerAdapter) OnTCPAccepted(s *Session) {
	if a.OnTCPAcceptedFn != nil {
		a.OnTCPAcceptedFn(s)
	}
}

// OnSessionActive implements SessionListener.
func (a *ListenerAdapter) OnSessionActive(s *Session) {
	if a.OnSessionActiveFn != nil {
		a.OnSessionActiveFn(s)
	}
}

// OnSessionEnded implements SessionListener.
func (a *ListenerAdapter) OnSessionEnded(s *Session) {
	if a.OnSessionEndedFn != nil {
		a.OnSessionEndedFn(s)
	}
}

// OnVideoFrameRendered implements SessionListener.
func (a *ListenerAdapter) OnVideoFrameRendered(s *Session) {
	if a.OnVideoFrameFn != nil {
		a.OnVideoFrameFn(s)
	}
}

// OnTransportError implements SessionListener.
func (a *ListenerAdapter) OnTransportError(message string) {
	if a.OnTransportErrorFn != nil {
		a.OnTransportErrorFn(message)
	}
}

// OnDeviceInfo implements SessionListener.
func (a *ListenerAdapter) OnDeviceInfo(s *Session, info DeviceInfo) {
	if a.OnDeviceInfoFn != nil {
		a.OnDeviceInfoFn(s, info)
	}
}

// OnHostUiRequested implements SessionListener.
func (a *ListenerAdapter) OnHostUiRequested(s *Session) {
	if a.OnHostUiFn != nil {
		a.OnHostUiFn(s)
	}
}

// OnCommand implements SessionListener.
func (a *ListenerAdapter) OnCommand(s *Session, typ string, params *bplist.Dict) {
	if a.OnCommandFn != nil {
		a.OnCommandFn(s, typ, params)
	}
}

// OnDebugLog implements SessionListener.
func (a *ListenerAdapter) OnDebugLog(message string) {
	if a.OnDebugLogFn != nil {
		a.OnDebugLogFn(message)
	}
}
