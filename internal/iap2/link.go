// Package iap2 implements the iAP2 link layer, control-session framing,
// message catalog, identification, the wireless CarPlay control client and
// the MFi authentication client. It is a Go port of WheelPlay's
// transport/ and iap2/ Kotlin sources.
package iap2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Link-layer constants (Iap2LinkEngine.kt).
const (
	linkStartHigh = 0xFF
	linkStartLow  = 0x5A

	controlSync        = 0x80
	controlAck         = 0x40
	controlExtendedAck = 0x20
	controlReset       = 0x10

	initialSequence = 99
	markerResend    = 1000 * time.Millisecond
	syncResend      = 500 * time.Millisecond

	controlSessionID      = 10
	eaSessionID           = 11
	fileTransferSessionID = 12
)

// IAP2Marker is the 6-byte detection marker: FF 55 02 00 EE 10.
var IAP2Marker = []byte{0xFF, 0x55, 0x02, 0x00, 0xEE, 0x10}

// SessionDescriptor advertises one link session.
type SessionDescriptor struct {
	ID      byte
	Kind    byte
	Version byte
}

// SynchronizationPayload is the SYN block layout:
//
//	[0] version=1, [1] maxOutgoing, [2..4) maxLength, [4..6) retransmission
//	timeout ms, [6..8) acknowledgement timeout ms, [8] maxRetransmissions,
//	[9] maxAcknowledgements, then 3-byte session descriptors.
type SynchronizationPayload struct {
	Version                      byte
	MaxOutgoing                  byte
	MaxLength                    uint16
	RetransmissionTimeoutMillis  uint16
	AcknowledgementTimeoutMillis uint16
	MaxRetransmissions           byte
	MaxAcknowledgements          byte
	Sessions                     []SessionDescriptor
}

const syncFixedHeader = 10

func (s *SynchronizationPayload) encode() []byte {
	out := make([]byte, syncFixedHeader, syncFixedHeader+3*len(s.Sessions))
	out[0] = s.Version
	out[1] = s.MaxOutgoing
	binary.BigEndian.PutUint16(out[2:], s.MaxLength)
	binary.BigEndian.PutUint16(out[4:], s.RetransmissionTimeoutMillis)
	binary.BigEndian.PutUint16(out[6:], s.AcknowledgementTimeoutMillis)
	out[8] = s.MaxRetransmissions
	out[9] = s.MaxAcknowledgements
	for _, sd := range s.Sessions {
		out = append(out, sd.ID, sd.Kind, sd.Version)
	}
	return out
}

func decodeSynchronization(payload []byte) (*SynchronizationPayload, error) {
	if len(payload) < syncFixedHeader {
		return nil, errors.New("iap2: short synchronization payload")
	}
	s := &SynchronizationPayload{
		Version:                      payload[0],
		MaxOutgoing:                  payload[1],
		MaxLength:                    binary.BigEndian.Uint16(payload[2:4]),
		RetransmissionTimeoutMillis:  binary.BigEndian.Uint16(payload[4:6]),
		AcknowledgementTimeoutMillis: binary.BigEndian.Uint16(payload[6:8]),
		MaxRetransmissions:           payload[8],
		MaxAcknowledgements:          payload[9],
	}
	rest := payload[syncFixedHeader:]
	for len(rest) >= 3 {
		s.Sessions = append(s.Sessions, SessionDescriptor{ID: rest[0], Kind: rest[1], Version: rest[2]})
		rest = rest[3:]
	}
	return s, nil
}

// LinkConfig tunes the engine (Iap2LinkConfig plus the two factory presets).
type LinkConfig struct {
	MaxOutgoing           byte
	ControlSessionVersion byte
	ZeroAcknowledgements  bool
	InitiateNegotiation   bool
	MaxQueuedPackets      int
	MaxQueuedBytes        int
	MarkerTimeout         time.Duration // time allowed in DETECTING
}

// WirelessLinkConfig is used over Bluetooth RFCOMM (ack/retransmit on).
func WirelessLinkConfig() LinkConfig {
	return LinkConfig{
		MaxOutgoing:           4,
		ControlSessionVersion: 2,
		InitiateNegotiation:   false,
		MaxQueuedPackets:      64,
		MaxQueuedBytes:        1 << 20,
		MarkerTimeout:         15 * time.Second,
	}
}

// TunnelLinkConfig is used over the AirPlay data stream; no per-packet ACKs
// and the accessory initiates the SYN.
func TunnelLinkConfig() LinkConfig {
	return LinkConfig{
		MaxOutgoing:           4,
		ControlSessionVersion: 2,
		ZeroAcknowledgements:  true,
		InitiateNegotiation:   true,
		MaxQueuedPackets:      64,
		MaxQueuedBytes:        1 << 20,
		MarkerTimeout:         15 * time.Second,
	}
}

// DuplexStream is the byte transport under the link engine
// (BlockingDuplexByteStream): Recv returns nil,nil on timeout and an error
// on failure or peer EOF.
type DuplexStream interface {
	Send(data []byte) error
	Recv(maxBytes int, timeout time.Duration) ([]byte, error)
	Close() error
}

// LinkEvent is delivered to the consumer.
type LinkEvent struct {
	Kind       LinkEventKind
	Payload    []byte
	SessionID  byte
	Dead       bool
	DeadReason string
}

// LinkEventKind discriminates link events.
type LinkEventKind int

// Event kinds.
const (
	EventData LinkEventKind = iota
	EventFileTransfer
	EventDead
	EventNegotiated
)

// pendingPacket tracks an unacknowledged data frame.
type pendingPacket struct {
	sequence    byte
	payload     []byte
	sentAt      time.Time
	retransmits int
}

// LinkEngine implements the iAP2 link state machine:
// IDLE → DETECTING (marker) → NEGOTIATING (SYN/ACK) → NORMAL.
type LinkEngine struct {
	cfg    LinkConfig
	stream DuplexStream

	mu          sync.Mutex
	state       linkState
	localSeq    byte
	peerSeq     byte
	localSync   *SynchronizationPayload
	peerSync    *SynchronizationPayload
	unacked     []*pendingPacket
	outbox      [][]byte
	events      []LinkEvent
	dead        error
	closed      bool
	rxBuffer    []byte
	lastTx      time.Time
	lastAckSent byte
	lastAckAt   time.Time
	startedAt   time.Time
}

type linkState int

const (
	stateIdle linkState = iota
	stateDetecting
	stateNegotiating
	stateNormal
	stateDead
)

// NewLinkEngine wires the engine to a transport.
func NewLinkEngine(cfg LinkConfig, stream DuplexStream) *LinkEngine {
	e := &LinkEngine{
		cfg:      cfg,
		stream:   stream,
		localSeq: initialSequence,
	}
	e.localSync = &SynchronizationPayload{
		Version:                      1,
		MaxOutgoing:                  cfg.MaxOutgoing,
		MaxLength:                    0xFFFF,
		RetransmissionTimeoutMillis:  4000,
		AcknowledgementTimeoutMillis: 500,
		MaxRetransmissions:           4,
		MaxAcknowledgements:          3,
		Sessions: []SessionDescriptor{
			{ID: controlSessionID, Kind: 0, Version: cfg.ControlSessionVersion},
			{ID: eaSessionID, Kind: 2, Version: 1},
			{ID: fileTransferSessionID, Kind: 1, Version: 2},
		},
	}
	if cfg.ZeroAcknowledgements {
		e.localSync.RetransmissionTimeoutMillis = 0
		e.localSync.AcknowledgementTimeoutMillis = 0
		e.localSync.MaxRetransmissions = 0
		e.localSync.MaxAcknowledgements = 0
	}
	return e
}

// PeerMaxControlPayloadBytes returns the negotiated per-payload limit minus
// the 10-byte framing overhead (Iap2LinkChannel.kt).
func (e *LinkEngine) PeerMaxControlPayloadBytes() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.peerSync == nil {
		return 0
	}
	return int(e.peerSync.MaxLength) - 10
}

// Negotiated reports whether the link reached NORMAL state.
func (e *LinkEngine) Negotiated() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state == stateNormal
}

// Start sends the marker and, when initiating, the SYN immediately.
func (e *LinkEngine) Start() error {
	if err := e.stream.Send(append([]byte{}, IAP2Marker...)); err != nil {
		return err
	}
	e.mu.Lock()
	e.state = stateDetecting
	e.startedAt = time.Now()
	e.lastTx = time.Now()
	initiate := e.cfg.InitiateNegotiation
	e.mu.Unlock()
	if initiate {
		// Accessory-initiated: move straight to NEGOTIATING after the marker.
		e.mu.Lock()
		e.state = stateNegotiating
		e.sendSynLocked()
		e.mu.Unlock()
	}
	return nil
}

func (e *LinkEngine) sendSynLocked() {
	frame := e.buildFrame(controlSync, 0, e.localSeq, e.peerSeq, e.localSync.encode())
	e.txLocked(frame)
}

// buildFrame assembles one link frame with both checksums.
func (e *LinkEngine) buildFrame(control byte, session byte, seq byte, ack byte, payload []byte) []byte {
	total := 9 + len(payload) + 1
	frame := make([]byte, 9, total)
	frame[0] = linkStartHigh
	frame[1] = linkStartLow
	binary.BigEndian.PutUint16(frame[2:], uint16(total))
	frame[4] = control
	frame[5] = seq
	frame[6] = ack
	frame[7] = session
	var sum byte
	for i := 0; i < 8; i++ {
		sum += frame[i]
	}
	frame[8] = -sum
	frame = append(frame, payload...)
	var psum byte
	for _, b := range payload {
		psum += b
	}
	frame = append(frame, -psum)
	return frame
}

func headerChecksumValid(frame []byte) bool {
	if len(frame) < 9 {
		return false
	}
	var sum byte
	for i := 0; i < 9; i++ {
		sum += frame[i]
	}
	return sum == 0
}

func (e *LinkEngine) txLocked(frame []byte) {
	if err := e.stream.Send(frame); err != nil {
		e.markDeadLocked(err)
	}
}

func (e *LinkEngine) markDeadLocked(err error) {
	if e.dead == nil {
		e.dead = err
		e.state = stateDead
		e.appendEventLocked(LinkEvent{Kind: EventDead, Dead: true, DeadReason: err.Error()})
	}
}

func (e *LinkEngine) appendEventLocked(ev LinkEvent) {
	const maxEvents = 256
	if len(e.events) >= maxEvents {
		e.events = e.events[1:]
	}
	e.events = append(e.events, ev)
}

// TakeEvents drains pending events.
func (e *LinkEngine) TakeEvents() []LinkEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.events
	e.events = nil
	return out
}

// IsDead reports terminal failure.
func (e *LinkEngine) IsDead() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dead != nil || e.closed
}

// DeadError returns the terminal error, if any.
func (e *LinkEngine) DeadError() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dead != nil {
		return e.dead
	}
	if e.closed {
		return errors.New("iap2: link closed")
	}
	return nil
}

// AdvanceTime drives marker/SYN resends, retransmissions and deferred ACKs.
func (e *LinkEngine) AdvanceTime(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.dead != nil {
		return
	}
	switch e.state {
	case stateDetecting:
		if e.cfg.MarkerTimeout > 0 && now.Sub(e.startedAt) > e.cfg.MarkerTimeout {
			e.markDeadLocked(errors.New("iap2: marker negotiation timed out"))
			return
		}
		if now.Sub(e.lastTx) >= markerResend {
			e.txLocked(append([]byte{}, IAP2Marker...))
			e.lastTx = now
		}
	case stateNegotiating:
		// Only the initiator retransmits its SYN; the responder waits.
		if e.cfg.InitiateNegotiation && now.Sub(e.lastTx) >= syncResend {
			e.sendSynLocked()
			e.lastTx = now
		}
	case stateNormal:
		e.retransmitLocked(now)
	}
}

func (e *LinkEngine) retransmitLocked(now time.Time) {
	if e.cfg.ZeroAcknowledgements || e.peerSync == nil {
		return
	}
	timeout := time.Duration(e.peerSync.RetransmissionTimeoutMillis) * time.Millisecond
	if timeout == 0 {
		return
	}
	for _, p := range e.unacked {
		if now.Sub(p.sentAt) >= timeout {
			if e.peerSync.MaxRetransmissions > 0 && p.retransmits >= int(e.peerSync.MaxRetransmissions) {
				e.markDeadLocked(fmt.Errorf("iap2: no ack for sequence %d", p.sequence))
				return
			}
			e.txLocked(e.buildFrame(controlAck, controlSessionID, p.sequence, e.lastAckSent, p.payload))
			p.sentAt = now
			p.retransmits++
		}
	}
}

// HandleInput parses link frames from the transport. In DETECTING, bytes up
// to and including the marker are consumed; leading garbage is dropped.
func (e *LinkEngine) HandleInput(data []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.dead != nil {
		return
	}
	e.rxBuffer = append(e.rxBuffer, data...)
	for {
		consumed, ok, err := e.consumeFrameLocked()
		if err != nil {
			e.markDeadLocked(err)
			return
		}
		if !ok {
			break
		}
		_ = consumed
	}
	if len(e.rxBuffer) > 0 {
		e.rxBuffer = append([]byte{}, e.rxBuffer...)
	} else {
		e.rxBuffer = nil
	}
}

// consumeFrameLocked parses one frame; ok=false means more input is needed.
func (e *LinkEngine) consumeFrameLocked() (int, bool, error) {
	switch e.state {
	case stateIdle, stateDetecting:
		idx := bytesIndex(e.rxBuffer, IAP2Marker)
		if idx < 0 {
			// Keep at most the tail that could be a partial marker.
			if len(e.rxBuffer) > len(IAP2Marker) {
				e.rxBuffer = append([]byte{}, e.rxBuffer[len(e.rxBuffer)-len(IAP2Marker)+1:]...)
			}
			return 0, false, nil
		}
		e.rxBuffer = e.rxBuffer[idx+len(IAP2Marker):]
		// Peer marker seen: move on to synchronization. The initiator has
		// already sent its SYN; the responder waits for the peer SYN.
		e.state = stateNegotiating
		return len(IAP2Marker), true, nil
	}

	if len(e.rxBuffer) < 2 {
		return 0, false, nil
	}
	if e.rxBuffer[0] != linkStartHigh || e.rxBuffer[1] != linkStartLow {
		// Resynchronise by dropping one byte.
		e.rxBuffer = e.rxBuffer[1:]
		return 1, true, nil
	}
	if len(e.rxBuffer) < 9 {
		return 0, false, nil
	}
	total := int(binary.BigEndian.Uint16(e.rxBuffer[2:4]))
	if total < 9 {
		e.rxBuffer = e.rxBuffer[1:]
		return 1, true, errors.New("iap2: bad link frame length")
	}
	if len(e.rxBuffer) < total {
		return 0, false, nil
	}
	frame := e.rxBuffer[:total]
	if !headerChecksumValid(frame) {
		e.rxBuffer = e.rxBuffer[1:]
		return 1, true, errors.New("iap2: bad link header checksum")
	}
	payload := frame[9 : total-1]
	var psum byte
	for _, b := range payload {
		psum += b
	}
	if byte(-psum) != frame[total-1] {
		e.rxBuffer = e.rxBuffer[1:]
		return 1, true, errors.New("iap2: bad link payload checksum")
	}
	e.rxBuffer = e.rxBuffer[total:]
	control := frame[4]
	seq := frame[5]
	ack := frame[6]
	session := frame[7]

	// Reset kills the link.
	if control&controlReset != 0 {
		return total, true, errors.New("iap2: link reset by peer")
	}

	// Update peer sequence for data frames.
	if control&^controlAck == 0 && len(payload) > 0 {
		e.handleDataLocked(session, seq, payload)
	}

	switch {
	case control&controlSync != 0:
		peer, err := decodeSynchronization(payload)
		if err != nil {
			return total, true, err
		}
		e.peerSync = peer
		e.peerSeq = seq
		// Reply with our own SYN carrying an ACK of the peer's sequence.
		synFrame := e.buildFrame(controlSync, 0, e.localSeq, seq, e.localSync.encode())
		e.txLocked(synFrame)
		// A peer SYN whose ack covers our own SYN completes the handshake
		// (Kotlin: handleSynchronization → ACK; peer ACK → NORMAL). The
		// completing side answers with a plain ACK so the responder
		// finishes too.
		if e.state == stateNegotiating {
			if int(peer.MaxLength) <= 10 {
				return total, true, errors.New("iap2: peer maxLength too small")
			}
			e.state = stateNormal
			e.appendEventLocked(LinkEvent{Kind: EventNegotiated})
			e.txLocked(e.buildFrame(controlAck, 0, e.localSeq, seq, nil))
			e.flushOutboxLocked(time.Now())
		}
	case control&controlExtendedAck != 0:
		// Missing-list: retransmit everything not acknowledged.
		e.acknowledgeLocked(e.peerSeq)
	case control&controlAck != 0 && control&controlSync == 0:
		e.acknowledgeLocked(ack)
		if e.state != stateNormal && e.peerSync != nil {
			// The peer's ACK of our SYN completes the handshake once we
			// know the peer's synchronization parameters.
			if int(e.peerSync.MaxLength) <= 10 {
				return total, true, errors.New("iap2: peer maxLength too small")
			}
			e.state = stateNormal
			e.appendEventLocked(LinkEvent{Kind: EventNegotiated})
			// Flush the outbox now that the window is open.
			e.flushOutboxLocked(time.Now())
		}
	}
	return total, true, nil
}

// handleDataLocked accepts an in-order data payload and ACKs it, delivering
// it to the consumer as an event (the Kotlin worker drains these queues).
func (e *LinkEngine) handleDataLocked(session byte, seq byte, payload []byte) {
	distance := byte(seq - e.peerSeq)
	if distance == 0 {
		// Duplicate or first frame.
	} else if distance > 128 {
		// Old sequence (already seen); ignore but re-ack.
		e.sendAckLocked()
		return
	}
	e.peerSeq = seq
	switch session {
	case controlSessionID:
		e.appendEventLocked(LinkEvent{Kind: EventData, SessionID: session, Payload: append([]byte{}, payload...)})
	case fileTransferSessionID:
		e.appendEventLocked(LinkEvent{Kind: EventFileTransfer, SessionID: session, Payload: append([]byte{}, payload...)})
	default:
		// Session 11 and unknown sessions are advertised but not consumed.
	}
	e.sendAckLocked()
}

func (e *LinkEngine) sendAckLocked() {
	e.txLocked(e.buildFrame(controlAck, 0, e.localSeq, e.peerSeq, nil))
	e.lastAckSent = e.peerSeq
	e.lastAckAt = time.Now()
}

// acknowledgeLocked drops unacked packets covered by the peer ack.
func (e *LinkEngine) acknowledgeLocked(ack byte) {
	kept := e.unacked[:0]
	for _, p := range e.unacked {
		distance := byte(ack - p.sequence)
		if distance <= 128 && distance != 0 {
			continue // acknowledged
		}
		kept = append(kept, p)
	}
	e.unacked = kept
	e.flushOutboxLocked(time.Now())
}

// Send queues control-session data for transmission.
func (e *LinkEngine) Send(payload []byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.dead != nil {
		return e.deadErrorLocked()
	}
	if e.state != stateNormal {
		return errors.New("iap2: link not negotiated")
	}
	if e.cfg.ZeroAcknowledgements {
		// No window accounting on the tunnel path.
		e.txLocked(e.buildFrame(controlAck, controlSessionID, e.nextSeqLocked(), e.peerSeq, payload))
		return nil
	}
	e.outbox = append(e.outbox, append([]byte{}, payload...))
	e.flushOutboxLocked(time.Now())
	return nil
}

// SendFileTransfer queues file-transfer-session data (session 12).
func (e *LinkEngine) SendFileTransfer(payload []byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.dead != nil {
		return e.deadErrorLocked()
	}
	if e.state != stateNormal {
		return errors.New("iap2: link not negotiated")
	}
	e.txLocked(e.buildFrame(controlAck, fileTransferSessionID, e.nextSeqLocked(), e.peerSeq, payload))
	return nil
}

func (e *LinkEngine) nextSeqLocked() byte {
	e.localSeq = (e.localSeq + 1) & 0xff
	return e.localSeq
}

func (e *LinkEngine) flushOutboxLocked(now time.Time) {
	if e.state != stateNormal {
		return
	}
	window := int(e.peerMaxOutgoingLocked())
	for len(e.outbox) > 0 && len(e.unacked) < window {
		payload := e.outbox[0]
		e.outbox = e.outbox[1:]
		seq := e.nextSeqLocked()
		e.txLocked(e.buildFrame(controlAck, controlSessionID, seq, e.peerSeq, payload))
		e.unacked = append(e.unacked, &pendingPacket{sequence: seq, payload: payload, sentAt: now})
	}
}

func (e *LinkEngine) peerMaxOutgoingLocked() byte {
	if e.peerSync == nil || e.peerSync.MaxOutgoing == 0 {
		return e.cfg.MaxOutgoing
	}
	return e.peerSync.MaxOutgoing
}

func (e *LinkEngine) deadErrorLocked() error {
	if e.dead != nil {
		return e.dead
	}
	return errors.New("iap2: link closed")
}

// Close shuts the engine down.
func (e *LinkEngine) Close() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	e.mu.Unlock()
	_ = e.stream.Close()
}

// bytesIndex finds needle in haystack or returns -1.
func bytesIndex(haystack, needle []byte) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}
