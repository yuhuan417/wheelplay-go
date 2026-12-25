package web

import (
	"encoding/json"
	"sync"
	"time"
)

// WebStreamSender serialises all writes to one WebSocket behind a single
// writer goroutine (WebStreamSender.kt). Per drain iteration the order is
// strictly: control replies, then video. Video is keyframe-recovering on overflow.
type StreamSender struct {
	mu                 sync.Mutex
	cond               *sync.Cond
	control            map[any]outgoing // dedup keyed, insertion ordered
	order              []any
	video              [][]byte
	videoBytes         int
	videoOldestAt      time.Time
	waitingForKeyframe bool

	closed  bool
	wcState *webCodecsState

	onVideoBacklog func()
	onFailure      func()
	onClose        func()
}

type outgoing struct {
	payload []byte
	binary  bool
}

// Sender constants (WebStreamSender.kt).
const (
	videoStallAge  = 6 * time.Second
	maxVideoFrames = 16
	maxVideoBytes  = 6 * 1024 * 1024
)

// NewStreamSender creates the sender; callbacks fire from the writer
// goroutine context.
func NewStreamSender(onVideoBacklog, onFailure, onClose func()) *StreamSender {
	s := &StreamSender{
		control:        make(map[any]outgoing),
		onVideoBacklog: onVideoBacklog,
		onFailure:      onFailure,
		onClose:        onClose,
	}
	s.cond = sync.NewCond(&s.mu)
	s.wcState = &webCodecsState{}
	return s
}

// Control keys for dedup.
type controlKey int

// Control queue keys.
const (
	CtrlStatus controlKey = iota
	CtrlPhoneConnect
	CtrlInputUnavailable
	CtrlInputReady
	CtrlHostUI
	CtrlBusy
	CtrlWebCodecsConfig // binary control priority
	CtrlOther
)

// Control enqueues a control-priority message (later calls with the same key
// replace the pending entry).
func (s *StreamSender) Control(key any, payload []byte, binaryFrame bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if _, exists := s.control[key]; !exists {
		s.order = append(s.order, key)
	}
	s.control[key] = outgoing{payload: payload, binary: binaryFrame}
	s.cond.Signal()
}

// Video enqueues a video frame; overflow clears the queue and waits for a
// keyframe (TCP cannot drop a delta in isolation).
func (s *StreamSender) Video(packet []byte, keyframe bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if s.waitingForKeyframe && !keyframe {
		return
	}
	if len(s.video) >= maxVideoFrames || s.videoBytes+len(packet) > maxVideoBytes {
		s.video = nil
		s.videoBytes = 0
		s.videoOldestAt = time.Time{}
		if !keyframe {
			s.waitingForKeyframe = true
			if s.onVideoBacklog != nil {
				go s.onVideoBacklog()
			}
			return
		}
	}
	if len(s.video) == 0 {
		s.videoOldestAt = time.Now()
	}
	s.video = append(s.video, packet)
	s.videoBytes += len(packet)
	if keyframe {
		s.waitingForKeyframe = false
	}
	s.cond.Signal()
}

// FrameStalled reports whether the writer has queued video older than 6 s.
func (s *StreamSender) FrameStalled(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.videoOldestAt.IsZero() && now.Sub(s.videoOldestAt) > videoStallAge {
		return true
	}
	return false
}

// Close terminates the sender and wakes the writer.
func (s *StreamSender) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.control = make(map[any]outgoing)
	s.order = nil
	s.video = nil
	s.videoBytes = 0
	s.mu.Unlock()
	s.cond.Broadcast()
	if s.onClose != nil {
		s.onClose()
	}
}

// IsClosed reports termination.
func (s *StreamSender) IsClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// Drain pops the next message in priority order: control, then video. Returns ok=false when the sender is
// closed, and blocks otherwise.
func (s *StreamSender) Drain() (payload []byte, binaryFrame bool, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if s.closed {
			return nil, false, false
		}
		// 1. Control.
		if len(s.order) > 0 {
			key := s.order[0]
			s.order = s.order[1:]
			out := s.control[key]
			delete(s.control, key)
			return out.payload, out.binary, true
		}
		// 2. Video FIFO.
		if len(s.video) > 0 {
			packet := s.video[0]
			s.video = s.video[1:]
			s.videoBytes -= len(packet)
			if len(s.video) == 0 {
				s.videoOldestAt = time.Time{}
			} else {
				s.videoOldestAt = time.Now()
			}
			return packet, true, true
		}
		s.cond.Wait()
	}
}

// ControlJSON marshals and enqueues a JSON control reply.
func (s *StreamSender) ControlJSON(msg map[string]any) {
	payload, err := json.Marshal(msg)
	if err != nil {
		return
	}
	s.Control(CtrlOther, payload, false)
}

// Wake unblocks the writer after external state changes (e.g. ACKs).
func (s *StreamSender) Wake() {
	s.mu.Lock()
	s.cond.Signal()
	s.mu.Unlock()
}

// WebCodecs viewer state tracked by the server for the status reply.
type webCodecsState struct {
	mu        sync.Mutex
	attempted bool
	active    bool
	failed    bool
	err       string
	frames    int64
}

func (w *webCodecsState) markAttempted() {
	w.mu.Lock()
	w.attempted = true
	w.mu.Unlock()
}

func (w *webCodecsState) setActive(active bool) {
	w.mu.Lock()
	w.active = active
	w.mu.Unlock()
}

func (w *webCodecsState) fail(reason string) {
	w.mu.Lock()
	w.failed = true
	w.active = false
	w.err = reason
	w.mu.Unlock()
}

func (w *webCodecsState) reset() {
	w.mu.Lock()
	w.failed = false
	w.active = false
	w.err = ""
	w.attempted = false
	w.mu.Unlock()
}

func (w *webCodecsState) addFrame() {
	w.mu.Lock()
	w.frames++
	w.mu.Unlock()
}

// Accessors used by the status payload.

func (s *StreamSender) configAttempted() bool {
	s.wcState.mu.Lock()
	defer s.wcState.mu.Unlock()
	return s.wcState.attempted
}

func (s *StreamSender) webCodecsActive() bool {
	s.wcState.mu.Lock()
	defer s.wcState.mu.Unlock()
	return s.wcState.active
}

func (s *StreamSender) webCodecsFailed() bool {
	s.wcState.mu.Lock()
	defer s.wcState.mu.Unlock()
	return s.wcState.failed
}

func (s *StreamSender) webCodecsError() any {
	s.wcState.mu.Lock()
	defer s.wcState.mu.Unlock()
	if s.wcState.err == "" {
		return nil
	}
	return s.wcState.err
}

func (s *StreamSender) framesSubmitted() int64 {
	s.wcState.mu.Lock()
	defer s.wcState.mu.Unlock()
	return s.wcState.frames
}

// WebCodecs exposes the mutable viewer state.
func (s *StreamSender) WebCodecs() *webCodecsState { return s.wcState }
