package web

import (
	"encoding/json"
	"sync"
	"time"
)

// WebStreamSender serialises all writes to one WebSocket behind a single
// writer goroutine (WebStreamSender.kt). Per drain iteration the order is
// strictly: control replies, audio, video. Audio is ACK-gated (4 in flight)
// and budget-trimmed per stream; video is keyframe-recovering on overflow.
type StreamSender struct {
	mu                 sync.Mutex
	cond               *sync.Cond
	control            map[any]outgoing // dedup keyed, insertion ordered
	order              []any
	audio              []*audioItem
	inFlight           map[uint32]time.Time
	video              [][]byte
	videoBytes         int
	videoOldestAt      time.Time
	waitingForKeyframe bool

	mediaBufferMillis int
	closed            bool
	wcState           *webCodecsState

	onVideoBacklog func()
	onFailure      func()
	onClose        func()
}

type outgoing struct {
	payload []byte
	binary  bool
}

type audioItem struct {
	payload  []byte
	stream   uint32
	media    bool
	duration time.Duration
	at       time.Time
	sequence uint32
}

// Sender constants (WebStreamSender.kt).
const (
	audioInFlightWindow = 4
	audioHardCap        = 128
	nonMediaBudget      = 100 * time.Millisecond
	audioStallMillis    = 2000 * time.Millisecond
	videoStallAge       = 6 * time.Second
	maxVideoFrames      = 16
	maxVideoBytes       = 6 * 1024 * 1024
)

// NewStreamSender creates the sender; callbacks fire from the writer
// goroutine context.
func NewStreamSender(onVideoBacklog, onFailure, onClose func()) *StreamSender {
	s := &StreamSender{
		control:           make(map[any]outgoing),
		inFlight:          make(map[uint32]time.Time),
		mediaBufferMillis: 300,
		onVideoBacklog:    onVideoBacklog,
		onFailure:         onFailure,
		onClose:           onClose,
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

// Audio enqueues a WPA1 packet.
func (s *StreamSender) Audio(packet []byte, sequence uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	item := &audioItem{payload: packet, at: time.Now(), sequence: sequence}
	if p, err := ParseWPA1(packet); err == nil {
		item.stream = p.Stream
		item.media = p.Media
		item.duration = p.Duration()
	} else {
		item.duration = 100 * time.Millisecond / 16
	}
	s.audio = append(s.audio, item)
	s.trimAudioLocked()
	s.cond.Signal()
}

// MediaBufferPresets are the allowed buffering choices.
var MediaBufferPresets = []int{300, 500, 1000}

// ConfigureAudioBuffer sanitizes and applies the media buffering preset.
func (s *StreamSender) ConfigureAudioBuffer(millis int) {
	valid := false
	for _, p := range MediaBufferPresets {
		if p == millis {
			valid = true
			break
		}
	}
	if !valid {
		millis = 300
	}
	s.mu.Lock()
	s.mediaBufferMillis = millis
	s.mu.Unlock()
}

func (s *StreamSender) audioBudgetMillis(media bool) time.Duration {
	if media {
		return time.Duration(s.mediaBufferMillis+200) * time.Millisecond
	}
	return nonMediaBudget
}

func (s *StreamSender) trimAudioLocked() {
	// Per-stream budget trim while more than one packet of that stream is
	// queued, then the global hard cap.
	budgets := make(map[uint32]time.Duration)
	queued := make(map[uint32]time.Duration)
	counts := make(map[uint32]int)
	for _, a := range s.audio {
		budgets[a.stream] = s.audioBudgetMillis(a.media)
		queued[a.stream] += a.duration
		counts[a.stream]++
	}
	kept := s.audio[:0]
	for _, a := range s.audio {
		if queued[a.stream] > budgets[a.stream] && counts[a.stream] > 1 {
			queued[a.stream] -= a.duration
			counts[a.stream]--
			continue
		}
		kept = append(kept, a)
	}
	s.audio = kept
	for len(s.audio) > audioHardCap {
		s.audio = s.audio[1:]
	}
}

// AcknowledgeAudio removes in-flight packets covered by the browser ACK.
func (s *StreamSender) AcknowledgeAudio(sequence uint32) {
	s.mu.Lock()
	for seq := range s.inFlight {
		if seq <= sequence { // direct comparison, matching acknowledgeAudio
			delete(s.inFlight, seq)
		}
	}
	s.cond.Signal()
	s.mu.Unlock()
}

// ClearAudio drops queued and in-flight audio.
func (s *StreamSender) ClearAudio() {
	s.mu.Lock()
	s.audio = nil
	s.inFlight = make(map[uint32]time.Time)
	s.mu.Unlock()
}

// ClearAudioStream drops queued audio of one stream.
func (s *StreamSender) ClearAudioStream(stream uint32) {
	s.mu.Lock()
	kept := s.audio[:0]
	for _, a := range s.audio {
		if a.stream != stream {
			kept = append(kept, a)
		}
	}
	s.audio = kept
	s.mu.Unlock()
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

// FrameStalled reports whether the writer looks stuck (2 s audio in flight
// or 6 s old queued video).
func (s *StreamSender) FrameStalled(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, at := range s.inFlight {
		if now.Sub(at) > audioStallMillis {
			return true
		}
	}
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
	s.audio = nil
	s.inFlight = make(map[uint32]time.Time)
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

// Drain pops the next message in priority order: control, audio (when the
// in-flight window allows), video. Returns ok=false when the sender is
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
		// 2. Audio, gated by the in-flight ACK window.
		s.dropStaleAudioLocked(time.Now())
		if len(s.audio) > 0 && len(s.inFlight) < audioInFlightWindow {
			now := time.Now()
			// Drop stale in-flight entries.
			for seq, at := range s.inFlight {
				if now.Sub(at) > audioStallMillis {
					delete(s.inFlight, seq)
				}
			}
			if len(s.inFlight) < audioInFlightWindow {
				item := s.audio[0]
				s.audio = s.audio[1:]
				s.inFlight[item.sequence] = time.Now()
				return item.payload, true, true
			}
		}
		// 3. Video FIFO.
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

func (s *StreamSender) dropStaleAudioLocked(now time.Time) {
	kept := s.audio[:0]
	for _, item := range s.audio {
		if now.Sub(item.at) > s.audioBudgetMillis(item.media) {
			continue
		}
		kept = append(kept, item)
	}
	s.audio = kept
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

func (s *StreamSender) configAttempted() bool { return s.wcState.attempted }
func (s *StreamSender) webCodecsActive() bool { return s.wcState.active }
func (s *StreamSender) webCodecsFailed() bool { return s.wcState.failed }
func (s *StreamSender) webCodecsError() any {
	if s.wcState.err == "" {
		return nil
	}
	return s.wcState.err
}
func (s *StreamSender) framesSubmitted() int64 { return s.wcState.frames }

// WebCodecs exposes the mutable viewer state.
func (s *StreamSender) WebCodecs() *webCodecsState { return s.wcState }
