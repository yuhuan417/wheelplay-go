package web

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
)

// BrowserAudioBridge routes decoded CarPlay audio to the current browser and
// browser microphone PCM up to the phone (BrowserAudioBridge.kt). One owner
// browser at a time, shared between the HTTP and HTTPS listeners.
type AudioBridge struct {
	mu    sync.Mutex
	owner any

	// App configuration (authoritative) and browser readiness (ack only).
	playbackRequested   bool
	microphoneRequested bool
	secureOwner         bool
	playbackReady       bool
	microphoneReady     bool

	mediaBufferMillis int

	sequence     uint32
	mediaStreams map[uint32]bool

	// Mic uplink state per input id.
	inputs      map[uint32]*micInput
	nextInputID uint32

	onRouteChanged    func(playback bool, media bool)
	onMicRouteChanged func(capture bool)
	onMicConfig       func(cfg MicConfig)
}

// MicConfig describes a negotiated microphone input.
type MicConfig struct {
	ID       uint32
	Rate     int
	Channels int
}

type micInput struct {
	id           uint32
	rate         int
	channels     int
	queue        [][]byte
	queued       int
	lastSequence uint32
	closed       bool
}

const micQueuePackets = 5
const micMaxPacketBytes = 20000

// NewAudioBridge creates the singleton bridge.
func NewAudioBridge() *AudioBridge {
	return &AudioBridge{
		mediaBufferMillis: 300,
		mediaStreams:      make(map[uint32]bool),
		inputs:            make(map[uint32]*micInput),
	}
}

// SetCallbacks installs route/mic notification hooks.
func (b *AudioBridge) SetCallbacks(onRouteChanged func(playback, media bool), onMicRouteChanged func(capture bool), onMicConfig func(MicConfig)) {
	b.mu.Lock()
	b.onRouteChanged = onRouteChanged
	b.onMicRouteChanged = onMicRouteChanged
	b.onMicConfig = onMicConfig
	b.mu.Unlock()
}

// Configure applies app-side preferences and re-evaluates routes.
func (b *AudioBridge) Configure(playback bool, microphone bool) {
	b.mu.Lock()
	changed := b.playbackRequested != playback || b.microphoneRequested != microphone
	b.playbackRequested = playback
	b.microphoneRequested = microphone
	b.reEvalLocked()
	b.mu.Unlock()
	if changed && b.onRouteChanged != nil {
		b.mu.Lock()
		playback := b.playbackRequested && b.playbackReady
		media := len(b.mediaStreams) > 0
		b.mu.Unlock()
		go b.onRouteChanged(playback, media)
	}
}

// Ready records the browser's audio-ready report.
func (b *AudioBridge) Ready(owner any, playback bool, microphone bool) {
	b.mu.Lock()
	if b.owner != owner {
		b.mu.Unlock()
		return
	}
	b.playbackReady = playback
	b.microphoneReady = microphone
	b.reEvalLocked()
	b.mu.Unlock()
}

func (b *AudioBridge) reEvalLocked() {
	capture := b.microphoneRequested && b.secureOwner && b.microphoneReady && b.owner != nil
	if capture != b.captureActiveLocked() {
		if !capture {
			b.closeInputsLocked()
		}
		if b.onMicRouteChanged != nil {
			go b.onMicRouteChanged(capture)
		}
	}
	if !b.playbackRequested || !b.playbackReady {
		// Queued audio is dropped by the sender via ClearAudio from the caller.
	}
}

func (b *AudioBridge) captureActiveLocked() bool {
	return len(b.inputs) > 0
}

// Attach claims the bridge for a browser.
func (b *AudioBridge) Attach(owner any, secure bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.owner != nil && b.owner != owner {
		return false
	}
	b.owner = owner
	b.secureOwner = secure
	b.reEvalLocked()
	return true
}

// Detach releases the bridge.
func (b *AudioBridge) Detach(owner any) {
	b.mu.Lock()
	if b.owner == owner {
		b.owner = nil
		b.secureOwner = false
		b.playbackReady = false
		b.microphoneReady = false
		b.closeInputsLocked()
		b.mediaStreams = make(map[uint32]bool)
	}
	b.mu.Unlock()
}

// HasOwner reports whether a browser is attached.
func (b *AudioBridge) HasOwner() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.owner != nil
}

// OwnerIs reports whether client owns the bridge.
func (b *AudioBridge) OwnerIs(client any) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.owner == client
}

// RouteMessage builds the audio-route JSON for the browser.
func (b *AudioBridge) RouteMessage() map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	capture := b.microphoneRequested && b.secureOwner && b.microphoneReady && b.owner != nil
	playback := b.playbackRequested && b.playbackReady
	return map[string]any{
		"type":              "audio-route",
		"playback":          playback,
		"microphone":        capture,
		"mediaBufferMillis": b.mediaBufferMillis,
	}
}

// SetMediaBuffer applies the buffering preset (300/500/1000).
func (b *AudioBridge) SetMediaBuffer(millis int) {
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
	b.mu.Lock()
	b.mediaBufferMillis = millis
	b.mu.Unlock()
}

// Output builds a WPA1 packet from decoded PCM and tracks media streams.
func (b *AudioBridge) Output(stream uint32, sampleRate, channels int, media bool, pcm []byte) ([]byte, bool) {
	b.mu.Lock()
	if b.owner == nil {
		b.mu.Unlock()
		return nil, false
	}
	if media {
		b.mediaStreams[stream] = true
	}
	b.sequence++
	seq := b.sequence
	b.mu.Unlock()
	packet, err := BuildWPA1(stream, sampleRate, channels, media, seq, pcm)
	if err != nil {
		return nil, false
	}
	return packet, true
}

// StreamStopped reports an audio stream stop to the browser.
func (b *AudioBridge) StreamStopped(stream uint32) map[string]any {
	b.mu.Lock()
	delete(b.mediaStreams, stream)
	b.mu.Unlock()
	return map[string]any{"type": "audio-stop", "stream": stream}
}

// ResetMessage builds audio-reset.
func (b *AudioBridge) ResetMessage() map[string]any {
	return map[string]any{"type": "audio-reset"}
}

// Input accepts a browser mic packet (WPM1). Returns the raw PCM when
// accepted, nil otherwise (owner mismatch, capture off, bad sequence...).
func (b *AudioBridge) Input(owner any, packet []byte) []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.owner != owner || len(b.inputs) == 0 {
		return nil
	}
	if len(packet) < wpm1Header || len(packet) > micMaxPacketBytes || (len(packet)-wpm1Header)%2 != 0 {
		return nil
	}
	if binary.LittleEndian.Uint32(packet[0:]) != 0x314d5057 {
		return nil
	}
	id := binary.LittleEndian.Uint32(packet[4:])
	seq := binary.LittleEndian.Uint32(packet[8:])
	input, ok := b.inputs[id]
	if !ok || input.closed {
		return nil
	}
	if seq == 0 || seq <= input.lastSequence {
		return nil
	}
	pcm := packet[wpm1Header:]
	if len(pcm) > input.rate*input.channels*2/10 { // ≤ 0.1 s of audio
		return nil
	}
	if len(pcm)%(input.channels*2) != 0 {
		return nil
	}
	input.lastSequence = seq
	// Bounded queue of 5, evicting the oldest.
	if len(input.queue) >= micQueuePackets {
		input.queued -= len(input.queue[0])
		input.queue = input.queue[1:]
	}
	input.queue = append(input.queue, append([]byte{}, pcm...))
	input.queued += len(pcm)
	return pcm
}

// MicStart registers a phone-side microphone input and emits mic-config.
func (b *AudioBridge) MicStart(rate, channels int) (uint32, bool) {
	if channels < 1 || channels > 2 || rate < 8000 || rate > 96000 {
		return 0, false
	}
	b.mu.Lock()
	capture := b.microphoneRequested && b.secureOwner && b.microphoneReady && b.owner != nil
	if !capture {
		b.mu.Unlock()
		return 0, false
	}
	b.nextInputID++
	if b.nextInputID < 128 {
		// CarPlay artwork ids collide below 128; mic ids start at 128 too so
		// they stay distinguishable in diagnostics.
		b.nextInputID = 128
	}
	id := b.nextInputID
	b.inputs[id] = &micInput{id: id, rate: rate, channels: channels}
	cfg := MicConfig{ID: id, Rate: rate, Channels: channels}
	cb := b.onMicConfig
	b.mu.Unlock()
	if cb != nil {
		cb(cfg)
	}
	return id, true
}

// MicStop closes one mic input and reports mic-stop.
func (b *AudioBridge) MicStop(id uint32) map[string]any {
	b.mu.Lock()
	if input, ok := b.inputs[id]; ok {
		input.closed = true
		delete(b.inputs, id)
	}
	b.mu.Unlock()
	return map[string]any{"type": "mic-stop", "id": id}
}

// ReadMic drains queued PCM for one input (up to 100 ms wait).
func (b *AudioBridge) ReadMic(id uint32, maxBytes int, waitMillis int) []byte {
	deadline := millisDeadline(waitMillis)
	for {
		b.mu.Lock()
		input, ok := b.inputs[id]
		if !ok || input.closed {
			b.mu.Unlock()
			return nil
		}
		if len(input.queue) > 0 {
			out := input.queue[0]
			if len(out) > maxBytes {
				out = out[:maxBytes]
				input.queue[0] = input.queue[0][maxBytes:]
			} else {
				input.queue = input.queue[1:]
			}
			input.queued -= len(out)
			b.mu.Unlock()
			return out
		}
		b.mu.Unlock()
		if timeNow().After(deadline) {
			return nil
		}
		sleepShort()
	}
}

func (b *AudioBridge) closeInputsLocked() {
	for id := range b.inputs {
		delete(b.inputs, id)
	}
}

// CaptureActive reports whether mic capture is live.
func (b *AudioBridge) CaptureActive() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.inputs) > 0
}

// AtomicSequence exposes the current output sequence (diagnostics).
func (b *AudioBridge) AtomicSequence() uint32 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sequence
}

var _ = atomic.AddUint32
