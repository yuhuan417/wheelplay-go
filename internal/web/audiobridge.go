package web

import "sync"

// AudioBridge routes decoded CarPlay audio to the current browser.
type AudioBridge struct {
	mu    sync.Mutex
	owner any

	playbackRequested bool
	playbackReady     bool
	mediaBufferMillis int
	sequence          uint32
	mediaStreams      map[uint32]bool
	onRouteChanged    func(playback bool, media bool)
}

// NewAudioBridge creates the singleton bridge.
func NewAudioBridge() *AudioBridge {
	return &AudioBridge{playbackRequested: true, mediaBufferMillis: 300, mediaStreams: make(map[uint32]bool)}
}

// SetCallbacks installs route notification hooks.
func (b *AudioBridge) SetCallbacks(onRouteChanged func(playback, media bool)) {
	b.mu.Lock()
	b.onRouteChanged = onRouteChanged
	b.mu.Unlock()
}

// Configure applies app-side playback preference.
func (b *AudioBridge) Configure(playback bool) {
	b.mu.Lock()
	changed := b.playbackRequested != playback
	b.playbackRequested = playback
	b.reEvalLocked(changed)
	b.mu.Unlock()
}

func (b *AudioBridge) reEvalLocked(changed bool) {
	if !changed || b.onRouteChanged == nil {
		return
	}
	cb := b.onRouteChanged
	playback, media := b.playbackRequested && b.playbackReady, len(b.mediaStreams) > 0
	go cb(playback, media)
}

// Ready records the browser's audio-ready report.
func (b *AudioBridge) Ready(owner any, playback bool) {
	b.mu.Lock()
	if b.owner == owner {
		changed := b.playbackReady != playback
		b.playbackReady = playback
		b.reEvalLocked(changed)
	}
	b.mu.Unlock()
}

// Attach claims the bridge for a browser.
func (b *AudioBridge) Attach(owner any, _ bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.owner != nil && b.owner != owner {
		return false
	}
	b.owner = owner
	return true
}

// Detach releases the bridge.
func (b *AudioBridge) Detach(owner any) {
	b.mu.Lock()
	if b.owner == owner {
		b.owner = nil
		b.playbackReady = false
		b.mediaStreams = make(map[uint32]bool)
	}
	b.mu.Unlock()
}

// HasOwner reports whether a browser is attached.
func (b *AudioBridge) HasOwner() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.owner != nil }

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
	return map[string]any{"type": "audio-route", "playback": b.playbackRequested, "mediaBufferMillis": b.mediaBufferMillis}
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
	if b.owner == nil || !b.playbackRequested || !b.playbackReady {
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
func (b *AudioBridge) ResetMessage() map[string]any { return map[string]any{"type": "audio-reset"} }

// AtomicSequence exposes the current output sequence (diagnostics).
func (b *AudioBridge) AtomicSequence() uint32 { b.mu.Lock(); defer b.mu.Unlock(); return b.sequence }
