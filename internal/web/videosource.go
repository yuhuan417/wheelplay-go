package web

import (
	"sync"
	"time"
)

// VideoSource distributes AirPlay video to the WebCodecs consumer
// (WebVideoSource.kt). It validates codec configs, dedupes repeats, and
// rate-limits keyframe recovery requests.
type VideoSource struct {
	mu sync.Mutex

	displayWidth  int
	displayHeight int

	config     *WVC1Config
	configType byte
	attempted  bool

	consumer WebVideoConsumer
	keyframe *cachedVideoFrame

	performance *VideoPerformance
	recovery    map[byte]func(force bool)

	lastKeyframeRequest time.Time
	consumersActive     int
}

type cachedVideoFrame struct {
	streamType byte
	data       []byte
	ptsUs      uint64
	at         time.Time
}

// WebVideoConsumer receives the current video source.
type WebVideoConsumer interface {
	// OnConfig delivers a newly negotiated configuration.
	OnConfig(config *WVC1Config)
	// OnFrame delivers one Annex B frame.
	OnFrame(streamType byte, annexB []byte, keyframe bool, ptsUs uint64)
	// OnStopped reports the source is gone.
	OnStopped(streamType byte)
}

// NewVideoSource creates the source for one display size.
func NewVideoSource(displayWidth, displayHeight int) *VideoSource {
	return &VideoSource{
		displayWidth:  displayWidth,
		displayHeight: displayHeight,
		performance:   NewVideoPerformance(),
		recovery:      make(map[byte]func(bool)),
	}
}

// SetRecovery registers the keyframe request callback for a stream type.
func (s *VideoSource) SetRecovery(streamType byte, fn func(force bool)) {
	s.mu.Lock()
	s.recovery[streamType] = fn
	s.mu.Unlock()
}

// Performance exposes the video metrics.
func (s *VideoSource) Performance() *VideoPerformance { return s.performance }

// SetDisplaySize updates the size used for the next WVC1 configuration. The
// current configuration is left alone; the next handshake re-negotiates it.
func (s *VideoSource) SetDisplaySize(width, height int) {
	if width <= 0 || height <= 0 {
		return
	}
	s.mu.Lock()
	s.displayWidth, s.displayHeight = width, height
	s.mu.Unlock()
}

// Configure applies a codec configuration; identical repeats are ignored
// (the iPhone re-sends the config when honoring forceKeyFrame).
func (s *VideoSource) Configure(streamType byte, codec int, data []byte) bool {
	s.mu.Lock()
	if s.config != nil && s.config.StreamType == streamType && s.config.Codec == codec && bytesEqual(s.config.CodecData, data) {
		s.mu.Unlock()
		return true
	}
	switch codec {
	case 1:
		if !ValidAvcConfig(data) {
			s.mu.Unlock()
			return false
		}
	case 2:
		if !ValidHevcConfig(data) {
			s.mu.Unlock()
			return false
		}
	default:
		s.mu.Unlock()
		return false
	}
	s.config = &WVC1Config{
		StreamType: streamType,
		Codec:      codec,
		Width:      s.displayWidth,
		Height:     s.displayHeight,
		CodecData:  append([]byte{}, data...),
	}
	s.configType = streamType
	s.keyframe = nil
	consumer := s.consumer
	config := s.config
	s.mu.Unlock()
	if consumer != nil {
		consumer.OnConfig(config)
	}
	return true
}

// Active reports whether a valid configuration has arrived.
func (s *VideoSource) Active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.config != nil
}

// Config returns the current configuration snapshot.
func (s *VideoSource) Config() *WVC1Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.config
}

// Attach binds the WebCodecs consumer; fails when the config changed between
// check and attach.
func (s *VideoSource) Attach(consumer WebVideoConsumer, expected *WVC1Config) bool {
	s.mu.Lock()
	if s.config == nil {
		s.mu.Unlock()
		return false
	}
	if expected != nil && (expected.Codec != s.config.Codec || !bytesEqual(expected.CodecData, s.config.CodecData)) {
		s.mu.Unlock()
		return false
	}
	s.consumer = consumer
	s.consumersActive++
	s.performance.Count("attached")
	var keyframe *cachedVideoFrame
	if s.keyframe != nil && time.Since(s.keyframe.at) <= 2*time.Second {
		copyOfFrame := *s.keyframe
		copyOfFrame.data = append([]byte(nil), s.keyframe.data...)
		keyframe = &copyOfFrame
	}
	s.mu.Unlock()
	if keyframe != nil {
		s.performance.Count("replayedKeyframes")
		consumer.OnFrame(keyframe.streamType, keyframe.data, true, keyframe.ptsUs)
	}
	return true
}

// Detach removes the consumer and requests a keyframe for the next viewer.
func (s *VideoSource) Detach(consumer WebVideoConsumer) {
	s.mu.Lock()
	if s.consumer == consumer {
		s.consumer = nil
		if s.consumersActive > 0 {
			s.consumersActive--
		}
		streamType := s.configType
		recovery := s.recovery[streamType]
		s.mu.Unlock()
		s.RequestKeyframe(true)
		_ = streamType
		_ = recovery
		return
	}
	s.mu.Unlock()
}

// Frame delivers one decrypted frame to the consumer.
func (s *VideoSource) Frame(streamType byte, annexB []byte, keyframe bool, ptsUs uint64) {
	s.performance.Count("input")
	s.performance.Record("frames")
	started := timeNow()
	defer func() {
		s.performance.Timing("receiveToHandoff", float64(timeNow().Sub(started).Microseconds())/1000.0)
	}()
	s.mu.Lock()
	config := s.config
	consumer := s.consumer
	if config != nil && config.StreamType == streamType && keyframe {
		s.keyframe = &cachedVideoFrame{
			streamType: streamType, data: append([]byte(nil), annexB...), ptsUs: ptsUs, at: time.Now(),
		}
	}
	s.mu.Unlock()
	if config == nil || consumer == nil || config.StreamType != streamType {
		switch {
		case config == nil:
			s.performance.Count("withoutConfig")
		case consumer == nil:
			s.performance.Count("withoutConsumer")
		default:
			s.performance.Count("wrongStream")
		}
		return
	}
	s.performance.Count("forwarded")
	if keyframe {
		s.performance.Count("keyframes")
	}
	consumer.OnFrame(streamType, annexB, keyframe, ptsUs)
}

// CodecChanged re-publishes the configuration to a re-attached consumer.
func (s *VideoSource) CodecChanged(streamType byte, codec int) {
	s.mu.Lock()
	recovery := s.recovery[streamType]
	s.mu.Unlock()
	if recovery != nil {
		recovery(true)
	}
	_ = codec
}

// RequestKeyframe asks the AirPlay pipeline for an IDR, rate-limited to one
// per 500 ms unless forced.
func (s *VideoSource) RequestKeyframe(force bool) {
	s.mu.Lock()
	if !force && timeSince(s.lastKeyframeRequest) < 500*time.Millisecond {
		s.mu.Unlock()
		return
	}
	s.lastKeyframeRequest = timeNow()
	streamType := s.configType
	recovery := s.recovery[streamType]
	s.mu.Unlock()
	if recovery != nil {
		recovery(force)
	}
}

// Stop clears the current configuration and detaches any active consumer.
func (s *VideoSource) Stop(streamType byte) {
	s.mu.Lock()
	config := s.config
	s.config = nil
	s.keyframe = nil
	consumer := s.consumer
	if s.consumer != nil {
		s.consumer = nil
		if s.consumersActive > 0 {
			s.consumersActive--
		}
	}
	s.mu.Unlock()
	if config != nil && consumer != nil {
		consumer.OnStopped(streamType)
	}
}

// ConsumersActive reports whether a viewer is attached.
func (s *VideoSource) ConsumersActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.consumersActive > 0
}

// bytesEqual is a nil-safe comparison.
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// timeNow/timeSince/sleepShort/millisDeadline are test seams.
var timeNow = time.Now

func timeSince(t time.Time) time.Duration { return time.Since(t) }

func sleepShort() { time.Sleep(2 * time.Millisecond) }

func millisDeadline(millis int) time.Time {
	return time.Now().Add(time.Duration(millis) * time.Millisecond)
}
