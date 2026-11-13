// Package controller implements the CarPlay orchestrator: the video sink,
// connection state machine, wireless handoff, touch dispatch and recovery.
package controller

import (
	"fmt"
	"sync"

	"wheelplay-go/internal/airplay"
	"wheelplay-go/internal/web"
)

// Sink routes AirPlay video into the web session.
type Sink struct {
	session     *web.Session
	mu          sync.Mutex
	videoCodecs map[int]int
}

// NewSink builds the sink.
func NewSink(session *web.Session) *Sink {
	return &Sink{session: session, videoCodecs: make(map[int]int)}
}

// OnVideoCodec records the negotiated codec (the config carries the details).
func (s *Sink) OnVideoCodec(streamType int, codec airplay.VideoCodec) {
	s.mu.Lock()
	s.videoCodecs[streamType] = int(codec)
	s.mu.Unlock()
}

// OnVideoConfig publishes the codec configuration to the web video source.
func (s *Sink) OnVideoConfig(streamType int, codecData []byte) {
	src := s.session.Video()
	s.mu.Lock()
	codec := s.videoCodecs[streamType]
	s.mu.Unlock()
	if codec == 0 {
		codec = 1
		if !validAvcC(codecData) {
			codec = 2
		}
	}
	if src.Configure(byte(streamType), codec, codecData) {
		fmt.Printf("airplay video config accepted type=%d codec=%s bytes=%d\n", streamType, videoCodecLabel(codec), len(codecData))
		s.session.SetVideoActive(true)
	} else {
		fmt.Printf("airplay video config rejected type=%d codec=%s bytes=%d\n", streamType, videoCodecLabel(codec), len(codecData))
	}
}

func videoCodecLabel(codec int) string {
	if codec == 2 {
		return "H.265"
	}
	return "H.264"
}

// OnVideoFrame forwards one frame into the web pipeline.
func (s *Sink) OnVideoFrame(streamType int, frame *airplay.ScreenFrame) {
	s.session.Video().Frame(byte(streamType), frame.AnnexB, frame.Keyframe, frame.PtsUs)
}

// OnScreenStreamActive tracks the screen stream state.
func (s *Sink) OnScreenStreamActive(streamType int, active bool) {
	s.session.SetVideoActive(active)
}

// validAvcC checks whether the codec data parses as avcC (vs hvcC).
func validAvcC(data []byte) bool {
	sps, _, ok := web.AvcParameterSets(data)
	return ok && len(sps) > 0
}
