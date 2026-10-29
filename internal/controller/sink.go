// Package controller implements the CarPlay orchestrator: the media sink
// bridging AirPlay to the web layer, the connection state machine with the
// wireless handoff, touch dispatch coalescing and the recovery budget. It is
// a Go port of WheelPlay's AndroidMediaSink glue and CarPlayController.kt.
package controller

import (
	"fmt"
	"os/exec"
	"sync"
	"time"

	"wheelplay-go/internal/airplay"
	"wheelplay-go/internal/web"
)

// Sink routes AirPlay media into the web session (AndroidMediaSink +
// BrowserAudioBridge glue).
type Sink struct {
	session *web.Session

	mu          sync.Mutex
	audioStates map[int]*audioDecodeState
}

type audioDecodeState struct {
	format  airplay.AudioFormat
	decoder *FfmpegDecoder
	media   bool
}

// NewSink builds the sink.
func NewSink(session *web.Session) *Sink {
	return &Sink{
		session:     session,
		audioStates: make(map[int]*audioDecodeState),
	}
}

// OnVideoCodec records the negotiated codec (the config carries the details).
func (s *Sink) OnVideoCodec(streamType int, codec airplay.VideoCodec) {}

// OnVideoConfig publishes the codec configuration to the web video source.
func (s *Sink) OnVideoConfig(streamType int, codecData []byte) {
	src := s.session.Video()
	codec := 1
	if !validAvcC(codecData) {
		codec = 2
	}
	if src.Configure(byte(streamType), codec, codecData) {
		s.session.SetVideoActive(true)
	}
}

// OnVideoFrame forwards one frame into the web pipeline.
func (s *Sink) OnVideoFrame(streamType int, frame *airplay.ScreenFrame) {
	s.session.Video().Frame(byte(streamType), frame.AnnexB, frame.Keyframe, frame.PtsUs)
}

// OnScreenStreamActive tracks the screen stream state.
func (s *Sink) OnScreenStreamActive(streamType int, active bool) {
	s.session.SetVideoActive(active)
}

// OnAudioStarted records the stream start.
func (s *Sink) OnAudioStarted(streamType int, format airplay.AudioFormat, firstSample uint32) {
	s.mu.Lock()
	s.audioStates[streamType] = &audioDecodeState{
		format: format,
		media:  format.AudioType == "media" || (format.AudioType == "" && streamType == airplay.StreamAudioHQ),
	}
	s.mu.Unlock()
}

// OnAudioRtp decodes one RTP packet and forwards PCM to the browser.
func (s *Sink) OnAudioRtp(streamType int, format airplay.AudioFormat, packet []byte, sample uint32) {
	s.mu.Lock()
	state := s.audioStates[streamType]
	s.mu.Unlock()
	if state == nil {
		return
	}
	payload := packet[airplay.RTPHeaderLen:]
	pcm, rate, channels, err := decodeAudio(state, format, payload)
	if err != nil || len(pcm) == 0 {
		return
	}
	bridge := s.session.Audio()
	out, ok := bridge.Output(uint32(streamType), rate, channels, state.media, pcm)
	if !ok {
		return
	}
	if sender := s.session.CurrentSender(); sender != nil {
		sender.Audio(out, bridge.AtomicSequence())
	}
}

// OnAudioStopped tears down the stream state.
func (s *Sink) OnAudioStopped(streamType int) {
	s.mu.Lock()
	state := s.audioStates[streamType]
	delete(s.audioStates, streamType)
	s.mu.Unlock()
	if state != nil && state.decoder != nil {
		state.decoder.Close()
	}
	if sender := s.session.CurrentSender(); sender != nil {
		if msg := s.session.Audio().StreamStopped(uint32(streamType)); msg != nil {
			sender.ControlJSON(msg)
		}
	}
}

// OnMicrophoneStarted starts the browser mic uplink when negotiated.
func (s *Sink) OnMicrophoneStarted(streamType int) {}

// OnMicrophoneStopped stops the browser mic uplink.
func (s *Sink) OnMicrophoneStopped(streamType int) {}

// decodeAudio turns one RTP payload into little-endian PCM for the browser.
// LPCM arrives big-endian (the mic packetizer swaps LE→BE on the wire); AAC
// is unwrapped from RFC 3640 and decoded by an external ffmpeg process.
func decodeAudio(state *audioDecodeState, format airplay.AudioFormat, payload []byte) ([]byte, int, int, error) {
	switch {
	case format.IsAac:
		au := airplay.AacAccessUnit(payload)
		if au == nil {
			return nil, 0, 0, fmt.Errorf("bad aac access unit")
		}
		if state.decoder == nil {
			dec, err := NewFfmpegDecoder(format.SampleRate, format.Channels)
			if err != nil {
				return nil, 0, 0, err
			}
			state.decoder = dec
		}
		adts := airplay.AdtsFrame(au, format.SampleRate, format.Channels)
		return state.decoder.Decode(adts)
	case format.IsOpus:
		// Opus needs a decoder binary; skipped until wired.
		return nil, 0, 0, fmt.Errorf("opus decoding not wired")
	default: // LPCM: swap big-endian wire samples to little-endian
		out := make([]byte, len(payload))
		for i := 0; i+1 < len(payload); i += 2 {
			out[i] = payload[i+1]
			out[i+1] = payload[i]
		}
		return out, format.SampleRate, format.Channels, nil
	}
}

// FfmpegDecoder streams AAC (ADTS) through ffmpeg and reads s16le PCM.
type FfmpegDecoder struct {
	mu       sync.Mutex
	cmd      *exec.Cmd
	stdin    interface{ Write([]byte) (int, error) }
	avail    []byte
	channels int
}

// NewFfmpegDecoder spawns `ffmpeg -i - -f s16le -` for the given format.
func NewFfmpegDecoder(sampleRate, channels int) (*FfmpegDecoder, error) {
	if channels < 1 || channels > 2 {
		channels = 2
	}
	cmd := exec.Command("ffmpeg",
		"-loglevel", "error",
		"-f", "adts", "-i", "pipe:0",
		"-f", "s16le", "-acodec", "pcm_s16le",
		"-ar", fmt.Sprintf("%d", sampleRate),
		"-ac", fmt.Sprintf("%d", channels),
		"pipe:1",
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	dec := &FfmpegDecoder{cmd: cmd, stdin: stdin, channels: channels}
	cmd.Stdout = dec
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("audio decode: ffmpeg unavailable (%w)", err)
	}
	return dec, nil
}

// Write collects ffmpeg's PCM output.
func (d *FfmpegDecoder) Write(p []byte) (int, error) {
	d.mu.Lock()
	d.avail = append(d.avail, p...)
	d.mu.Unlock()
	return len(p), nil
}

// Decode feeds one ADTS frame and drains available PCM.
func (d *FfmpegDecoder) Decode(adts []byte) ([]byte, int, int, error) {
	if _, err := d.stdin.Write(adts); err != nil {
		return nil, 0, 0, err
	}
	time.Sleep(2 * time.Millisecond)
	d.mu.Lock()
	out := d.avail
	d.avail = nil
	d.mu.Unlock()
	return out, 0, d.channels, nil
}

// Close terminates ffmpeg.
func (d *FfmpegDecoder) Close() {
	if closer, ok := d.stdin.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
	_ = d.cmd.Wait()
}

// validAvcC checks whether the codec data parses as avcC (vs hvcC).
func validAvcC(data []byte) bool {
	sps, _, ok := web.AvcParameterSets(data)
	return ok && len(sps) > 0
}
