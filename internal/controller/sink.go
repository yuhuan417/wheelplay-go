// Package controller implements the CarPlay orchestrator: the media sink
// bridging AirPlay to the web layer, the connection state machine with the
// wireless handoff, touch dispatch coalescing and the recovery budget. It is
// a Go port of WheelPlay's AndroidMediaSink glue and CarPlayController.kt.
package controller

import (
	"encoding/binary"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/opus"
	"wheelplay-go/internal/airplay"
	"wheelplay-go/internal/web"
)

// Sink routes AirPlay media into the web session (AndroidMediaSink +
// BrowserAudioBridge glue).
type Sink struct {
	session *web.Session

	mu          sync.Mutex
	audioStates map[int]*audioDecodeState
	videoCodecs map[int]int
}

type audioDecodeState struct {
	format   airplay.AudioFormat
	decoder  *FfmpegDecoder
	opus     *opus.Decoder
	opusBuf  []int16
	media    bool
	queue    chan audioPacket
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
	packets  atomic.Uint64
	dropped  atomic.Uint64
	errors   atomic.Uint64
}

type audioPacket struct {
	rtp    []byte
	sample uint32
}

const audioQueueCapacity = 192

// NewSink builds the sink.
func NewSink(session *web.Session) *Sink {
	return &Sink{
		session:     session,
		audioStates: make(map[int]*audioDecodeState),
		videoCodecs: make(map[int]int),
	}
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

// OnAudioStarted records the stream start.
func (s *Sink) OnAudioStarted(streamType int, format airplay.AudioFormat, firstSample uint32) {
	state := &audioDecodeState{
		format: format,
		media:  isMediaPlayback(format),
		queue:  make(chan audioPacket, audioQueueCapacity),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	go s.runAudioDecode(streamType, state)
	s.mu.Lock()
	previous := s.audioStates[streamType]
	s.audioStates[streamType] = state
	s.mu.Unlock()
	stopAudioDecode(previous)
	fmt.Printf("audio stream ready type=%d codec=%s rate=%d channels=%d first-sample=%d\n",
		streamType, audioFormatLabel(format), format.SampleRate, format.Channels, firstSample)
}

func isMediaPlayback(format airplay.AudioFormat) bool {
	switch strings.ToLower(format.AudioType) {
	case "default", "alert", "compatibility", "telephony", "speechrecognition":
		return false
	case "media":
		return true
	default:
		return format.PayloadType == airplay.StreamAudioHQ
	}
}

// OnAudioRtp queues one RTP packet so decoding cannot block the UDP receive loop.
func (s *Sink) OnAudioRtp(streamType int, format airplay.AudioFormat, packet []byte, sample uint32) {
	s.mu.Lock()
	state := s.audioStates[streamType]
	s.mu.Unlock()
	if state == nil {
		return
	}
	job := audioPacket{rtp: append([]byte(nil), packet...), sample: sample}
	select {
	case <-state.stop:
		return
	case state.queue <- job:
	default:
		dropped := state.dropped.Add(1)
		if dropped == 1 || dropped%100 == 0 {
			fmt.Printf("audio queue full type=%d dropped=%d codec=%s\n", streamType, dropped, audioFormatLabel(format))
		}
	}
}

func (s *Sink) runAudioDecode(streamType int, state *audioDecodeState) {
	defer close(state.done)
	defer func() {
		if state.decoder != nil {
			state.decoder.Close()
		}
	}()
	for {
		select {
		case <-state.stop:
			return
		case job := <-state.queue:
			select {
			case <-state.stop:
				return
			default:
			}
			s.decodeAndForwardAudio(streamType, state, job)
		}
	}
}

func (s *Sink) decodeAndForwardAudio(streamType int, state *audioDecodeState, job audioPacket) {
	format := state.format
	packet := job.rtp
	if len(packet) < airplay.RTPHeaderLen {
		return
	}
	payload := packet[airplay.RTPHeaderLen:]
	pcm, rate, channels, err := decodeAudio(state, format, payload)
	count := state.packets.Add(1)
	if err != nil {
		failures := state.errors.Add(1)
		if failures == 1 || failures%100 == 0 {
			fmt.Printf("audio decode failed type=%d count=%d codec=%s: %v\n", streamType, failures, audioFormatLabel(format), err)
		}
		return
	}
	if len(pcm) == 0 {
		if count == 1 || count%500 == 0 {
			fmt.Printf("audio decode produced no PCM type=%d packets=%d codec=%s\n", streamType, count, audioFormatLabel(format))
		}
		return
	}
	select {
	case <-state.stop:
		return
	default:
	}
	bridge := s.session.Audio()
	out, ok := bridge.Output(uint32(streamType), rate, channels, state.media, pcm)
	if !ok {
		return
	}
	if sender := s.session.CurrentSender(); sender != nil {
		sender.Audio(out, bridge.AtomicSequence())
	}
	if count == 1 || count%500 == 0 {
		fmt.Printf("audio forwarded type=%d packets=%d pcm=%dB rate=%d channels=%d sample=%d\n", streamType, count, len(pcm), rate, channels, job.sample)
	}
}

func audioFormatLabel(format airplay.AudioFormat) string {
	switch {
	case format.IsAac:
		return "AAC"
	case format.IsOpus:
		return "Opus"
	default:
		return "LPCM"
	}
}

// OnAudioStopped tears down the stream state.
func (s *Sink) OnAudioStopped(streamType int) {
	s.mu.Lock()
	state := s.audioStates[streamType]
	delete(s.audioStates, streamType)
	s.mu.Unlock()
	stopAudioDecode(state)
	if sender := s.session.CurrentSender(); sender != nil {
		if msg := s.session.Audio().StreamStopped(uint32(streamType)); msg != nil {
			sender.ControlJSON(msg)
		}
	}
}

func stopAudioDecode(state *audioDecodeState) {
	if state == nil {
		return
	}
	state.stopOnce.Do(func() { close(state.stop) })
	<-state.done
}

// decodeAudio turns one RTP payload into little-endian PCM for the browser.
// LPCM arrives big-endian (the mic packetizer swaps LE→BE on the wire); AAC
// is unwrapped from RFC 3640 and decoded by an external ffmpeg process.
func decodeAudio(state *audioDecodeState, format airplay.AudioFormat, payload []byte) ([]byte, int, int, error) {
	switch {
	case format.IsAac:
		if len(payload) == 0 {
			return nil, 0, 0, fmt.Errorf("bad aac access unit")
		}
		if state.decoder == nil {
			dec, err := NewFfmpegDecoder(format.SampleRate, format.Channels)
			if err != nil {
				return nil, 0, 0, err
			}
			state.decoder = dec
		}
		adts := airplay.AdtsFrame(payload, format.SampleRate, format.Channels)
		return state.decoder.Decode(adts)
	case format.IsOpus:
		if len(payload) < 4 {
			return nil, 48000, 1, nil
		}
		if state.opus == nil {
			decoder, err := opus.NewDecoderWithOutput(48000, 1)
			if err != nil {
				return nil, 0, 0, fmt.Errorf("create opus decoder: %w", err)
			}
			state.opus = &decoder
		}
		const maxOpusSamples = 5760 // RFC 6716 maximum packet duration: 120 ms at 48 kHz.
		if cap(state.opusBuf) < maxOpusSamples {
			state.opusBuf = make([]int16, maxOpusSamples)
		}
		samples := state.opusBuf[:maxOpusSamples]
		n, err := state.opus.DecodeToInt16(payload, samples)
		if err != nil {
			return nil, 0, 0, fmt.Errorf("decode opus packet: %w", err)
		}
		pcm := make([]byte, n*2)
		for i, sample := range samples[:n] {
			binary.LittleEndian.PutUint16(pcm[i*2:], uint16(sample))
		}
		return pcm, 48000, 1, nil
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
	mu         sync.Mutex
	cmd        *exec.Cmd
	stdin      interface{ Write([]byte) (int, error) }
	avail      []byte
	sampleRate int
	channels   int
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
	dec := &FfmpegDecoder{cmd: cmd, stdin: stdin, sampleRate: sampleRate, channels: channels}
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
	return out, d.sampleRate, d.channels, nil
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
