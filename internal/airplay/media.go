package airplay

import (
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"wheelplay-go/internal/bplist"
)

// MediaSink is the consumer of negotiated CarPlay media (MediaSink.kt).
type MediaSink interface {
	OnVideoCodec(streamType int, codec VideoCodec)
	OnVideoConfig(streamType int, codecData []byte)
	OnVideoFrame(streamType int, frame *ScreenFrame)
	// OnScreenStreamActive reports whether the screen stream is usable.
	OnScreenStreamActive(streamType int, active bool)
	// OnAudioStarted fires on the first decrypted audio packet.
	OnAudioStarted(streamType int, format AudioFormat, firstSample uint32)
	// OnAudioRtp delivers each decrypted RTP packet (header + payload).
	OnAudioRtp(streamType int, format AudioFormat, packet []byte, sample uint32)
	OnAudioStopped(streamType int)
}

// MediaHandler is negotiated by the RTSP session for each SETUP
// (AirPlayMediaHandler.kt).
type MediaHandler interface {
	OnScreen(s *Session, streamType int, params *bplist.Dict) (dataPort int, ok bool)
	OnAudio(s *Session, streamType int, params *bplist.Dict) (resp *bplist.Dict, ok bool)
	OnDataStream(s *Session, params *bplist.Dict) (resp *bplist.Dict, ok bool)
	OnFeedback(s *Session) *bplist.Dict
	OnTeardown(s *Session, streamType int)
	OnSessionClosed(s *Session)
	OnSetupResponseSent(s *Session)
	SetIapTunnelHandler(handler func(bridge *TunnelBridge) bool)
}

// IapDataStreamUUID is the clientTypeUUID required for the type-130 stream.
const IapDataStreamUUID = "E9459FD0-BCAD-4C45-820F-1E72447EF2F2"

// MediaEngine implements MediaHandler and owns all live streams for all
// sessions (CarPlayMediaEngine.kt). Generation-numbered stream keys keep a
// dead session from touching a new session's streams.
type MediaEngine struct {
	cfg    *Config
	sink   MediaSink
	mfi    MfiAuthenticator
	logger func(string)

	mu         sync.Mutex
	streams    map[string]closer
	pendingIap map[string]*tunnelEntry
	audioMeta  map[string]*audioMeta
	tunnel     func(bridge *TunnelBridge) bool
	captures   map[string]func()
}

type closer interface{ Close() }

type audioMeta struct {
	format           AudioFormat
	streamConnection string
	audioLatencyMs   int
	firstSample      uint32
	originNs         int64
	started          bool
}

type audioStreamEntry struct {
	stream  *AudioStream
	meta    *audioMeta
	port    int
	packets atomic.Uint64
}

// NewMediaEngine builds the engine. The NTP clock is per session; feedback
// reads it from the session.
func NewMediaEngine(cfg *Config, sink MediaSink, mfi MfiAuthenticator, logger func(string)) *MediaEngine {
	if logger == nil {
		logger = func(string) {}
	}
	return &MediaEngine{
		cfg:        cfg,
		sink:       sink,
		mfi:        mfi,
		logger:     logger,
		streams:    make(map[string]closer),
		pendingIap: make(map[string]*tunnelEntry),
		audioMeta:  make(map[string]*audioMeta),
		captures:   make(map[string]func()),
	}
}

// SetIapTunnelHandler registers the duplex bridge consumer.
func (e *MediaEngine) SetIapTunnelHandler(handler func(bridge *TunnelBridge) bool) {
	e.mu.Lock()
	e.tunnel = handler
	e.mu.Unlock()
}

func streamKey(sessionID, name string, streamType int) string {
	return sessionID + "/" + name + "/" + strconv.Itoa(streamType)
}

// OnScreen negotiates a screen stream: bind a TCP listener and return its
// port; the phone connects and sends encrypted records.
func (e *MediaEngine) OnScreen(s *Session, streamType int, params *bplist.Dict) (int, bool) {
	key := streamKey(s.ID(), "screen", streamType)
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv6unspecified})
	if err != nil {
		e.logger("screen listen failed: " + err.Error())
		return 0, false
	}
	port := ln.Addr().(*net.TCPAddr).Port
	e.logger(fmt.Sprintf("airplay screen setup type=%d port=%d connectionID=%s", streamType, port,
		unsignedPlistDecimal(params, "streamConnectionID")))
	ss := &screenListenerEntry{engine: e, session: s, streamType: streamType, ln: ln, key: key}
	go ss.acceptLoop()
	e.mu.Lock()
	if old, ok := e.streams[key]; ok {
		old.Close()
	}
	e.streams[key] = ss
	e.mu.Unlock()
	return port, true
}

type screenListenerEntry struct {
	engine     *MediaEngine
	session    *Session
	streamType int
	ln         *net.TCPListener
	key        string
	closed     bool
	mu         sync.Mutex
	stream     *ScreenStream
	firstFrame sync.Once
	frameCount atomic.Uint64
}

func (l *screenListenerEntry) acceptLoop() {
	conn, err := l.ln.Accept()
	if err != nil {
		return
	}
	l.engine.logger(fmt.Sprintf("airplay screen stream connected type=%d remote=%s", l.streamType, conn.RemoteAddr()))
	shared := l.session.SharedSecret()
	if shared == nil {
		_ = conn.Close()
		return
	}
	connID := l.session.ScreenConnectionID(l.streamType)
	key, err := DataStreamKey(shared, connID)
	if err != nil {
		_ = conn.Close()
		return
	}
	stream, err := NewScreenStream(conn, key, l, func(err error) {
		reason := "peer EOF"
		if err != nil {
			reason = err.Error()
		}
		l.engine.logger("screen stream closed: " + l.key + " reason=" + reason)
		l.engine.mu.Lock()
		if cur, ok := l.engine.streams[l.key]; ok && cur == closer(l) {
			delete(l.engine.streams, l.key)
		}
		l.engine.mu.Unlock()
		l.engine.sink.OnScreenStreamActive(l.streamType, false)
	})
	if err != nil {
		_ = conn.Close()
		return
	}
	l.mu.Lock()
	l.stream = stream
	l.mu.Unlock()
	l.engine.sink.OnScreenStreamActive(l.streamType, true)
	stream.Serve()
}

// OnCodec forwards the negotiated codec.
func (l *screenListenerEntry) OnCodec(codec VideoCodec) {
	l.engine.logger(fmt.Sprintf("airplay screen codec type=%d codec=%d", l.streamType, codec))
	l.engine.sink.OnVideoCodec(l.streamType, codec)
}

// OnConfig forwards codec-specific data.
func (l *screenListenerEntry) OnConfig(codecData []byte) {
	l.engine.logger(fmt.Sprintf("airplay screen config type=%d codec-data=%d", l.streamType, len(codecData)))
	l.engine.sink.OnVideoConfig(l.streamType, codecData)
}

// OnFrame forwards a decrypted frame and renders diagnostics.
func (l *screenListenerEntry) OnFrame(frame *ScreenFrame) {
	count := l.frameCount.Add(1)
	if count == 1 {
		l.engine.logger(fmt.Sprintf("airplay screen first frame type=%d bytes=%d keyframe=%t pts=%d",
			l.streamType, len(frame.AnnexB), frame.Keyframe, frame.PtsUs))
	} else if count%30 == 0 {
		l.engine.logger(fmt.Sprintf("airplay screen frames type=%d count=%d latest-bytes=%d keyframe=%t",
			l.streamType, count, len(frame.AnnexB), frame.Keyframe))
	}
	l.engine.sink.OnVideoFrame(l.streamType, frame)
}

// Close stops the listener and any live stream.
func (l *screenListenerEntry) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	l.closed = true
	_ = l.ln.Close()
	if l.stream != nil {
		l.stream.Close()
	}
}

// OnAudio negotiates an audio stream (CarPlayMediaEngine.onAudio).
func (e *MediaEngine) OnAudio(s *Session, streamType int, params *bplist.Dict) (*bplist.Dict, bool) {
	key := streamKey(s.ID(), "audio", streamType)
	shared := s.SharedSecret()
	if shared == nil {
		return nil, false
	}
	bits := params.Uint("audioFormat")
	audioType := params.String("audioType")
	if audioType == "" {
		audioType = "default"
	}
	latencyMs := int(params.Uint("audioLatencyMs"))
	connID := unsignedPlistDecimal(params, "streamConnectionID")
	format := AudioFormatFromBits(bits, streamType, audioType)
	e.logger(fmt.Sprintf("airplay audio setup type=%d audioType=%s format=0x%x codec=%s rate=%d channels=%d latency=%dms",
		streamType, audioType, bits, audioCodecName(format), format.SampleRate, format.Channels, latencyMs))

	// Tear down any previous stream/meta for this type.
	e.closeAudioKey(key, streamType)

	decKey, err := DataStreamKey(shared, connID)
	if err != nil {
		return nil, false
	}
	meta := &audioMeta{format: format, streamConnection: connID, audioLatencyMs: latencyMs}
	entry := &audioStreamEntry{meta: meta}
	stream, err := NewAudioStream(format, decKey, &audioPacketRouter{engine: e, streamType: streamType, entry: entry})
	if err != nil {
		return nil, false
	}
	entry.stream = stream
	entry.port = stream.DataPort()

	resp := bplist.NewDict()
	resp.Set("type", uint64(streamType))
	resp.Set("dataPort", uint64(entry.port))
	resp.Set("controlPort", uint64(stream.ControlPort()))
	if connID != "" {
		if v, perr := strconv.ParseUint(connID, 10, 64); perr == nil {
			resp.Set("streamConnectionID", v)
		}
	}

	e.mu.Lock()
	e.streams[key] = stream
	e.audioMeta[key] = meta
	e.mu.Unlock()
	go stream.Serve()
	return resp, true
}

type audioPacketRouter struct {
	engine     *MediaEngine
	streamType int
	entry      *audioStreamEntry
}

// OnRtp routes a decrypted packet into the sink, recording origin state.
func (r *audioPacketRouter) OnRtp(format AudioFormat, packet []byte, sample uint32) {
	count := r.entry.packets.Add(1)
	if count == 1 || count%500 == 0 {
		r.engine.logger(fmt.Sprintf("airplay audio packets type=%d count=%d bytes=%d sample=%d",
			r.streamType, count, len(packet)-RTPHeaderLen, sample))
	}
	meta := r.entry.meta
	r.engine.mu.Lock()
	first := !meta.started
	if first {
		meta.started = true
		meta.firstSample = sample
		meta.originNs = time.Now().UnixNano()
	}
	r.engine.mu.Unlock()
	if first {
		r.engine.sink.OnAudioStarted(r.streamType, format, sample)
	}
	r.engine.sink.OnAudioRtp(r.streamType, format, packet, sample)
}

func audioCodecName(format AudioFormat) string {
	switch {
	case format.IsAac:
		return "AAC"
	case format.IsOpus:
		return "Opus"
	default:
		return "LPCM"
	}
}

func (r *audioPacketRouter) OnError(err error) {
	r.engine.logger("audio packet error: " + err.Error())
}

// OnDataStream negotiates the iAP2 tunnel stream (type 130).
func (e *MediaEngine) OnDataStream(s *Session, params *bplist.Dict) (*bplist.Dict, bool) {
	e.logger("airplay data stream setup received")
	clientType := params.String("clientTypeUUID")
	if clientType != IapDataStreamUUID {
		e.logger("data stream rejected: unexpected clientTypeUUID")
		return nil, false
	}
	shared := s.SharedSecret()
	if shared == nil {
		return nil, false
	}
	seed := unsignedPlistDecimal(params, "seed")
	readKey, err := derive32(shared, DataStreamSalt+seed, DataStreamOutputKey)
	if err != nil {
		return nil, false
	}
	tunnel, err := NewIapTunnel(net.IPv4zero, readKey, nil)
	if err != nil {
		return nil, false
	}
	port := tunnel.Port()
	bridge := NewTunnelBridge(tunnel, func(data []byte) error {
		return s.SendIapMessage(data)
	})
	tunnel.listener = &bridgeIngest{bridge: bridge}

	resp := bplist.NewDict()
	resp.Set("type", uint64(StreamData))
	resp.Set("streamID", uint64(1))
	resp.Set("dataPort", uint64(port))
	if seedRaw, ok := params.Get("streamConnectionID"); ok {
		if v, isU := seedRaw.(uint64); isU {
			resp.Set("streamConnectionID", v)
		}
	}

	key := streamKey(s.ID(), "data", StreamData)
	entry := &tunnelEntry{tunnel: tunnel, bridge: bridge, session: s, engine: e}
	e.mu.Lock()
	if old, ok := e.streams[key]; ok {
		old.Close()
	}
	e.streams[key] = entry
	e.pendingIap[key] = entry
	e.mu.Unlock()
	go tunnel.Serve()
	return resp, true
}

type bridgeIngest struct{ bridge *TunnelBridge }

func (b *bridgeIngest) OnIap(data []byte) {
	if err := b.bridge.Ingest(data); err != nil {
		b.bridge.MarkFailed(err)
	}
}

func (b *bridgeIngest) OnClosed(err error) {
	b.bridge.MarkFailed(err)
}

type tunnelEntry struct {
	tunnel  *IapTunnel
	bridge  *TunnelBridge
	session *Session
	engine  *MediaEngine
}

func (t *tunnelEntry) Close() {
	t.bridge.Close()
	t.tunnel.Close()
}

func (e *MediaEngine) tunnelHandler() func(*TunnelBridge) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.tunnel
}

// OnFeedback builds the audio timing feedback (CarPlayMediaEngine.onFeedback).
func (e *MediaEngine) OnFeedback(s *Session) *bplist.Dict {
	e.mu.Lock()
	defer e.mu.Unlock()
	entries := []any{}
	for key, meta := range e.audioMeta {
		if !meta.started {
			continue
		}
		streamType := streamTypeFromKey(key)
		entry := bplist.NewDict()
		entry.Set("type", uint64(streamType))
		entry.Set("sampleRate", uint64(meta.format.RtpClockRate))
		if v, err := strconv.ParseUint(meta.streamConnection, 10, 64); err == nil {
			entry.Set("streamConnectionID", v)
		}
		ts := s.Ntp().SyncedNtp()
		entry.Set("timestamp", ts)
		entry.Set("timestampRawNs", uint64(time.Now().UnixNano()))
		elapsedSec := float64(time.Now().UnixNano()-meta.originNs) / 1e9
		playout := float64(meta.audioLatencyMs) / 1000
		sampleTime := (uint64(meta.firstSample) + uint64(elapsedSec*float64(meta.format.RtpClockRate))) & 0xffffffff
		_ = playout
		entry.Set("sampleTime", sampleTime)
		entries = append(entries, entry)
	}
	if len(entries) == 0 {
		return nil
	}
	feedback := bplist.NewDict()
	feedback.Set("streams", entries)
	return feedback
}

func streamTypeFromKey(key string) int {
	for i := len(key) - 1; i >= 0; i-- {
		if key[i] == '/' {
			v, err := strconv.Atoi(key[i+1:])
			if err == nil {
				return v
			}
		}
	}
	return 0
}

// OnTeardown closes the matching streams.
func (e *MediaEngine) OnTeardown(s *Session, streamType int) {
	e.closeStreamKeys(func(key string) bool {
		return keySession(key) == s.ID() && streamTypeFromKey(key) == streamType
	})
}

// OnSessionClosed closes every stream of the session.
func (e *MediaEngine) OnSessionClosed(s *Session) {
	id := s.ID()
	e.closeStreamKeys(func(key string) bool { return keySession(key) == id })
}

// OnSetupResponseSent is invoked after each RTSP response flush.
func (e *MediaEngine) OnSetupResponseSent(s *Session) {
	key := streamKey(s.ID(), "data", StreamData)
	e.mu.Lock()
	entry := e.pendingIap[key]
	if entry != nil {
		delete(e.pendingIap, key)
	}
	handler := e.tunnel
	e.mu.Unlock()
	if entry == nil {
		return
	}
	if handler == nil || !handler(entry.bridge) {
		e.logger("iap tunnel handler rejected the stream after SETUP response")
		entry.Close()
		s.Close()
	}
}

func keySession(key string) string {
	for i := 0; i < len(key); i++ {
		if key[i] == '/' {
			return key[:i]
		}
	}
	return key
}

func (e *MediaEngine) closeStreamKeys(match func(string) bool) {
	var toClose []closer
	var audioKeys []string
	var audioStopped []int
	e.mu.Lock()
	for key, c := range e.streams {
		if match(key) {
			toClose = append(toClose, c)
			delete(e.streams, key)
			delete(e.pendingIap, key)
			if _, isAudio := e.audioMeta[key]; isAudio {
				audioKeys = append(audioKeys, key)
			}
		}
	}
	for _, key := range audioKeys {
		meta := e.audioMeta[key]
		delete(e.audioMeta, key)
		if meta != nil {
			audioStopped = append(audioStopped, streamTypeFromKey(key))
		}
	}
	e.mu.Unlock()
	for _, streamType := range audioStopped {
		e.sink.OnAudioStopped(streamType)
	}
	for _, c := range toClose {
		c.Close()
	}
}

func (e *MediaEngine) closeAudioKey(key string, streamType int) {
	e.closeStreamKeys(func(k string) bool { return k == key })
	_ = streamType
}

// unsignedPlistDecimal formats a plist integer as its unsigned decimal
// string (CarPlayMediaEngine.unsignedPlistDecimal).
func unsignedPlistDecimal(d *bplist.Dict, key string) string {
	v, ok := d.Get(key)
	if !ok {
		return ""
	}
	switch n := v.(type) {
	case uint64:
		return strconv.FormatUint(n, 10)
	case int64:
		return strconv.FormatUint(uint64(n), 10)
	case string:
		return n
	}
	return ""
}
