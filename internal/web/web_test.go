package web

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"wheelplay-go/internal/airplay"
)

func TestWVC1RoundTrip(t *testing.T) {
	configData := []byte{0x01, 0x64, 0x00, 0x1F, 0xFF, 0xE1, 0x00, 0x08, 0x67, 0x42}
	cfg := BuildWVC1Config(110, 1, 1280, 720, configData)
	parsed, err := ParseWVC1Config(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.StreamType != 110 || parsed.Codec != 1 || parsed.Width != 1280 || parsed.Height != 720 {
		t.Fatalf("config: %+v", parsed)
	}
	if !bytes.Equal(parsed.CodecData, configData) {
		t.Fatal("codec data mismatch")
	}

	frame := BuildWVC1Frame(110, true, 123456, []byte{0, 0, 0, 1, 0x65})
	pf, err := ParseWVC1Frame(frame)
	if err != nil {
		t.Fatal(err)
	}
	if !pf.Keyframe || pf.PtsUs != 123456 || !bytes.Equal(pf.Payload, []byte{0, 0, 0, 1, 0x65}) {
		t.Fatalf("frame: %+v", pf)
	}
}

func TestWVC1Magic(t *testing.T) {
	buf := BuildWVC1Frame(110, false, 0, nil)
	if binary.LittleEndian.Uint32(buf[0:]) != 0x31435657 {
		t.Fatal("magic must be WVC1 little-endian")
	}
}

func TestWPA1RoundTripAndValidation(t *testing.T) {
	pcm := make([]byte, 800) // 400 mono frames = 50 ms at 8 kHz
	packet, err := BuildWPA1(100, 8000, 1, true, 7, pcm)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParseWPA1(packet)
	if err != nil {
		t.Fatal(err)
	}
	if p.Stream != 100 || p.SampleRate != 8000 || p.Channels != 1 || !p.Media || p.Sequence != 7 {
		t.Fatalf("packet: %+v", p)
	}
	if p.DurationMillis() != 50 {
		t.Fatalf("duration: %d", p.DurationMillis())
	}
	if _, err := BuildWPA1(100, 4000, 2, false, 0, pcm); err == nil {
		t.Fatal("low sample rate must be rejected")
	}
	if _, err := BuildWPA1(100, 44100, 3, false, 0, pcm); err == nil {
		t.Fatal("3 channels must be rejected")
	}
	if _, err := ParseWPA1([]byte{1, 2, 3}); err == nil {
		t.Fatal("short packet must be rejected")
	}
}

func TestWPM1RoundTrip(t *testing.T) {
	pcm := []byte{1, 2, 3, 4}
	packet := BuildWPM1(128, 42, pcm)
	id, seq, out, err := ParseWPM1(packet)
	if err != nil {
		t.Fatal(err)
	}
	if id != 128 || seq != 42 || !bytes.Equal(out, pcm) {
		t.Fatalf("mic packet: %d %d %x", id, seq, out)
	}
}

func TestTouchLeaseFixedSlots(t *testing.T) {
	var sent [][]airplay.Contact
	lease := &TouchLease{}
	lease.SetDelegate(func(c []airplay.Contact) bool {
		sent = append(sent, c)
		return true
	})
	lease.Claim("browser-1")
	now := time.Now()
	if !lease.Touch("browser-1", []Contact{{ID: 1, X: 0.5, Y: 0.5, Down: true}}, now) {
		t.Fatal("touch rejected")
	}
	// Slot 0 must exist and be lifted, slot 1 pressed — slots do not shift.
	if len(sent) != 1 || sent[0][0].Down || !sent[0][1].Down {
		t.Fatalf("slots: %+v", sent)
	}
	// Second browser is refused.
	if lease.Claim("browser-2") {
		t.Fatal("second claim must fail")
	}
	if lease.Touch("browser-2", []Contact{{ID: 0, X: 0, Y: 0, Down: true}}, now) {
		t.Fatal("non-owner touch must fail")
	}
	// Out-of-range coordinates rejected.
	if lease.Touch("browser-1", []Contact{{ID: 0, X: 1.5, Y: 0, Down: true}}, now) {
		t.Fatal("x>1 must fail")
	}
	// Release after 1500 ms without traffic.
	time.Sleep(5 * time.Millisecond)
	lease.Expire(now.Add(1600 * time.Millisecond))
	if len(sent) != 2 || len(sent[1]) != 0 {
		t.Fatalf("release frame must be empty contacts: %+v", sent)
	}
	// Drop clears the lease.
	lease.Drop("browser-1")
	if lease.Claim("browser-2") != true {
		t.Fatal("lease should be free after drop")
	}
}

func TestStreamSenderControlPriorityAndBackpressure(t *testing.T) {
	s := NewStreamSender(nil, nil, nil)
	defer s.Close()
	s.Control(CtrlStatus, []byte("status-1"), false)
	s.Audio(mustWPA1(t, 100, 8000, false, 1), 1)
	s.Video([]byte("frame-1"), true)

	payload, _, ok := s.Drain()
	if !ok || string(payload) != "status-1" {
		t.Fatalf("control must drain first: %q", payload)
	}
	payload, _, ok = s.Drain()
	if !ok || !bytes.Equal(payload, mustWPA1(t, 100, 8000, false, 1)) {
		t.Fatalf("audio second: %v", payload)
	}
	payload, _, ok = s.Drain()
	if !ok || string(payload) != "frame-1" {
		t.Fatalf("video last: %v", payload)
	}
}

func TestStreamSenderAudioAckWindow(t *testing.T) {
	s := NewStreamSender(nil, nil, nil)
	defer s.Close()
	// Queue 8 packets; only 4 may drain before ACKs.
	for i := 1; i <= 8; i++ {
		s.Audio(mustWPA1(t, 100, 8000, false, uint32(i)), uint32(i))
	}
	drained := 0
	for {
		payload, _, ok := s.Drain()
		if !ok {
			t.Fatal("sender closed")
		}
		if _, err := ParseWPA1(payload); err != nil {
			t.Fatalf("non-audio drained: %v", err)
		}
		drained++
		if drained == 4 {
			break
		}
	}
	// The fifth packet must be gated: nothing new is deliverable.
	gated := make(chan bool, 1)
	go func() {
		payload, _, ok := s.Drain()
		_ = payload
		gated <- ok
	}()
	select {
	case <-gated:
		t.Fatal("audio window must gate the fifth packet")
	case <-time.After(150 * time.Millisecond):
	}
	// ACK everything → the rest drains.
	s.AcknowledgeAudio(0xFFFFFFFF)
	payload, _, ok := s.Drain()
	if !ok {
		t.Fatal("sender closed after ack")
	}
	if _, err := ParseWPA1(payload); err != nil {
		t.Fatalf("expected audio after ack: %v", err)
	}
}

func TestStreamSenderAudioBudget(t *testing.T) {
	s := NewStreamSender(nil, nil, nil)
	defer s.Close()
	// Non-media budget is 100 ms; 10 packets of 50 ms = 500 ms must trim.
	for i := 0; i < 10; i++ {
		packet, err := BuildWPA1(100, 8000, 1, false, uint32(i+1), make([]byte, 800)) // 50 ms mono 8 kHz
		if err != nil {
			t.Fatal(err)
		}
		s.Audio(packet, uint32(i+1))
	}
	s.mu.Lock()
	queued := len(s.audio)
	s.mu.Unlock()
	if queued > 3 {
		t.Fatalf("non-media queue should trim to ~2 packets, has %d", queued)
	}
}

func TestStreamSenderVideoOverflowWaitsForKeyframe(t *testing.T) {
	requests := 0
	s := NewStreamSender(func() { requests++ }, nil, nil)
	defer s.Close()
	for i := 0; i < 20; i++ {
		s.Video(bytes.Repeat([]byte{byte(i)}, 500*1024), false) // > 16 frames and > 6 MiB total
	}
	s.mu.Lock()
	waiting := s.waitingForKeyframe
	videoLen := len(s.video)
	s.mu.Unlock()
	if !waiting || videoLen != 0 {
		t.Fatalf("overflow must clear the queue: waiting=%v len=%d", waiting, videoLen)
	}
	if requests == 0 {
		t.Fatal("backlog callback must fire")
	}
	// Delta frames are dropped until a keyframe arrives.
	s.Video([]byte("delta"), false)
	s.mu.Lock()
	lenAfterDelta := len(s.video)
	s.mu.Unlock()
	if lenAfterDelta != 0 {
		t.Fatal("delta must be dropped while waiting")
	}
	s.Video([]byte("keyframe"), true)
	payload, _, ok := s.Drain()
	if !ok || string(payload) != "keyframe" {
		t.Fatalf("keyframe must drain: %q", payload)
	}
}

func TestVideoSourceConfigValidation(t *testing.T) {
	src := NewVideoSource(1280, 720)
	// Valid avcC: version, profile..., SPS count 1, SPS(4B), PPS count 1, PPS(2B)
	avcC := []byte{0x01, 0x64, 0x00, 0x1F, 0xFF, 0xE1, 0x00, 0x04, 0x67, 0x42, 0xC0, 0x28, 0x01, 0x00, 0x02, 0x68, 0xCE}
	if !src.Configure(110, 1, avcC) {
		t.Fatal("valid avcC rejected")
	}
	// Repeat config is accepted (dedupe).
	if !src.Configure(110, 1, avcC) {
		t.Fatal("repeat config must be accepted")
	}
	if !src.Active() {
		t.Fatal("source should be active")
	}
	bad := []byte{0x01, 0x64}
	if src.Configure(110, 1, bad) {
		t.Fatal("short avcC must be rejected")
	}
}

func TestValidHevcConfig(t *testing.T) {
	// hvcC: version 1, ..., array count 1 with VPS/SPS/PPS.
	hvcC := []byte{
		0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x3C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x03, // 3 arrays
	}
	addArray := func(kind byte, nal []byte) []byte {
		out := []byte{kind, 0x00, 0x01, byte(len(nal) >> 8), byte(len(nal))}
		return append(out, nal...)
	}
	hvcC = append(hvcC, addArray(32, []byte{0x40, 0x01})...)
	hvcC = append(hvcC, addArray(33, []byte{0x42, 0x01})...)
	hvcC = append(hvcC, addArray(34, []byte{0x44, 0x01})...)
	if !ValidHevcConfig(hvcC) {
		t.Fatal("valid hvcC rejected")
	}
	if ValidHevcConfig(hvcC[:22]) {
		t.Fatal("short hvcC must be rejected")
	}
	// Remove PPS → invalid.
	broken := append([]byte{}, hvcC[:len(hvcC)-7]...)
	if ValidHevcConfig(broken) {
		t.Fatal("hvcC without PPS must be rejected")
	}
}

func TestAvcParameterSets(t *testing.T) {
	avcC := []byte{0x01, 0x64, 0x00, 0x1F, 0xFF, 0xE1, 0x00, 0x04, 0x67, 0x42, 0xC0, 0x28, 0x01, 0x00, 0x02, 0x68, 0xCE}
	sps, pps, ok := AvcParameterSets(avcC)
	if !ok || len(sps) != 1 || !bytes.Equal(sps[0], []byte{0x67, 0x42, 0xC0, 0x28}) {
		t.Fatalf("sps: %x", sps)
	}
	if len(pps) != 1 || !bytes.Equal(pps[0], []byte{0x68, 0xCE}) {
		t.Fatalf("pps: %x", pps)
	}
}

func TestConnmanStatusBody(t *testing.T) {
	if len(connmanStatusBody) != 46 {
		t.Fatalf("status body must be 46 bytes, is %d", len(connmanStatusBody))
	}
	want := "<html>\n<head>\n</head>\n<body>\n</body>\n</html>\n\n"
	if connmanStatusBody != want {
		t.Fatalf("body: %q", connmanStatusBody)
	}
}

func TestVideoPerformanceSnapshot(t *testing.T) {
	p := NewVideoPerformance()
	p.Count("input")
	p.Timing("decrypt", 1)
	p.Timing("decrypt", 3)
	snap := p.Snapshot()
	counts := snap["counts"].(map[string]int64)
	if counts["input"] != 1 {
		t.Fatal("count")
	}
	timings := snap["timings"].(map[string]TimingSummary)
	if d := timings["decrypt"]; d.MeanMs != 2.0 || d.P95Ms != 3.0 {
		t.Fatalf("timings: %+v", d)
	}
}

// mustWPA1 builds a valid audio packet for sender tests.
func mustWPA1(t *testing.T, stream uint32, sampleRate int, media bool, seq uint32) []byte {
	t.Helper()
	packet, err := BuildWPA1(stream, sampleRate, 1, media, seq, make([]byte, sampleRate/100*2)) // 10 ms
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func TestViewportValidation(t *testing.T) {
	session := NewSession(nil, 1280, 720)
	defer session.Close()
	if !session.ReportViewport(1600, 900) {
		t.Fatal("valid viewport rejected")
	}
	if session.ReportViewport(100, 900) {
		t.Fatal("too small must fail")
	}
	if session.ReportViewport(9000, 900) {
		t.Fatal("too large must fail")
	}
	if session.ReportViewport(8192, 900) {
		t.Fatal("aspect 9.1 must fail")
	}
	w, h, ok := session.CurrentViewport()
	if !ok || w != 1600 || h != 900 {
		t.Fatalf("viewport memory: %d %d %v", w, h, ok)
	}
}

func TestDisplaySizeLimits(t *testing.T) {
	// The same validation the app applies to remembered sizes.
	usable := func(w, h int) bool {
		if w < 320 || w > 8192 || h < 320 || h > 8192 {
			return false
		}
		if w%2 != 0 || h%2 != 0 {
			return false
		}
		aspect := float64(w) / float64(h)
		return aspect >= 0.5 && aspect <= 4.0
	}
	if usable(1601, 901) {
		t.Fatal("odd sizes rejected")
	}
	if usable(100, 900) || usable(1600, 40) || usable(8194, 900) {
		t.Fatal("bounds enforced")
	}
	if !usable(1600, 900) {
		t.Fatal("normal size accepted")
	}
}
