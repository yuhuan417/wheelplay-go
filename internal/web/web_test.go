package web

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"wheelplay-go/internal/airplay"
)

func TestTLSStatusAndRenewalRoutes(t *testing.T) {
	session := NewSession(nil, 1280, 720)
	defer session.Close()
	server := NewServer(session, false)
	server.SetTLSActions(func() map[string]any {
		return map[string]any{"certificateNotAfter": "2030-01-01T00:00:00Z", "renewalEnabled": true}
	}, func() (string, bool) { return "续签已提交", true })
	app := httptest.NewServer(server.Handler())
	defer app.Close()

	response, err := http.Get(app.URL + "/tls.json")
	if err != nil {
		t.Fatal(err)
	}
	var status map[string]any
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	if status["certificateNotAfter"] != "2030-01-01T00:00:00Z" || status["renewalEnabled"] != true {
		t.Fatalf("TLS status fields missing: %+v", status)
	}

	req, err := http.NewRequest(http.MethodPost, app.URL+"/tls/renew", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", app.URL)
	response, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var result map[string]any
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || result["accepted"] != true || result["message"] != "续签已提交" {
		t.Fatalf("renewal response: code=%d body=%+v", response.StatusCode, result)
	}

	req, err = http.NewRequest(http.MethodPost, app.URL+"/tls/renew", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "http://attacker.example")
	response, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin renewal status=%d, want 403", response.StatusCode)
	}
}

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

func TestBrowserClientForwardsVideoToWebSocketSender(t *testing.T) {
	sender := NewStreamSender(nil, nil, nil)
	defer sender.Close()
	client := &browserClient{sender: sender}
	config := &WVC1Config{StreamType: 110, Codec: 1, Width: 1280, Height: 720,
		CodecData: []byte{0x01, 0x64, 0x00, 0x1f, 0xff, 0xe1, 0x00, 0x04, 0x67, 0x42, 0xc0, 0x28, 0x01, 0x00, 0x02, 0x68, 0xce}}
	client.OnConfig(config)
	client.OnFrame(110, []byte{0, 0, 0, 1, 0x65}, true, 987654)

	payload, binaryFrame, ok := sender.Drain()
	if !ok || !binaryFrame {
		t.Fatal("video config was not queued as a binary WebSocket frame")
	}
	parsedConfig, err := ParseWVC1Config(payload)
	if err != nil || parsedConfig.Codec != 1 || parsedConfig.Width != 1280 {
		t.Fatalf("queued config = %+v, err=%v", parsedConfig, err)
	}
	payload, binaryFrame, ok = sender.Drain()
	if !ok || !binaryFrame {
		t.Fatal("video frame was not queued as a binary WebSocket frame")
	}
	parsedFrame, err := ParseWVC1Frame(payload)
	if err != nil || !parsedFrame.Keyframe || parsedFrame.PtsUs != 987654 {
		t.Fatalf("queued video frame = %+v, err=%v", parsedFrame, err)
	}
}

type testSessionHooks struct {
	touches     int
	keyframes   int
	viewports   int
	offline     int
	connections int
}

func (h *testSessionHooks) RequestPhoneConnection() string {
	h.connections++
	return "started"
}
func (h *testSessionHooks) SendTouch([]airplay.Contact) bool { h.touches++; return true }
func (h *testSessionHooks) ApplyViewport(int, int)           { h.viewports++ }
func (h *testSessionHooks) BrowserOfflineTimeout()           { h.offline++ }
func (h *testSessionHooks) RequestKeyframe()                 { h.keyframes++ }

func TestLateInstalledHooksReceiveTouchAndVideoRecovery(t *testing.T) {
	session := NewSession(nil, 1280, 720)
	hooks := &testSessionHooks{}
	session.SetHooks(hooks)

	client := new(int)
	if !session.Touch().Claim(client) {
		t.Fatal("touch lease claim failed")
	}
	if !session.Touch().Touch(client, []Contact{{ID: 0, X: 0.5, Y: 0.5, Down: true}}, time.Now()) {
		t.Fatal("touch delegate did not use hooks installed after session construction")
	}
	avcC := []byte{0x01, 0x64, 0x00, 0x1F, 0xFF, 0xE1, 0x00, 0x04, 0x67, 0x42, 0xC0, 0x28, 0x01, 0x00, 0x02, 0x68, 0xCE}
	if !session.Video().Configure(airplayStreamType, 1, avcC) {
		t.Fatal("test video config rejected")
	}
	session.Video().RequestKeyframe(true)
	if hooks.touches != 1 || hooks.keyframes != 1 {
		t.Fatalf("late hooks calls: touches=%d keyframes=%d", hooks.touches, hooks.keyframes)
	}
}

func TestBrowserOfflineTimeoutResetsOnReconnect(t *testing.T) {
	session := NewSession(nil, 1280, 720)
	defer session.Close()
	hooks := &offlineTestHooks{}
	session.SetHooks(hooks)
	session.SetOfflinePolicy(20)
	session.SetStreaming(true)

	viewer := new(int)
	session.AddViewer(viewer)
	time.Sleep(35 * time.Millisecond)
	if got := hooks.timeouts.Load(); got != 0 {
		t.Fatalf("offline timeout fired with a viewer connected: %d", got)
	}
	session.RemoveViewer(viewer)
	deadline := time.Now().Add(time.Second)
	for hooks.timeouts.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := hooks.timeouts.Load(); got != 1 {
		t.Fatalf("offline timeout count = %d, want 1", got)
	}
}

type offlineTestHooks struct{ timeouts atomic.Int32 }

func (*offlineTestHooks) RequestPhoneConnection() string   { return "" }
func (*offlineTestHooks) SendTouch([]airplay.Contact) bool { return false }
func (*offlineTestHooks) ApplyViewport(int, int)           {}
func (h *offlineTestHooks) BrowserOfflineTimeout()         { h.timeouts.Add(1) }
func (*offlineTestHooks) RequestKeyframe()                 {}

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
	s.Video([]byte("frame-1"), true)

	payload, _, ok := s.Drain()
	if !ok || string(payload) != "status-1" {
		t.Fatalf("control must drain first: %q", payload)
	}
	payload, _, ok = s.Drain()
	if !ok || string(payload) != "frame-1" {
		t.Fatalf("video frame: %v", payload)
	}
}

func TestStreamSenderVideoOverflowWaitsForKeyframe(t *testing.T) {
	var requests atomic.Int64
	s := NewStreamSender(func() { requests.Add(1) }, nil, nil)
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
	if requests.Load() == 0 {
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

type videoCapture struct {
	frames int
	key    bool
	pts    uint64
}

func (v *videoCapture) OnConfig(*WVC1Config) {}
func (v *videoCapture) OnFrame(_ byte, _ []byte, keyframe bool, ptsUs uint64) {
	v.frames++
	v.key = keyframe
	v.pts = ptsUs
}
func (v *videoCapture) OnStopped(byte) {}

func TestVideoSourceReplaysRecentKeyframeOnAttach(t *testing.T) {
	src := NewVideoSource(1280, 720)
	config := []byte{0x01, 0x64, 0x00, 0x1f, 0xff, 0xe1, 0x00, 0x04, 0x67, 0x42, 0xc0, 0x28, 0x01, 0x00, 0x02, 0x68, 0xce}
	if !src.Configure(110, 1, config) {
		t.Fatal("valid H.264 config rejected")
	}
	src.Frame(110, []byte{0, 0, 0, 1, 0x65}, true, 1234)
	consumer := &videoCapture{}
	if !src.Attach(consumer, src.Config()) {
		t.Fatal("video consumer attach failed")
	}
	if consumer.frames != 1 || !consumer.key || consumer.pts != 1234 {
		t.Fatalf("recent keyframe was not replayed: %+v", consumer)
	}
	src.Frame(110, []byte{0, 0, 0, 1, 0x41}, false, 2234)
	if consumer.frames != 2 || consumer.key || consumer.pts != 2234 {
		t.Fatalf("live delta did not follow replayed keyframe: %+v", consumer)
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

func TestWebCodecsStartFailureDoesNotLockOutFutureStart(t *testing.T) {
	session := NewSession(nil, 1280, 720)
	defer session.Close()
	server := NewServer(session, true)
	sender := NewStreamSender(nil, nil, nil)
	defer sender.Close()
	client := &browserClient{server: server, sender: sender, remote: "test"}

	if !client.handleText([]byte(`{"type":"webcodecs-start"}`)) {
		t.Fatal("webcodecs-start without config disconnected viewer")
	}
	avcC := []byte{0x01, 0x64, 0x00, 0x1F, 0xFF, 0xE1, 0x00, 0x04, 0x67, 0x42, 0xC0, 0x28, 0x01, 0x00, 0x02, 0x68, 0xCE}
	if !session.Video().Configure(airplayStreamType, 1, avcC) {
		t.Fatal("valid H.264 config rejected")
	}
	status := session.StatusPayload(true, sender)
	if status["webCodecsAvailable"] != true {
		t.Fatalf("webCodecsAvailable after failed start = %v, want true", status["webCodecsAvailable"])
	}
	if !client.handleText([]byte(`{"type":"webcodecs-start"}`)) {
		t.Fatal("second webcodecs-start disconnected viewer")
	}
	status = session.StatusPayload(true, sender)
	if status["webCodecsAvailable"] != false || !session.Video().ConsumersActive() {
		t.Fatalf("after successful attach: available=%v active=%v", status["webCodecsAvailable"], session.Video().ConsumersActive())
	}
}

func TestWebCodecsStopResetsAttemptedStateForNextConfig(t *testing.T) {
	session := NewSession(nil, 1280, 720)
	defer session.Close()
	server := NewServer(session, true)
	sender := NewStreamSender(nil, nil, nil)
	defer sender.Close()
	client := &browserClient{server: server, sender: sender, remote: "test"}

	avcC := []byte{0x01, 0x64, 0x00, 0x1F, 0xFF, 0xE1, 0x00, 0x04, 0x67, 0x42, 0xC0, 0x28, 0x01, 0x00, 0x02, 0x68, 0xCE}
	if !session.Video().Configure(airplayStreamType, 1, avcC) {
		t.Fatal("valid H.264 config rejected")
	}
	if !client.handleText([]byte(`{"type":"webcodecs-start"}`)) {
		t.Fatal("webcodecs-start failed")
	}
	if !sender.configAttempted() || !session.Video().ConsumersActive() {
		t.Fatalf("expected attached consumer: attempted=%v active=%v", sender.configAttempted(), session.Video().ConsumersActive())
	}

	session.Video().Stop(airplayStreamType)
	if sender.configAttempted() || session.Video().ConsumersActive() {
		t.Fatalf("Stop did not reset consumer/attempted state: attempted=%v active=%v",
			sender.configAttempted(), session.Video().ConsumersActive())
	}
	if !session.Video().Configure(airplayStreamType, 1, avcC) {
		t.Fatal("reconfigure rejected")
	}
	status := session.StatusPayload(true, sender)
	if status["webCodecsAvailable"] != true {
		t.Fatalf("webCodecsAvailable after Stop+Configure = %v, want true", status["webCodecsAvailable"])
	}
}

type modeRecordingHooks struct {
	testSessionHooks
	ensures int
	forces  int
}

func (h *modeRecordingHooks) EnsurePhoneConnection() string {
	h.ensures++
	return "ensured"
}

func (h *modeRecordingHooks) ForcePhoneReconnect() string {
	h.forces++
	return "forced"
}

func TestPhoneConnectModesRouteToOptionalHooks(t *testing.T) {
	session := NewSession(nil, 1280, 720)
	defer session.Close()
	hooks := &modeRecordingHooks{}
	session.SetHooks(hooks)

	if got := session.RequestPhoneConnectionWithMode(""); got != "started" {
		t.Fatalf("default mode = %q, want started", got)
	}
	session.mu.Lock()
	session.phoneConnectAt = time.Time{}
	session.mu.Unlock()
	if got := session.RequestPhoneConnectionWithMode("ensure"); got != "ensured" {
		t.Fatalf("ensure mode = %q, want ensured", got)
	}
	session.mu.Lock()
	session.phoneConnectAt = time.Time{}
	session.mu.Unlock()
	if got := session.RequestPhoneConnectionWithMode("force"); got != "forced" {
		t.Fatalf("force mode = %q, want forced", got)
	}
	if hooks.connections != 1 || hooks.ensures != 1 || hooks.forces != 1 {
		t.Fatalf("counts: default=%d ensure=%d force=%d", hooks.connections, hooks.ensures, hooks.forces)
	}
}
