package web

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"wheelplay-go/internal/airplay"
	"wheelplay-go/internal/probe"
)

// Server is one LAN listener (HTTP or HTTPS) hosting the static assets and
// the /stream WebSocket (LanWebServer.kt). WebCodecs video requires HTTPS.
type Server struct {
	session *Session
	secure  bool
	mux     *http.ServeMux

	tlsMu      sync.RWMutex
	tlsStatus  func() map[string]any
	tlsRenew   func() (string, bool)
	videoLogMu sync.RWMutex
	videoLog   func(string)

	probeHits *int64

	mu     sync.Mutex
	viewer *browserClient

	stop chan struct{}
}

// browserClient is one connected browser.
type browserClient struct {
	conn   *websocket.Conn
	sender *StreamSender
	server *Server
	remote string

	mu                sync.Mutex
	lastSeen          time.Time
	firstSeen         bool // connected but no message yet (8 s client timeout)
	ended             bool
	touchUnavailable  bool
	videoReportLogged bool
}

var _ WebVideoConsumer = (*browserClient)(nil)

// NewServer builds one listener; secure selects the HTTPS behaviour.
func NewServer(session *Session, secure bool) *Server {
	s := &Server{session: session, secure: secure, stop: make(chan struct{})}
	s.mux = http.NewServeMux()
	s.registerRoutes()
	return s
}

// Handler exposes the HTTP handler (tests, custom embedding).
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serve) }

// SetProbeCounter wires the shared connectivity-check counter (the status page
// reports DNS + HTTP checks together).
func (s *Server) SetProbeCounter(counter *int64) { s.probeHits = counter }

// SetVideoNegotiationLogger records browser codec negotiation diagnostics.
func (s *Server) SetVideoNegotiationLogger(logger func(string)) {
	s.videoLogMu.Lock()
	s.videoLog = logger
	s.videoLogMu.Unlock()
}

func (s *Server) logVideoNegotiation(event string) {
	s.videoLogMu.RLock()
	logger := s.videoLog
	s.videoLogMu.RUnlock()
	if logger != nil {
		logger(event)
	}
}

// SetTLSActions exposes live certificate status and an optional renewal action.
func (s *Server) SetTLSActions(status func() map[string]any, renew func() (string, bool)) {
	s.tlsMu.Lock()
	s.tlsStatus, s.tlsRenew = status, renew
	s.tlsMu.Unlock()
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/tls.json", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		summary := s.session.TLSSummary()
		s.tlsMu.RLock()
		status := s.tlsStatus
		s.tlsMu.RUnlock()
		if status != nil {
			for key, value := range status() {
				summary[key] = value
			}
		}
		_ = json.NewEncoder(w).Encode(summary)
	})
	s.mux.HandleFunc("/tls/renew", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if !s.checkOrigin(r) {
			http.Error(w, "Origin rejected", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		s.tlsMu.RLock()
		renew := s.tlsRenew
		s.tlsMu.RUnlock()
		if renew == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"accepted": false, "message": "证书续签服务不可用"})
			return
		}
		message, accepted := renew()
		if !accepted {
			w.WriteHeader(http.StatusConflict)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"accepted": accepted, "message": message})
	})
	s.mux.HandleFunc("/certificate.crt", func(w http.ResponseWriter, r *http.Request) {
		cert := s.session.CertificatePEM()
		if cert == nil {
			http.Error(w, "HTTPS not ready", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", "attachment; filename=wheelplay-certificate.crt")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(cert)
	})
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/stream" {
			s.upgradeStream(w, r)
			return
		}
		asset, ok := staticAsset(r.URL.Path)
		if !ok {
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", asset.contentType)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob:; media-src 'self' blob:; connect-src 'self' https://v.qq.com https://www.1905.com; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		_, _ = w.Write(asset.data)
	})
}

// ServeHTTP implements http.Handler with the WebSocket route wired in.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.serve(w, r) }

// serve answers connectivity checks before anything else: they are plain HTTP
// and the rooted routing resolves those names here, so a normal page would read
// as a captive portal (TeslaWifiProbe.answer).
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	if s.answerProbe(w, r) {
		return
	}
	s.mux.ServeHTTP(w, r)
}

// answerProbe writes the local answer for a check request and reports whether
// the request was one.
func (s *Server) answerProbe(w http.ResponseWriter, r *http.Request) bool {
	answer, ok := probe.HTTPAnswer(r.Host, r.URL.Path)
	if !ok {
		return false
	}
	if s.probeHits != nil {
		atomic.AddInt64(s.probeHits, 1)
	}
	log.Printf("Wi-Fi 联网检测：%s %s 来自 %s（Host: %s）", r.Method, r.URL.RequestURI(), r.RemoteAddr, r.Host)
	w.Header().Set("Cache-Control", "no-store")
	if answer.Status == http.StatusNoContent {
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	w.Header().Set("Content-Type", "text/html")
	if answer.Connman {
		w.Header().Set(probe.StatusHeader, probe.StatusHeaderValue)
		w.Header().Set(probe.CacheHeader, probe.CacheHeaderValue)
	}
	w.WriteHeader(answer.Status)
	_, _ = w.Write(answer.Body)
	return true
}

// upgrader validates the Origin against the Host header (same-origin rule).
func (s *Server) checkOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	scheme := "http"
	if s.secure {
		scheme = "https"
	}
	if !strings.HasPrefix(origin, scheme+"://") {
		return false
	}
	authority := strings.TrimPrefix(origin, scheme+"://")
	host := r.Host
	return strings.EqualFold(authority, host)
}

func (s *Server) upgradeStream(w http.ResponseWriter, r *http.Request) {
	if !s.checkOrigin(r) {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "Origin rejected", http.StatusForbidden)
		return
	}
	upgrader := websocket.Upgrader{
		ReadBufferSize:  32768,
		WriteBufferSize: 32768,
		CheckOrigin:     func(*http.Request) bool { return true }, // validated above
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	if tc, ok := conn.UnderlyingConn().(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	client := &browserClient{
		conn:     conn,
		server:   s,
		remote:   r.RemoteAddr,
		lastSeen: time.Now(),
	}
	s.registerViewer(client)
}

// registerViewer enforces the single-viewer rule across both listeners: the
// second browser receives busy and is disconnected (no takeover).
func (s *Server) registerViewer(client *browserClient) {
	session := s.session
	s.mu.Lock()
	if s.viewer != nil || !session.Touch().Claim(client) {
		s.mu.Unlock()
		// Send busy then close.
		busy, _ := json.Marshal(map[string]any{
			"type":    "busy",
			"message": "已有车机连接，请先在另一台车机断开",
		})
		_ = client.conn.WriteMessage(websocket.TextMessage, busy)
		_ = client.conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, "busy"), time.Now().Add(time.Second))
		_ = client.conn.Close()
		return
	}
	s.viewer = client
	s.mu.Unlock()
	s.logVideoNegotiation(fmt.Sprintf("browser websocket connected remote=%s secure=%t", client.remote, s.secure))

	client.sender = NewStreamSender(
		// onVideoBacklog: force keyframe request once.
		func() {
			session.Video().RequestKeyframe(true)
		},
		// onFailure
		func() {
			client.disconnect("串流连接中断")
		},
		// onClose
		func() {
			client.disconnect("连接已关闭")
		},
	)
	session.AddViewer(client)
	session.SetSender(client.sender)

	go client.writeLoop()
	go client.readLoop()
	s.startWatchdog(client)
}

// startWatchdog runs the 500 ms server watchdog for this viewer.
func (s *Server) startWatchdog(client *browserClient) {
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-ticker.C:
			}
			client.mu.Lock()
			idle := time.Since(client.lastSeen)
			ended := client.ended
			client.mu.Unlock()
			if ended {
				return
			}
			if idle > 6*time.Second {
				client.disconnect("连接超时")
				return
			}
			if client.sender.FrameStalled(time.Now()) {
				client.disconnect("连接超时")
				return
			}
			// Held fingers must lift when the browser dies mid-press.
			s.session.Touch().Expire(time.Now())
		}
	}()
}

// readLoop consumes browser messages until the socket ends.
func (c *browserClient) readLoop() {
	defer c.disconnect("连接结束")
	c.conn.SetReadLimit(32768)
	for {
		msgType, data, err := c.conn.ReadMessage()
		if err != nil {
			c.disconnect(fmt.Sprintf("WebSocket read ended: %v", err))
			return
		}
		c.mu.Lock()
		c.lastSeen = time.Now()
		c.mu.Unlock()
		switch msgType {
		case websocket.BinaryMessage:
			if len(data) > 20000 {
				c.disconnect("无效的控制消息")
				return
			}
			// Binary messages are reserved for server-to-browser media frames.
			c.disconnect("无效的控制消息")
			return
		case websocket.TextMessage:
			if !c.handleText(data) {
				return
			}
		}
	}
}

// handleText dispatches one JSON control message; false terminates.
func (c *browserClient) handleText(data []byte) bool {
	if len(data) > 32768 {
		c.disconnect("无效的控制消息")
		return false
	}
	var msg map[string]any
	if err := json.Unmarshal(data, &msg); err != nil {
		c.disconnect("无效的控制消息")
		return false
	}
	typ, _ := msg["type"].(string)
	session := c.server.session
	sender := c.sender
	switch typ {
	case "ping":
		status, _ := json.Marshal(session.StatusPayload(c.server.secure, sender))
		sender.Control(CtrlStatus, status, false)
	case "phone-connect":
		reply, _ := json.Marshal(map[string]any{
			"type":    "phone-connect-result",
			"message": session.RequestPhoneConnection(),
		})
		sender.Control(CtrlPhoneConnect, reply, false)
	case "viewport":
		width, okW := toInt(msg["width"])
		height, okH := toInt(msg["height"])
		if !okW || !okH || !session.ReportViewport(width, height) {
			c.disconnect("无效的控制消息")
			return false
		}
		c.server.logVideoNegotiation(fmt.Sprintf("browser viewport remote=%s reported=%dx%d", c.remote, width, height))
	case "webcodecs-start":
		if !c.server.secure {
			reason := "WebCodecs requires HTTPS; the plain-HTTP listener does not carry video"
			sender.WebCodecs().fail(reason)
			errMsg, _ := json.Marshal(map[string]any{"type": "webcodecs-error", "reason": reason})
			sender.Control(CtrlOther, errMsg, false)
			return true
		}
		sender.WebCodecs().markAttempted()
		c.videoReportLogged = false
		if config := session.Video().Config(); config != nil {
			codec := "H264"
			if config.Codec == 2 {
				codec = "H265"
			}
			request := fmt.Sprintf("video negotiation remote=%s codec=%s(%d) size=%dx%d codecData=%d source=%v",
				c.remote, codec, config.Codec, config.Width, config.Height, len(config.CodecData), session.Video().Performance().Snapshot())
			log.Print(request)
			c.server.logVideoNegotiation(request)
			if !session.Video().Attach(c, config) {
				log.Printf("browser video attach failed remote=%s", c.remote)
				return true
			}
			c.OnConfig(config)
			session.Video().RequestKeyframe(true)
		} else {
			event := fmt.Sprintf("video negotiation unavailable remote=%s reason=no-valid-AirPlay-video-config", c.remote)
			log.Print(event)
			c.server.logVideoNegotiation(event)
		}
	case "webcodecs-ready":
		sender.WebCodecs().setActive(true)
	case "webcodecs-keyframe":
		session.Video().RequestKeyframe(true)
	case "webcodecs-fallback":
		reason, _ := msg["reason"].(string)
		if reason == "" || len(reason) > 200 {
			reason = "decoder unavailable"
		}
		if detail, err := json.Marshal(msg["detail"]); err == nil && len(detail) <= 4096 {
			event := fmt.Sprintf("video decoder failed remote=%s reason=%q detail=%s", c.remote, reason, detail)
			log.Print(event)
			c.server.logVideoNegotiation(event)
		} else {
			event := fmt.Sprintf("video decoder failed remote=%s reason=%q", c.remote, reason)
			log.Print(event)
			c.server.logVideoNegotiation(event)
		}
		sender.WebCodecs().fail(reason)
		// No fallback transport: the video stays stopped with the error.
	case "webcodecs-report":
		if !c.videoReportLogged {
			if detail, err := json.Marshal(msg["detail"]); err == nil && len(detail) <= 4096 {
				event := fmt.Sprintf("video decoder report remote=%s detail=%s", c.remote, detail)
				log.Print(event)
				c.server.logVideoNegotiation(event)
				c.videoReportLogged = true
			}
		}
	case "webcodecs-unsupported":
		reason, _ := msg["reason"].(string)
		if reason == "" || len(reason) > 120 {
			reason = "VideoDecoder unavailable"
		}
		event := fmt.Sprintf("video decoder unsupported remote=%s reason=%q", c.remote, reason)
		log.Print(event)
		c.server.logVideoNegotiation(event)
		sender.WebCodecs().fail("browser unsupported: " + reason)
	case "touch":
		raw, _ := msg["contacts"].([]any)
		if len(raw) > 2 {
			c.disconnect("无效的控制消息")
			return false
		}
		contacts := make([]Contact, 0, len(raw))
		for _, item := range raw {
			m, ok := item.(map[string]any)
			if !ok {
				c.disconnect("无效的控制消息")
				return false
			}
			id, okID := toInt(m["id"])
			x, okX := toFloat(m["x"])
			y, okY := toFloat(m["y"])
			down, _ := m["down"].(bool)
			if !okID || !okX || !okY {
				c.disconnect("无效的控制消息")
				return false
			}
			contacts = append(contacts, Contact{ID: id, X: x, Y: y, Down: down})
		}
		if !session.Touch().Touch(c, contacts, time.Now()) {
			log.Printf("browser touch unavailable remote=%s owner=%t contacts=%d", c.remote, session.Touch().OwnerIs(c), len(contacts))
			c.mu.Lock()
			changed := !c.touchUnavailable
			c.touchUnavailable = true
			c.mu.Unlock()
			if changed {
				reply, _ := json.Marshal(map[string]any{"type": "input-unavailable"})
				sender.Control(CtrlInputUnavailable, reply, false)
			}
		} else {
			c.mu.Lock()
			changed := c.touchUnavailable
			c.touchUnavailable = false
			c.mu.Unlock()
			if changed {
				reply, _ := json.Marshal(map[string]any{"type": "input-ready"})
				sender.Control(CtrlInputReady, reply, false)
			}
		}
	default:
		c.disconnect("无效的控制消息")
		return false
	}
	return true
}

// writeLoop drains the sender to the socket; writes are serialized here.
func (c *browserClient) writeLoop() {
	var videoFrames int64
	for {
		payload, binaryFrame, ok := c.sender.Drain()
		if !ok {
			return
		}
		msgType := websocket.TextMessage
		if binaryFrame {
			msgType = websocket.BinaryMessage
		}
		c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := c.conn.WriteMessage(msgType, payload); err != nil {
			c.disconnect(fmt.Sprintf("WebSocket write failed: %v", err))
			return
		}
		if binaryFrame {
			if frame, err := ParseWVC1Frame(payload); err == nil {
				c.sender.WebCodecs().addFrame()
				videoFrames++
				if videoFrames == 1 || videoFrames%150 == 0 {
					log.Printf("browser video frames sent remote=%s count=%d bytes=%d keyframe=%t", c.remote, videoFrames, len(frame.Payload), frame.Keyframe)
				}
			} else if cfg, err := ParseWVC1Config(payload); err == nil {
				_ = cfg
			}
		}
	}
}

// disconnect tears down one browser client exactly once.
func (c *browserClient) disconnect(reason string) {
	c.mu.Lock()
	if c.ended {
		c.mu.Unlock()
		return
	}
	c.ended = true
	c.mu.Unlock()
	event := fmt.Sprintf("browser websocket disconnected remote=%s reason=%q", c.remote, reason)
	log.Print(event)
	c.server.logVideoNegotiation(event)
	if c.sender != nil {
		c.sender.Close()
	}
	c.server.session.Video().Detach(c)
	c.server.session.Touch().Drop(c)
	c.server.session.RemoveViewer(c)
	c.server.session.SetSender(nil)
	c.server.mu.Lock()
	if c.server.viewer == c {
		c.server.viewer = nil
	}
	c.server.mu.Unlock()
	_ = c.conn.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, reason), time.Now().Add(time.Second))
	_ = c.conn.Close()
}

// OnConfig, OnFrame and OnStopped connect the active browser to AirPlay video.
func (c *browserClient) OnConfig(config *WVC1Config) {
	if c.sender == nil || config == nil {
		return
	}
	frame := BuildWVC1Config(config.StreamType, config.Codec, config.Width, config.Height, config.CodecData)
	c.sender.Control(CtrlWebCodecsConfig, frame, true)
}

func (c *browserClient) OnFrame(streamType byte, annexB []byte, keyframe bool, ptsUs uint64) {
	if c.sender == nil {
		return
	}
	c.sender.Video(BuildWVC1Frame(streamType, keyframe, ptsUs, annexB), keyframe)
}

func (c *browserClient) OnStopped(streamType byte) {
	if c.sender == nil {
		return
	}
	c.sender.ControlJSON(map[string]any{"type": "webcodecs-stop", "streamType": streamType})
}

// Stop terminates all viewers of this server.
func (s *Server) Stop() {
	close(s.stop)
	s.mu.Lock()
	viewer := s.viewer
	s.viewer = nil
	s.mu.Unlock()
	if viewer != nil {
		viewer.disconnect("服务已停止")
	}
}

// toInt/toFloat/toUint64 convert loose JSON numbers.
func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	}
	return 0, false
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	}
	return 0, false
}

func toUint64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	}
	return 0, false
}

var _ = fmt.Sprintf
var _ = log.Printf
var _ = airplay.StreamScreenMain
