package web

import (
	"fmt"
	"sync"
	"time"

	"wheelplay-go/internal/airplay"
)

// SessionHooks connects the web layer to the CarPlay orchestrator.
type SessionHooks interface {
	// RequestPhoneConnection starts the connect flow and returns a user
	// message (WebSession.requestPhoneConnection, 3 s rate limit).
	RequestPhoneConnection() string
	// SendTouch forwards normalized contacts; false means no live channel.
	SendTouch(contacts []airplay.Contact) bool
	// ApplyViewport reports the browser viewport for adaptive resolution.
	ApplyViewport(width, height int)
	// BrowserOfflineTimeout fires when the offline policy expires.
	BrowserOfflineTimeout()
	// RequestKeyframe asks the AirPlay pipeline for an IDR frame.
	RequestKeyframe()
}

// PhoneConnectionModeHooks is an optional SessionHooks extension supporting
// non-disruptive reconnect checks ("ensure") and user-triggered hard resets
// ("force").
type PhoneConnectionModeHooks interface {
	EnsurePhoneConnection() string
	ForcePhoneReconnect() string
}

// OfflinePolicy values (BrowserOfflinePolicy).
const (
	OfflineKeep      = 0
	OfflineOneMinute = 60 * 1000
	OfflineFiveMin   = 300 * 1000
)

// Session is the singleton web session state shared by the HTTP and HTTPS
// listeners (WebSession.kt).
type Session struct {
	hooks SessionHooks
	touch *TouchLease
	video *VideoSource

	mu          sync.Mutex
	stage       string
	width       int
	height      int
	streaming   bool
	videoActive bool
	generation  uint64

	httpPort     int
	httpsPort    int
	httpsEnabled bool
	tlsError     string
	tlsEndpoint  *TLSEndpoint

	viewers     map[any]bool
	viewportW   int
	viewportH   int
	viewportSet bool
	adaptive    bool

	offlineActionMu   sync.Mutex // serialize expiry with a browser reconnect
	offlinePolicy     int
	offlineTimer      *time.Timer
	offlineGeneration uint64

	phoneConnectAt time.Time
	stopped        bool
	sender         *StreamSender
}

// SetSender records the current viewer's stream sender.
func (s *Session) SetSender(sender *StreamSender) {
	s.mu.Lock()
	s.sender = sender
	s.mu.Unlock()
}

// CurrentSender returns the active viewer's sender, if any.
func (s *Session) CurrentSender() *StreamSender {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sender
}

// SetHooks installs the controller hooks (when they are not known at
// construction time).
func (s *Session) SetHooks(hooks SessionHooks) {
	s.mu.Lock()
	s.hooks = hooks
	s.mu.Unlock()
}

func (s *Session) hooksSnapshot() SessionHooks {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hooks
}

// NewSession builds the web session.
func NewSession(hooks SessionHooks, displayWidth, displayHeight int) *Session {
	s := &Session{
		hooks:         hooks,
		stage:         "等待连接 iPhone",
		width:         displayWidth,
		height:        displayHeight,
		viewers:       make(map[any]bool),
		offlinePolicy: OfflineKeep,
		adaptive:      true,
	}
	s.touch = &TouchLease{}
	s.touch.SetDelegate(func(contacts []airplay.Contact) bool {
		current := s.hooksSnapshot()
		if current == nil {
			return false
		}
		return current.SendTouch(contacts)
	})
	s.video = NewVideoSource(displayWidth, displayHeight)
	s.video.SetRecovery(airplayStreamType, func(bool) {
		if current := s.hooksSnapshot(); current != nil {
			current.RequestKeyframe()
		}
	})
	return s
}

// airplayStreamType is the main screen stream type.
const airplayStreamType = 110

// Touch exposes the lease.
func (s *Session) Touch() *TouchLease { return s.touch }

// Video exposes the source.
func (s *Session) Video() *VideoSource { return s.video }

// Stage returns the human-readable stage.
func (s *Session) Stage() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stage
}

// SetStage updates the stage text.
func (s *Session) SetStage(stage string) {
	s.mu.Lock()
	s.stage = stage
	s.mu.Unlock()
}

// Size returns the negotiated display size.
func (s *Session) Size() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.width, s.height
}

// SetSize updates the display size and resets video state.
func (s *Session) SetSize(width, height int) {
	s.mu.Lock()
	s.width = width
	s.height = height
	s.generation++
	s.videoActive = false
	s.mu.Unlock()
	s.video.SetDisplaySize(width, height)
	s.video.Stop(airplayStreamType)
}

// VideoActive reports whether the AirPlay screen stream is live.
func (s *Session) VideoActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.videoActive
}

// SetVideoActive toggles the video-active flag.
func (s *Session) SetVideoActive(active bool) {
	s.mu.Lock()
	s.videoActive = active
	s.mu.Unlock()
}

// ReportViewport validates and applies a browser viewport.
func (s *Session) ReportViewport(width, height int) bool {
	if width < 320 || width > 8192 || height < 320 || height > 8192 {
		return false
	}
	aspect := float64(width) / float64(height)
	if aspect < 0.5 || aspect > 4.0 {
		return false
	}
	s.mu.Lock()
	s.viewportW, s.viewportH, s.viewportSet = width, height, true
	adaptive := s.adaptive
	s.mu.Unlock()
	if adaptive {
		if hooks := s.hooksSnapshot(); hooks != nil {
			hooks.ApplyViewport(width, height)
		}
	}
	return true
}

// CurrentViewport returns the last reported viewport, if any.
func (s *Session) CurrentViewport() (int, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.viewportW, s.viewportH, s.viewportSet
}

// SetAdaptive toggles adaptive browser sizing.
func (s *Session) SetAdaptive(enabled bool) {
	s.mu.Lock()
	s.adaptive = enabled
	s.mu.Unlock()
}

// Ports returns the current listener configuration.
func (s *Session) Ports() (httpPort int, httpsPort int, httpsEnabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.httpPort, s.httpsPort, s.httpsEnabled
}

// SetPorts records the listener configuration.
func (s *Session) SetPorts(httpPort, httpsPort int, httpsEnabled bool) {
	s.mu.Lock()
	s.httpPort, s.httpsPort, s.httpsEnabled = httpPort, httpsPort, httpsEnabled
	s.mu.Unlock()
}

// SetTLSEndpoint stores the active HTTPS identity.
func (s *Session) SetTLSEndpoint(e *TLSEndpoint) {
	s.mu.Lock()
	s.tlsEndpoint = e
	s.mu.Unlock()
}

// TLSSummary builds the /tls.json payload.
func (s *Session) TLSSummary() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.tlsError
	if err == "" {
		err = s.tlsEndpointSummaryError()
	}
	available := s.tlsEndpoint != nil && s.httpsEnabled
	fingerprint := ""
	if s.tlsEndpoint != nil {
		fingerprint = s.tlsEndpoint.FingerprintHex()
	}
	return map[string]any{
		"available":         available,
		"fingerprint":       fingerprint,
		"port":              s.httpsPort,
		"customCertificate": false,
		"enabled":           s.httpsEnabled,
		"error":             err,
	}
}

func (s *Session) tlsEndpointSummaryError() string {
	if s.tlsEndpoint == nil {
		return "HTTPS 证书未生成"
	}
	return ""
}

// CertificatePEM returns the downloadable certificate.
func (s *Session) CertificatePEM() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tlsEndpoint == nil {
		return nil
	}
	return s.tlsEndpoint.CertificatePEM()
}

// SetTLSError records the HTTPS startup failure text.
func (s *Session) SetTLSError(err string) {
	s.mu.Lock()
	s.tlsError = err
	s.mu.Unlock()
}

// TLSError returns the stored TLS error.
func (s *Session) TLSError() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tlsError
}

// RequestPhoneConnection applies the 3 s rate limit and delegates.
func (s *Session) RequestPhoneConnection() string {
	return s.RequestPhoneConnectionWithMode("")
}

// RequestPhoneConnectionWithMode dispatches phone-connect according to mode:
// "ensure" (passive WebSocket reconnect), "force" (explicit hard reset), or ""
// (legacy default).
func (s *Session) RequestPhoneConnectionWithMode(mode string) string {
	hooks := s.hooksSnapshot()
	if hooks == nil {
		return "无法启动连接，请在 Android 上检查连接设置"
	}
	limit := 3 * time.Second
	if mode == "ensure" {
		limit = time.Second
	}
	s.mu.Lock()
	if time.Since(s.phoneConnectAt) < limit {
		s.mu.Unlock()
		return "连接请求已提交，请稍候"
	}
	s.phoneConnectAt = time.Now()
	s.mu.Unlock()
	if mh, ok := hooks.(PhoneConnectionModeHooks); ok {
		switch mode {
		case "ensure":
			return mh.EnsurePhoneConnection()
		case "force":
			return mh.ForcePhoneReconnect()
		}
	}
	return hooks.RequestPhoneConnection()
}

// AddViewer registers a viewer (for the offline monitor).
func (s *Session) AddViewer(client any) {
	s.offlineActionMu.Lock()
	defer s.offlineActionMu.Unlock()
	s.mu.Lock()
	s.viewers[client] = true
	s.refreshOfflineLocked()
	s.mu.Unlock()
}

// RemoveViewer unregisters a viewer.
func (s *Session) RemoveViewer(client any) {
	s.mu.Lock()
	delete(s.viewers, client)
	s.refreshOfflineLocked()
	s.mu.Unlock()
}

// HasViewer reports whether any browser is connected.
func (s *Session) HasViewer() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.viewers) > 0
}

// SetOfflinePolicy configures the browser-offline timer (KEEP/1min/5min).
func (s *Session) SetOfflinePolicy(millis int) {
	s.mu.Lock()
	s.offlinePolicy = millis
	s.refreshOfflineLocked()
	s.mu.Unlock()
}

// refreshOfflineLocked re-arms the offline timer; call with the lock held.
func (s *Session) refreshOfflineLocked() {
	s.offlineGeneration++
	if s.offlineTimer != nil {
		s.offlineTimer.Stop()
		s.offlineTimer = nil
	}
	if s.stopped || s.offlinePolicy <= OfflineKeep || len(s.viewers) > 0 || !s.streaming {
		return
	}
	token := s.offlineGeneration
	s.offlineTimer = time.AfterFunc(time.Duration(s.offlinePolicy)*time.Millisecond, func() {
		s.offlineActionMu.Lock()
		defer s.offlineActionMu.Unlock()
		s.mu.Lock()
		if s.stopped || !s.streaming || len(s.viewers) > 0 || token != s.offlineGeneration {
			s.mu.Unlock()
			return
		}
		s.offlineTimer = nil
		hooks := s.hooks
		s.mu.Unlock()
		if hooks != nil {
			hooks.BrowserOfflineTimeout()
		}
	})
}

// SetStreaming marks whether a CarPlay session is active (drives the offline
// timer and status).
func (s *Session) SetStreaming(streaming bool) {
	s.mu.Lock()
	if s.streaming == streaming {
		s.mu.Unlock()
		return
	}
	s.streaming = streaming
	s.refreshOfflineLocked()
	s.mu.Unlock()
}

// Streaming returns the current streaming flag.
func (s *Session) Streaming() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streaming
}

// StatusPayload builds the ping/status reply (LanWebServer.kt).
func (s *Session) StatusPayload(secure bool, sender *StreamSender) map[string]any {
	s.mu.Lock()
	width, height, stage := s.width, s.height, s.stage
	streaming := s.streaming
	s.mu.Unlock()
	config := s.video.Config()
	webCodecsAvailable := config != nil && !sender.configAttempted() && s.video.Active() && secure
	needsHttps := config != nil && s.video.Active() && !secure
	transport := "webcodecs-pending"
	if sender.webCodecsFailed() {
		transport = "webcodecs-failed"
	} else if sender.webCodecsActive() {
		transport = "webcodecs"
	}
	return map[string]any{
		"type":                "status",
		"width":               width,
		"height":              height,
		"stage":               stage,
		"streaming":           streaming,
		"webCodecsAvailable":  webCodecsAvailable,
		"webCodecsNeedsHttps": needsHttps,
		"webCodecsActive":     sender.webCodecsActive(),
		"webCodecsFrames":     sender.framesSubmitted(),
		"webCodecsError":      sender.webCodecsError(),
		"performance": map[string]any{
			"source":    s.video.Performance().Snapshot(),
			"processor": "go",
		},
		"transport": transport,
	}
}

// Close releases the session resources.
func (s *Session) Close() {
	s.mu.Lock()
	s.stopped = true
	if s.offlineTimer != nil {
		s.offlineTimer.Stop()
		s.offlineTimer = nil
	}
	s.mu.Unlock()
}

var _ = fmt.Sprintf
