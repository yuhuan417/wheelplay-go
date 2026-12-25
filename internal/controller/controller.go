package controller

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wheelplay-go/internal/airplay"
	"wheelplay-go/internal/bplist"
	"wheelplay-go/internal/iap2"
	"wheelplay-go/internal/web"
)

// Status mirrors CarPlayStatus.kt.
type Status struct {
	Phase string
	Error string
}

// Status phases.
const (
	PhaseIdle             = "idle"
	PhaseDiscoveringMfi   = "discovering-mfi"
	PhaseMfiReady         = "mfi-ready"
	PhaseStartingHotspot  = "starting-hotspot"
	PhaseHotspotReady     = "hotspot-ready"
	PhaseWaitingPhone     = "waiting-for-paired-iphone"
	PhaseConnectingBT     = "connecting-bluetooth"
	PhaseRunningWireless  = "running-wireless"
	PhaseWaitingDisplay   = "waiting-for-display"
	PhaseRetrying         = "retrying"
	PhaseWirelessActive   = "wireless-active"
	PhaseWirelessFallback = "wireless-active-fallback"
	PhaseControlEnded     = "control-ended"
	PhaseFailed           = "failed"
)

// Timing constants (CarPlayController.kt / WirelessStartupPolicy.kt).
const (
	IAP2IPhoneUUID         = "00000000-deca-fade-deca-deafdecacafe"
	WirelessUplinkWait     = 15 * time.Second
	FirstTCPTimeout        = 30 * time.Second
	ReusedFirstTCPTimeout  = 12 * time.Second
	PreparedStartTimeout   = 8 * time.Second
	PreparedMaxIdle        = 3 * time.Minute
	WirelessHandoffTimeout = 45 * time.Second
	RFCOMMConnectTimeout   = 15 * time.Second
	StableSessionMillis    = 60 * time.Second
	MaxStartupRetries      = 5
	ControllerCloseTimeout = 4 * time.Second
)

// TransportOpener opens the Bluetooth iAP2 byte transport to the iPhone.
type TransportOpener interface {
	Open(address string, timeout time.Duration) (iap2.DuplexStream, error)
}

// ContextTransportOpener is an optional extension of TransportOpener that
// cancels an in-flight Bluetooth connect when a controller generation is
// superseded or closed.
type ContextTransportOpener interface {
	OpenContext(ctx context.Context, address string, timeout time.Duration) (iap2.DuplexStream, error)
}

// HotspotInfo describes the accessory's hotspot side.
type HotspotInfo struct {
	SSID         string
	Passphrase   string
	Channel      byte
	SecurityType byte
	HostAddress  net.IP
	// BSSID is the AP's own hardware address, sent to the phone as 0x5703
	// parameter 0 so iOS can join that BSS directly.
	BSSID []byte
}

// HotspotProvider validates and reports the hotspot side.
type HotspotProvider interface {
	Current() (HotspotInfo, error)
}

// StatusListener receives status updates.
type StatusListener func(Status)

// UplinkAdapter reports STA association (radio.Uplink satisfies it).
type UplinkAdapter interface {
	IsAssociated() bool
	AwaitAssociation(timeout time.Duration, cancel func() bool) bool
}

// Controller is the wireless CarPlay state machine (CarPlayController.kt).
type Controller struct {
	cfg       *airplay.Config
	identity  *airplay.Identity
	pairings  *airplay.PairingStore
	mfi       airplay.MfiAuthenticator
	uplink    UplinkAdapter
	opener    TransportOpener
	hotspot   HotspotProvider
	report    StatusListener
	session   *web.Session
	sink      *Sink
	media     *airplay.MediaEngine
	airplayLn *airplay.Listener
	logger    func(string)

	BluetoothAddress string // paired iPhone address for the opener

	// DisplaySizeSink persists the size a session actually negotiated
	// (AirPlayPersistence.saveLastDisplaySize).
	DisplaySizeSink func(width, height int)

	// CarPlayPeerSink observes the peer IP of an authenticated CarPlay AirPlay
	// session once it becomes active (e.g. to persist DHCP no-gateway rules).
	CarPlayPeerSink func(ip net.IP)

	displayMu             sync.Mutex // serialize browser starts and offline video stops
	mu                    sync.Mutex
	closed                bool
	started               bool
	wirelessBringupActive bool
	preparedReady         bool
	preparedAt            time.Time
	reusedStart           bool
	displayRequested      bool
	displayRevision       uint64
	generation            uint64
	handoffRequested      bool
	tunnelReady           bool
	activeReported        bool
	fallbackReported      bool
	frameRendered         atomic.Bool
	btSession             *iap2.Iap2Session
	btStream              iap2.DuplexStream
	cancelOpen            context.CancelFunc
	openDone              chan struct{}
	tunnelSession         *iap2.Iap2Session
	recoveryBudget        int
	phase                 string
	firstTCPTimer         *time.Timer
	firstTCPGeneration    uint64
	firstTCPAt            time.Time
	firstTCPTimeout       time.Duration
	reusedFirstTCPTimeout time.Duration
	preparedStartTimeout  time.Duration
	preparedMaxIdle       time.Duration
	retryDelay            time.Duration
	busyRetryDelay        time.Duration
	stopCh                chan struct{}
	touchQueue            *TouchDispatchQueue
	activeSession         *airplay.Session
	tcpSessions           map[*airplay.Session]struct{}
}

// bridgeTransport adapts the AirPlay tunnel bridge to an iAP2 duplex stream.
type bridgeTransport struct{ bridge *airplay.TunnelBridge }

func (b bridgeTransport) Send(data []byte) error { return b.bridge.Send(data) }

func (b bridgeTransport) Recv(maxBytes int, timeout time.Duration) ([]byte, error) {
	out, err := b.bridge.Recv(maxBytes, timeout)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, nil // timeout
	}
	return out, nil
}

func (b bridgeTransport) Close() error { b.bridge.Close(); return nil }

// NewController builds the controller and its media engine.
func NewController(cfg *airplay.Config, identity *airplay.Identity, pairings *airplay.PairingStore, mfi airplay.MfiAuthenticator, uplink UplinkAdapter, opener TransportOpener, hotspot HotspotProvider, session *web.Session, sink *Sink, report StatusListener, logger func(string)) *Controller {
	if logger == nil {
		logger = func(string) {}
	}
	media := airplay.NewMediaEngine(cfg, sink, mfi, logger)
	c := &Controller{
		cfg:            cfg,
		identity:       identity,
		pairings:       pairings,
		mfi:            mfi,
		uplink:         uplink,
		opener:         opener,
		hotspot:        hotspot,
		report:         report,
		session:        session,
		sink:           sink,
		media:          media,
		logger:         logger,
		recoveryBudget: MaxStartupRetries,
		phase:          PhaseIdle,
		stopCh:         make(chan struct{}),
		touchQueue:     NewTouchDispatchQueue(),
	}
	media.SetIapTunnelHandler(func(bridge *airplay.TunnelBridge) bool {
		return c.openTunnelControl(bridge)
	})
	return c
}

func (c *Controller) setStatus(phase, errText string) {
	c.mu.Lock()
	c.phase = phase
	if phase == PhaseControlEnded || phase == PhaseFailed || phase == PhaseIdle {
		c.started = false
	}
	c.mu.Unlock()
	c.notifyStatus(phase, errText)
}

func (c *Controller) setStatusForGeneration(generation uint64, phase, errText string) {
	c.mu.Lock()
	if c.closed || c.generation != generation {
		c.mu.Unlock()
		return
	}
	c.phase = phase
	if phase == PhaseControlEnded || phase == PhaseFailed || phase == PhaseIdle {
		c.started = false
	}
	c.mu.Unlock()
	c.notifyStatus(phase, errText)
}

func (c *Controller) notifyStatus(phase, errText string) {
	c.logger("status: " + phase)
	if c.report != nil {
		c.report(Status{Phase: phase, Error: errText})
	}
	if c.session != nil {
		switch phase {
		case PhaseWirelessActive, PhaseWirelessFallback:
			c.session.SetStreaming(true)
		case PhaseFailed, PhaseControlEnded, PhaseIdle:
			c.session.SetStreaming(false)
		case PhaseRetrying:
			c.session.SetStreaming(false)
		}
		c.session.SetStage(friendlyStage(phase, errText))
	}
}

func btSessionAlive(session *iap2.Iap2Session) bool {
	return session != nil && session.Link() != nil && !session.Link().IsDead()
}

func (c *Controller) getFirstTCPTimeout() time.Duration {
	if c.firstTCPTimeout > 0 {
		return c.firstTCPTimeout
	}
	return FirstTCPTimeout
}

func (c *Controller) getReusedFirstTCPTimeout() time.Duration {
	if c.reusedFirstTCPTimeout > 0 {
		return c.reusedFirstTCPTimeout
	}
	return ReusedFirstTCPTimeout
}

func (c *Controller) getPreparedStartTimeout() time.Duration {
	if c.preparedStartTimeout > 0 {
		return c.preparedStartTimeout
	}
	return PreparedStartTimeout
}

func (c *Controller) getPreparedMaxIdle() time.Duration {
	if c.preparedMaxIdle > 0 {
		return c.preparedMaxIdle
	}
	return PreparedMaxIdle
}

func (c *Controller) getRetryDelay(message string) time.Duration {
	if strings.Contains(strings.ToLower(message), "resource busy") {
		if c.busyRetryDelay > 0 {
			return c.busyRetryDelay
		}
		return 4 * time.Second
	}
	if c.retryDelay > 0 {
		return c.retryDelay
	}
	return 2 * time.Second
}

func (c *Controller) openTransport(ctx context.Context, address string, timeout time.Duration) (iap2.DuplexStream, error) {
	if opener, ok := c.opener.(ContextTransportOpener); ok {
		return opener.OpenContext(ctx, address, timeout)
	}
	return c.opener.Open(address, timeout)
}

func friendlyStage(phase, errText string) string {
	switch phase {
	case PhaseDiscoveringMfi:
		return "正在准备 MFi 认证…"
	case PhaseMfiReady:
		return "MFi 认证就绪"
	case PhaseStartingHotspot:
		return "正在准备热点…"
	case PhaseHotspotReady:
		return "热点就绪，等待 iPhone"
	case PhaseWaitingPhone:
		return "等待已配对的 iPhone"
	case PhaseConnectingBT:
		return "正在连接 iPhone 蓝牙…"
	case PhaseRunningWireless:
		return "无线 CarPlay 建立中…"
	case PhaseWaitingDisplay:
		return "蓝牙预连接就绪，等待浏览器启动显示"
	case PhaseRetrying:
		return "CarPlay 握手未完成，正在重试…"
	case PhaseWirelessActive:
		return "CarPlay 已连接"
	case PhaseWirelessFallback:
		return "CarPlay 已连接（蓝牙控制回退）"
	case PhaseControlEnded:
		return "控制通道已断开"
	case PhaseFailed:
		if strings.Contains(errText, "Failed") {
			return "连接中断，正在重试…"
		}
		return "连接失败：" + errText
	}
	return "等待连接 iPhone"
}

// Start begins the wireless bring-up on a background goroutine.
func (c *Controller) Start() bool {
	return c.start(true)
}

// PrepareConnection provisions Wi-Fi over Bluetooth but waits for a browser
// request before sending CarPlay StartSession or accepting AirPlay video.
func (c *Controller) PrepareConnection() bool {
	return c.start(false)
}

func (c *Controller) start(display bool) bool {
	c.mu.Lock()
	if c.closed || c.started {
		c.mu.Unlock()
		return false
	}
	c.started = true
	c.displayRequested = display
	if c.generation == 0 {
		c.generation = 1
	}
	generation := c.generation
	c.mu.Unlock()
	go c.runWireless(generation)
	return true
}

// RequestConnection starts the controller or restarts an idle bring-up attempt.
// It leaves an active AirPlay session and an in-flight AirPlay TCP handshake alone.
func (c *Controller) RequestConnection() string {
	c.displayMu.Lock()
	defer c.displayMu.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return "连接控制器已关闭，请检查设备服务"
	}
	if c.started && !c.displayRequested {
		btAlive := btSessionAlive(c.btSession)
		preparedFresh := !c.preparedReady || c.preparedAt.IsZero() || time.Since(c.preparedAt) < c.getPreparedMaxIdle()
		if preparedFresh && ((c.wirelessBringupActive && (c.btSession == nil || btAlive)) || btAlive) {
			c.displayRequested = true
			c.displayRevision++
			c.recoveryBudget = MaxStartupRetries
			generation := c.generation
			prepared := c.preparedReady
			if prepared {
				c.reusedStart = true
			}
			c.mu.Unlock()
			if prepared {
				c.armStartWatchdog(generation, c.getPreparedStartTimeout(), "Prepared Bluetooth session did not start CarPlay")
			}
			return "正在通过已有蓝牙连接启动 CarPlay 画面"
		}
	}
	c.displayRequested = true
	if c.activeSession != nil && !c.activeSession.IsClosed() {
		c.mu.Unlock()
		return "CarPlay 已连接，等待画面或继续使用当前会话"
	}
	if !c.started {
		if c.generation == 0 {
			c.generation = 1
		} else {
			c.generation++
		}
		generation := c.generation
		c.started = true
		c.recoveryBudget = MaxStartupRetries
		cleanup := c.detachStackLocked()
		c.mu.Unlock()
		cleanup()
		go c.runWireless(generation)
		return "正在启动蓝牙与无线 CarPlay 连接"
	}
	if c.firstTCPGeneration == c.generation && time.Since(c.firstTCPAt) < c.getFirstTCPTimeout() {
		c.mu.Unlock()
		return "iPhone 已开始连接 CarPlay，正在等待画面"
	}

	c.generation++
	generation := c.generation
	c.started = true
	c.recoveryBudget = MaxStartupRetries
	cleanup := c.detachStackLocked()
	c.mu.Unlock()
	c.logger("browser requested wireless CarPlay reconnect")
	cleanup()
	go c.runWireless(generation)
	return "正在重新连接蓝牙与无线 CarPlay"
}

// EnsureConnection starts bring-up when idle or promotes a prepared link,
// without disrupting an active AirPlay session or an in-flight connect.
func (c *Controller) EnsureConnection() string {
	c.displayMu.Lock()
	defer c.displayMu.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return "连接控制器已关闭，请检查设备服务"
	}
	if c.started && !c.displayRequested {
		btAlive := btSessionAlive(c.btSession)
		preparedFresh := !c.preparedReady || c.preparedAt.IsZero() || time.Since(c.preparedAt) < c.getPreparedMaxIdle()
		if preparedFresh && ((c.wirelessBringupActive && (c.btSession == nil || btAlive)) || btAlive) {
			c.displayRequested = true
			c.displayRevision++
			c.recoveryBudget = MaxStartupRetries
			generation := c.generation
			prepared := c.preparedReady
			if prepared {
				c.reusedStart = true
			}
			c.mu.Unlock()
			if prepared {
				c.armStartWatchdog(generation, c.getPreparedStartTimeout(), "Prepared Bluetooth session did not start CarPlay")
			}
			return "正在通过已有蓝牙连接启动 CarPlay 画面"
		}
	}
	if c.activeSession != nil && !c.activeSession.IsClosed() {
		c.displayRequested = true
		c.mu.Unlock()
		if c.session != nil && c.session.Video().Active() {
			c.RequestKeyframe()
		}
		return "CarPlay 已连接，等待画面或继续使用当前会话"
	}
	stalePrepared := c.started && !c.displayRequested
	if !c.started || stalePrepared {
		if c.generation == 0 {
			c.generation = 1
		} else {
			c.generation++
		}
		generation := c.generation
		c.started = true
		c.displayRequested = true
		c.recoveryBudget = MaxStartupRetries
		cleanup := c.detachStackLocked()
		c.mu.Unlock()
		cleanup()
		go c.runWireless(generation)
		return "正在启动蓝牙与无线 CarPlay 连接"
	}
	c.mu.Unlock()
	return "CarPlay 正在连接中，请稍候"
}

// ForceReconnect unconditionally tears down any active or half-open CarPlay
// session and restarts Bluetooth and wireless bring-up from scratch.
func (c *Controller) ForceReconnect() string {
	c.displayMu.Lock()
	defer c.displayMu.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return "连接控制器已关闭，请检查设备服务"
	}
	c.generation++
	generation := c.generation
	c.started = true
	c.displayRequested = true
	c.recoveryBudget = MaxStartupRetries
	cleanup := c.detachStackLocked()
	c.mu.Unlock()
	c.logger("browser forced wireless CarPlay reconnect")
	if c.session != nil {
		c.session.SetStreaming(false)
		c.session.SetVideoActive(false)
		c.session.Video().Stop(airplay.StreamScreenMain)
	}
	cleanup()
	go c.runWireless(generation)
	return "正在强制重新连接蓝牙与无线 CarPlay"
}

func (c *Controller) stale(generation uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed || c.generation != generation
}

// runWireless is the bring-up sequence (CarPlayController.runWireless).
func (c *Controller) runWireless(generation uint64) {
	c.mu.Lock()
	if c.closed || c.generation != generation {
		c.mu.Unlock()
		return
	}
	c.wirelessBringupActive = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.generation == generation {
			c.wirelessBringupActive = false
		}
		c.mu.Unlock()
	}()
	c.setStatusForGeneration(generation, PhaseDiscoveringMfi, "")
	if c.mfi == nil {
		c.fail(generation, "MFi coprocessor client is unavailable", false)
		return
	}
	c.setStatusForGeneration(generation, PhaseMfiReady, "")
	c.setStatusForGeneration(generation, PhaseWaitingPhone, "")

	// 1. Wait for STA association before Bluetooth (single-radio channel
	// settles first; internet reachability is not required).
	if c.uplink != nil && !c.uplink.IsAssociated() {
		c.uplink.AwaitAssociation(WirelessUplinkWait, func() bool { return c.stale(generation) })
	}
	if c.stale(generation) {
		return
	}

	// 2. Validate the hotspot side.
	hotspot, err := c.hotspot.Current()
	if err != nil {
		c.fail(generation, err.Error(), true)
		return
	}
	c.setStatusForGeneration(generation, PhaseHotspotReady, hotspot.SSID)

	// 3. Bluetooth transport + iAP2 wireless control.
	// Wait for any superseded generation's cancelled RFCOMM connect to close
	// its socket before opening a new one on the same channel.
	c.setStatusForGeneration(generation, PhaseConnectingBT, "")
	for {
		c.mu.Lock()
		if c.closed || c.generation != generation {
			c.mu.Unlock()
			return
		}
		prevDone := c.openDone
		if prevDone == nil {
			break
		}
		c.mu.Unlock()
		select {
		case <-prevDone:
		case <-c.stopCh:
			return
		}
	}
	openCtx, cancelOpen := context.WithCancel(context.Background())
	openDone := make(chan struct{})
	c.cancelOpen = cancelOpen
	c.openDone = openDone
	c.mu.Unlock()

	stream, err := c.openTransport(openCtx, c.BluetoothAddress, RFCOMMConnectTimeout)

	cancelOpen()
	c.mu.Lock()
	stale := c.closed || c.generation != generation
	if !stale && err == nil {
		c.btStream = stream
	}
	c.mu.Unlock()
	if stale && stream != nil {
		_ = stream.Close()
	}
	c.mu.Lock()
	if c.openDone == openDone {
		c.openDone = nil
		c.cancelOpen = nil
	}
	c.mu.Unlock()
	close(openDone)
	if stale {
		return
	}
	if err != nil {
		c.fail(generation, err.Error(), true)
		return
	}
	btSession, err := iap2.OpenSession(stream, iap2.SessionConfig{}, c.logger)
	c.mu.Lock()
	stale = c.closed || c.generation != generation
	if !stale && err == nil {
		c.btSession = btSession
	}
	c.mu.Unlock()
	if stale {
		if btSession != nil {
			btSession.Close()
		} else {
			_ = stream.Close()
		}
		return
	}
	if err != nil {
		c.fail(generation, "iAP2 蓝牙链路建立失败: "+err.Error(), true)
		return
	}
	c.setStatusForGeneration(generation, PhaseRunningWireless, "")

	// Keep the prepared control link alive across browser idle periods.
	endpoint := c.endpointFor(hotspot)
	result := iap2.RunWirelessControl(btSession, c.identification(), c.mfi, endpoint, iap2.NoTimeout, iap2.ControlCallbacks{
		StartSessionAllowed: func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return !c.closed && c.generation == generation && c.displayRequested
		},
		StartSessionRevision: func() uint64 {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.displayRevision
		},
		OnStartSessionDeferred: func() {
			if !c.stale(generation) {
				c.setStatus(PhaseWaitingDisplay, "")
			}
		},
		BeforeStartSession: func() error {
			if c.stale(generation) {
				return errors.New("controller closed")
			}
			c.setStatus(PhaseRunningWireless, "")
			return c.startAirPlayListener(hotspot, generation)
		},
		OnStartSessionSent: func() {
			c.mu.Lock()
			reused := c.reusedStart
			c.mu.Unlock()
			timeout := c.getFirstTCPTimeout()
			if reused {
				timeout = c.getReusedFirstTCPTimeout()
			}
			c.armStartWatchdog(generation, timeout, "No AirPlay TCP after CarPlay StartSession")
		},
		OnReady: func() {
			c.mu.Lock()
			shouldArm := false
			if !c.closed && c.generation == generation {
				c.preparedReady = true
				c.preparedAt = time.Now()
				shouldArm = c.displayRequested
			}
			c.mu.Unlock()
			if shouldArm {
				c.armStartWatchdog(generation, c.getFirstTCPTimeout(), "iPhone did not offer CarPlay availability (0x4300)")
			}
		},
		OnProgress: func(message string) { c.logger("iap2 bluetooth: " + message) },
	})
	if c.stale(generation) {
		return
	}
	if result.Error != nil {
		c.logger("iap2 control stopped: " + result.Error.Error())
		if result.Terminal == iap2.TerminalNone {
			c.fail(generation, "iAP2 握手失败: "+result.Error.Error(), true)
			return
		}
	}
	c.logControlResult(endpoint.SSID, result)
	if result.Terminal == iap2.TerminalChannelClosed {
		c.mu.Lock()
		inProgress := c.handoffRequested
		c.mu.Unlock()
		if !inProgress {
			c.fail(generation, "Wireless CarPlay control channel closed before tunnel iAP2 ready", true)
		} else {
			btSession.Close()
		}
		return
	}
	if result.Terminal == iap2.TerminalTimedOut {
		c.mu.Lock()
		if c.closed || c.generation != generation {
			c.mu.Unlock()
			return
		}
		c.started = false
		cleanup := c.detachStackLocked()
		c.mu.Unlock()
		cleanup()
		c.setStatusForGeneration(generation, PhaseControlEnded, "蓝牙控制通道超时")
	}
}

func (c *Controller) identification() iap2.IdentificationInfo {
	bluetoothMAC := c.cfg.BtMac
	if bluetoothMAC == "" {
		bluetoothMAC = c.identity.BluetoothMac()
	}
	return iap2.IdentificationInfo{
		Name:            c.cfg.DeviceName,
		Model:           c.cfg.Model,
		Manufacturer:    c.cfg.Manufacturer,
		SerialNumber:    c.identity.PairingID,
		FirmwareVersion: "1.0",
		HardwareVersion: "1.0",
		BluetoothMac:    bluetoothMAC,
		WirelessSSID:    c.cfg.DeviceName,
	}
}

func (c *Controller) endpointFor(hotspot HotspotInfo) *iap2.WirelessCarPlayEndpoint {
	return &iap2.WirelessCarPlayEndpoint{
		SSID:             hotspot.SSID,
		Passphrase:       hotspot.Passphrase,
		Channel:          hotspot.Channel,
		IPAddresses:      []string{hotspot.HostAddress.String()},
		SecurityType:     hotspot.SecurityType,
		AirPlayPort:      c.cfg.Port,
		DeviceID:         c.cfg.DeviceID,
		PublicKey:        c.identity.PublicKeyHex(),
		SourceVersion:    c.cfg.SourceVersion,
		AccessPointBSSID: hotspot.BSSID,
	}
}

// logControlResult records what the phone asked for and whether it accepted
// wireless CarPlay. Credentials never appear here.
func (c *Controller) logControlResult(ssid string, result iap2.ControlResult) {
	switch {
	case result.WirelessAvailability != nil && !*result.WirelessAvailability:
		c.logger(fmt.Sprintf("iap2 warning: the iPhone reports wireless CarPlay unavailable; "+
			"it will not join %q. Check iPhone Settings > General > CarPlay for this accessory", ssid))
	case result.WirelessAvailability != nil:
		c.logger("iap2: the iPhone offers wireless CarPlay")
	}
	if result.ProactiveWiFiSent {
		c.logger("iap2: pushed the Wi-Fi credentials after the phone sent no 0x5702 request")
	}
	c.logger(fmt.Sprintf("iap2: wifi-requests=%d configurations=%d start-sessions=%d",
		result.WiFiConfigRequests, result.WiFiConfigurationsSent, result.CarPlayStartSessionSent))
}

func (c *Controller) startAirPlayListener(hotspot HotspotInfo, generation uint64) error {
	c.mu.Lock()
	if c.airplayLn != nil {
		c.mu.Unlock()
		return nil
	}
	airCfg := *c.cfg
	listener := airplay.NewListener(&airCfg, c.identity, c.pairings, c.mfi, c.sessionListener(generation), c.media, c.logger)
	if err := listener.Listen(hotspot.HostAddress, airCfg.Port); err != nil {
		c.mu.Unlock()
		return err
	}
	c.airplayLn = listener
	c.mu.Unlock()
	go func() {
		if err := listener.Serve(hotspot.HostAddress, airCfg.Port); err != nil {
			c.logger("airplay listener ended: " + err.Error())
		}
	}()
	return nil
}

func (c *Controller) sessionListener(generation uint64) airplay.SessionListener {
	adapter := &airplay.ListenerAdapter{}
	adapter.OnTCPAcceptedFn = func(s *airplay.Session) {
		c.mu.Lock()
		if s != nil && (c.closed || c.generation != generation || !c.displayRequested) {
			c.mu.Unlock()
			s.Close()
			return
		}
		if s != nil {
			if c.tcpSessions == nil {
				c.tcpSessions = make(map[*airplay.Session]struct{})
			}
			c.tcpSessions[s] = struct{}{}
		}
		c.firstTCPGeneration = generation
		c.firstTCPAt = time.Now()
		if c.firstTCPTimer != nil {
			c.firstTCPTimer.Stop()
			c.firstTCPTimer = nil
		}
		c.mu.Unlock()
		c.logger("airplay tcp connected; startup watchdog cleared")
	}
	adapter.OnSessionActiveFn = func(s *airplay.Session) {
		c.displayMu.Lock()
		defer c.displayMu.Unlock()
		c.logger("airplay RTSP session active")
		c.mu.Lock()
		if s != nil && (c.closed || c.generation != generation || !c.displayRequested) {
			c.mu.Unlock()
			s.Close()
			return
		}
		c.activeSession = s
		c.mu.Unlock()
		if c.session != nil {
			c.session.SetStreaming(true)
		}
		// Remember the negotiated size before any viewport change can rebuild
		// the stack at a different one (CarPlayHostActivity.onSessionActive).
		if c.DisplaySizeSink != nil && c.session != nil {
			if width, height := c.session.Size(); width > 0 && height > 0 {
				c.DisplaySizeSink(width, height)
			}
		}
		if c.CarPlayPeerSink != nil && s != nil {
			if ip := s.RemoteIP(); ip != nil {
				c.CarPlayPeerSink(ip)
			}
		}
		// Budget resets after a stable session.
		time.AfterFunc(StableSessionMillis, func() {
			c.mu.Lock()
			if !c.closed && c.generation == generation && c.activeSession == s {
				c.recoveryBudget = MaxStartupRetries
			}
			c.mu.Unlock()
		})
	}
	adapter.OnSessionEndedFn = func(s *airplay.Session) {
		var (
			sameGen       bool
			wasActive     bool
			shouldRecover bool
			recoverReason string
		)
		c.mu.Lock()
		sameGen = !c.closed && c.generation == generation
		if s != nil {
			delete(c.tcpSessions, s)
		}
		wasActive = s != nil && c.activeSession == s
		if wasActive {
			c.activeSession = nil
		}
		noSessionsLeft := len(c.tcpSessions) == 0 && c.activeSession == nil
		if sameGen && noSessionsLeft {
			if c.firstTCPGeneration == generation {
				c.firstTCPGeneration = 0
				c.firstTCPAt = time.Time{}
			}
			if c.started && c.displayRequested {
				shouldRecover = true
				if wasActive {
					recoverReason = "AirPlay session ended"
				} else {
					recoverReason = "AirPlay TCP closed before CarPlay session became active"
				}
			}
		}
		c.mu.Unlock()
		if wasActive && sameGen && c.session != nil {
			c.session.SetStreaming(false)
			c.session.SetVideoActive(false)
			c.session.Video().Stop(airplay.StreamScreenMain)
		}
		if shouldRecover {
			c.logger("airplay session ended; recovering: " + recoverReason)
			go c.recover(generation, recoverReason)
		}
	}
	adapter.OnVideoFrameFn = func(s *airplay.Session) {
		c.frameRendered.Store(true)
	}
	adapter.OnCommandFn = func(s *airplay.Session, typ string, params *bplist.Dict) {
		lower := strings.ToLower(typ)
		if lower == "disablebluetooth" || lower == "disable-bluetooth" {
			c.logger("airplay requested Bluetooth-to-Wi-Fi handoff")
			c.beginHandoff(generation)
		}
	}
	adapter.OnTransportErrorFn = func(message string) {
		c.logger("airplay transport error: " + message)
	}
	return adapter
}

// SetPendingDisplaySize adopts a browser viewport. A changed advertised size
// requires a fresh AirPlay/iAP2 session so the iPhone reads the new display info.
func (c *Controller) SetPendingDisplaySize(width, height int) {
	if width <= 0 || height <= 0 {
		return
	}
	c.applyDisplaySize(width, height)
}

func (c *Controller) applyDisplaySize(width, height int) {
	c.mu.Lock()
	if c.cfg.Main.WidthPixels == width && c.cfg.Main.HeightPixels == height {
		c.mu.Unlock()
		return
	}
	c.cfg.Main.WidthPixels = width
	c.cfg.Main.HeightPixels = height
	c.cfg.Main.HeightPhysicalMM = airplay.ResolvePhysicalHeightMM(c.cfg.Main.WidthPhysicalMM, width, height)
	// Before StartSession no display has been advertised yet; adopt the
	// browser's size without discarding the prepared Bluetooth connection.
	restart := c.started && !c.closed && c.airplayLn != nil
	var generation uint64
	var cleanup func()
	if restart {
		c.generation++
		generation = c.generation
		c.recoveryBudget = MaxStartupRetries
		cleanup = c.detachStackLocked()
	}
	c.mu.Unlock()
	if c.session != nil {
		c.session.SetSize(width, height)
	}
	if !restart {
		c.logger(fmt.Sprintf("display size set to %dx%d for the next session", width, height))
		return
	}
	c.logger(fmt.Sprintf("browser viewport changed to %dx%d; restarting CarPlay to renegotiate display", width, height))
	cleanup()
	go c.runWireless(generation)
}

// beginHandoff handles the iPhone's disableBluetooth command.
func (c *Controller) beginHandoff(generation uint64) {
	c.mu.Lock()
	if c.handoffRequested {
		c.mu.Unlock()
		return
	}
	c.handoffRequested = true
	tunnelReady := c.tunnelReady
	c.mu.Unlock()
	if tunnelReady {
		c.completeHandoff(generation)
		return
	}
	c.logger("wireless handoff started; waiting for tunneled iAP2 control")
	time.AfterFunc(WirelessHandoffTimeout, func() {
		c.mu.Lock()
		if c.closed || c.generation != generation || c.tunnelReady || !c.handoffRequested {
			c.mu.Unlock()
			return
		}
		rendered := c.frameRendered.Load()
		btAlive := btSessionAlive(c.btSession)
		c.mu.Unlock()
		if rendered && btAlive {
			// Fallback: keep Bluetooth control alive with the video.
			c.mu.Lock()
			c.fallbackReported = true
			c.mu.Unlock()
			c.setStatus(PhaseWirelessFallback, "")
			return
		}
		c.fail(generation, "Wireless CarPlay handoff timed out waiting for tunnel iAP2", true)
	})
}

// openTunnelControl runs the second iAP2 control session over the AirPlay
// data stream (startWirelessTunnelControl), without a deadline.
func (c *Controller) openTunnelControl(bridge *airplay.TunnelBridge) bool {
	c.mu.Lock()
	generation := c.generation
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return false
	}
	c.logger("airplay type-130 tunnel connected; starting tunneled iAP2")
	session, err := iap2.OpenSession(bridgeTransport{bridge}, iap2.SessionConfig{Tunnel: true}, c.logger)
	if err != nil {
		return false
	}
	c.mu.Lock()
	if c.closed || c.generation != generation {
		c.mu.Unlock()
		session.Close()
		return false
	}
	c.tunnelSession = session
	c.mu.Unlock()
	go func() {
		endpoint := c.endpointForTunnel()
		result := iap2.RunWirelessControl(session, c.identification(), c.mfi, endpoint, iap2.NoTimeout, iap2.ControlCallbacks{
			OnReady: func() {
				c.mu.Lock()
				c.tunnelReady = true
				c.mu.Unlock()
				c.logger("wireless tunneled iAP2 ready")
				c.completeHandoff(generation)
			},
			OnProgress: func(message string) { c.logger("iap2 tunnel: " + message) },
		})
		c.logControlResult(endpoint.SSID, result)
		if result.Terminal == iap2.TerminalChannelClosed {
			c.mu.Lock()
			fallback := c.fallbackReported || c.tunnelSession != session || !c.displayRequested || c.closed || c.generation != generation
			c.mu.Unlock()
			if !fallback {
				c.fail(generation, "Wireless iAP2 tunnel closed", true)
			}
		}
	}()
	return true
}

func (c *Controller) endpointForTunnel() *iap2.WirelessCarPlayEndpoint {
	hotspot, err := c.hotspot.Current()
	if err != nil {
		return &iap2.WirelessCarPlayEndpoint{AirPlayPort: c.cfg.Port, DeviceID: c.cfg.DeviceID,
			PublicKey: c.identity.PublicKeyHex(), SourceVersion: c.cfg.SourceVersion}
	}
	return c.endpointFor(hotspot)
}

// completeHandoff closes the Bluetooth bootstrap once the tunnel is ready.
func (c *Controller) completeHandoff(generation uint64) {
	c.displayMu.Lock()
	defer c.displayMu.Unlock()
	c.mu.Lock()
	if c.closed || c.generation != generation || !c.handoffRequested {
		c.mu.Unlock()
		return
	}
	first := !c.activeReported
	c.activeReported = true
	c.mu.Unlock()
	if first {
		// Retain the Bluetooth control link so an offline video stop can
		// close the Wi-Fi tunnel and later send StartSession without pairing
		// or provisioning Wi-Fi again. The system still owns PAN and the AP.
		c.setStatus(PhaseWirelessActive, "")
	}
}

// armStartWatchdog starts or replaces the CarPlay startup watchdog for this
// generation.
func (c *Controller) armStartWatchdog(generation uint64, timeout time.Duration, reason string) {
	c.mu.Lock()
	if c.closed || c.generation != generation || !c.displayRequested || c.firstTCPGeneration == generation {
		c.mu.Unlock()
		return
	}
	if c.firstTCPTimer != nil {
		c.firstTCPTimer.Stop()
		c.firstTCPTimer = nil
	}
	var timer *time.Timer
	timer = time.AfterFunc(timeout, func() {
		c.mu.Lock()
		if c.closed || c.generation != generation || !c.displayRequested || c.firstTCPGeneration == generation || c.firstTCPTimer != timer {
			c.mu.Unlock()
			return
		}
		c.firstTCPTimer = nil
		c.mu.Unlock()
		c.recover(generation, reason)
	})
	c.firstTCPTimer = timer
	c.mu.Unlock()
}

// recover tears the stack down and restarts while the budget allows.
func (c *Controller) recover(generation uint64, reason string) {
	c.mu.Lock()
	if c.closed || c.generation != generation || c.firstTCPGeneration == generation {
		c.mu.Unlock()
		return
	}
	if c.recoveryBudget <= 0 {
		c.mu.Unlock()
		c.fail(generation, reason, false)
		return
	}
	c.recoveryBudget--
	c.generation++
	newGeneration := c.generation
	cleanup := c.detachStackLocked()
	c.mu.Unlock()
	c.logger("recovering wireless: " + reason)
	cleanup()
	go c.runWireless(newGeneration)
}

// fail reports a terminal failure or schedules one retry.
func (c *Controller) fail(generation uint64, message string, retryable bool) {
	c.mu.Lock()
	if c.closed || c.generation != generation {
		c.mu.Unlock()
		return
	}
	if retryable && !c.displayRequested {
		// Nobody is watching CarPlay yet: release only our RFCOMM/iAP2
		// handles and return quietly to idle so we do not hammer hci0 or
		// contend with Bluetooth PAN tether (bnep0).
		c.started = false
		c.recoveryBudget = MaxStartupRetries
		cleanup := c.detachStackLocked()
		c.mu.Unlock()
		c.logger("bluetooth preconnect ended while idle: " + message)
		cleanup()
		c.setStatusForGeneration(generation, PhaseIdle, "")
		return
	}
	if retryable && c.recoveryBudget > 0 {
		c.recoveryBudget--
		newGeneration := c.generation + 1
		c.generation = newGeneration
		cleanup := c.detachStackLocked()
		c.mu.Unlock()
		c.setStatusForGeneration(newGeneration, PhaseRetrying, message)
		cleanup()
		time.AfterFunc(c.getRetryDelay(message), func() { c.runWireless(newGeneration) })
		return
	}
	c.started = false
	cleanup := c.detachStackLocked()
	c.mu.Unlock()
	cleanup()
	c.setStatusForGeneration(generation, PhaseFailed, message)
}

// detachStackLocked clears this controller's active AirPlay and iAP2 handles
// under c.mu and returns a closure that closes only those detached handles
// (never touching system Bluetooth PAN / bnep0).
func (c *Controller) detachStackLocked() func() {
	listener := c.airplayLn
	active := c.activeSession
	bt := c.btSession
	stream := c.btStream
	cancelOpen := c.cancelOpen
	tunnel := c.tunnelSession
	timer := c.firstTCPTimer
	c.airplayLn = nil
	c.activeSession = nil
	c.tcpSessions = nil
	c.btSession = nil
	c.btStream = nil
	c.cancelOpen = nil
	c.tunnelSession = nil
	c.firstTCPTimer = nil
	c.firstTCPGeneration = 0
	c.firstTCPAt = time.Time{}
	c.preparedReady = false
	c.preparedAt = time.Time{}
	c.reusedStart = false
	c.tunnelReady = false
	c.handoffRequested = false
	c.activeReported = false
	c.fallbackReported = false
	c.frameRendered.Store(false)
	return func() {
		if timer != nil {
			timer.Stop()
		}
		if cancelOpen != nil {
			cancelOpen()
		}
		c.touchQueue.Reset()
		if listener != nil {
			listener.Close()
		}
		if active != nil {
			active.Close()
		}
		// Close the raw RFCOMM stream before bt.Close() so any Send() holding
		// LinkEngine's mutex wakes from Poll immediately.
		if stream != nil {
			_ = stream.Close()
		}
		if bt != nil {
			bt.Close()
		}
		if tunnel != nil {
			tunnel.Close()
		}
	}
}

// teardownStack closes the AirPlay listener and both iAP2 sessions.
func (c *Controller) teardownStack() {
	c.mu.Lock()
	cleanup := c.detachStackLocked()
	c.mu.Unlock()
	cleanup()
}

// SendTouch enqueues browser contacts into the dispatch queue.
func (c *Controller) SendTouch(contacts []airplay.Contact) bool {
	c.mu.Lock()
	session := c.activeSession
	c.mu.Unlock()
	if session == nil {
		c.logger("touch unavailable: no active AirPlay session")
		return false
	}
	if !session.EventReady() {
		c.logger("touch unavailable: AirPlay event channel is not ready")
		return false
	}
	c.touchQueue.Enqueue(contacts)
	return true
}

// RunTouchLoop drains the touch queue into the active session.
func (c *Controller) RunTouchLoop() {
	for {
		contacts := c.touchQueue.Drain()
		if contacts == nil {
			return
		}
		c.mu.Lock()
		session := c.activeSession
		c.mu.Unlock()
		if session == nil {
			continue
		}
		if !session.SendTouch(contacts) {
			c.logger("touch dispatch failed: AirPlay HID report was not sent")
		}
	}
}

// RequestKeyframe asks the active AirPlay session for an IDR frame.
func (c *Controller) RequestKeyframe() {
	c.mu.Lock()
	session := c.activeSession
	c.mu.Unlock()
	if session == nil {
		c.logger("video recovery: keyframe request skipped; no active AirPlay session")
		return
	}
	if err := session.RequestKeyFrame(); err != nil {
		c.logger("video recovery: keyframe request failed: " + err.Error())
		return
	}
	c.logger("video recovery: forceKeyFrame command sent")
}

// SetNightMode forwards the day/night preference.
func (c *Controller) SetNightMode(night bool) bool {
	c.mu.Lock()
	session := c.activeSession
	c.mu.Unlock()
	if session == nil {
		return false
	}
	return session.SetNightMode(night) == nil
}

// SendMediaKey presses a media HID key.
func (c *Controller) SendMediaKey(index byte) bool {
	c.mu.Lock()
	session := c.activeSession
	c.mu.Unlock()
	if session == nil {
		return false
	}
	return session.SendMedia(index)
}

// StopVideo returns to the prepared state without closing Bluetooth or the AP.
// The next browser request releases the retained iAP2 StartSession gate.
func (c *Controller) StopVideo() {
	c.displayMu.Lock()
	defer c.displayMu.Unlock()
	c.mu.Lock()
	if c.closed || !c.displayRequested {
		c.mu.Unlock()
		return
	}
	c.displayRequested = false
	listener, active, tunnel, timer := c.airplayLn, c.activeSession, c.tunnelSession, c.firstTCPTimer
	c.airplayLn, c.activeSession, c.tunnelSession, c.firstTCPTimer = nil, nil, nil, nil
	c.tcpSessions = nil
	c.firstTCPGeneration = 0
	c.firstTCPAt = time.Time{}
	c.tunnelReady, c.handoffRequested = false, false
	c.activeReported, c.fallbackReported = false, false
	c.reusedStart = false
	c.frameRendered.Store(false)
	btDead := c.btSession == nil || (c.btSession.Link() != nil && c.btSession.Link().IsDead())
	var deadBT *iap2.Iap2Session
	var deadStream iap2.DuplexStream
	if btDead {
		deadBT = c.btSession
		deadStream = c.btStream
		c.btSession = nil
		c.btStream = nil
		c.started = false
		c.preparedReady = false
		c.preparedAt = time.Time{}
		c.recoveryBudget = MaxStartupRetries
	} else {
		c.preparedReady = true
		c.preparedAt = time.Now()
	}
	c.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
	c.touchQueue.Reset()
	if tunnel != nil {
		tunnel.Close()
	}
	if listener != nil {
		listener.Close()
	}
	if active != nil {
		active.Close()
	}
	if deadBT != nil {
		deadBT.Close()
	}
	if deadStream != nil {
		_ = deadStream.Close()
	}
	if c.session != nil {
		c.session.SetStreaming(false)
		c.session.SetVideoActive(false)
		c.session.Video().Stop(airplay.StreamScreenMain)
	}
	if btDead {
		c.setStatus(PhaseIdle, "")
		c.logger("browser offline grace expired; video stopped, Bluetooth control already closed")
		return
	}
	c.setStatus(PhaseWaitingDisplay, "")
	c.logger("browser offline grace expired; video stopped, Bluetooth and Wi-Fi retained")
}

// Close terminates the controller.
func (c *Controller) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.generation++
	c.mu.Unlock()
	close(c.stopCh)
	c.teardownStack()
	c.touchQueue.Close()
}
