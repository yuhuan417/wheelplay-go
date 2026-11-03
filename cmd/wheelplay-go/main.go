// Command wheelplay-go re-implements the WheelPlay Android app on a rooted
// Linux host: a wireless CarPlay receiver that streams video/audio to the
// car's browser over HTTP(S)/WebSocket, with root-based Tesla compatibility
// routing, power-save standby radio control and DuckDNS certificate renewal.
package main

import (
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"wheelplay-go/internal/airplay"
	"wheelplay-go/internal/config"
	"wheelplay-go/internal/controller"
	"wheelplay-go/internal/domain"
	"wheelplay-go/internal/radio"
	"wheelplay-go/internal/rootnet"
	"wheelplay-go/internal/topology"
	"wheelplay-go/internal/web"
)

func main() {
	var (
		dataDir      = flag.String("data", "/var/lib/wheelplay", "state directory")
		httpPort     = flag.Int("http-port", 0, "web HTTP port override (default from config, 8080)")
		httpsPort    = flag.Int("https-port", 0, "web HTTPS port override (default from config, 8443)")
		airplayPort  = flag.Int("airplay-port", 7000, "AirPlay RTSP port")
		hotspotStart = flag.String("hotspot-start", "", "command that starts the system hotspot (phase-2 wake)")
		btAddress    = flag.String("bt-address", "", "paired iPhone Bluetooth address")
		btTetherMac  = flag.String("bt-tether-mac", "", "iPhone MAC for Bluetooth PAN tether (certificate renewal)")
		deviceName   = flag.String("name", "WheelPlay", "AirPlay device name")
	)
	_ = flag.Bool("listen-all", true, "bind the AirPlay listener on all interfaces")
	_ = flag.Bool("acme-staging", false, "use the Let's Encrypt staging directory")
	flag.Parse()

	logger := func(format string, args ...any) { log.Printf(format, args...) }
	logf := func(msg string) { log.Println(msg) }
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatalf("data dir: %v", err)
	}

	cfg := config.Load(*dataDir)
	if *httpPort != 0 {
		cfg.HTTPPort = *httpPort
	}
	if *httpsPort != 0 {
		cfg.HTTPSPort = *httpsPort
	}
	if cfg.HTTPPort == cfg.HTTPSPort {
		log.Fatal("http-port and https-port must differ")
	}
	if *btTetherMac != "" {
		cfg.BtTetherEnabled = true
		cfg.BtTetherDeviceMAC = *btTetherMac
	}

	// ---- Identity & pairings ------------------------------------------
	identity, err := loadIdentity(*dataDir, &cfg)
	if err != nil {
		log.Fatalf("identity: %v", err)
	}
	pairings := airplay.NewPairingStore()
	for id, pubHex := range cfg.Pairings {
		if pub, err := hex.DecodeString(pubHex); err == nil {
			pairings.Put(id, pub)
		}
	}
	pairings.SetOnSave(func(id string, public []byte) {
		cfg.Pairings[id] = hex.EncodeToString(public)
		_ = cfg.Save(*dataDir)
	})

	// ---- MFi credentials (optional offline assets) ---------------------
	var mfi airplay.MfiAuthenticator
	if auth, err := loadMfi(*dataDir); err != nil {
		logger("mfi: %s", err.Error())
	} else {
		mfi = auth
	}

	// ---- Display size: viewport → last session → 720p ------------------
	displayW, displayH := chooseDisplaySize(&cfg)

	airCfg := airplay.DefaultConfig(identity.DeviceID())
	airCfg.Port = *airplayPort
	airCfg.DeviceName = *deviceName
	airCfg.Model = *deviceName
	airCfg.Hevc = cfg.HEVCEnabled
	airCfg.Microphone = cfg.MicrophoneSource == config.MicBrowser
	airCfg.AudioEnabled = !cfg.AudioDisabled
	airCfg.Main.WidthPixels = displayW
	airCfg.Main.HeightPixels = displayH
	airCfg.Main.MaxFPS = cfg.DisplayFPS
	airCfg.Main.DrawOutside = cfg.SafeAreaDrawOutside
	if safe, ok := cfg.SafeAreas[airplay.SafeAreaKey(displayW, displayH)]; ok {
		if rect, err := airplay.ParseSafeRect(safe); err == nil {
			airCfg.Main.SafeArea = rect.ToInsets(airCfg.Main)
		}
	}
	airCfg.Main.HeightPhysicalMM = airplay.ResolvePhysicalHeightMM(cfg.DisplayWidthPhysicalMM, displayW, displayH)

	// ---- Web session ----------------------------------------------------
	webSession := web.NewSession(nil, displayW, displayH)
	sink := controller.NewSink(webSession)

	uplink := radio.NewUplink()
	hotspot := &linuxHotspot{}
	opener := &rfcommOpener{}

	statuses := make(chan controller.Status, 32)
	go func() {
		for s := range statuses {
			logger("controller: %s %s", s.Phase, s.Error)
		}
	}()

	ctrl := controller.NewController(&airCfg, identity, pairings, mfi, uplink, opener, hotspot,
		webSession, sink, airCfg.Microphone, func(s controller.Status) {
			select {
			case statuses <- s:
			default:
			}
		}, logf)
	ctrl.BluetoothAddress = *btAddress
	webSession.SetHooks(&appHooks{ctrl: ctrl, cfg: &cfg, dataDir: *dataDir, session: webSession})
	go ctrl.RunTouchLoop()

	// ---- Web servers ----------------------------------------------------
	var servers []*web.Server
	httpLn, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.HTTPPort))
	if err != nil {
		log.Fatalf("http listen: %v", err)
	}
	httpServer := web.NewServer(webSession, false)
	go func() { _ = http.Serve(httpLn, httpServer.Handler()) }()
	servers = append(servers, httpServer)

	var tlsEndpoint *web.TLSEndpoint
	if cfg.HTTPSEnabled {
		tlsEndpoint = buildTLSEndpoint(&cfg, *dataDir, hotspot)
		if tlsEndpoint != nil {
			httpsLn, err := tls.Listen("tcp", fmt.Sprintf(":%d", cfg.HTTPSPort), &tls.Config{Certificates: []tls.Certificate{tlsEndpoint.Certificate}})
			if err != nil {
				webSession.SetTLSError("HTTPS 启动失败：" + err.Error())
				logger("https listen failed: %s", err.Error())
			} else {
				httpsServer := web.NewServer(webSession, true)
				go func() { _ = http.Serve(httpsLn, httpsServer.Handler()) }()
				servers = append(servers, httpsServer)
			}
		}
	}
	webSession.SetPorts(cfg.HTTPPort, cfg.HTTPSPort, tlsEndpoint != nil && len(servers) > 1)
	webSession.SetTLSEndpoint(tlsEndpoint)

	// ---- mDNS publication ----------------------------------------------
	bonjour := airplay.NewBonjour(&airCfg, identity, hotspotInterface())
	if err := bonjour.Start(); err != nil {
		logger("bonjour: %s", err.Error())
	}

	// ---- Tesla compatibility routing -----------------------------------
	var probeRequests int64
	compat := rootnet.NewCompatibility(*dataDir, rootnet.NewShellRunner())
	compat.SetProbeCounter(&probeRequests)
	compat.SetWebListeners(cfg.HTTPPort, cfg.HTTPSPort, tlsEndpoint != nil && len(servers) > 1)
	cfgTesla := rootnet.Config{
		Enabled: cfg.TeslaEnabled, Address: cfg.TeslaAddress,
		HTTPMappingPort: cfg.TeslaHTTPMappingPort, HTTPSMappingPort: cfg.TeslaHTTPSMappingPort,
		ProbeResponder: cfg.TeslaProbeResponder,
	}
	_ = compat.SaveConfig(cfgTesla)
	go compat.Run()

	// ---- DuckDNS / ACME -------------------------------------------------
	var renewScheduler *topology.RenewScheduler
	domainCfg := domain.OwnDomainConfig{
		Enabled: cfg.OwnDomain.Enabled, Subdomain: cfg.OwnDomain.Subdomain,
		Token: cfg.OwnDomain.Token, Email: cfg.OwnDomain.Email,
	}
	domainDir := *dataDir + "/own-domain"
	manager := domain.NewManager(domainDir, domainCfg)
	manager.SharedAddress = func() string { return cfg.TeslaAddress }
	manager.InstallHook = func(chainPEM, keyPEM []byte) error {
		cert, err := tls.X509KeyPair(chainPEM, keyPEM)
		if err != nil {
			return err
		}
		_ = cert
		logger("acme: certificate issued; restart the HTTPS listener to install")
		return nil
	}
	// ---- Radio power ----------------------------------------------------
	power := radio.NewPower(rootnet.NewShellRunner(), uplink, logf)
	power.HotspotStart = *hotspotStart

	if domainCfg.Enabled {
		if cfg.BtTetherEnabled {
			// The topology scheduler drives CheckOnce over the BT tether;
			// the standalone loop would only fail without a network.
			renewScheduler = setupTopology(&cfg, power, manager, ctrl, webSession, func(f string, a ...any) { logf(fmt.Sprintf(f, a...)) })
		} else {
			go manager.Run()
		}
	}

	// ---- Autostart ------------------------------------------------------
	if cfg.AutoConnect || cfg.AutoStartOnBoot {
		ctrl.Start()
	}

	logger("wheelplay-go running: http://:%d  https://:%d  airplay:%d", cfg.HTTPPort, cfg.HTTPSPort, airCfg.Port)

	// ---- Shutdown -------------------------------------------------------
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	logger("shutting down")
	_ = compat.SaveConfig(compat.Config())
	compat.Stop()
	bonjour.Stop()
	manager.Stop()
	if renewScheduler != nil {
		renewScheduler.Stop()
	}
	for _, s := range servers {
		s.Stop()
	}
	ctrl.Close()
	webSession.Close()
}

// appHooks wires the web session to the controller.
type appHooks struct {
	ctrl    *controller.Controller
	cfg     *config.Config
	dataDir string
	session *web.Session
}

// RequestPhoneConnection starts the CarPlay bring-up.
func (h *appHooks) RequestPhoneConnection() string {
	h.ctrl.Start()
	return "iPhone 会话已启动，请等待连接完成"
}

// SendTouch delegates to the controller queue.
func (h *appHooks) SendTouch(contacts []airplay.Contact) bool {
	return h.ctrl.SendTouch(contacts)
}

// ApplyViewport records the browser viewport (adaptive resolution).
func (h *appHooks) ApplyViewport(width, height int) {
	if !config.IsUsableDisplaySize(width, height) {
		return
	}
	if w, hh, ok := h.session.CurrentViewport(); ok && w == width && hh == height {
		return
	}
	_ = h.session.ReportViewport(width, height)
}

// BrowserOfflineTimeout applies the offline policy.
func (h *appHooks) BrowserOfflineTimeout() {
	h.ctrl.Close()
}

// RequestKeyframe asks the active session for an IDR frame.
func (h *appHooks) RequestKeyframe() {
	h.ctrl.RequestKeyframe()
}

// loadIdentity restores or generates the Ed25519 accessory identity.
func loadIdentity(dataDir string, cfg *config.Config) (*airplay.Identity, error) {
	if len(cfg.IdentityPrivate) == 32 {
		id, err := airplay.IdentityFromSeed(cfg.IdentityPrivate)
		if err == nil {
			return id, nil
		}
	}
	id, err := airplay.NewIdentity()
	if err != nil {
		return nil, err
	}
	cfg.IdentityPrivate = id.Seed()
	cfg.IdentityPublic = id.Public
	cfg.PairingID = id.PairingID
	if err := cfg.Save(dataDir); err != nil {
		return nil, err
	}
	return id, nil
}

// loadMfi reads the optional offline MFi assets.
func loadMfi(dataDir string) (airplay.MfiAuthenticator, error) {
	dir := dataDir + "/offline-mfi"
	keyData, err := os.ReadFile(dir + "/identity.pk8")
	if err != nil {
		return nil, fmt.Errorf("offline MFi assets not configured")
	}
	certData, err := os.ReadFile(dir + "/certificate.p7b")
	if err != nil {
		return nil, fmt.Errorf("offline MFi certificate missing")
	}
	return iap2LoadLocalMfi(keyData, certData)
}

// iap2LoadLocalMfi adapts the iap2 authenticator to the airplay interface.
func iap2LoadLocalMfi(pkcs8, cert []byte) (airplay.MfiAuthenticator, error) {
	auth, err := loadIap2Mfi(pkcs8, cert)
	if err != nil {
		return nil, err
	}
	return airplayMfiAdapter{inner: auth}, nil
}

// chooseDisplaySize implements the display-size memory:
// known viewport → last successful session → 1280×720.
func chooseDisplaySize(cfg *config.Config) (int, int) {
	if cfg.AdaptiveBrowserSize && config.IsUsableDisplaySize(cfg.DisplayLastWidth, cfg.DisplayLastHeight) {
		return cfg.DisplayLastWidth, cfg.DisplayLastHeight
	}
	return 1280, 720
}

// buildTLSEndpoint generates the local CA + leaf with the needed SANs.
func buildTLSEndpoint(cfg *config.Config, dataDir string, hotspot *linuxHotspot) *web.TLSEndpoint {
	store := web.NewCAStore(dataDir + "/tls")
	caKey, caCert, err := store.LoadOrGenerateCA()
	if err != nil {
		return nil
	}
	addresses := localAddresses()
	addresses = append(addresses, cfg.TeslaAddress)
	endpoint, err := store.NewLeaf(caKey, caCert, addresses, cfg.WebHostname)
	if err != nil {
		return nil
	}
	return endpoint
}

func localAddresses() []string {
	var out []string
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if v4 := ipn.IP.To4(); v4 != nil && !v4.IsLoopback() {
				out = append(out, v4.String())
			}
		}
	}
	return out
}

// linuxHotspot reports the hotspot-facing interface.
type linuxHotspot struct{}

// Current finds the best AP-like interface with an IPv4 address.
func (l *linuxHotspot) Current() (controller.HotspotInfo, error) {
	for _, info := range rootnet.ListInterfaces() {
		name := strings.ToLower(info.Name)
		if strings.HasPrefix(name, "ap") || strings.Contains(name, "softap") ||
			(strings.HasPrefix(name, "wlan") && info.Address != "") {
			security := byte(2) // WPA2 assumed for system hotspots
			return controller.HotspotInfo{
				SSID:         "WheelPlay-AP",
				Passphrase:   "",
				Channel:      0, // auto
				SecurityType: security,
				HostAddress:  net.ParseIP(info.Address),
			}, nil
		}
	}
	return controller.HotspotInfo{}, fmt.Errorf("Wireless hotspot did not provide a usable host address")
}

// hotspotInterface picks the multicast interface for mDNS.
func hotspotInterface() *net.Interface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range ifaces {
		name := strings.ToLower(iface.Name)
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 &&
			(strings.HasPrefix(name, "ap") || strings.Contains(name, "softap")) {
			return &iface
		}
	}
	return nil
}

// rfcommOpener opens the Bluetooth transport: either a pre-configured
// /dev/rfcommN (see README) or a TCP test address.
type rfcommOpener struct{}

// Open connects over the configured transport.
func (r *rfcommOpener) Open(address string, timeout time.Duration) (iap2Stream, error) {
	if address == "" {
		return nil, fmt.Errorf("Bluetooth address not configured")
	}
	// TCP form "host:port" for development against a simulated phone.
	if strings.Contains(address, ":") {
		conn, err := net.DialTimeout("tcp", address, timeout)
		if err != nil {
			return nil, err
		}
		return tcpStream{conn}, nil
	}
	// /dev/rfcommN provided externally via `rfcomm connect`.
	device := "/dev/rfcomm0"
	file, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("RFCOMM %s: %w (run `rfcomm connect 0 <addr> <channel>` first)", device, err)
	}
	return ttyStream{file}, nil
}
