// Command wheelplay-go re-implements the WheelPlay Android app on a rooted
// Linux host: a wireless CarPlay receiver that streams video to the
// car's browser over HTTP(S)/WebSocket, with root-based Tesla compatibility
// routing, power-save standby radio control and DNSPod certificate renewal.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"wheelplay-go/internal/airplay"
	"wheelplay-go/internal/config"
	"wheelplay-go/internal/controller"
	"wheelplay-go/internal/corelog"
	"wheelplay-go/internal/domain"
	"wheelplay-go/internal/radio"
	"wheelplay-go/internal/rootnet"
	"wheelplay-go/internal/topology"
	"wheelplay-go/internal/web"
)

func main() {
	var (
		dataDir       = flag.String("data", "/var/lib/wheelplay", "state directory")
		httpPort      = flag.Int("http-port", 0, "web HTTP port override (default from config, 8080)")
		disableHTTP   = flag.Bool("disable-http", false, "disable the plain HTTP listener and Tesla port 80 mapping")
		httpsPort     = flag.Int("https-port", 0, "web HTTPS port override (default from config, 8443)")
		airplayPort   = flag.Int("airplay-port", 7000, "AirPlay RTSP port")
		hotspotStart  = flag.String("hotspot-start", "", "command that starts the system hotspot (phase-2 wake)")
		btAddress     = flag.String("bt-address", "", "paired iPhone Bluetooth address")
		btChannel     = flag.Int("bt-channel", 1, "iAP2 RFCOMM service channel")
		btTetherMac   = flag.String("bt-tether-mac", "", "iPhone MAC for Bluetooth PAN tether (certificate renewal)")
		deviceName    = flag.String("name", "WheelPlay", "AirPlay device name")
		powerWatch    = flag.Bool("power-watch", false, "enter power-save standby 20 s after external power is lost")
		manageHotspot = flag.Bool("manage-hotspot", false, "start hostapd ourselves (leave false when systemd owns the AP)")
	)
	_ = flag.Bool("listen-all", true, "bind the AirPlay listener on all interfaces")
	_ = flag.Bool("acme-staging", false, "use the Let's Encrypt staging directory")
	flag.Parse()

	log.SetOutput(corelog.Writer{Destination: os.Stderr})
	logger := func(format string, args ...any) { log.Printf(format, args...) }
	logf := func(msg string) { log.Println(msg) }
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatalf("data dir: %v", err)
	}
	var sessionLog *corelog.SessionLog
	if sl, err := corelog.OpenSessionLog(*dataDir+"/session.log", 512*1024); err != nil {
		logger("session log unavailable: %s", err.Error())
	} else {
		sessionLog = sl
		defer sessionLog.Close()
		// Keep stderr first so core errors reach journald even if disk writes fail.
		log.SetOutput(io.MultiWriter(corelog.Writer{Destination: os.Stderr}, sessionLog))
	}
	var videoLogFile *os.File
	videoLog, err := os.OpenFile(*dataDir+"/video-negotiation.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		logger("video negotiation log unavailable: %s", err.Error())
	} else {
		videoLogFile = videoLog
		defer videoLogFile.Close()
	}
	var videoLogMu sync.Mutex
	logVideoNegotiation := func(event string) {
		record := corelog.ErrorRecord(event)
		if videoLogFile == nil || record == nil {
			return
		}
		videoLogMu.Lock()
		defer videoLogMu.Unlock()
		line := []byte(time.Now().Format(time.RFC3339) + " " + string(record) + "\n")
		if stat, err := videoLogFile.Stat(); err == nil && stat.Size()+int64(len(line)) > 1<<20 {
			if err := videoLogFile.Truncate(0); err != nil {
				logger("video negotiation log truncate failed: %s", err.Error())
				return
			}
			if _, err := videoLogFile.Seek(0, 0); err != nil {
				logger("video negotiation log seek failed: %s", err.Error())
				return
			}
		}
		if _, err := videoLogFile.Write(line); err != nil {
			logger("video negotiation log write failed: %s", err.Error())
			return
		}
		if err := videoLogFile.Sync(); err != nil {
			logger("video negotiation log sync failed: %s", err.Error())
		}
	}

	cfg := config.Load(*dataDir)
	domainCfg := domain.OwnDomainConfig{
		Enabled: cfg.OwnDomain.Enabled, Zone: cfg.OwnDomain.Zone,
		Record: cfg.OwnDomain.Record, SecretID: cfg.OwnDomain.SecretID,
		SecretKey: cfg.OwnDomain.SecretKey, Email: cfg.OwnDomain.Email,
	}
	domainCfg.Normalize()
	if *httpPort != 0 {
		cfg.HTTPPort = *httpPort
	}
	if *httpsPort != 0 {
		cfg.HTTPSPort = *httpsPort
	}
	if *disableHTTP {
		cfg.HTTPPort = 0
	}
	if cfg.HTTPPort != 0 && cfg.HTTPPort == cfg.HTTPSPort {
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

	// ---- Display size: saved session → Tesla browser default ------------
	displayW, displayH := chooseDisplaySize(&cfg)

	airCfg := airplay.DefaultConfig(identity.DeviceID())
	if address := hostBluetoothAddress(); address != "" {
		airCfg.BtMac = address
		logger("bluetooth adapter address: %s", address)
	} else {
		airCfg.BtMac = identity.BluetoothMac()
		logger("bluetooth adapter address unavailable; using accessory identity fallback")
	}
	airCfg.Port = *airplayPort
	airCfg.DeviceName = *deviceName
	airCfg.Model = *deviceName
	airCfg.Hevc = false
	airCfg.Main.WidthPixels = displayW
	airCfg.Main.HeightPixels = displayH
	airCfg.Main.MaxFPS = 24
	logger("AirPlay display maxFPS=%d", airCfg.Main.MaxFPS)
	airCfg.Main.DrawOutside = cfg.SafeAreaDrawOutside
	if safe, ok := cfg.SafeAreas[airplay.SafeAreaKey(displayW, displayH)]; ok {
		if rect, err := airplay.ParseSafeRect(safe); err == nil {
			airCfg.Main.SafeArea = rect.ToInsets(airCfg.Main)
		}
	}
	airCfg.Main.HeightPhysicalMM = airplay.ResolvePhysicalHeightMM(cfg.DisplayWidthPhysicalMM, displayW, displayH)

	// ---- Web session ----------------------------------------------------
	webSession := web.NewSession(nil, displayW, displayH)
	webSession.SetOfflinePolicy(cfg.OfflinePolicyMillis())
	sink := controller.NewSink(webSession)

	uplink := radio.NewUplink()
	hotspot := &linuxHotspot{confPath: cfg.HostapdConf}
	if *btChannel < 1 || *btChannel > 30 {
		log.Fatal("bt-channel must be between 1 and 30")
	}
	opener := &rfcommOpener{channel: uint8(*btChannel)}

	// ---- Radio power (hotspot first, matching the reference bring-up) ---
	power := radio.NewPower(rootnet.NewShellRunner(), uplink, logf)
	power.HotspotStart = *hotspotStart

	if *manageHotspot {
		// Apple's vendor element only reaches the beacon when hostapd builds
		// the interface, so write it before the AP is started; a running AP
		// is never restarted for it.
		if _, err := os.Stat(cfg.HostapdConf); err == nil {
			if changed, err := topology.EnsureAppleVendorElement(cfg.HostapdConf); err != nil {
				logger("hostapd vendor element: %s", err.Error())
			} else if changed {
				logger("hostapd: Apple vendor element written (takes effect when the AP is next built)")
			}
		}
		power.EnsureHotspot()
	} else if id, err := topology.ReadHostapdIdentity(cfg.HostapdConf); err == nil && !id.HasAppleVendorElement() {
		logger("hostapd: %s 缺少 Apple 厂商元素；iPhone 可能拒绝自动加入，请加入 vendor_elements=%s",
			cfg.HostapdConf, topology.AppleVendorElement)
	}

	var powerStop chan struct{}
	if *powerWatch {
		powerStop = make(chan struct{})
		go radio.NewPowerWatch(power, logf).Run(powerStop)
		logger("power-watch enabled: standby 20 s after external power is lost, wake when it returns")
	}

	statuses := make(chan controller.Status, 32)
	go func() {
		for s := range statuses {
			logger("controller: %s %s", s.Phase, s.Error)
		}
	}()

	// This Linux deployment keeps Wi-Fi in AP mode and uses Bluetooth PAN for
	// uplink, so there is no Wi-Fi STA association to wait for before iAP2.
	ctrl := controller.NewController(&airCfg, identity, pairings, mfi, nil, opener, hotspot,
		webSession, sink, func(s controller.Status) {
			select {
			case statuses <- s:
			default:
			}
		}, logf)
	ctrl.BluetoothAddress = *btAddress
	// Remember the size the car actually negotiated so the next start does
	// not fall back to the default display size.
	ctrl.DisplaySizeSink = func(width, height int) {
		if !config.IsUsableDisplaySize(width, height) {
			return
		}
		if cfg.DisplayLastWidth == width && cfg.DisplayLastHeight == height {
			return
		}
		cfg.DisplayLastWidth, cfg.DisplayLastHeight = width, height
		if err := cfg.Save(*dataDir); err != nil {
			logger("display size: %s", err.Error())
		}
	}
	carplayDHCP := topology.NewCarPlayDHCPStore(cfg.CarPlayDHCPConf, func() string {
		if iface := hotspotInterface(cfg.HostapdConf); iface != nil {
			return iface.Name
		}
		return ""
	})
	ctrl.CarPlayPeerSink = func(ip net.IP) {
		if mac, written, err := carplayDHCP.RecordPeerIP(ip); err != nil {
			logger("carplay dhcp: failed to record peer %s: %s", ip.String(), err.Error())
		} else if written {
			logger("carplay dhcp: recorded iPhone MAC %s in %s (takes effect on next boot)", mac, cfg.CarPlayDHCPConf)
		}
	}
	webSession.SetHooks(&appHooks{ctrl: ctrl, cfg: &cfg, dataDir: *dataDir, session: webSession})
	go ctrl.RunTouchLoop()

	// ---- Web servers ----------------------------------------------------
	var servers []*web.Server
	if cfg.HTTPPort != 0 {
		httpLn, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.HTTPPort))
		if err != nil {
			log.Fatalf("http listen: %v", err)
		}
		httpServer := web.NewServer(webSession, false)
		httpServer.SetVideoNegotiationLogger(logVideoNegotiation)
		go func() { _ = http.Serve(httpLn, httpServer.Handler()) }()
		servers = append(servers, httpServer)
	}

	var tlsEndpoint *web.TLSEndpoint
	var tlsListening bool
	var servingCertificate atomic.Pointer[tls.Certificate]
	if cfg.HTTPSEnabled {
		tlsEndpoint = buildTLSEndpoint(&cfg, *dataDir, hotspot)
		if tlsEndpoint != nil {
			initialCert := tlsEndpoint.Certificate
			if domainCfg.Enabled {
				if managed, err := loadManagedDomainCertificate(*dataDir+"/own-domain", domainCfg.Domain()); err == nil {
					initialCert = *managed
				} else {
					logger("acme: no usable saved domain certificate: %s", err.Error())
				}
			}
			servingCertificate.Store(&initialCert)
			httpsLn, err := tls.Listen("tcp", fmt.Sprintf(":%d", cfg.HTTPSPort), &tls.Config{
				GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
					cert := servingCertificate.Load()
					if cert == nil {
						return nil, fmt.Errorf("HTTPS certificate is not ready")
					}
					return cert, nil
				},
			})
			if err != nil {
				webSession.SetTLSError("HTTPS 启动失败：" + err.Error())
				logger("https listen failed: %s", err.Error())
			} else {
				httpsServer := web.NewServer(webSession, true)
				httpsServer.SetVideoNegotiationLogger(logVideoNegotiation)
				go func() { _ = http.Serve(httpsLn, httpsServer.Handler()) }()
				servers = append(servers, httpsServer)
				tlsListening = true
			}
		}
	}
	webSession.SetPorts(cfg.HTTPPort, cfg.HTTPSPort, tlsListening)
	webSession.SetTLSEndpoint(tlsEndpoint)

	// ---- mDNS publication ----------------------------------------------
	bonjour := airplay.NewBonjour(&airCfg, identity, hotspotInterface(cfg.HostapdConf))
	if err := bonjour.Start(); err != nil {
		logger("bonjour: %s", err.Error())
	}

	// ---- Tesla compatibility routing -----------------------------------
	compat := rootnet.NewCompatibility(rootnet.NewShellRunner())
	compat.SetWebListeners(cfg.HTTPPort, cfg.HTTPSPort, tlsListening)
	go compat.Run()

	// ---- DNSPod / ACME -------------------------------------------------
	var renewScheduler *topology.RenewScheduler
	domainDir := *dataDir + "/own-domain"
	manager := domain.NewManager(domainDir, domainCfg)
	manager.SharedAddress = func() string { return rootnet.AccessAddress }
	manager.InstallHook = func(chainPEM, keyPEM []byte) error {
		cert, err := tls.X509KeyPair(chainPEM, keyPEM)
		if err != nil {
			return err
		}
		servingCertificate.Store(&cert)
		logger("acme: certificate issued and installed into the HTTPS listener")
		return nil
	}

	if domainCfg.Enabled {
		if cfg.BtTetherEnabled {
			// The topology scheduler drives CheckOnce over the BT tether;
			// the standalone loop would only fail without a network.
			renewScheduler = setupTopology(&cfg, manager, ctrl, webSession, func(f string, a ...any) { logf(fmt.Sprintf(f, a...)) })
		} else {
			go manager.Run()
		}
	}
	for _, server := range servers {
		server.SetTLSActions(func() map[string]any {
			status := map[string]any{
				"renewalEnabled": domainCfg.Enabled && (!cfg.BtTetherEnabled || renewScheduler != nil),
				"renewalPhase":   "未启用",
			}
			if !domainCfg.Enabled {
				status["renewalMessage"] = "DNSPod / ACME 证书续签未启用"
			} else if cfg.BtTetherEnabled && renewScheduler == nil {
				status["renewalMessage"] = "蓝牙 tether 未配置，无法执行域名证书续签"
			}
			if cert := servingCertificate.Load(); cert != nil && len(cert.Certificate) > 0 {
				leaf := cert.Leaf
				if leaf == nil {
					leaf, _ = x509.ParseCertificate(cert.Certificate[0])
				}
				if leaf != nil {
					status["certificateNotBefore"] = leaf.NotBefore.Format(time.RFC3339)
					status["certificateNotAfter"] = leaf.NotAfter.Format(time.RFC3339)
					status["certificateSubject"] = leaf.Subject.CommonName
				}
			}
			state := manager.State()
			phase := state.Phase
			if domainCfg.Enabled && phase == "未启用" {
				phase = "待检查"
			}
			status["renewalPhase"] = phase
			if state.Message != "" {
				status["renewalMessage"] = state.Message
			}
			status["renewalError"] = state.LastError
			status["renewalDomain"] = state.Domain
			status["renewalBusy"] = state.Phase == "检查中" || state.Phase == "申请中"
			if renewScheduler != nil && renewScheduler.RenewalBusy() {
				status["renewalBusy"] = true
			}
			return status
		}, func() (string, bool) {
			if !domainCfg.Enabled {
				return "DNSPod / ACME 证书续签未启用", false
			}
			if cfg.BtTetherEnabled {
				if renewScheduler == nil {
					return "蓝牙网络续签未配置，请检查 tether 设备 MAC", false
				}
				renewScheduler.RenewNow()
				return "已提交续签检查；系统将通过 iPhone 蓝牙网络尝试连接外网", true
			}
			manager.RequestCheck()
			return "已提交证书续签检查", true
		})
	}

	// ---- Autostart ------------------------------------------------------
	if cfg.AutoStartOnBoot {
		ctrl.Start()
	} else if cfg.AutoConnect {
		ctrl.PrepareConnection()
	}

	logger("wheelplay-go running: http=%d https=%d airplay=%d", cfg.HTTPPort, cfg.HTTPSPort, airCfg.Port)

	// ---- Shutdown -------------------------------------------------------
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	logger("shutting down")
	if powerStop != nil {
		close(powerStop)
	}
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
	return h.ctrl.RequestConnection()
}

// EnsurePhoneConnection starts or promotes an idle CarPlay bring-up without
// disrupting a connection attempt already in flight.
func (h *appHooks) EnsurePhoneConnection() string {
	return h.ctrl.EnsureConnection()
}

// ForcePhoneReconnect tears down any existing session and starts fresh.
func (h *appHooks) ForcePhoneReconnect() string {
	return h.ctrl.ForceReconnect()
}

// SendTouch delegates to the controller queue.
func (h *appHooks) SendTouch(contacts []airplay.Contact) bool {
	return h.ctrl.SendTouch(contacts)
}

// ApplyViewport adopts the browser viewport for the next AirPlay handshake
// (adaptive resolution; WebSession.ReportViewport already stored it).
func (h *appHooks) ApplyViewport(width, height int) {
	if !h.cfg.AdaptiveBrowserSize || !config.IsUsableDisplaySize(width, height) {
		return
	}
	width, height = capDisplaySize(width, height)
	h.ctrl.SetPendingDisplaySize(width, height)
}

// BrowserOfflineTimeout applies the offline policy.
func (h *appHooks) BrowserOfflineTimeout() {
	h.ctrl.StopVideo()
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

// chooseDisplaySize prefers the last successful session and falls back to the
// measured Tesla browser viewport size.
func chooseDisplaySize(cfg *config.Config) (int, int) {
	if cfg.AdaptiveBrowserSize && config.IsUsableDisplaySize(cfg.DisplayLastWidth, cfg.DisplayLastHeight) {
		return capDisplaySize(cfg.DisplayLastWidth, cfg.DisplayLastHeight)
	}
	return 960, 748
}

func capDisplaySize(width, height int) (int, int) {
	maxEdge := width
	if height > maxEdge {
		maxEdge = height
	}
	if maxEdge <= 960 {
		return width, height
	}
	scale := 960.0 / float64(maxEdge)
	width = int(float64(width)*scale/2+0.5) * 2
	height = int(float64(height)*scale/2+0.5) * 2
	return width, height
}

// buildTLSEndpoint generates the local CA + leaf with the needed SANs.
func buildTLSEndpoint(cfg *config.Config, dataDir string, hotspot *linuxHotspot) *web.TLSEndpoint {
	store := web.NewCAStore(dataDir + "/tls")
	caKey, caCert, err := store.LoadOrGenerateCA()
	if err != nil {
		return nil
	}
	addresses := localAddresses()
	addresses = append(addresses, rootnet.SharedAddress)
	hostnames := []string{cfg.WebHostname}
	accessDomainConfig := domain.OwnDomainConfig{Zone: cfg.OwnDomain.Zone, Record: cfg.OwnDomain.Record}
	accessDomain := accessDomainConfig.Domain()
	if accessDomain != "" && accessDomain != cfg.WebHostname {
		hostnames = append(hostnames, accessDomain)
	}
	endpoint, err := store.NewLeaf(caKey, caCert, addresses, hostnames...)
	if err != nil {
		return nil
	}
	return endpoint
}

func loadManagedDomainCertificate(dir, hostname string) (*tls.Certificate, error) {
	chain, err := os.ReadFile(dir + "/chain.pem")
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(dir + "/key.pem")
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return nil, err
	}
	if len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, fmt.Errorf("saved domain certificate is not currently valid")
	}
	if err := leaf.VerifyHostname(hostname); err != nil {
		return nil, err
	}
	cert.Leaf = leaf
	return &cert, nil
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
type linuxHotspot struct {
	confPath string
}

// Current reads the hotspot identity from hostapd.conf (the authoritative
// source for the SSID/passphrase/channel handed to the iPhone) and finds the
// AP interface's address and BSSID. Without a readable configuration it falls
// back to scanning AP-like interfaces.
func (l *linuxHotspot) Current() (controller.HotspotInfo, error) {
	if l.confPath != "" {
		if id, err := topology.ReadHostapdIdentity(l.confPath); err == nil {
			iface := id.Interface
			if iface == "" {
				iface = fallbackAPInterfaceName()
			}
			if address := interfaceIPv4(iface); address != "" {
				return controller.HotspotInfo{
					SSID:         id.SSID,
					Passphrase:   id.Passphrase,
					Channel:      byte(id.Channel),
					SecurityType: id.SecurityType,
					HostAddress:  net.ParseIP(address),
					BSSID:        topology.InterfaceBSSID(iface),
				}, nil
			}
		}
	}
	for _, info := range rootnet.ListInterfaces() {
		name := strings.ToLower(info.Name)
		if strings.HasPrefix(name, "ap") || strings.HasPrefix(name, "uap") ||
			strings.Contains(name, "softap") || (strings.HasPrefix(name, "wlan") && info.Address != "") {
			return controller.HotspotInfo{
				SSID:         "WheelPlay-AP",
				Passphrase:   "",
				Channel:      0, // auto
				SecurityType: 2,
				HostAddress:  net.ParseIP(info.Address),
				BSSID:        topology.InterfaceBSSID(info.Name),
			}, nil
		}
	}
	return controller.HotspotInfo{}, fmt.Errorf("Wireless hotspot did not provide a usable host address")
}

// interfaceIPv4 returns the interface's IPv4 address, if any.
func interfaceIPv4(name string) string {
	for _, info := range rootnet.ListInterfaces() {
		if info.Name == name && info.Address != "" {
			return info.Address
		}
	}
	return ""
}

// fallbackAPInterfaceName picks the first AP-like interface name.
func fallbackAPInterfaceName() string {
	for _, info := range rootnet.ListInterfaces() {
		name := strings.ToLower(info.Name)
		if strings.HasPrefix(name, "ap") || strings.HasPrefix(name, "uap") || strings.Contains(name, "softap") {
			return info.Name
		}
	}
	return ""
}

// hotspotInterface picks the multicast interface for mDNS: the interface named
// in hostapd.conf first, then any AP-like interface.
func hotspotInterface(confPath string) *net.Interface {
	if id, err := topology.ReadHostapdIdentity(confPath); err == nil && id.Interface != "" {
		if iface, err := net.InterfaceByName(id.Interface); err == nil {
			return iface
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range ifaces {
		name := strings.ToLower(iface.Name)
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 &&
			(strings.HasPrefix(name, "ap") || strings.HasPrefix(name, "uap") || strings.Contains(name, "softap")) {
			return &iface
		}
	}
	return nil
}

func hostBluetoothAddress() string {
	if data, err := os.ReadFile("/sys/class/bluetooth/hci0/address"); err == nil {
		if address := normalizeBluetoothAddress(string(data)); address != "" {
			return address
		}
	}
	output, err := exec.Command("bluetoothctl", "show").Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(output))
	for i, field := range fields {
		if field == "Controller" && i+1 < len(fields) {
			return normalizeBluetoothAddress(fields[i+1])
		}
	}
	return ""
}

func normalizeBluetoothAddress(value string) string {
	address := strings.TrimSpace(value)
	parsed, err := net.ParseMAC(address)
	if err != nil || len(parsed) != 6 {
		return ""
	}
	return strings.ToUpper(parsed.String())
}

const (
	rfcommCloseSettle  = 500 * time.Millisecond
	rfcommBusyRetryGap = 500 * time.Millisecond
)

// rfcommOpener opens the Bluetooth transport: an AF_BLUETOOTH RFCOMM socket
// for a MAC address, a pre-bound /dev/rfcommN, or a TCP test address.
type rfcommOpener struct {
	channel      uint8
	closeSettle  time.Duration
	busyRetryGap time.Duration
	connectFn    func(ctx context.Context, mac net.HardwareAddr, channel uint8, timeout time.Duration, onClose func()) (iap2Stream, error)

	mu           sync.Mutex
	lastClosedAt time.Time
}

func (r *rfcommOpener) markClosed() {
	r.mu.Lock()
	r.lastClosedAt = time.Now()
	r.mu.Unlock()
}

func (r *rfcommOpener) settleRemaining() time.Duration {
	settle := r.closeSettle
	if settle <= 0 {
		settle = rfcommCloseSettle
	}
	r.mu.Lock()
	closedAt := r.lastClosedAt
	r.mu.Unlock()
	if closedAt.IsZero() {
		return 0
	}
	return time.Until(closedAt.Add(settle))
}

func (r *rfcommOpener) busyRetryDelay() time.Duration {
	if r.busyRetryGap > 0 {
		return r.busyRetryGap
	}
	return rfcommBusyRetryGap
}

// Open connects over the configured transport.
func (r *rfcommOpener) Open(address string, timeout time.Duration) (iap2Stream, error) {
	return r.OpenContext(context.Background(), address, timeout)
}

// OpenContext connects over the configured transport and aborts promptly if
// ctx is cancelled. For RFCOMM sockets it waits briefly after a local close
// and retries transient EBUSY while the kernel finishes RFCOMM DISC/UA.
func (r *rfcommOpener) OpenContext(ctx context.Context, address string, timeout time.Duration) (iap2Stream, error) {
	if address == "" {
		return nil, fmt.Errorf("Bluetooth address not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// A MAC address connects directly via AF_BLUETOOTH; it is never a TCP endpoint.
	if mac, err := net.ParseMAC(address); err == nil {
		channel := r.channel
		if channel == 0 {
			channel = 1
		}
		return r.openBluetoothRFCOMM(ctx, mac, channel, timeout)
	}
	// TCP form "host:port" for development against a simulated phone.
	if strings.Contains(address, ":") {
		dialer := net.Dialer{Timeout: timeout}
		conn, err := dialer.DialContext(ctx, "tcp", address)
		if err != nil {
			return nil, err
		}
		return tcpStream{conn}, nil
	}
	device := "/dev/rfcomm0"
	if strings.HasPrefix(address, "/dev/") {
		device = address
	}
	return openRFCOMM(device)
}

func (r *rfcommOpener) openBluetoothRFCOMM(ctx context.Context, mac net.HardwareAddr, channel uint8, timeout time.Duration) (iap2Stream, error) {
	if len(mac) != 6 || channel < 1 || channel > 30 {
		return nil, fmt.Errorf("invalid RFCOMM peer or channel")
	}
	deadline := time.Now().Add(timeout)
	if wait := r.settleRemaining(); wait > 0 {
		if remaining := time.Until(deadline); wait > remaining {
			wait = remaining
		}
		if err := sleepContext(ctx, wait); err != nil {
			return nil, fmt.Errorf("RFCOMM connect cancelled: %w", err)
		}
	}
	connect := r.connectFn
	if connect == nil {
		connect = openBluetoothRFCOMMOnce
	}
	retryGap := r.busyRetryDelay()
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("RFCOMM connect cancelled: %w", err)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("RFCOMM connect timed out after %s", timeout)
		}
		stream, err := connect(ctx, mac, channel, remaining, r.markClosed)
		if err == nil {
			return stream, nil
		}
		if !errors.Is(err, unix.EBUSY) {
			return nil, err
		}
		remaining = time.Until(deadline)
		if remaining <= retryGap {
			return nil, err
		}
		if sleepErr := sleepContext(ctx, retryGap); sleepErr != nil {
			return nil, fmt.Errorf("RFCOMM connect cancelled: %w", sleepErr)
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func openBluetoothRFCOMMOnce(ctx context.Context, mac net.HardwareAddr, channel uint8, timeout time.Duration, onClose func()) (_ iap2Stream, retErr error) {
	fd, err := unix.Socket(unix.AF_BLUETOOTH, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.BTPROTO_RFCOMM)
	if err != nil {
		return nil, fmt.Errorf("RFCOMM socket: %w", err)
	}
	owned := false
	connectAttempted := false
	defer func() {
		if !owned {
			_ = unix.Shutdown(fd, unix.SHUT_RDWR)
			_ = unix.Close(fd)
			if connectAttempted && onClose != nil && !errors.Is(retErr, unix.EBUSY) {
				onClose()
			}
		}
	}()
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("RFCOMM nonblocking mode: %w", err)
	}
	var peer [6]uint8
	for i := range peer {
		peer[i] = mac[5-i]
	}
	connectAttempted = true
	err = unix.Connect(fd, &unix.SockaddrRFCOMM{Addr: peer, Channel: channel})
	if err != nil && err != unix.EINPROGRESS && err != unix.EALREADY {
		return nil, fmt.Errorf("RFCOMM connect: %w", err)
	}
	if err := pollConnectContext(ctx, fd, timeout); err != nil {
		return nil, err
	}
	socketErr, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
	if err != nil {
		return nil, fmt.Errorf("RFCOMM connect status: %w", err)
	}
	if socketErr != 0 {
		return nil, fmt.Errorf("RFCOMM connect: %w", unix.Errno(socketErr))
	}
	stream, err := newBluetoothSocketStream(fd, onClose)
	if err != nil {
		return nil, err
	}
	owned = true // The stream now owns the connected socket.
	return stream, nil
}

func pollConnectContext(ctx context.Context, fd int, timeout time.Duration) error {
	var wake [2]int
	hasCancel := ctx.Done() != nil
	var done chan struct{}
	var wg sync.WaitGroup
	if hasCancel {
		if err := unix.Pipe2(wake[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
			return fmt.Errorf("RFCOMM connect wake pipe: %w", err)
		}
		done = make(chan struct{})
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-ctx.Done():
				_, _ = unix.Write(wake[1], []byte{1})
			case <-done:
			}
		}()
		defer func() {
			close(done)
			wg.Wait()
			_ = unix.Close(wake[0])
			_ = unix.Close(wake[1])
		}()
	}
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("RFCOMM connect timed out after %s", timeout)
		}
		ms := int(remaining / time.Millisecond)
		if ms < 1 {
			ms = 1
		}
		var fds []unix.PollFd
		if hasCancel {
			fds = []unix.PollFd{
				{Fd: int32(fd), Events: unix.POLLOUT},
				{Fd: int32(wake[0]), Events: unix.POLLIN},
			}
		} else {
			fds = []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		}
		_, err := unix.Poll(fds, ms)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("RFCOMM connect wait: %w", err)
		}
		if hasCancel && fds[1].Revents != 0 {
			return fmt.Errorf("RFCOMM connect cancelled: %w", ctx.Err())
		}
		if fds[0].Revents == 0 {
			continue
		}
		return nil
	}
}

// openRFCOMM opens the tty created by `rfcomm bind/connect`.
func openRFCOMM(device string) (iap2Stream, error) {
	file, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("RFCOMM %s: %w (run `rfcomm bind 0 <MAC> <channel>` first)", device, err)
	}
	return ttyStream{file}, nil
}
