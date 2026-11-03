// Package config implements the persisted settings (AirPlayPersistence.kt):
// every key, default and validation rule the Android app applies.
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Appearance values (CarPlayAppearance).
const (
	AppearanceDay   = "day"
	AppearanceNight = "night"
)

// Offline policy values.
const (
	OfflineKeep        = "keep"
	OfflineOneMinute   = "1min"
	OfflineFiveMinutes = "5min"
)

// Microphone source values.
const (
	MicDisabled = "disabled"
	MicBrowser  = "browser"
)

// Config is the full settings file.
type Config struct {
	// Identity (generated once, persisted).
	IdentityPrivate []byte `json:"identityPrivate"` // Ed25519 seed (hex in file)
	IdentityPublic  []byte `json:"identityPublic"`
	PairingID       string `json:"pairingId"`

	// Paired controllers: id → Ed25519 public key (hex).
	Pairings map[string]string `json:"pairings"`

	// Display.
	DisplayScaleTenths       int               `json:"displayScaleTenths"` // 3..10
	UIScalePercent           int               `json:"uiScalePercent"`     // {75,85,100,115}
	HEVCEnabled              bool              `json:"hevcEnabled"`
	DisplayFPS               int               `json:"displayFps"` // 30..60 step 5
	DisplayWidthPhysicalMM   int               `json:"displayWidthPhysicalMM"`
	DisplayMaxDetectedWidth  int               `json:"displayMaxDetectedWidth"`
	DisplayMaxDetectedHeight int               `json:"displayMaxDetectedHeight"`
	DisplayLastWidth         int               `json:"displayLastWidth"`
	DisplayLastHeight        int               `json:"displayLastHeight"`
	AdaptiveBrowserSize      bool              `json:"adaptiveBrowserSize"`
	SafeAreaDrawOutside      bool              `json:"safeAreaDrawOutside"`
	SafeAreas                map[string]string `json:"safeAreas"` // "safe_area_<w>x<h>" → "l,t,r,b"
	HideTopBar               bool              `json:"hideTopBar"`
	HideBottomBar            bool              `json:"hideBottomBar"`
	RightHandDrive           bool              `json:"rightHandDrive"`

	// Audio.
	AudioDisabled     bool   `json:"audioDisabled"`
	MediaBufferMillis int    `json:"mediaBufferMillis"` // {300,500,1000}
	MicrophoneSource  string `json:"microphoneSource"`  // disabled|browser

	// Hotspot / wireless connection.
	ManualHotspotSSID       string `json:"manualHotspotSsid"`
	ManualHotspotPassphrase string `json:"manualHotspotPassphrase"`
	ManualHotspotChannel    int    `json:"manualHotspotChannel"` // 0 = auto
	BluetoothDeviceAddress  string `json:"bluetoothDeviceAddress"`
	AutoConnect             bool   `json:"autoConnect"`

	// Appearance and behaviour.
	CarPlayAppearance    string `json:"carplayAppearance"`    // day|night
	BrowserOfflinePolicy string `json:"browserOfflinePolicy"` // keep|1min|5min
	DebugLogsEnabled     bool   `json:"debugLogsEnabled"`
	AutoStartOnBoot      bool   `json:"autoStartOnBoot"`

	// Web listening.
	HTTPPort     int    `json:"httpPort"`  // default 8080
	HTTPSPort    int    `json:"httpsPort"` // default 8443
	HTTPSEnabled bool   `json:"httpsEnabled"`
	WebHostname  string `json:"webHostname"`

	// Tesla compatibility.
	TeslaEnabled          bool   `json:"teslaEnabled"`
	TeslaAddress          string `json:"teslaAddress"`
	TeslaHTTPMappingPort  int    `json:"teslaHttpMappingPort"`
	TeslaHTTPSMappingPort int    `json:"teslaHttpsMappingPort"`
	TeslaProbeResponder   bool   `json:"teslaProbeResponder"`

	// DuckDNS own domain.
	OwnDomain OwnDomainSettings `json:"ownDomain"`

	// Topology: pure-AP Wi-Fi with Bluetooth-tethered renewal.
	BtTetherEnabled    bool   `json:"btTetherEnabled"`
	BtTetherDeviceMAC  string `json:"btTetherDeviceMac"`
	RenewalWindowHours int    `json:"renewalWindowHours"` // default 12
	RenewOnlyIdle      bool   `json:"renewOnlyIdle"`
	HostapdConf        string `json:"hostapdConf"` // default /etc/hostapd/hostapd.conf
}

// OwnDomainSettings mirrors OwnDomainSettings.kt.
type OwnDomainSettings struct {
	Enabled   bool   `json:"enabled"`
	Subdomain string `json:"subdomain"`
	Token     string `json:"token"`
	Email     string `json:"email"`
}

// Display size validation (AirPlayPersistence.isUsableDisplaySize).
const (
	MinDisplayPixels = 320
	MaxDisplayPixels = 8192
	MinDisplayAspect = 0.5
	MaxDisplayAspect = 4.0
)

// IsUsableDisplaySize validates remembered display sizes.
func IsUsableDisplaySize(width, height int) bool {
	if width < MinDisplayPixels || width > MaxDisplayPixels || height < MinDisplayPixels || height > MaxDisplayPixels {
		return false
	}
	if width%2 != 0 || height%2 != 0 {
		return false
	}
	aspect := float64(width) / float64(height)
	return aspect >= MinDisplayAspect && aspect <= MaxDisplayAspect
}

// SanitizeDisplayScale clamps the tenths scale to 3..10.
func SanitizeDisplayScale(tenths int) int {
	if tenths < 3 {
		return 3
	}
	if tenths > 10 {
		return 10
	}
	return tenths
}

// UIScalePresets are the allowed interface scale values.
var UIScalePresets = []int{75, 85, 100, 115}

// SanitizeUIScale rejects values outside the presets.
func SanitizeUIScale(percent int) int {
	for _, p := range UIScalePresets {
		if p == percent {
			return percent
		}
	}
	return 100
}

// MediaBufferPresets are the allowed media buffering choices.
var MediaBufferPresets = []int{300, 500, 1000}

// SanitizeMediaBuffer rejects values outside the presets.
func SanitizeMediaBuffer(millis int) int {
	for _, p := range MediaBufferPresets {
		if p == millis {
			return millis
		}
	}
	return 300
}

// Default returns the documented defaults.
func Default() Config {
	return Config{
		DisplayScaleTenths:     10,
		UIScalePercent:         100,
		DisplayFPS:             30,
		DisplayWidthPhysicalMM: 200,
		AdaptiveBrowserSize:    true,
		SafeAreaDrawOutside:    true,
		HideTopBar:             true,
		HideBottomBar:          true,
		AudioDisabled:          false,
		MediaBufferMillis:      300,
		MicrophoneSource:       MicDisabled,
		ManualHotspotChannel:   0,
		CarPlayAppearance:      AppearanceDay,
		BrowserOfflinePolicy:   OfflineKeep,
		HTTPPort:               8080,
		HTTPSPort:              8443,
		HTTPSEnabled:           true,
		TeslaAddress:           "100.96.0.1",
		TeslaHTTPMappingPort:   80,
		TeslaHTTPSMappingPort:  443,
		OwnDomain:              OwnDomainSettings{},
	}
}

// Load reads the config file, applying defaults and validation.
func Load(dir string) Config {
	cfg := Default()
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err == nil {
		_ = json.Unmarshal(data, &cfg)
	}
	cfg.normalize()
	return cfg
}

// Save persists the config.
func (c *Config) Save(dir string) error {
	c.normalize()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "config.json.tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "config.json"))
}

func (c *Config) normalize() {
	c.DisplayScaleTenths = SanitizeDisplayScale(c.DisplayScaleTenths)
	c.UIScalePercent = SanitizeUIScale(c.UIScalePercent)
	c.DisplayFPS = sanitizeFPS(c.DisplayFPS)
	c.DisplayWidthPhysicalMM = sanitizePhysicalMM(c.DisplayWidthPhysicalMM)
	c.MediaBufferMillis = SanitizeMediaBuffer(c.MediaBufferMillis)
	if c.DisplayLastWidth != 0 || c.DisplayLastHeight != 0 {
		if !IsUsableDisplaySize(c.DisplayLastWidth, c.DisplayLastHeight) {
			c.DisplayLastWidth, c.DisplayLastHeight = 0, 0
		}
	}
	switch c.MicrophoneSource {
	case MicBrowser, MicDisabled:
	default:
		c.MicrophoneSource = MicDisabled
	}
	switch c.CarPlayAppearance {
	case AppearanceDay, AppearanceNight:
	default:
		c.CarPlayAppearance = AppearanceDay
	}
	switch c.BrowserOfflinePolicy {
	case OfflineKeep, OfflineOneMinute, OfflineFiveMinutes:
	default:
		c.BrowserOfflinePolicy = OfflineKeep
	}
	if c.HTTPPort < 1024 || c.HTTPPort > 65535 {
		c.HTTPPort = 8080
	}
	if c.HTTPSPort < 1024 || c.HTTPSPort > 65535 || c.HTTPSPort == c.HTTPPort {
		c.HTTPSPort = 8443
	}
	if c.HTTPSMappingPortConflicts() {
		c.TeslaHTTPSMappingPort = 443
	}
	if c.Pairings == nil {
		c.Pairings = make(map[string]string)
	}
	if c.RenewalWindowHours <= 0 {
		c.RenewalWindowHours = 12
	}
	if c.HostapdConf == "" {
		c.HostapdConf = "/etc/hostapd/hostapd.conf"
	}
	if c.SafeAreas == nil {
		c.SafeAreas = make(map[string]string)
	}
}

// HTTPSMappingPortConflicts reports equal mapping ports.
func (c *Config) HTTPSMappingPortConflicts() bool {
	return c.TeslaHTTPMappingPort == c.TeslaHTTPSMappingPort
}

// OfflinePolicyMillis converts the policy to a timer duration.
func (c *Config) OfflinePolicyMillis() int {
	switch c.BrowserOfflinePolicy {
	case OfflineOneMinute:
		return 60 * 1000
	case OfflineFiveMinutes:
		return 300 * 1000
	}
	return 0 // keep
}

func sanitizeFPS(fps int) int {
	if fps < 30 {
		fps = 30
	}
	if fps > 60 {
		fps = 60
	}
	return fps - fps%5
}

func sanitizePhysicalMM(mm int) int {
	if mm < 100 {
		mm = 100
	}
	if mm > 400 {
		mm = 400
	}
	return mm - mm%50
}
