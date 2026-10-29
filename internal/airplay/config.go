package airplay

// Config mirrors AirPlayConfig.kt and the display options applied by the app
// layer (AirPlayDisplaySettings / CarPlayDisplayScale / CarPlayUiScale).

import "fmt"

// Display is one advertised CarPlay display (main or cluster).
type Display struct {
	UUID             string
	Type             int // 110 main, 111 cluster
	MaxFPS           int
	WidthPixels      int
	HeightPixels     int
	WidthPhysicalMM  int
	HeightPhysicalMM int
	SafeArea         Insets
	DrawOutside      bool
	InitialURL       string
}

// Insets are the safe-area margins in pixels.
type Insets struct {
	Left, Top, Right, Bottom int
}

// All returns all four values.
func (i Insets) All() []int { return []int{i.Left, i.Top, i.Right, i.Bottom} }

// IsZero reports whether every inset is zero.
func (i Insets) IsZero() bool {
	return i.Left == 0 && i.Top == 0 && i.Right == 0 && i.Bottom == 0
}

// Config is the accessory configuration for one AirPlay listener.
type Config struct {
	Port             int    // RTSP control port, default 7000
	DeviceName       string // mDNS name
	Model            string
	Manufacturer     string
	DeviceID         string // MAC-like AirPlay device id
	BtMac            string // Bluetooth MAC advertised to the phone
	SourceVersion    string // CarPlay source version, e.g. "950.7.1"
	Hevc             bool
	Microphone       bool
	AudioEnabled     bool
	Entertainment48k bool // media stream runs at 48 kHz instead of 44.1 kHz
	Main             Display
	Cluster          *Display
	RightHandDrive   bool
	HideTopBar       bool
	HideBottomBar    bool
}

// DefaultConfig returns a 1280×720 main display configuration.
func DefaultConfig(deviceID string) Config {
	return Config{
		Port:             7000,
		DeviceName:       "WheelPlay",
		Model:            "WheelPlay",
		Manufacturer:     "NIO",
		DeviceID:         deviceID,
		SourceVersion:    "950.7.1",
		AudioEnabled:     true,
		Entertainment48k: true,
		Main: Display{
			UUID:             MainDisplayUUID,
			Type:             110,
			MaxFPS:           60,
			WidthPixels:      1280,
			HeightPixels:     720,
			WidthPhysicalMM:  200,
			HeightPhysicalMM: 120,
			DrawOutside:      true,
		},
	}
}

// Display UUIDs from AirPlayInfoPlist.kt.
const (
	MainDisplayUUID    = "b7e6c5a0-1111-4000-8000-000000000001"
	ClusterDisplayUUID = "b7e6c5a0-2222-4000-8000-000000000002"
)

// SanitizeFps clamps to 30..60 and snaps to steps of 5
// (AirPlayDisplaySettings.sanitizeFps).
func SanitizeFps(fps int) int {
	if fps < 30 {
		fps = 30
	}
	if fps > 60 {
		fps = 60
	}
	return fps - fps%5
}

// SanitizePhysicalMM clamps a reported physical size to 1..2000 mm.
func SanitizePhysicalMM(mm int) int {
	if mm < 1 {
		return 1
	}
	if mm > 2000 {
		return 2000
	}
	return mm
}

// ResolvePhysicalHeightMM derives the height from the width basis
// (AirPlayDisplaySettings: width default 200 mm stepped 50, range 100..400).
func ResolvePhysicalHeightMM(widthMM, widthPixels, heightPixels int) int {
	widthMM = sanitizeWidthMM(widthMM)
	if widthPixels <= 0 || heightPixels <= 0 {
		return SanitizePhysicalMM(widthMM * 9 / 16)
	}
	return SanitizePhysicalMM(widthMM * heightPixels / widthPixels)
}

func sanitizeWidthMM(mm int) int {
	if mm < 100 {
		mm = 100
	}
	if mm > 400 {
		mm = 400
	}
	return mm - mm%50
}

// ScaleDisplay applies a tenths scale (3..10) keeping even pixel dimensions
// (CarPlayDisplayScale.apply).
func ScaleDisplay(d Display, tenths int) Display {
	if tenths < 3 {
		tenths = 3
	}
	if tenths > 10 {
		tenths = 10
	}
	if tenths == 10 {
		return d
	}
	scale := func(v int) int {
		v = v * tenths / 10
		if v%2 != 0 {
			v++
		}
		return v
	}
	d.WidthPixels = scale(d.WidthPixels)
	d.HeightPixels = scale(d.HeightPixels)
	d.SafeArea.Left = scale(d.SafeArea.Left)
	d.SafeArea.Right = scale(d.SafeArea.Right)
	d.SafeArea.Top = scale(d.SafeArea.Top)
	d.SafeArea.Bottom = scale(d.SafeArea.Bottom)
	return d
}

// Validate checks the fields required before publishing the config.
func (c *Config) Validate() error {
	if c.Port <= 0 || c.Port > 65535 {
		return fmt.Errorf("airplay: bad port %d", c.Port)
	}
	if c.DeviceName == "" || c.DeviceID == "" {
		return fmt.Errorf("airplay: device name and id are required")
	}
	if c.Main.WidthPixels <= 0 || c.Main.HeightPixels <= 0 {
		return fmt.Errorf("airplay: main display size must be positive")
	}
	return nil
}
