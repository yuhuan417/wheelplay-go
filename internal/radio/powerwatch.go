package radio

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PowerWatch mirrors the car-power intents on Linux: it polls the system's
// external power supplies and schedules a power-save standby when they go
// away, cancelling it when power returns (DiPlaySessionService:
// ACTION_POWER_DISCONNECTED / ACTION_POWER_CONNECTED).
type PowerWatch struct {
	Power    *Power
	Dir      string // sysfs power_supply directory (tests override)
	Interval time.Duration
	Debounce time.Duration
	Logger   func(string)

	// Read overrides the sysfs probe for tests: online, known.
	Read func() (bool, bool)

	initialized bool
	lastOnline  bool
}

// NewPowerWatch builds the watcher. The 20 s debounce keeps a brief ignition
// blip from tearing a live CarPlay session down.
func NewPowerWatch(power *Power, logger func(string)) *PowerWatch {
	if logger == nil {
		logger = func(string) {}
	}
	return &PowerWatch{
		Power:    power,
		Dir:      "/sys/class/power_supply",
		Interval: 2 * time.Second,
		Debounce: 20 * time.Second,
		Logger:   logger,
	}
}

// Run polls until stop closes; the first sample only establishes the baseline.
func (w *PowerWatch) Run(stop <-chan struct{}) {
	interval := w.Interval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	w.poll()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			w.poll()
		}
	}
}

func (w *PowerWatch) poll() {
	read := w.Read
	if read == nil {
		read = func() (bool, bool) { return externalPower(w.Dir) }
	}
	online, known := read()
	if !known {
		return
	}
	if !w.initialized {
		w.initialized = true
		w.lastOnline = online
		w.Logger(watchLogf("power: external power %s", onOff(online)))
		return
	}
	if online == w.lastOnline {
		return
	}
	w.lastOnline = online
	if online {
		w.Logger("power: external power restored; cancelling standby")
		w.Power.CancelPendingStandby()
		if w.Power.Suspended() {
			w.Power.WakeFromStandby()
		}
		return
	}
	debounce := w.Debounce
	if debounce <= 0 {
		debounce = 20 * time.Second
	}
	w.Logger(watchLogf("power: external power lost; standby in %s unless it returns", debounce))
	w.Power.ScheduleStandbyAfter(debounce)
}

// externalPower reports whether any Mains/USB supply is online, and whether
// such a supply exists at all (a desktop simply has none).
func externalPower(dir string) (bool, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, false
	}
	known := false
	online := false
	for _, entry := range entries {
		base := filepath.Join(dir, entry.Name())
		switch strings.TrimSpace(readSysFile(filepath.Join(base, "type"))) {
		case "Mains", "USB", "USB_C", "AC":
		default:
			continue
		}
		value := strings.TrimSpace(readSysFile(filepath.Join(base, "online")))
		if value == "" {
			continue
		}
		known = true
		if value == "1" {
			online = true
		}
	}
	return online, known
}

func readSysFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func onOff(online bool) string {
	if online {
		return "present"
	}
	return "absent"
}

func watchLogf(format string, args ...any) string {
	return fmt.Sprintf(format, args...)
}
