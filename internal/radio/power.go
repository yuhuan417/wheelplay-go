package radio

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Power manages the power-save standby sequencing (RootRadioPower.kt):
//
//   - Standby tears down Wi-Fi + hotspot + Bluetooth.
//   - Wake is two-phase: enable Wi-Fi and Bluetooth first, wait for the STA
//     to associate (≤10 s — the channel must settle before the hotspot starts
//     on single-radio devices, or the SoftAP retune kicks connected clients),
//     then start the hotspot. The hotspot starts even when the STA never
//     associates.
type Power struct {
	Runner             ScriptRunner
	Uplink             *Uplink
	AssociationTimeout time.Duration // default 10 s

	// HotspotStart is the command that starts the system hotspot (phase 2).
	// When empty, the manager tries hostapd and then nmcli.
	HotspotStart string

	mu             sync.Mutex
	suspended      bool
	lastStandby    time.Time
	wakeGen        uint64
	pendingStandby uint64
	logger         func(string)

	bluetoothEnabled func() bool
	setBluetooth     func(bool) error
	verifyRadioOff   func() bool
}

// ScriptRunner executes whole root scripts (the tests substitute fakes).
type ScriptRunner interface {
	Run(script string) (string, error)
	Available() bool
}

// NewPower builds the manager.
func NewPower(runner ScriptRunner, uplink *Uplink, logger func(string)) *Power {
	if logger == nil {
		logger = func(string) {}
	}
	p := &Power{
		Runner:             runner,
		Uplink:             uplink,
		AssociationTimeout: 10 * time.Second,
		logger:             logger,
	}
	p.bluetoothEnabled = defaultBluetoothEnabled
	p.setBluetooth = defaultSetBluetooth
	p.verifyRadioOff = p.defaultVerifyRadioOff
	return p
}

// SetSeams overrides the testable hooks.
func (p *Power) SetSeams(bluetoothEnabled func() bool, setBluetooth func(bool) error, verifyRadioOff func() bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if bluetoothEnabled != nil {
		p.bluetoothEnabled = bluetoothEnabled
	}
	if setBluetooth != nil {
		p.setBluetooth = setBluetooth
	}
	if verifyRadioOff != nil {
		p.verifyRadioOff = verifyRadioOff
	}
}

// Suspended reports standby state.
func (p *Power) Suspended() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.suspended
}

// buildStandbyScript renders the Linux adaptation of buildStandbyScript:
// block Bluetooth and Wi-Fi, stop hostapd and take the wireless interfaces
// down. Each line is best-effort.
func buildStandbyScript() string {
	var b strings.Builder
	b.WriteString("set +e\n")
	b.WriteString("rfkill block bluetooth\n")
	b.WriteString("rfkill block wifi\n")
	b.WriteString("pkill -9 hostapd 2>/dev/null\n")
	b.WriteString("for path in /sys/class/net/*; do\n")
	b.WriteString("  iface=${path##*/}\n")
	b.WriteString("  case \"$iface\" in\n")
	b.WriteString("    wlan*|ap*|softap*|p2p*) ip link set \"$iface\" down 2>/dev/null ;;\n")
	b.WriteString("  esac\n")
	b.WriteString("done\n")
	b.WriteString("exit 0\n")
	return b.String()
}

// buildForceStandbyScript is the kernel-level second pass.
func buildForceStandbyScript() string {
	var b strings.Builder
	b.WriteString("set +e\n")
	b.WriteString("pkill -9 hostapd 2>/dev/null\n")
	b.WriteString(buildWifiInterfacesDown())
	b.WriteString("sleep 1\n")
	b.WriteString("pkill -9 hostapd 2>/dev/null\n")
	b.WriteString(buildWifiInterfacesDown())
	b.WriteString("exit 0\n")
	return b.String()
}

func buildWifiInterfacesDown() string {
	return strings.Join([]string{
		"for path in /sys/class/net/*; do",
		"  iface=${path##*/}",
		"  case \"$iface\" in",
		"    wlan*|ap*|softap*|p2p*) ip link set \"$iface\" down 2>/dev/null ;;",
		"  esac",
		"done",
	}, "\n") + "\n"
}

// buildWakeScriptPhase1 enables Wi-Fi and Bluetooth (no hotspot yet).
func buildWakeScriptPhase1() string {
	var b strings.Builder
	b.WriteString("set +e\n")
	b.WriteString("rfkill unblock bluetooth\n")
	b.WriteString("rfkill unblock wifi\n")
	b.WriteString(buildWifiInterfacesUp())
	b.WriteString("exit 0\n")
	return b.String()
}

func buildWifiInterfacesUp() string {
	return strings.Join([]string{
		"for path in /sys/class/net/*; do",
		"  iface=${path##*/}",
		"  case \"$iface\" in",
		"    wlan*) ip link set \"$iface\" up 2>/dev/null ;;",
		"  esac",
		"done",
	}, "\n") + "\n"
}

// EnterStandby tears the radios down; the 3 s debounce suppresses duplicates
// (RootRadioPower.enterStandby).
func (p *Power) EnterStandby() bool {
	p.mu.Lock()
	now := time.Now()
	if p.suspended && now.Sub(p.lastStandby) < 3*time.Second {
		p.mu.Unlock()
		return true
	}
	p.lastStandby = now
	// A wake may arrive while the slow power-off script is still running; the
	// captured generation lets this worker notice and step aside instead of
	// tearing down the radios of a device that has already woken up.
	p.wakeGen++
	generation := p.wakeGen
	p.pendingStandby = 0
	p.mu.Unlock()

	if p.standbyAborted(generation) {
		p.logger("Standby aborted: the device woke before the radio power-off started")
		return false
	}
	btWasOn := false
	if p.bluetoothEnabled != nil {
		btWasOn = p.bluetoothEnabled()
	}
	if btWasOn && p.setBluetooth != nil {
		_ = p.setBluetooth(false)
	}
	if p.standbyAborted(generation) {
		p.logger("Standby aborted after Bluetooth was disabled: the device woke")
		p.WakeFromStandby()
		return false
	}
	if p.Runner == nil || !p.Runner.Available() {
		p.logger("Standby radio power-off skipped: no root")
		p.mu.Lock()
		p.suspended = true
		p.mu.Unlock()
		return false
	}
	if _, err := p.Runner.Run(buildStandbyScript()); err != nil {
		p.logger("standby script failed: " + err.Error())
	}
	if p.standbyAborted(generation) {
		p.logger("Standby raced with a wake; restoring radios")
		p.WakeFromStandby()
		return false
	}
	// Verify with up to 3 checks 500 ms apart, then force.
	verified := p.awaitRadioOff()
	if !verified {
		if _, err := p.Runner.Run(buildForceStandbyScript()); err != nil {
			p.logger("force standby script failed: " + err.Error())
		}
		verified = p.awaitRadioOff()
	}
	p.mu.Lock()
	if p.wakeGen != generation {
		p.mu.Unlock()
		p.logger("Standby raced with a wake; restoring radios")
		p.WakeFromStandby()
		return false
	}
	p.suspended = true
	p.mu.Unlock()
	p.logger(fmt.Sprintf("standby radios off verified=%v", verified))
	return verified
}

// standbyAborted reports whether a wake happened since generation was taken.
func (p *Power) standbyAborted(generation uint64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.wakeGen != generation
}

// ScheduleStandbyAfter enters standby after delay unless external power comes
// back first: car-charger rails dip for a second or two when the ignition is
// toggled, and acting on the first edge tore a live session down
// (PowerSaveStandbyTest.schedulePowerLossStandby).
func (p *Power) ScheduleStandbyAfter(delay time.Duration) {
	p.mu.Lock()
	p.wakeGen++
	generation := p.wakeGen
	p.pendingStandby = generation
	p.mu.Unlock()
	if delay <= 0 {
		p.EnterStandby()
		return
	}
	time.AfterFunc(delay, func() {
		p.mu.Lock()
		fire := p.pendingStandby == generation && p.wakeGen == generation
		if fire {
			p.pendingStandby = 0
		}
		p.mu.Unlock()
		if fire {
			p.EnterStandby()
		}
	})
}

// CancelPendingStandby drops a scheduled standby (the power dip recovered).
func (p *Power) CancelPendingStandby() {
	p.mu.Lock()
	p.pendingStandby = 0
	p.wakeGen++
	p.mu.Unlock()
}

func (p *Power) awaitRadioOff() bool {
	for i := 0; i < 3; i++ {
		if p.verifyRadioOff != nil && p.verifyRadioOff() {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return p.verifyRadioOff != nil && p.verifyRadioOff()
}

func (p *Power) defaultVerifyRadioOff() bool {
	out := commandOutput("sh", "-c", "cat /sys/class/rfkill/*/type /sys/class/rfkill/*/state 2>/dev/null | paste - - 2>/dev/null")
	blocked := true
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if (fields[0] == "wifi" || fields[0] == "bluetooth") && fields[1] == "1" {
			blocked = false
		}
	}
	return blocked
}

// WakeFromStandby runs the two-phase wake (RootRadioPower.wakeFromStandby).
// Returns when the hotspot has been started (or skipped).
func (p *Power) WakeFromStandby() {
	p.mu.Lock()
	p.wakeGen++
	generation := p.wakeGen
	p.suspended = false
	p.mu.Unlock()

	if p.setBluetooth != nil {
		_ = p.setBluetooth(true) // Bluetooth always re-enables on wake
	}
	if p.Runner == nil || !p.Runner.Available() {
		p.logger("Wake radio power-on skipped: no root")
		return
	}
	// Phase 1: Wi-Fi + Bluetooth.
	if _, err := p.Runner.Run(buildWakeScriptPhase1()); err != nil {
		p.logger("wake phase 1 failed: " + err.Error())
	}
	// Wait for STA association (channel settles before the hotspot starts).
	associated := false
	if p.Uplink != nil {
		associated = p.Uplink.AwaitAssociation(p.AssociationTimeout, func() bool {
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.wakeGen != generation
		})
	}
	p.mu.Lock()
	aborted := p.wakeGen != generation
	p.mu.Unlock()
	if aborted {
		p.logger("wake aborted before hotspot start")
		return
	}
	p.logger(fmt.Sprintf("wake: sta associated=%v; starting hotspot", associated))
	// Phase 2: hotspot, regardless of association success.
	p.startHotspot()
}

// EnsureHotspot starts the AP when no hostapd process is running (boot path).
func (p *Power) EnsureHotspot() {
	out := commandOutput("sh", "-c", "pgrep hostapd 2>/dev/null")
	if strings.TrimSpace(out) != "" {
		return
	}
	p.startHotspot()
}

func (p *Power) startHotspot() {
	command := p.HotspotStart
	if command == "" {
		command = detectHotspotCommand()
	}
	if command == "" {
		p.logger("no hotspot strategy available (install hostapd or configure nmcli)")
		return
	}
	// The hotspot needs root; run it through the script runner so tests can
	// observe the phase-2 command.
	if p.Runner != nil {
		if _, err := p.Runner.Run(command); err != nil {
			p.logger("hotspot start failed: " + err.Error())
		}
		return
	}
	cmd := exec.Command("sh", "-c", command)
	if out, err := cmd.CombinedOutput(); err != nil {
		p.logger("hotspot start failed: " + err.Error() + " " + strings.TrimSpace(string(out)))
	}
}

// detectHotspotCommand finds a hotspot start strategy on this host.
func detectHotspotCommand() string {
	if _, err := os.Stat("/etc/hostapd/hostapd.conf"); err == nil {
		return "hostapd -B /etc/hostapd/hostapd.conf"
	}
	out := commandOutput("nmcli", "-t", "-f", "NAME,TYPE", "connection", "show")
	for _, line := range strings.Split(out, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 && parts[1] == "802-11-wireless" && strings.Contains(strings.ToLower(parts[0]), "hotspot") {
			return "nmcli connection up '" + strings.ReplaceAll(parts[0], "'", "") + "'"
		}
	}
	return ""
}

func defaultBluetoothEnabled() bool {
	out := commandOutput("rfkill", "list", "bluetooth")
	return !strings.Contains(out, "Soft blocked: yes") && !strings.Contains(out, "Hard blocked: yes")
}

func defaultSetBluetooth(enable bool) error {
	action := "block"
	if enable {
		action = "unblock"
	}
	return exec.Command("rfkill", action, "bluetooth").Run()
}
