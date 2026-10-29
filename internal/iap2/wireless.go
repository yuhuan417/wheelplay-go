package iap2

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Wireless control client (Iap2WirelessControlClient.kt): identification →
// MFi authentication → update subscriptions → event loop answering the
// phone's 0x5702 (0x5703) and 0x4300 (0x4301).
const (
	// NoTimeout means the control loop runs without a deadline.
	NoTimeout             = time.Duration(1<<63 - 1)
	maxRecvTimeout        = 300 * time.Second
	maxPreTransportSends  = 5
	maxPostTransportSends = 2
)

// Terminal states for the control loop.
type ControlTerminal int

// Terminal values.
const (
	TerminalNone ControlTerminal = iota
	TerminalChannelClosed
	TerminalTimedOut
)

// ControlStage describes how far the wireless bring-up got.
type ControlStage int

// Stages.
const (
	StageNone ControlStage = iota
	StageIdentified
	StageAuthenticated
	StageSubscribed
	StageReady
)

// String renders the stage for diagnostics.
func (s ControlStage) String() string {
	switch s {
	case StageIdentified:
		return "identified"
	case StageAuthenticated:
		return "authenticated"
	case StageSubscribed:
		return "subscribed"
	case StageReady:
		return "ready"
	}
	return "none"
}

// ControlResult summarises one control-loop run.
type ControlResult struct {
	Terminal                ControlTerminal
	Stage                   ControlStage
	ForwardedFrames         int
	WiFiConfigurationsSent  int
	CarPlayStartSessionSent int
	TransportNotified       bool
	WirelessAvailableSeen   bool
	Error                   error
}

// WirelessIdentification is the accessory identity payload.
type WirelessIdentification struct {
	BluetoothMac string
	SSID         string
}

// WirelessCarPlayEndpoint carries what 0x4301 hands to the phone
// (Iap2WirelessCarPlayEndpoint).
type WirelessCarPlayEndpoint struct {
	SSID          string
	Passphrase    string
	Channel       byte
	IPAddresses   []string
	SecurityType  byte
	AirPlayPort   int
	DeviceID      string
	PublicKey     string
	SourceVersion string
}

// Validate mirrors Iap2WirelessCarPlayEndpoint validation.
func (e *WirelessCarPlayEndpoint) Validate() error {
	if strings.TrimSpace(e.SSID) == "" || strings.Contains(e.SSID, "\x00") {
		return errors.New("iap2: endpoint ssid is required")
	}
	if strings.Contains(e.Passphrase, "\x00") {
		return errors.New("iap2: endpoint passphrase must not contain U+0000")
	}
	if len(e.IPAddresses) == 0 {
		return errors.New("iap2: endpoint needs at least one IP address")
	}
	if e.AirPlayPort < 1 || e.AirPlayPort > 65535 {
		return errors.New("iap2: endpoint airplay port out of range")
	}
	if e.DeviceID == "" || e.PublicKey == "" || e.SourceVersion == "" {
		return errors.New("iap2: endpoint device id, public key and source version are required")
	}
	return nil
}

// ControlCallbacks receives loop notifications.
type ControlCallbacks struct {
	BeforeStartSession func() error
	OnStartSessionSent func()
	OnReady            func()
	OnIncoming         func(frame *CsmFrame)
}

// RunWirelessControl executes the full identification → MFi → subscriptions
// sequence and then services wireless requests until the channel closes or
// the timeout elapses.
func RunWirelessControl(session *Iap2Session, identification IdentificationInfo, mfiAuth MfiAuthenticator, endpoint *WirelessCarPlayEndpoint, timeout time.Duration, callbacks ControlCallbacks) ControlResult {
	result := ControlResult{}
	stage := func(s ControlStage) {
		result.Stage = s
	}
	if err := Identify(session, identification, 60*time.Second); err != nil {
		result.Error = err
		return result
	}
	stage(StageIdentified)

	if err := RunMfiAuthentication(session, mfiAuth, 60*time.Second); err != nil {
		result.Error = err
		return result
	}
	stage(StageAuthenticated)

	for _, sub := range Subscriptions() {
		if err := session.Send(sub.ID, sub.Body); err != nil {
			result.Error = err
			return result
		}
	}
	stage(StageSubscribed)
	if callbacks.OnReady != nil {
		callbacks.OnReady()
	}
	stage(StageReady)

	deadline := time.Time{}
	if timeout > 0 && timeout != NoTimeout {
		deadline = time.Now().Add(timeout)
	}
	for {
		if !deadline.IsZero() && time.Now().After(deadline) {
			result.Terminal = TerminalTimedOut
			return result
		}
		recvTimeout := maxRecvTimeout
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining > maxRecvTimeout {
				remaining = maxRecvTimeout
			}
			if remaining <= 0 {
				result.Terminal = TerminalTimedOut
				return result
			}
			recvTimeout = remaining
		}
		frame, err := session.Recv(recvTimeout)
		if err != nil {
			result.Error = err
			result.Terminal = TerminalChannelClosed
			return result
		}
		if frame == nil {
			result.Terminal = TerminalTimedOut
			return result
		}
		switch frame.MessageID {
		case MsgRequestAccessoryWiFiConfig:
			// 0x5702 → 0x5703 with the hotspot credentials. Pre-transport
			// the accessory answers up to 5 times; after 0x4301 has been
			// sent the post-transport budget allows 2 more
			// (MAX_PRE/POST_TRANSPORT_WIFI_CONFIGURATION_SENDS).
			limit := maxPreTransportSends
			if result.CarPlayStartSessionSent > 0 {
				limit = maxPreTransportSends + maxPostTransportSends
			}
			if result.WiFiConfigurationsSent >= limit {
				continue
			}
			bssid := bluetoothMacBytes(identification.BluetoothMac)
			body := AccessoryWiFiConfiguration(bssid, endpoint.SSID, endpoint.Passphrase, endpoint.SecurityType, endpoint.Channel)
			if err := session.Send(MsgAccessoryWiFiConfiguration, body); err != nil {
				result.Error = err
				result.Terminal = TerminalChannelClosed
				return result
			}
			result.WiFiConfigurationsSent++
		case MsgCarPlayAvailability:
			// 0x4300 → 0x4301 CarPlay start session.
			if callbacks.BeforeStartSession != nil {
				if err := callbacks.BeforeStartSession(); err != nil {
					result.Error = err
					return result
				}
			}
			body := CarPlayStartSession(endpoint.SSID, endpoint.Passphrase, endpoint.Channel, endpoint.IPAddresses, endpoint.SecurityType, endpoint.AirPlayPort, endpoint.DeviceID, endpoint.PublicKey, endpoint.SourceVersion)
			if err := session.Send(MsgCarPlayStartSession, body); err != nil {
				result.Error = err
				result.Terminal = TerminalChannelClosed
				return result
			}
			result.CarPlayStartSessionSent++
			if callbacks.OnStartSessionSent != nil {
				callbacks.OnStartSessionSent()
			}
		case MsgDeviceTransportIdentifier:
			// 0x4E0E: one extra 0x5703 within the post-transport budget.
			result.TransportNotified = true
			if result.CarPlayStartSessionSent > 0 && result.WiFiConfigurationsSent < maxPreTransportSends+maxPostTransportSends {
				bssid := bluetoothMacBytes(identification.BluetoothMac)
				body := AccessoryWiFiConfiguration(bssid, endpoint.SSID, endpoint.Passphrase, endpoint.SecurityType, endpoint.Channel)
				if err := session.Send(MsgAccessoryWiFiConfiguration, body); err == nil {
					result.WiFiConfigurationsSent++
				}
			}
		case MsgWirelessCarPlayUpdate:
			result.WirelessAvailableSeen = true
		default:
			result.ForwardedFrames++
			if callbacks.OnIncoming != nil {
				callbacks.OnIncoming(frame)
			}
		}
	}
}

// ParseWirelessCarPlayAvailability decodes 0x4E0D {u8(0) availability}.
func ParseWirelessCarPlayAvailability(body []byte) (bool, error) {
	params, err := DecodeParameters(body)
	if err != nil {
		return false, err
	}
	for _, p := range params {
		if p.ID == 0 && len(p.Value) >= 1 {
			return p.Value[0] != 0, nil
		}
	}
	return false, fmt.Errorf("iap2: 0x4E0D missing availability")
}
