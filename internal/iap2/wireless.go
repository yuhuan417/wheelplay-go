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

	// proactiveWiFiGrace is how long the phone gets to send 0x5702 before the
	// credentials are pushed unsolicited; the loop polls at this interval
	// while it waits.
	proactiveWiFiGrace = 3 * time.Second
	proactiveWiFiPoll  = 1 * time.Second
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
	Terminal                            ControlTerminal
	Stage                               ControlStage
	ForwardedFrames                     int
	WiFiConfigurationsSent              int
	PostTransportWiFiConfigurationsSent int
	CarPlayStartSessionSent             int
	TransportNotified                   bool
	WirelessAvailableSeen               bool
	// WiFiConfigRequests counts the phone's 0x5702 requests.
	WiFiConfigRequests int
	// ProactiveWiFiSent is set when the credentials were pushed because the
	// phone never asked for them.
	ProactiveWiFiSent bool
	// WirelessAvailability is the phone's 0x4300 wirelessAvailable value, or
	// nil when it never sent one.
	WirelessAvailability *bool
	Error                error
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
	// AccessPointBSSID is the AP's own BSSID, sent as 0x5703 parameter 0 so
	// iOS can join that BSS directly. Nil omits the parameter.
	AccessPointBSSID []byte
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
	if len(e.AccessPointBSSID) != 0 && len(e.AccessPointBSSID) != 6 {
		return errors.New("iap2: endpoint access point BSSID must contain six bytes")
	}
	return nil
}

// ControlCallbacks receives loop notifications.
type ControlCallbacks struct {
	// StartSessionAllowed gates 0x4301 while Wi-Fi provisioning and other
	// control messages continue. Nil preserves immediate startup.
	StartSessionAllowed func() bool
	// StartSessionRevision changes when a browser requests a fresh video
	// session; unlike a boolean edge it survives a quick stop/resume.
	StartSessionRevision   func() uint64
	OnStartSessionDeferred func()
	BeforeStartSession     func() error
	OnStartSessionSent     func()
	OnReady                func()
	OnIncoming             func(frame *CsmFrame)
	OnProgress             func(message string)
}

// RunWirelessControl executes the full identification → MFi → subscriptions
// sequence and then services wireless requests until the channel closes or
// the timeout elapses.
func RunWirelessControl(session *Iap2Session, identification IdentificationInfo, mfiAuth MfiAuthenticator, endpoint *WirelessCarPlayEndpoint, timeout time.Duration, callbacks ControlCallbacks) ControlResult {
	result := ControlResult{}
	progress := func(message string) {
		if callbacks.OnProgress != nil {
			callbacks.OnProgress(message)
		}
	}
	stage := func(s ControlStage) {
		result.Stage = s
	}
	if err := Identify(session, identification, 60*time.Second); err != nil {
		result.Error = err
		return result
	}
	stage(StageIdentified)
	progress("identification accepted")

	if err := RunMfiAuthentication(session, mfiAuth, 60*time.Second); err != nil {
		result.Error = err
		return result
	}
	stage(StageAuthenticated)
	progress("MFi authentication accepted")

	for _, sub := range Subscriptions() {
		if err := session.Send(sub.ID, sub.Body); err != nil {
			result.Error = err
			return result
		}
	}
	stage(StageSubscribed)
	progress("update subscriptions sent")
	if callbacks.OnReady != nil {
		callbacks.OnReady()
	}
	stage(StageReady)

	deadline := time.Time{}
	if timeout > 0 && timeout != NoTimeout {
		deadline = time.Now().Add(timeout)
	}
	// Give the phone a moment to ask for the credentials in the normal order
	// before pushing them unsolicited; a phone that never sends 0x5702 has
	// nothing to join with.
	proactiveAt := time.Now().Add(proactiveWiFiGrace)
	proactiveSent := false
	wifiRequested := false
	preTransportSends := 0
	postTransportSends := 0
	credentialFrame := func() []byte {
		return AccessoryWiFiConfiguration(endpoint.AccessPointBSSID, endpoint.SSID,
			endpoint.Passphrase, endpoint.SecurityType, endpoint.Channel)
	}
	startPending := false
	waitingForStart := false
	var sentRevision uint64
	for {
		allowed := callbacks.StartSessionAllowed == nil || callbacks.StartSessionAllowed()
		var revision uint64
		if callbacks.StartSessionRevision != nil {
			revision = callbacks.StartSessionRevision()
			if allowed && result.CarPlayStartSessionSent > 0 && revision != sentRevision {
				startPending = true
			}
		}
		if !allowed {
			// Waiting for a browser is not a failed CarPlay handshake.
			waitingForStart = true
		} else if waitingForStart {
			waitingForStart = false
			// A browser can resume a stopped video session without another
			// availability notification from the still-connected phone.
			if result.CarPlayStartSessionSent > 0 {
				startPending = true
			}
			if timeout > 0 && timeout != NoTimeout {
				deadline = time.Now().Add(timeout)
			}
		}
		if startPending && allowed {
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
			startPending = false
			sentRevision = revision
			result.CarPlayStartSessionSent++
			progress("tx=0x4301 carplay-start-session")
			if callbacks.OnStartSessionSent != nil {
				callbacks.OnStartSessionSent()
			}
		}
		if !waitingForStart && !deadline.IsZero() && time.Now().After(deadline) {
			result.Terminal = TerminalTimedOut
			return result
		}
		if !proactiveSent && !wifiRequested && !time.Now().Before(proactiveAt) {
			if err := session.Send(MsgAccessoryWiFiConfiguration, credentialFrame()); err != nil {
				result.Error = err
				result.Terminal = TerminalChannelClosed
				return result
			}
			result.WiFiConfigurationsSent++
			preTransportSends++
			result.ProactiveWiFiSent = true
			proactiveSent = true
			progress("tx=0x5703 proactive accessory-wifi-configuration")
		}
		recvTimeout := maxRecvTimeout
		if !waitingForStart && !deadline.IsZero() {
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
		if !proactiveSent && !wifiRequested && recvTimeout > proactiveWiFiPoll {
			recvTimeout = proactiveWiFiPoll
		}
		if callbacks.StartSessionAllowed != nil && recvTimeout > proactiveWiFiPoll {
			recvTimeout = proactiveWiFiPoll
		}
		frame, err := session.Recv(recvTimeout)
		if err != nil {
			result.Error = err
			result.Terminal = TerminalChannelClosed
			return result
		}
		if frame == nil {
			if callbacks.StartSessionAllowed != nil {
				continue
			}
			// A poll timeout while waiting for 0x5702 is not terminal.
			if !proactiveSent && !wifiRequested {
				continue
			}
			result.Terminal = TerminalTimedOut
			return result
		}
		switch frame.MessageID {
		case MsgRequestAccessoryWiFiConfig:
			// 0x5702 → 0x5703 with the hotspot credentials. Pre-transport
			// the accessory answers up to 5 times; after 0x4301 has been
			// sent the post-transport budget allows 2 more
			// (MAX_PRE/POST_TRANSPORT_WIFI_CONFIGURATION_SENDS).
			result.WiFiConfigRequests++
			progress("rx=0x5702 request-wifi-configuration")
			wifiRequested = true
			postTransport := result.TransportNotified
			count, limit := preTransportSends, maxPreTransportSends
			if postTransport {
				count, limit = postTransportSends, maxPostTransportSends
			}
			if count >= limit {
				continue
			}
			if err := session.Send(MsgAccessoryWiFiConfiguration, credentialFrame()); err != nil {
				result.Error = err
				result.Terminal = TerminalChannelClosed
				return result
			}
			result.WiFiConfigurationsSent++
			if postTransport {
				postTransportSends++
				result.PostTransportWiFiConfigurationsSent = postTransportSends
			} else {
				preTransportSends++
			}
			progress("tx=0x5703 accessory-wifi-configuration")
		case MsgCarPlayAvailability:
			// 0x4300 → 0x4301 CarPlay start session.
			if availability, err := ParseCarPlayAvailability(frame.Body); err == nil {
				result.WirelessAvailability = availability.WirelessAvailable
				progress(fmt.Sprintf("rx=0x4300 availability wired=%s wireless=%s",
					boolValue(availability.WiredAvailable), boolValue(availability.WirelessAvailable)))
			} else {
				progress("rx=0x4300 availability parse failed: " + err.Error())
			}
			startPending = true
			if !allowed && callbacks.OnStartSessionDeferred != nil {
				callbacks.OnStartSessionDeferred()
			}
		case MsgDeviceTransportIdentifier:
			// 0x4E0E: one extra 0x5703 within the post-transport budget.
			result.TransportNotified = true
			progress("rx=0x4e0e device-transport-identifier")
			if postTransportSends < maxPostTransportSends {
				if err := session.Send(MsgAccessoryWiFiConfiguration, credentialFrame()); err == nil {
					result.WiFiConfigurationsSent++
					postTransportSends++
					result.PostTransportWiFiConfigurationsSent = postTransportSends
					progress("tx=0x5703 post-transport accessory-wifi-configuration")
				}
			}
		case MsgWirelessCarPlayUpdate:
			result.WirelessAvailableSeen = true
			progress("rx=0x4e0d wireless-carplay-update")
		default:
			result.ForwardedFrames++
			if callbacks.OnIncoming != nil {
				callbacks.OnIncoming(frame)
			}
		}
	}
}

func boolValue(v *bool) string {
	if v == nil {
		return "unknown"
	}
	return fmt.Sprintf("%t", *v)
}

// CarPlayAvailability is the phone's 0x4300 body: what transports it offers
// before the accessory answers with 0x4301.
type CarPlayAvailability struct {
	WiredAvailable      *bool
	WirelessAvailable   *bool
	BluetoothIdentifier string
}

// WirelessRejected reports that iOS will not join the accessory hotspot for
// this session.
func (a CarPlayAvailability) WirelessRejected() bool {
	return a.WirelessAvailable != nil && !*a.WirelessAvailable
}

// ParseCarPlayAvailability decodes 0x4300 {group(0,wired); group(1,wireless)}
// where each group is a parameter list (Iap2WirelessMessages.carPlayAvailability).
func ParseCarPlayAvailability(body []byte) (CarPlayAvailability, error) {
	var out CarPlayAvailability
	params, err := DecodeParameters(body)
	if err != nil {
		return out, err
	}
	for _, p := range params {
		switch p.ID {
		case ParamGroupWired:
			nested, err := DecodeParameters(p.Value)
			if err != nil {
				continue
			}
			out.WiredAvailable = optionalBoolParam(nested, 0)
		case ParamGroupWireless:
			nested, err := DecodeParameters(p.Value)
			if err != nil {
				continue
			}
			out.WirelessAvailable = optionalBoolParam(nested, 0)
			out.BluetoothIdentifier = optionalStringParam(nested, 1)
		}
	}
	if out.WiredAvailable == nil && out.WirelessAvailable == nil && out.BluetoothIdentifier == "" {
		return out, fmt.Errorf("iap2: 0x4300 carries no CarPlay availability")
	}
	return out, nil
}

func optionalBoolParam(params []Parameter, id uint16) *bool {
	for _, p := range params {
		if p.ID == id && len(p.Value) >= 1 {
			value := p.Value[0] != 0
			return &value
		}
	}
	return nil
}

func optionalStringParam(params []Parameter, id uint16) string {
	for _, p := range params {
		if p.ID == id && len(p.Value) > 0 {
			return ParamString(p.Value)
		}
	}
	return ""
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
