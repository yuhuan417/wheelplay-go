package iap2

import (
	"fmt"
	"net"
	"strings"
	"time"
)

// Identification client (Iap2IdentificationClient.kt): wait for 0x1D00,
// answer with 0x1D01, handle 0x1D02 (accepted) / 0x1D03 (rejected).
const (
	identificationTimeout  = 10 * time.Second
	identificationMaxTotal = 5 * time.Minute
)

// IdentificationInfo is the accessory's self-description.
type IdentificationInfo struct {
	Name            string
	Model           string
	Manufacturer    string
	SerialNumber    string
	FirmwareVersion string
	HardwareVersion string
	Language        string
	ExternalAccProt string
	BluetoothMac    string
	WirelessSSID    string
}

// IdentificationRejectedError carries the rejected parameter ids.
type IdentificationRejectedError struct {
	ParameterIDs []uint16
}

func (e *IdentificationRejectedError) Error() string {
	return fmt.Sprintf("iap2: identification rejected (parameters %v)", e.ParameterIDs)
}

// messagesSentByAccessory / messagesReceivedFromDevice lists
// (Iap2IdentificationClient.kt:196-227).
var (
	messagesSentByAccessory = []uint16{
		MsgAuthCertificate, MsgAuthResponse,
		MsgStartNowPlayingUpdates, MsgStopNowPlayingUpdates,
		MsgStartRouteGuidanceUpdates, MsgStopRouteGuidanceUpdates,
		MsgStartPowerUpdates, MsgStopPowerUpdates,
		MsgStartCommunicationsUpdates, MsgStopCommunicationsUpdates,
		MsgStartCallStateUpdates, MsgStopCallStateUpdates,
		MsgCarPlayStartSession,
		MsgAccessoryWiFiConfiguration,
	}
	messagesReceivedFromDevice = []uint16{
		MsgRequestAuthCertificate, MsgRequestAuthChallenge, MsgAuthFailed, MsgAuthSucceeded,
		0xEA00, 0xEA01, // ExternalAccessory open/close
		MsgNowPlayingUpdate, 0x5201, 0x5202,
		0xAE01, 0x4158, 0x4155,
		MsgCarPlayAvailability,
		MsgWirelessCarPlayUpdate, MsgDeviceTransportIdentifier,
		MsgRequestAccessoryWiFiConfig,
	}
)

// Identify runs the identification handshake.
func Identify(session *Iap2Session, info IdentificationInfo, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = identificationTimeout
	}
	deadline := time.Now().Add(timeout)
	body := identificationInformation(info)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("iap2: identification timed out")
		}
		frame, err := session.Recv(remaining)
		if err != nil {
			return err
		}
		if frame == nil {
			return fmt.Errorf("iap2: identification timed out")
		}
		switch frame.MessageID {
		case MsgStartIdentification:
			if err := session.Send(MsgIdentificationInformation, body); err != nil {
				return err
			}
		case MsgIdentificationAccepted:
			return nil
		case MsgIdentificationRejected:
			params, perr := DecodeParameters(frame.Body)
			if perr == nil {
				ids := make([]uint16, 0, len(params))
				for _, p := range params {
					ids = append(ids, p.ID)
				}
				return &IdentificationRejectedError{ParameterIDs: ids}
			}
			return &IdentificationRejectedError{}
		default:
			return fmt.Errorf("iap2: unexpected message %#x during identification", frame.MessageID)
		}
	}
}

// identificationInformation builds the exact 0x1D01 body
// (Iap2IdentificationClient.kt:132-187).
func identificationInformation(info IdentificationInfo) []byte {
	language := info.Language
	if language == "" {
		language = "en"
	}
	ea := info.ExternalAccProt
	if ea == "" {
		ea = "com.shilapi.xcertplay"
	}
	var out []byte
	out = append(out, EncodeParameters(
		Parameter{ID: ParamName, Value: StringParam(info.Name)},
		Parameter{ID: ParamModelIdentifier, Value: StringParam(info.Model)},
		Parameter{ID: ParamManufacturer, Value: StringParam(info.Manufacturer)},
		Parameter{ID: ParamSerialNumber, Value: StringParam(info.SerialNumber)},
		Parameter{ID: ParamFirmwareVersion, Value: StringParam(info.FirmwareVersion)},
		Parameter{ID: ParamHardwareVersion, Value: StringParam(info.HardwareVersion)},
		Parameter{ID: ParamMessagesSentByAccessory, Value: U16List(messagesSentByAccessory...)},
		Parameter{ID: ParamMessagesReceivedFromDevice, Value: U16List(messagesReceivedFromDevice...)},
		Parameter{ID: ParamPowerProvidingCapability, Value: []byte{0}},
		Parameter{ID: ParamMaxCurrentDrawn, Value: u16be(20)},
	)...)
	// group(10) externalAccessoryProtocols: u8(0)=1, string(1)=protocol, u8(2)=0
	eaGroup := EncodeParameters(
		Parameter{ID: 0, Value: []byte{1}},
		Parameter{ID: 1, Value: StringParam(ea)},
		Parameter{ID: 2, Value: []byte{0}},
	)
	out = append(out, EncodeParameters(Parameter{ID: ParamExternalAccessoryProtocols, Value: eaGroup})...)
	out = append(out, EncodeParameters(
		Parameter{ID: ParamCurrentLanguage, Value: StringParam(language)},
		Parameter{ID: ParamSupportedLanguages, Value: StringParam(language)},
	)...)
	// group(17) BluetoothTransport: u16(0)=0, string(1)="blue", void(2),
	// bytes(3)=mac, string(4)="blue", void(5)
	btGroup := EncodeParameters(
		Parameter{ID: 0, Value: u16be(0)},
		Parameter{ID: 1, Value: StringParam("blue")},
		Parameter{ID: 2, Value: nil},
		Parameter{ID: 3, Value: bluetoothMacBytes(info.BluetoothMac)},
		Parameter{ID: 4, Value: StringParam("blue")},
		Parameter{ID: 5, Value: nil},
	)
	out = append(out, EncodeParameters(Parameter{ID: ParamBluetoothTransport, Value: btGroup})...)
	// group(24) WirelessCarPlayTransport: u16(0)=1, string(1)=ssid, void(2),
	// u16(3)=1, void(4), void(5)
	wGroup := EncodeParameters(
		Parameter{ID: 0, Value: u16be(1)},
		Parameter{ID: 1, Value: StringParam(info.WirelessSSID)},
		Parameter{ID: 2, Value: nil},
		Parameter{ID: 3, Value: u16be(1)},
		Parameter{ID: 4, Value: nil},
		Parameter{ID: 5, Value: nil},
	)
	out = append(out, EncodeParameters(Parameter{ID: ParamWirelessCarPlayTransport, Value: wGroup})...)
	// group(30) RouteGuidanceDisplayComponent: u16(0)=42, string(1), u16(2)=64,
	// u16(4)=64, u16(6)=8
	rgGroup := EncodeParameters(
		Parameter{ID: 0, Value: u16be(42)},
		Parameter{ID: 1, Value: StringParam("RouteGuidance")},
		Parameter{ID: 2, Value: u16be(64)},
		Parameter{ID: 4, Value: u16be(64)},
		Parameter{ID: 6, Value: u16be(8)},
	)
	out = append(out, EncodeParameters(Parameter{ID: ParamRouteGuidanceComponent, Value: rgGroup})...)
	return out
}

// bluetoothMacBytes parses "xx:xx:xx:xx:xx:xx" into 6 raw bytes.
func bluetoothMacBytes(mac string) []byte {
	fields := strings.Split(mac, ":")
	if len(fields) != 6 {
		return make([]byte, 6)
	}
	out := make([]byte, 6)
	for i, f := range fields {
		var v int
		fmt.Sscanf(strings.TrimSpace(f), "%02x", &v)
		out[i] = byte(v)
	}
	return out
}

// Ensure net is imported for potential scoped address handling.
var _ = net.IPv4len
