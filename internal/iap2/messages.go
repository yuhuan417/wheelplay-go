package iap2

import "encoding/binary"

// Message catalog (Iap2Endpoint.kt): the subset WheelPlay uses.
const (
	MsgStartIdentification       = 0x1D00
	MsgIdentificationInformation = 0x1D01
	MsgIdentificationAccepted    = 0x1D02
	MsgIdentificationRejected    = 0x1D03
	MsgIdentificationCancel      = 0x1D05
	MsgIdentificationUpdate      = 0x1D06

	MsgRequestAuthCertificate = 0xAA00
	MsgAuthCertificate        = 0xAA01
	MsgRequestAuthChallenge   = 0xAA02
	MsgAuthResponse           = 0xAA03
	MsgAuthFailed             = 0xAA04
	MsgAuthSucceeded          = 0xAA05
	MsgAuthCertificateSerial  = 0xAA06

	MsgCarPlayAvailability = 0x4300
	MsgCarPlayStartSession = 0x4301

	MsgRequestAccessoryWiFiConfig = 0x5702
	MsgAccessoryWiFiConfiguration = 0x5703

	MsgWirelessCarPlayUpdate     = 0x4E0D
	MsgDeviceTransportIdentifier = 0x4E0E

	MsgStartNowPlayingUpdates = 0x5000
	MsgNowPlayingUpdate       = 0x5001
	MsgStopNowPlayingUpdates  = 0x5002
	MsgSetNowPlayingInfo      = 0x5003

	MsgStartRouteGuidanceUpdates = 0x5200
	MsgStopRouteGuidanceUpdates  = 0x5203

	MsgStartPowerUpdates = 0xAE00
	MsgStopPowerUpdates  = 0xAE02

	MsgStartCommunicationsUpdates = 0x4157
	MsgStopCommunicationsUpdates  = 0x4159
	MsgStartCallStateUpdates      = 0x4154
	MsgStopCallStateUpdates       = 0x4156
)

// Identification parameter ids (Iap2Endpoint.kt IdentificationInformation).
const (
	ParamName                       = 0
	ParamModelIdentifier            = 1
	ParamManufacturer               = 2
	ParamSerialNumber               = 3
	ParamFirmwareVersion            = 4
	ParamHardwareVersion            = 5
	ParamMessagesSentByAccessory    = 6
	ParamMessagesReceivedFromDevice = 7
	ParamPowerProvidingCapability   = 8
	ParamMaxCurrentDrawn            = 9
	ParamExternalAccessoryProtocols = 10
	ParamCurrentLanguage            = 12
	ParamSupportedLanguages         = 13
	ParamBluetoothTransport         = 17
	ParamWirelessCarPlayTransport   = 24
	ParamRouteGuidanceComponent     = 30
)

// Wireless CarPlay group parameter ids.
const (
	ParamGroupWired      = 0
	ParamGroupWireless   = 1
	SubParamSSID         = 0
	SubParamPassphrase   = 1
	SubParamChannel      = 2
	SubParamIPAddress    = 3
	SubParamSecurityType = 4
)

// AccessoryWiFiConfiguration builds the 0x5703 body
// (Iap2Messages.kt:97-108): optionalBytes(0,bssid); string(1,ssid);
// string(2,passphrase); u8(3,securityType); u8(4,channel).
func AccessoryWiFiConfiguration(bssid []byte, ssid, passphrase string, securityType, channel byte) []byte {
	var params []Parameter
	if len(bssid) > 0 {
		params = append(params, Parameter{ID: 0, Value: append([]byte{}, bssid...)})
	}
	params = append(params,
		Parameter{ID: 1, Value: StringParam(ssid)},
		Parameter{ID: 2, Value: StringParam(passphrase)},
		Parameter{ID: 3, Value: []byte{securityType}},
		Parameter{ID: 4, Value: []byte{channel}},
	)
	return EncodeParameters(params...)
}

// CarPlayStartSession builds the 0x4301 body (Iap2Messages.kt:55-82):
// wireless group 1 {string(0,ssid); string(1,passphrase); u8(2,channel);
// string(3,ipAddresses…); u8(4,securityType)}; outer u32(2,airPlayPort);
// string(3,deviceIdentifier); string(4,publicKey); string(5,sourceVersion).
func CarPlayStartSession(ssid, passphrase string, channel byte, ipAddresses []string, securityType byte, airPlayPort int, deviceIdentifier, publicKey, sourceVersion string) []byte {
	var wireless []byte
	wireless = append(wireless, EncodeParameters(
		Parameter{ID: SubParamSSID, Value: StringParam(ssid)},
		Parameter{ID: SubParamPassphrase, Value: StringParam(passphrase)},
		Parameter{ID: SubParamChannel, Value: []byte{channel}},
	)...)
	for _, ip := range ipAddresses {
		wireless = append(wireless, EncodeParameters(Parameter{ID: SubParamIPAddress, Value: StringParam(ip)})...)
	}
	wireless = append(wireless, EncodeParameters(Parameter{ID: SubParamSecurityType, Value: []byte{securityType}})...)

	wirelessGroup := EncodeParameters(Parameter{ID: ParamGroupWireless, Value: wireless})
	var port [4]byte
	binary.BigEndian.PutUint32(port[:], uint32(airPlayPort))
	return append(wirelessGroup, EncodeParameters(
		Parameter{ID: 2, Value: port[:]},
		Parameter{ID: 3, Value: StringParam(deviceIdentifier)},
		Parameter{ID: 4, Value: StringParam(publicKey)},
		Parameter{ID: 5, Value: StringParam(sourceVersion)},
	)...)
}

// NowPlayingSubscription builds the 0x5000 body (Iap2NowPlayingCodec.kt):
// group(0) media-item properties {0,1,4,6,12,26}, group(1) playback
// properties {0,1,2,7,12,13,16}.
func NowPlayingSubscription() []byte {
	voids := func(ids ...uint16) []byte {
		var out []byte
		for _, id := range ids {
			out = append(out, EncodeParameters(Parameter{ID: id, Value: nil})...)
		}
		return out
	}
	itemGroup := EncodeParameters(Parameter{ID: 0, Value: voids(0, 1, 4, 6, 12, 26)})
	playbackGroup := EncodeParameters(Parameter{ID: 1, Value: voids(0, 1, 2, 7, 12, 13, 16)})
	return append(itemGroup, playbackGroup...)
}

// StartRouteGuidance builds the 0x5200 body {u16(0)=42, void(1), void(2)}.
func StartRouteGuidance() []byte {
	var id [2]byte
	binary.BigEndian.PutUint16(id[:], 42)
	return EncodeParameters(
		Parameter{ID: 0, Value: id[:]},
		Parameter{ID: 1, Value: nil},
		Parameter{ID: 2, Value: nil},
	)
}

// StartPowerUpdates builds the 0xAE00 body {void(4), void(5), void(6)}.
func StartPowerUpdates() []byte {
	return EncodeParameters(
		Parameter{ID: 4, Value: nil},
		Parameter{ID: 5, Value: nil},
		Parameter{ID: 6, Value: nil},
	)
}

// StartCommunicationsUpdates builds the 0x4157 body {void(0), void(4), void(5)}.
func StartCommunicationsUpdates() []byte {
	return EncodeParameters(
		Parameter{ID: 0, Value: nil},
		Parameter{ID: 4, Value: nil},
		Parameter{ID: 5, Value: nil},
	)
}

// StartCallStateUpdates builds the 0x4154 body {void(0), void(1), void(2),
// void(3), void(4), void(11)}.
func StartCallStateUpdates() []byte {
	return EncodeParameters(
		Parameter{ID: 0, Value: nil},
		Parameter{ID: 1, Value: nil},
		Parameter{ID: 2, Value: nil},
		Parameter{ID: 3, Value: nil},
		Parameter{ID: 4, Value: nil},
		Parameter{ID: 11, Value: nil},
	)
}

// Subscriptions returns the ordered update subscription frames sent after
// MFi authentication (Iap2ControlMessages.subscriptions).
func Subscriptions() []struct {
	ID   uint16
	Body []byte
} {
	return []struct {
		ID   uint16
		Body []byte
	}{
		{MsgStartNowPlayingUpdates, NowPlayingSubscription()},
		{MsgStartRouteGuidanceUpdates, StartRouteGuidance()},
		{MsgStartPowerUpdates, StartPowerUpdates()},
		{MsgStartCommunicationsUpdates, StartCommunicationsUpdates()},
		{MsgStartCallStateUpdates, StartCallStateUpdates()},
	}
}

// u16be is a helper for scalar parameters.
func u16be(v uint16) []byte {
	var out [2]byte
	binary.BigEndian.PutUint16(out[:], v)
	return out[:]
}

func u32be(v uint32) []byte {
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], v)
	return out[:]
}

func u64be(v uint64) []byte {
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], v)
	return out[:]
}
