package iap2

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"
)

func TestAccessoryWiFiConfigurationCarriesBSSIDOnlyWhenKnown(t *testing.T) {
	params, err := DecodeParameters(AccessoryWiFiConfiguration(nil, "Hotspot", "secret", 2, 6))
	if err != nil {
		t.Fatal(err)
	}
	if len(params) != 4 || params[0].ID != 1 {
		t.Fatalf("without a BSSID parameter 0 must be omitted: %+v", params)
	}

	bssid := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	params, err = DecodeParameters(AccessoryWiFiConfiguration(bssid, "Hotspot", "secret", 2, 6))
	if err != nil {
		t.Fatal(err)
	}
	if len(params) != 5 || params[0].ID != 0 || !bytes.Equal(params[0].Value, bssid) {
		t.Fatalf("BSSID parameter: %+v", params)
	}
	if ParamString(params[1].Value) != "Hotspot" || params[3].Value[0] != 2 || params[4].Value[0] != 6 {
		t.Fatalf("credentials: %+v", params)
	}
}

func TestEndpointRejectsShortBSSID(t *testing.T) {
	endpoint := WirelessCarPlayEndpoint{
		SSID: "Hotspot", IPAddresses: []string{"192.168.50.1"}, AirPlayPort: 7000,
		DeviceID: "d", PublicKey: "p", SourceVersion: "s",
		AccessPointBSSID: []byte{1, 2, 3},
	}
	if err := endpoint.Validate(); err == nil {
		t.Fatal("a five-byte BSSID must be rejected")
	}
	endpoint.AccessPointBSSID = []byte{1, 2, 3, 4, 5, 6}
	if err := endpoint.Validate(); err != nil {
		t.Fatalf("six-byte BSSID: %v", err)
	}
}

func TestParseCarPlayAvailability(t *testing.T) {
	wireless := EncodeParameters(
		Parameter{ID: 0, Value: []byte{0}},
		Parameter{ID: 1, Value: StringParam("bt-id")},
	)
	body := EncodeParameters(
		Parameter{ID: ParamGroupWired, Value: EncodeParameters(Parameter{ID: 0, Value: []byte{1}})},
		Parameter{ID: ParamGroupWireless, Value: wireless},
	)
	availability, err := ParseCarPlayAvailability(body)
	if err != nil {
		t.Fatal(err)
	}
	if availability.WiredAvailable == nil || !*availability.WiredAvailable {
		t.Fatalf("wired: %v", availability.WiredAvailable)
	}
	if availability.WirelessAvailable == nil || *availability.WirelessAvailable {
		t.Fatalf("wireless: %v", availability.WirelessAvailable)
	}
	if !availability.WirelessRejected() {
		t.Fatal("wireless must be reported as rejected")
	}
	if availability.BluetoothIdentifier != "bt-id" {
		t.Fatalf("identifier: %q", availability.BluetoothIdentifier)
	}

	if _, err := ParseCarPlayAvailability(nil); err == nil {
		t.Fatal("an empty 0x4300 must not be accepted")
	}
}

// TestProactiveWiFiConfigurationAndBSSID drives the real control loop against
// a phone that never asks for the credentials: the accessory must push 0x5703
// once with the AP's BSSID.
func TestProactiveWiFiConfigurationAndBSSID(t *testing.T) {
	acc, phone := pipePair()

	mfiKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDER, err := makeSelfSignedCert(mfiKey)
	if err != nil {
		t.Fatal(err)
	}
	mfi := &LocalMfiAuth{Private: mfiKey, CertDER: certDER}

	session, err := OpenSession(acc, SessionConfig{}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	fake := newFakePhone(t, phone, mfiKey)
	fake.skipWifiRequest = true

	identification := IdentificationInfo{
		Name: "WheelPlay", Model: "WheelPlay", Manufacturer: "NIO",
		SerialNumber: "SN001", FirmwareVersion: "1.0", HardwareVersion: "1.0",
		BluetoothMac: "AA:BB:CC:DD:EE:FF", WirelessSSID: "Hotspot",
	}
	bssid := []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	endpoint := &WirelessCarPlayEndpoint{
		SSID: "Hotspot", Passphrase: "secret", Channel: 6,
		IPAddresses: []string{"192.168.50.1"}, SecurityType: 2, AirPlayPort: 7000,
		DeviceID: "device-1", PublicKey: "pk-hex", SourceVersion: "950.7.1",
		AccessPointBSSID: bssid,
	}
	if err := endpoint.Validate(); err != nil {
		t.Fatal(err)
	}

	done := make(chan ControlResult, 1)
	go func() {
		done <- RunWirelessControl(session, identification, mfi, endpoint, 30*time.Second, ControlCallbacks{})
	}()

	frame := fake.waitFor(MsgAccessoryWiFiConfiguration, 10*time.Second)
	if frame == nil {
		t.Fatalf("the credentials were never pushed; phone log: %v", fake.logLines)
	}
	params, err := DecodeParameters(frame.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(params) != 5 || params[0].ID != 0 || !bytes.Equal(params[0].Value, bssid) {
		t.Fatalf("0x5703 must carry the AP BSSID: %+v", params)
	}
	session.Close()
	select {
	case result := <-done:
		if !result.ProactiveWiFiSent {
			t.Fatalf("result must record the proactive push: %+v", result)
		}
		if result.WiFiConfigRequests != 0 {
			t.Fatalf("the fake phone sent no 0x5702: %d", result.WiFiConfigRequests)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("control loop did not end after the session closed")
	}
}
