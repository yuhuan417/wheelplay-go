// Package airplay implements the AirPlay/CarPlay receiver protocol: RTSP
// control, pair-verify/pair-setup, encrypted event/control channels, screen
// and audio streams, the iAP2 tunnel transport, HID reports and the NTP clock.
// It is a Go port of WheelPlay's shared/airplay Kotlin sources.
package airplay

import (
	"crypto/hkdf" //nolint:all // Go 1.24+ stdlib RFC 5869
	"crypto/sha512"
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// HKDF label constants from the protocol (AirPlayCrypto.kt, PairVerify.kt).
const (
	ControlSalt    = "Control-Salt"
	ControlReadKey = "Control-Read-Encryption-Key"
	ControlWrite   = "Control-Write-Encryption-Key"
	EventsSalt     = "Events-Salt"
	EventsWriteKey = "Events-Write-Encryption-Key"
	// Note: the protocol string really is "Encryption-Keey" (sic) on the
	// events read side; the Kotlin code carries the same typo.
	EventsReadKey       = "Events-Read-Encryption-Keey"
	DataStreamSalt      = "DataStream-Salt"
	DataStreamOutputKey = "DataStream-Output-Encryption-Key"
	DataStreamInputKey  = "DataStream-Input-Encryption-Key"
)

// DeriveKey expands a 32-byte HKDF-SHA512 key from the shared secret.
func DeriveKey(shared []byte, salt, info string) ([]byte, error) {
	key := make([]byte, 32)
	if _, err := hkdf.Key(sha512.New, shared, []byte(salt), info, 32); err != nil {
		return nil, err
	}
	return key, nil
}

// Nonce64 builds the 12-byte AEAD nonce used everywhere in this stack:
// four zero bytes followed by the 64-bit little-endian counter.
func Nonce64(counter uint64) []byte {
	nonce := make([]byte, chacha20poly1305.NonceSize)
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	return nonce
}

// NonceLabel builds the 12-byte nonce for labelled messages such as
// "PS-Msg05": four zero bytes followed by the ASCII label (max 8 bytes).
func NonceLabel(label string) ([]byte, error) {
	if len(label) > 8 {
		return nil, fmt.Errorf("nonce label too long: %q", label)
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	copy(nonce[4:], label)
	return nonce, nil
}
