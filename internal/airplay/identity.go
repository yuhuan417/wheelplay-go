package airplay

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// Identity holds the accessory long-term Ed25519 identity (AirPlayIdentity.kt).
type Identity struct {
	PairingID string // UUID advertised as "pi"
	Private   ed25519.PrivateKey
	Public    ed25519.PublicKey
}

// NewIdentity generates a random accessory identity.
func NewIdentity() (*Identity, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return IdentityFromSeed(seed)
}

// IdentityFromSeed derives the identity from an Ed25519 seed.
func IdentityFromSeed(seed []byte) (*Identity, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("identity seed must be %d bytes", ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, err
	}
	return &Identity{
		PairingID: formatUUID(idBytes),
		Private:   priv,
		Public:    priv.Public().(ed25519.PublicKey),
	}, nil
}

// Seed returns the Ed25519 seed for persistence.
func (id *Identity) Seed() []byte { return id.Private.Seed() }

// PublicKeyHex returns the lowercase hex public key (mDNS "pk" record).
func (id *Identity) PublicKeyHex() string { return hex.EncodeToString(id.Public) }

// DeviceID returns the MAC-like AirPlay device id derived from the public key.
func (id *Identity) DeviceID() string {
	if len(id.Public) < 6 {
		return "00:00:00:00:00:00"
	}
	tail := id.Public[len(id.Public)-6:]
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
		tail[0], tail[1], tail[2], tail[3], tail[4], tail[5])
}

// BluetoothMac is the MAC advertised as the accessory Bluetooth address when
// no real radio is available (the phone matches it during discovery).
func (id *Identity) BluetoothMac() string { return id.DeviceID() }

func formatUUID(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// PairingStore maps controller ids to their long-term Ed25519 public keys
// (PairingStore.kt).
type PairingStore struct {
	byID   map[string][]byte
	onSave func(id string, public []byte)
}

// NewPairingStore creates an empty store.
func NewPairingStore() *PairingStore {
	return &PairingStore{byID: make(map[string][]byte)}
}

// NewPairingStoreWith constructs a store from pre-paired controllers.
func NewPairingStoreWith(pairs map[string][]byte) *PairingStore {
	s := NewPairingStore()
	for k, v := range pairs {
		s.byID[k] = append([]byte{}, v...)
	}
	return s
}

// SetOnSave registers the persistence callback.
func (s *PairingStore) SetOnSave(fn func(id string, public []byte)) { s.onSave = fn }

// Get returns the controller public key.
func (s *PairingStore) Get(id string) ([]byte, bool) {
	v, ok := s.byID[id]
	return v, ok
}

// Put records a controller pairing.
func (s *PairingStore) Put(id string, public []byte) {
	s.byID[id] = append([]byte{}, public...)
	if s.onSave != nil {
		s.onSave(id, public)
	}
}

// Count returns the number of stored pairings.
func (s *PairingStore) Count() int { return len(s.byID) }
