package airplay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"

	"wheelplay-go/internal/tlv8"
)

// TLV8 aliases for the pairing flows.
type tlv8Item = tlv8.Item

const (
	tlv8Method        = tlv8.Method
	tlv8Identifier    = tlv8.Identifier
	tlv8Salt          = tlv8.Salt
	tlv8PublicKey     = tlv8.PublicKey
	tlv8Proof         = tlv8.Proof
	tlv8EncryptedData = tlv8.EncryptedData
	tlv8State         = tlv8.State
	tlv8Error         = tlv8.Error
	tlv8Signature     = tlv8.Signature
	tlv8ErrAuth       = tlv8.ErrorAuth
)

func tlv8Decode(b []byte) (map[byte][]byte, error) { return tlv8.Decode(b) }
func tlv8Encode(items ...tlv8Item) ([]byte, error) { return tlv8.Encode(items...) }

// ti builds a keyed TLV8 item.
func ti(t byte, v []byte) tlv8Item { return tlv8Item{Type: t, Value: v} }

func readRandom(b []byte) (int, error) { return rand.Read(b) }

// PairSetup and PairVerify state machines (PairSetup.kt / PairVerify.kt).
// TLV8 states: setup 1→2, 3→4, 5→6; verify 1→2, 3→4.

// ErrPairAuth marks authentication failures surfaced as TLV8 error responses.
var ErrPairAuth = errors.New("pairing authentication failed")

// PairSetup tracks the accessory side of the M1..M6 flow with PIN 3939.
type PairSetup struct {
	identity *Identity
	pairings *PairingStore
	srp      *SrpServer
	srpKey   []byte
	setupKey []byte
	complete bool
}

// NewPairSetup starts a new pairing session.
func NewPairSetup(identity *Identity, pairings *PairingStore) (*PairSetup, error) {
	srp, err := NewSrpServer()
	if err != nil {
		return nil, err
	}
	return &PairSetup{identity: identity, pairings: pairings, srp: srp}, nil
}

// Handle processes one pairing TLV8 request and produces the response.
func (p *PairSetup) Handle(body []byte) ([]byte, error) {
	m, err := tlv8Decode(body)
	if err != nil {
		return nil, err
	}
	state := m[tlv8State]
	if len(state) != 1 {
		return nil, errors.New("pair-setup: missing state")
	}
	switch state[0] {
	case 1: // M1: SRP start
		if p.srp == nil {
			return nil, errors.New("pair-setup: session already advanced")
		}
		return tlv8Encode(
			ti(tlv8State, []byte{2}),
			ti(tlv8PublicKey, p.srp.PublicB()),
			ti(tlv8Salt, p.srp.Salt()),
		)
	case 3: // M3: client proof
		if p.srp == nil {
			return nil, errors.New("pair-setup: no SRP session")
		}
		aPub := m[tlv8PublicKey]
		proof := m[tlv8Proof]
		if len(aPub) == 0 || len(proof) == 0 {
			return nil, errors.New("pair-setup: missing A or proof")
		}
		key, m2, err := p.srp.Verify(aPub, proof)
		if err != nil {
			return p.errorResponse(4)
		}
		p.srpKey = key
		p.setupKey, err = DeriveKey(key, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info")
		if err != nil {
			return nil, err
		}
		p.srp = nil
		return tlv8Encode(ti(tlv8State, []byte{4}), ti(tlv8Proof, m2))
	case 5: // M5: controller identity, sealed with the setup key
		if p.setupKey == nil || p.srpKey == nil {
			return nil, errors.New("pair-setup: no encryption key yet")
		}
		inner, err := openSealed(p.setupKey, "PS-Msg05", m[tlv8EncryptedData])
		if err != nil {
			return p.errorResponse(6)
		}
		sub, err := tlv8Decode(inner)
		if err != nil {
			return p.errorResponse(6)
		}
		controllerID := sub[tlv8Identifier]
		controllerPub := sub[tlv8PublicKey]
		sig := sub[tlv8Signature]
		if len(controllerID) == 0 || len(controllerPub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
			return p.errorResponse(6)
		}
		signInfo, err := DeriveKey(p.srpKey, "Pair-Setup-Controller-Sign-Salt", "Pair-Setup-Controller-Sign-Info")
		if err != nil {
			return nil, err
		}
		var msg bytes.Buffer
		msg.Write(signInfo)
		msg.Write(controllerID)
		msg.Write(controllerPub)
		if !ed25519.Verify(ed25519.PublicKey(controllerPub), msg.Bytes(), sig) {
			return p.errorResponse(6)
		}
		p.pairings.Put(string(controllerID), append([]byte{}, controllerPub...))
		response, err := p.accessoryResponse()
		if err == nil {
			p.complete = true
		}
		return response, err
	}
	return nil, fmt.Errorf("pair-setup: unexpected state %d", state[0])
}

// Complete reports whether the M1..M6 exchange finished successfully.
func (p *PairSetup) Complete() bool { return p.complete }

func (p *PairSetup) errorResponse(state byte) ([]byte, error) {
	return tlv8Encode(ti(tlv8State, []byte{state}), ti(tlv8Error, []byte{tlv8ErrAuth}))
}

// accessoryResponse builds M6: the accessory identity sealed as PS-Msg06.
func (p *PairSetup) accessoryResponse() ([]byte, error) {
	signInfo, err := DeriveKey(p.srpKey, "Pair-Setup-Accessory-Sign-Salt", "Pair-Setup-Accessory-Sign-Info")
	if err != nil {
		return nil, err
	}
	var msg bytes.Buffer
	msg.Write(signInfo)
	msg.Write([]byte(p.identity.PairingID))
	msg.Write(p.identity.Public)
	sig := ed25519.Sign(p.identity.Private, msg.Bytes())
	inner, err := tlv8Encode(
		ti(tlv8Identifier, []byte(p.identity.PairingID)),
		ti(tlv8PublicKey, p.identity.Public),
		ti(tlv8Signature, sig),
	)
	if err != nil {
		return nil, err
	}
	sealed, err := sealMessage(p.setupKey, "PS-Msg06", inner)
	if err != nil {
		return nil, err
	}
	return tlv8Encode(ti(tlv8State, []byte{6}), ti(tlv8EncryptedData, sealed))
}

// PairVerify handles the accessory side of the M1..M4 flow.
type PairVerify struct {
	identity *Identity
	pairings *PairingStore

	ephemeralPrivate []byte
	ephemeralPublic  []byte
	clientEphemeral  []byte // client's X25519 public from M1
	shared           []byte
	encryptKey       []byte
	controlReadKey   []byte
	controlWriteKey  []byte
	verified         bool
	controllerID     string
}

// NewPairVerify creates a verify session for the identity.
func NewPairVerify(identity *Identity, pairings *PairingStore) (*PairVerify, error) {
	priv := make([]byte, curve25519.ScalarSize)
	if _, err := readRandom(priv); err != nil {
		return nil, err
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	return &PairVerify{
		identity:         identity,
		pairings:         pairings,
		ephemeralPrivate: priv,
		ephemeralPublic:  pub,
	}, nil
}

// Shared returns the X25519 shared secret (nil until M2).
func (p *PairVerify) Shared() []byte { return p.shared }

// ControlKeys returns the derived control-channel keys after M4.
func (p *PairVerify) ControlKeys() (read, write []byte) { return p.controlReadKey, p.controlWriteKey }

// IsVerified reports whether M4 succeeded.
func (p *PairVerify) IsVerified() bool { return p.verified }

// ControllerID returns the verified controller identity.
func (p *PairVerify) ControllerID() string { return p.controllerID }

// Handle processes one verify TLV8 request.
func (p *PairVerify) Handle(body []byte) ([]byte, error) {
	m, err := tlv8Decode(body)
	if err != nil {
		return nil, err
	}
	state := m[tlv8State]
	if len(state) != 1 {
		return nil, errors.New("pair-verify: missing state")
	}
	switch state[0] {
	case 1: // M1
		clientPub := m[tlv8PublicKey]
		if len(clientPub) != curve25519.PointSize {
			return nil, errors.New("pair-verify: bad client public key")
		}
		shared, err := curve25519.X25519(p.ephemeralPrivate, clientPub)
		if err != nil {
			return nil, err
		}
		p.clientEphemeral = append([]byte{}, clientPub...)
		p.shared = shared
		p.encryptKey, err = DeriveKey(shared, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info")
		if err != nil {
			return nil, err
		}
		var signMsg bytes.Buffer
		signMsg.Write(p.ephemeralPublic)
		signMsg.Write([]byte(p.identity.PairingID))
		signMsg.Write(clientPub)
		sig := ed25519.Sign(p.identity.Private, signMsg.Bytes())
		inner, err := tlv8Encode(
			ti(tlv8Identifier, []byte(p.identity.PairingID)),
			ti(tlv8Signature, sig),
		)
		if err != nil {
			return nil, err
		}
		sealed, err := sealMessage(p.encryptKey, "PV-Msg02", inner)
		if err != nil {
			return nil, err
		}
		return tlv8Encode(
			ti(tlv8State, []byte{2}),
			ti(tlv8PublicKey, p.ephemeralPublic),
			ti(tlv8EncryptedData, sealed),
		)
	case 3: // M3
		if p.shared == nil {
			return nil, errors.New("pair-verify: no shared secret")
		}
		inner, err := openSealed(p.encryptKey, "PV-Msg03", m[tlv8EncryptedData])
		if err != nil {
			return p.verifyErrorResponse()
		}
		sub, err := tlv8Decode(inner)
		if err != nil {
			return p.verifyErrorResponse()
		}
		controllerID := sub[tlv8Identifier]
		sig := sub[tlv8Signature]
		controllerPub, ok := p.pairings.Get(string(controllerID))
		if !ok || len(sig) != ed25519.SignatureSize {
			return p.verifyErrorResponse()
		}
		// The signature covers clientEphPub | controllerID | accessoryEphPub
		// (PairVerify.kt M4); the TLV public key is the long-term key used
		// only for the pairing-store lookup.
		var signMsg bytes.Buffer
		signMsg.Write(p.clientEphemeral)
		signMsg.Write(controllerID)
		signMsg.Write(p.ephemeralPublic)
		if !ed25519.Verify(ed25519.PublicKey(controllerPub), signMsg.Bytes(), sig) {
			return p.verifyErrorResponse()
		}
		// Cross-naming per PairVerify.kt: our read key derives with the
		// phone's write info string and vice versa.
		read, err := DeriveKey(p.shared, ControlSalt, ControlWrite)
		if err != nil {
			return nil, err
		}
		write, err := DeriveKey(p.shared, ControlSalt, ControlReadKey)
		if err != nil {
			return nil, err
		}
		p.controlReadKey = read
		p.controlWriteKey = write
		p.verified = true
		p.controllerID = string(controllerID)
		return tlv8Encode(ti(tlv8State, []byte{4}))
	}
	return nil, fmt.Errorf("pair-verify: unexpected state %d", state[0])
}

func (p *PairVerify) verifyErrorResponse() ([]byte, error) {
	return tlv8Encode(ti(tlv8State, []byte{4}), ti(tlv8Error, []byte{tlv8ErrAuth}))
}

func sealMessage(key []byte, label string, plaintext []byte) ([]byte, error) {
	nonce, err := NonceLabel(label)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, nil), nil
}

func openSealed(key []byte, label string, sealed []byte) ([]byte, error) {
	nonce, err := NonceLabel(label)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, sealed, nil)
}
