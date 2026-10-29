package airplay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/curve25519"
)

// MfiSapAuthSetup implements the /auth-setup endpoint (MfiSapAuthSetup.kt).
//
// Request: [0x01][32-byte controller X25519 public key]
// Response: [32B accessory ephemeral pub][u32 BE cert len][cert][u32 BE sig len][sig]
//
// AES-128-CTR parameters derive from SHA-1 of the shared secret; the
// "signature" is the MFi accessory signing of a digest over the ephemeral
// public keys, encrypted under that stream cipher.

const mfiSapRequest = 0x01

// MfiAuthenticator abstracts the offline MFi credential (LocalMfiAuthenticationClient).
type MfiAuthenticator interface {
	// ProtocolMajor distinguishes MFi (2/3) from BAA certificate styles.
	ProtocolMajor() int
	// ReadCertificate returns the DER accessory certificate (≤ max bytes).
	ReadCertificate(max int) ([]byte, error)
	// SignChallenge signs a digest with the accessory key, returning raw r||s
	// for P-256 or DER depending on the implementation contract.
	SignChallenge(digest []byte) ([]byte, error)
}

// HandleMfiAuthSetup processes an /auth-setup body.
func HandleMfiAuthSetup(body []byte, mfi MfiAuthenticator) ([]byte, error) {
	if mfi == nil {
		return nil, errors.New("auth-setup: no MFi credentials")
	}
	if len(body) != 33 || body[0] != mfiSapRequest {
		return nil, errors.New("auth-setup: bad request")
	}
	peerPub := make([]byte, curve25519.PointSize)
	copy(peerPub, body[1:])

	ephPriv := make([]byte, curve25519.ScalarSize)
	if _, err := rand.Read(ephPriv); err != nil {
		return nil, err
	}
	ephPub, err := curve25519.X25519(ephPriv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	shared, err := curve25519.X25519(ephPriv, peerPub)
	if err != nil {
		return nil, err
	}
	allZero := true
	for _, b := range shared {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return nil, errors.New("auth-setup: zero shared secret")
	}

	ctrKey := ctrDerive("AES-KEY", shared)
	ctrIv := ctrDerive("AES-IV", shared)

	h := sha256.New()
	if mfi.ProtocolMajor() == 2 {
		h = sha1.New()
	}
	h.Write(ephPub)
	h.Write(peerPub)
	digest := h.Sum(nil)

	sig, err := mfi.SignChallenge(digest)
	if err != nil {
		return nil, fmt.Errorf("auth-setup: signing failed: %w", err)
	}
	sig = ctrCrypt(ctrKey, ctrIv, sig)

	cert, err := mfi.ReadCertificate(65536)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, 32+4+len(cert)+4+len(sig))
	out = append(out, ephPub...)
	out = appendBE32(out, uint32(len(cert)))
	out = append(out, cert...)
	out = appendBE32(out, uint32(len(sig)))
	out = append(out, sig...)
	return out, nil
}

func appendBE32(dst []byte, v uint32) []byte {
	return append(dst, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func ctrDerive(label string, shared []byte) []byte {
	h := sha1.Sum(append([]byte(label), shared...))
	return h[:16]
}

// ctrCrypt applies AES-128-CTR with the given key/iv (local implementation to
// keep the dependency surface small).
func ctrCrypt(key, iv, data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	block, err := newAesCtr(key, iv)
	if err != nil {
		return nil
	}
	return block.xor(data)
}

// LocalMfiAuth is the offline MFi credential loaded from identity.pk8 +
// certificate.p7b (LocalMfiAuthenticationClient.kt).
type LocalMfiAuth struct {
	private *ecdsa.PrivateKey
	certDER []byte
}

// ProtocolMajor is 3 for the local provider.
func (m *LocalMfiAuth) ProtocolMajor() int { return 3 }

// ReadCertificate returns the DER certificate.
func (m *LocalMfiAuth) ReadCertificate(max int) ([]byte, error) {
	if len(m.certDER) > max {
		return nil, errors.New("mfi: certificate too large")
	}
	return m.certDER, nil
}

// SignChallenge signs a 32-byte digest with NONEwithECDSA semantics,
// converting the DER signature to raw r||s.
func (m *LocalMfiAuth) SignChallenge(digest []byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errors.New("mfi: challenge digest must be 32 bytes")
	}
	r, s, err := ecdsa.Sign(rand.Reader, m.private, digest)
	if err != nil {
		return nil, err
	}
	return rawECDSASig(r, s), nil
}

func rawECDSASig(r, s *big.Int) []byte {
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

// LoadLocalMfi parses a PKCS#8 EC private key and DER certificate.
func LoadLocalMfi(pkcs8, certDER []byte) (*LocalMfiAuth, error) {
	key, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("mfi: bad private key: %w", err)
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("mfi: expected a P-256 EC key")
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("mfi: bad certificate: %w", err)
	}
	certPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || certPub.X.Cmp(ec.X) != 0 || certPub.Y.Cmp(ec.Y) != 0 {
		return nil, errors.New("mfi: certificate does not match the private key")
	}
	return &LocalMfiAuth{private: ec, certDER: append([]byte{}, certDER...)}, nil
}
