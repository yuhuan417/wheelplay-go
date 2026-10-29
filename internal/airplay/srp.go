package airplay

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"math/big"
)

// SRP-6a server for AirPlay pair-setup (Srp6a.kt): RFC 5054 3072-bit group,
// g = 5, SHA-512, username "Pair-Setup", fixed PIN "3939".

const srpPin = "3939"
const srpUsername = "Pair-Setup"
const srpNBytes = 384

const rfc5054Group3072 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
	"020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
	"4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
	"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
	"98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
	"9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
	"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
	"3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33" +
	"A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" +
	"ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864" +
	"D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2" +
	"08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"

var (
	srpN    = func() *big.Int { n, _ := new(big.Int).SetString(rfc5054Group3072, 16); return n }()
	srpG    = big.NewInt(5)
	srpK, _ = new(big.Int).SetString(
		sha512Sum(append(pad384(srpN), pad384(srpG)...)), 16)
)

func sha512Sum(b []byte) string {
	h := sha512.Sum512(b)
	return new(big.Int).SetBytes(h[:]).Text(16)
}

// SrpServer holds one pair-setup SRP exchange.
type SrpServer struct {
	salt []byte
	b    *big.Int
	B    *big.Int
	S    *big.Int
}

func pad384(v *big.Int) []byte { return pad384Bytes(v.Bytes()) }

func pad384Bytes(b []byte) []byte {
	if len(b) >= srpNBytes {
		return b
	}
	out := make([]byte, srpNBytes)
	copy(out[srpNBytes-len(b):], b)
	return out
}

func srpX(salt []byte) *big.Int {
	inner := sha512.Sum512([]byte(srpUsername + ":" + srpPin))
	h := sha512.Sum512(append(append([]byte{}, salt...), inner[:]...))
	return new(big.Int).SetBytes(h[:])
}

// NewSrpServer starts an exchange with a random salt and private key.
func NewSrpServer() (*SrpServer, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return nil, err
	}
	return NewSrpServerWith(salt, priv)
}

// NewSrpServerWith builds a deterministic server (for tests).
func NewSrpServerWith(salt, priv []byte) (*SrpServer, error) {
	b := new(big.Int).SetBytes(priv)
	x := srpX(salt)
	v := new(big.Int).Exp(srpG, x, srpN)
	gb := new(big.Int).Exp(srpG, b, srpN)
	B := new(big.Int).Mul(srpK, v)
	B.Add(B, gb)
	B.Mod(B, srpN)
	return &SrpServer{salt: salt, b: b, B: B}, nil
}

// Salt returns the exchange salt.
func (s *SrpServer) Salt() []byte { return s.salt }

// PublicB returns B padded to 384 bytes.
func (s *SrpServer) PublicB() []byte { return pad384(s.B) }

// Verify processes the client's public A and proof M1. On success it returns
// the session key (SHA-512 of the unpadded S) and the server proof M2.
func (s *SrpServer) Verify(aBytes, m1 []byte) ([]byte, []byte, error) {
	A := new(big.Int).SetBytes(aBytes)
	if new(big.Int).Mod(A, srpN).Sign() == 0 {
		return nil, nil, errors.New("srp: A mod N == 0")
	}
	uh := sha512.Sum512(append(pad384Bytes(aBytes), pad384(s.B)...))
	u := new(big.Int).SetBytes(uh[:])
	v := new(big.Int).Exp(srpG, srpX(s.salt), srpN)
	vu := new(big.Int).Exp(v, u, srpN)
	base := new(big.Int).Mul(A, vu)
	base.Mod(base, srpN)
	s.S = new(big.Int).Exp(base, s.b, srpN)

	sessionKey := sha512.Sum512(s.S.Bytes())
	k := sessionKey[:]

	hn := sha512.Sum512(pad384(srpN))
	hg := sha512.Sum512(pad384(srpG))
	hi := sha512.Sum512([]byte(srpUsername))
	xor := make([]byte, sha512.Size)
	for i := range xor {
		xor[i] = hn[i] ^ hg[i]
	}
	var expect bytes.Buffer
	expect.Write(xor)
	expect.Write(hi[:])
	expect.Write(s.salt)
	expect.Write(pad384Bytes(aBytes))
	expect.Write(pad384(s.B))
	expect.Write(k)
	m1h := sha512.Sum512(expect.Bytes())
	if !bytes.Equal(m1h[:], m1) {
		return nil, nil, errors.New("srp: client proof mismatch")
	}
	var m2Input bytes.Buffer
	m2Input.Write(pad384Bytes(aBytes))
	m2Input.Write(m1)
	m2Input.Write(k)
	m2 := sha512.Sum512(m2Input.Bytes())
	return k, m2[:], nil
}
