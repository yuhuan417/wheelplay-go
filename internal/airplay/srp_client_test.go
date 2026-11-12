package airplay

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"math/big"
	"testing"
)

// bigExp computes g^priv mod N padded for the SRP client simulation.
func bigExp(g *big.Int, priv []byte) []byte {
	A := new(big.Int).Exp(g, new(big.Int).SetBytes(priv), srpN)
	return A.Bytes()
}

func TestPairSetupKeepsSRPStateAcrossRequests(t *testing.T) {
	identity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	setup, err := NewPairSetup(identity, NewPairingStore())
	if err != nil {
		t.Fatal(err)
	}
	m1Request, _ := tlv8Encode(ti(tlv8State, []byte{1}))
	m1Response, err := setup.Handle(m1Request)
	if err != nil {
		t.Fatal(err)
	}
	values, err := tlv8Decode(m1Response)
	if err != nil {
		t.Fatal(err)
	}
	clientPrivate := make([]byte, 32)
	if _, err := rand.Read(clientPrivate); err != nil {
		t.Fatal(err)
	}
	clientPublic := bigExp(srpG, clientPrivate)
	proof, _ := clientSrpM1(t, values[tlv8Salt], clientPrivate, values[tlv8PublicKey])
	m3Request, _ := tlv8Encode(
		ti(tlv8State, []byte{3}),
		ti(tlv8PublicKey, clientPublic),
		ti(tlv8Proof, proof),
	)
	m3Response, err := setup.Handle(m3Request)
	if err != nil {
		t.Fatalf("M3 did not reuse the M1 SRP state: %v", err)
	}
	values, err = tlv8Decode(m3Response)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(values[tlv8State], []byte{4}) || len(values[tlv8Proof]) == 0 {
		t.Fatalf("unexpected M3 response: state=%v proof=%d bytes", values[tlv8State], len(values[tlv8Proof]))
	}
}

func TestSrpVerifyNormalizesSignedPublicKeyEncoding(t *testing.T) {
	salt := bytes.Repeat([]byte{0x37}, 16)
	serverPrivate := bytes.Repeat([]byte{0x21}, 32)
	server, err := NewSrpServerWith(salt, serverPrivate)
	if err != nil {
		t.Fatal(err)
	}
	var clientPrivate []byte
	var clientPublic []byte
	for i := byte(1); i < 255; i++ {
		candidate := bytes.Repeat([]byte{i}, 32)
		public := bigExp(srpG, candidate)
		if len(public) == srpNBytes && public[0]&0x80 != 0 {
			clientPrivate, clientPublic = candidate, public
			break
		}
	}
	if clientPublic == nil {
		t.Fatal("could not find a client key requiring positive signed padding")
	}
	proof, _ := clientSrpM1(t, salt, clientPrivate, server.PublicB())
	encodedPublic := append([]byte{0}, clientPublic...)
	if _, _, err := server.Verify(encodedPublic, proof); err != nil {
		t.Fatalf("valid SRP proof with signed public-key padding was rejected: %v", err)
	}
}

// clientSrpM1 computes the client proof from the client private key using the
// same RFC 5054 constants as the server.
func clientSrpM1(t *testing.T, salt, clientPriv, serverB []byte) (m1, sessionKey []byte) {
	t.Helper()
	a := new(big.Int).SetBytes(clientPriv)
	A := new(big.Int).Exp(srpG, a, srpN)

	pinHash := sha512.Sum512([]byte(srpUsername + ":" + srpPin))
	xh := sha512.Sum512(append(append([]byte{}, salt...), pinHash[:]...))
	x := new(big.Int).SetBytes(xh[:])
	v := new(big.Int).Exp(srpG, x, srpN)
	B := new(big.Int).SetBytes(serverB)

	uh := sha512.Sum512(append(pad384(A), pad384(B)...))
	u := new(big.Int).SetBytes(uh[:])

	k := new(big.Int).SetBytes(mustHex(sha512Sum(append(pad384(srpN), pad384(srpG)...))))

	// S = (B - k*v)^(a + u*x) mod N
	ux := new(big.Int).Add(a, new(big.Int).Mul(u, x))
	s := new(big.Int).Sub(B, new(big.Int).Mul(k, v))
	s.Mod(s, srpN)
	s.Exp(s, ux, srpN)
	sk := sha512.Sum512(s.Bytes())
	sessionKey = sk[:]

	hn := sha512.Sum512(srpN.Bytes())
	hg := sha512.Sum512(srpG.Bytes())
	hi := sha512.Sum512([]byte(srpUsername))
	xor := make([]byte, sha512.Size)
	for i := range xor {
		xor[i] = hn[i] ^ hg[i]
	}
	var m1Buf bytes.Buffer
	m1Buf.Write(xor)
	m1Buf.Write(hi[:])
	m1Buf.Write(salt)
	m1Buf.Write(pad384(A))
	m1Buf.Write(pad384(B))
	m1Buf.Write(sessionKey)
	sum := sha512.Sum512(m1Buf.Bytes())
	return sum[:], sessionKey
}

func mustHex(s string) []byte {
	if len(s)%2 != 0 {
		s = "0" + s
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		out[i] = hexVal(s[i*2])<<4 | hexVal(s[i*2+1])
	}
	return out
}

func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return 0
}
