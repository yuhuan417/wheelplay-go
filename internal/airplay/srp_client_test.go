package airplay

import (
	"bytes"
	"crypto/sha512"
	"math/big"
	"testing"
)

// bigExp computes g^priv mod N padded for the SRP client simulation.
func bigExp(g *big.Int, priv []byte) []byte {
	A := new(big.Int).Exp(g, new(big.Int).SetBytes(priv), srpN)
	return A.Bytes()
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

	hn := sha512.Sum512(pad384(srpN))
	hg := sha512.Sum512(pad384(srpG))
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
