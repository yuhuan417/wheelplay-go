package airplay

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

// aesCtrStream is a minimal AES-128-CTR keystream generator used by the MFi
// SAP auth-setup response.
type aesCtrStream struct {
	block cipher.Block
	iv    []byte
}

func newAesCtr(key, iv []byte) (*aesCtrStream, error) {
	if len(key) != 16 || len(iv) != 16 {
		return nil, errors.New("aes-ctr: bad key or iv size")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &aesCtrStream{block: block, iv: append([]byte{}, iv...)}, nil
}

func (s *aesCtrStream) xor(data []byte) []byte {
	out := make([]byte, len(data))
	cipher.NewCTR(s.block, s.iv).XORKeyStream(out, data)
	return out
}
