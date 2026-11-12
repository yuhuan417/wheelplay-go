package airplay

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// ControlCipher implements the ChaCha20-Poly1305 framing shared by the RTSP
// control channel and the event channel (ControlCipher.kt):
//
//	[u16 LE plaintext length][ciphertext][16-byte tag]
//
// The 2-byte length header is the AEAD additional data; the nonce is
// nonce64(counter) with an independent counter per direction. Outgoing
// plaintext is chunked into maxPayload frames.
type ControlCipher struct {
	aead    cipher.AEAD
	counter uint64
	buf     []byte // ciphertext remainder from partial reads
}

const (
	controlHeaderSize = 2
	controlTagSize    = 16
	maxPayload        = 0x4000
)

// NewControlCipher creates a cipher for one direction.
func NewControlCipher(key []byte) (*ControlCipher, error) {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return &ControlCipher{aead: a}, nil
}

// Seal chunks plaintext into framed ciphertext written to w.
func (c *ControlCipher) Seal(w io.Writer, plaintext []byte) error {
	for {
		n := len(plaintext)
		if n > maxPayload {
			n = maxPayload
		}
		chunk := plaintext[:n]
		plaintext = plaintext[n:]

		nonce := Nonce64(c.counter)
		c.counter++
		header := make([]byte, controlHeaderSize)
		binary.LittleEndian.PutUint16(header, uint16(len(chunk)))
		frame := c.aead.Seal(nil, nonce, chunk, header)
		frame = append(header, frame...)
		if _, err := w.Write(frame); err != nil {
			return err
		}
		if len(plaintext) == 0 {
			return nil
		}
	}
}

// Offer feeds received ciphertext into the streaming decoder and returns the
// decrypted plaintext frames concatenated. A bad tag aborts the session.
func (c *ControlCipher) Offer(data []byte) ([]byte, error) {
	c.buf = append(c.buf, data...)
	var out []byte
	for len(c.buf) >= controlHeaderSize {
		payloadLen := int(binary.LittleEndian.Uint16(c.buf[:controlHeaderSize]))
		if payloadLen > maxPayload {
			return nil, fmt.Errorf("control decrypt failed: bad frame length %d", payloadLen)
		}
		total := controlHeaderSize + payloadLen + controlTagSize
		if total < controlHeaderSize+controlTagSize {
			return nil, fmt.Errorf("control decrypt failed: bad frame length %d", total)
		}
		if len(c.buf) < total {
			break
		}
		nonce := Nonce64(c.counter)
		plaintext, err := c.aead.Open(nil, nonce, c.buf[controlHeaderSize:total], c.buf[:controlHeaderSize])
		if err != nil {
			return nil, errors.New("control decrypt failed: " + err.Error())
		}
		c.counter++
		out = append(out, plaintext...)
		c.buf = c.buf[total:]
	}
	if len(c.buf) > 0 {
		c.buf = append([]byte{}, c.buf...)
	} else {
		c.buf = nil
	}
	return out, nil
}

// SealAll is a convenience used by tests.
func (c *ControlCipher) SealAll(plaintext []byte) ([]byte, error) {
	var out cappedBuffer
	if err := c.Seal(&out, plaintext); err != nil {
		return nil, err
	}
	return out.data, nil
}

type cappedBuffer struct{ data []byte }

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.data = append(b.data, p...)
	return len(p), nil
}
