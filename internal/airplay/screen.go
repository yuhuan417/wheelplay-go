package airplay

import (
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"net"

	"golang.org/x/crypto/chacha20poly1305"
)

// ScreenStream is the mirroring video data stream (ScreenStream.kt): the
// phone connects over TCP and sends 128-byte framed records.
//
//	[0 u32 LE body size][4 opcode][8 u32 LE pts fraction][12 u32 LE pts seconds]
//	[16..128 opaque — the whole header is the AEAD AAD]
//
// Frame bodies are ChaCha20-Poly1305 sealed with the DataStream-Output key,
// nonce = nonce64(frame counter), AAD = the full 128-byte header.
const screenHeaderLen = 128

const (
	screenOpVideoFrame  = 0
	screenOpVideoConfig = 1
)

const screenMaxBody = 8 * 1024 * 1024

// VideoCodec identifies the negotiated codec (wire ids match WebCodecsWire).
type VideoCodec int

// Codec values.
const (
	CodecH264 VideoCodec = 1
	CodecH265 VideoCodec = 2
)

// ScreenFrame is one decrypted video frame.
type ScreenFrame struct {
	PtsUs    uint64
	AnnexB   []byte // converted in place from length-prefixed NALs
	Keyframe bool
}

// ScreenListener receives parsed screen stream events.
type ScreenListener interface {
	OnCodec(codec VideoCodec)
	OnConfig(codecData []byte)
	OnFrame(frame *ScreenFrame)
}

// ScreenStream owns one accepted TCP connection for a screen stream.
type ScreenStream struct {
	listener ScreenListener
	aead     cipher.AEAD
	conn     net.Conn
	counter  uint64
	codec    VideoCodec
	onClosed func(err error)
	closed   bool
}

// DataStreamKey derives the screen/audio decrypt key from the pair-verify
// shared secret: HKDF-SHA512(shared, "DataStream-Salt<id>", output key).
func DataStreamKey(shared []byte, connectionID string) ([]byte, error) {
	return DeriveKey(shared, DataStreamSalt+connectionID, DataStreamOutputKey)
}

// NewScreenStream wraps an accepted connection.
func NewScreenStream(conn net.Conn, key []byte, listener ScreenListener, onClosed func(err error)) (*ScreenStream, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	s := &ScreenStream{listener: listener, aead: aead, conn: conn, onClosed: onClosed}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return s, nil
}

// Serve reads records until EOF; it runs on the caller's goroutine and
// always invokes the close callback exactly once.
func (s *ScreenStream) Serve() {
	var serveErr error
	defer func() {
		s.Close()
		if s.onClosed != nil {
			s.onClosed(serveErr)
		}
	}()
	header := make([]byte, screenHeaderLen)
	for {
		if _, err := io.ReadFull(s.conn, header); err != nil {
			serveErr = err
			return
		}
		bodySize := int(int32(binary.LittleEndian.Uint32(header[0:4])))
		opcode := header[4]
		if bodySize < 0 || bodySize > screenMaxBody {
			serveErr = fmt.Errorf("screen stream: invalid body size %d for opcode %d", bodySize, opcode)
			return
		}
		body := make([]byte, bodySize)
		if _, err := io.ReadFull(s.conn, body); err != nil {
			serveErr = err
			return
		}
		switch opcode {
		case screenOpVideoConfig:
			codec, codecData, ok := detectVideoConfig(body)
			if !ok {
				continue
			}
			s.codec = codec
			s.listener.OnCodec(codec)
			s.listener.OnConfig(codecData)
		case screenOpVideoFrame:
			pts := screenPts(header)
			plaintext, err := s.aead.Open(nil, Nonce64(s.counter), body, header)
			s.counter++
			if err != nil {
				serveErr = fmt.Errorf("screen stream: decrypt video frame %d: %w", s.counter-1, err)
				return
			}
			annexB := LengthPrefixedToAnnexB(plaintext)
			frame := &ScreenFrame{
				PtsUs:    pts,
				AnnexB:   annexB,
				Keyframe: IsKeyframe(s.codec, annexB),
			}
			s.listener.OnFrame(frame)
		}
	}
}

// Close terminates the stream.
func (s *ScreenStream) Close() {
	if s.closed {
		return
	}
	s.closed = true
	_ = s.conn.Close()
}

func screenPts(header []byte) uint64 {
	fraction := binary.LittleEndian.Uint32(header[8:12])
	seconds := binary.LittleEndian.Uint32(header[12:16])
	return uint64(seconds)*1_000_000 + (uint64(fraction)*1_000_000)>>32
}

// detectVideoConfig scans the clear-text config body for the "hvcC"/"avcC"
// fourcc and returns everything after it (ScreenStream.detectConfig).
func detectVideoConfig(body []byte) (VideoCodec, []byte, bool) {
	for i := 4; i+4 <= len(body)-4; i++ {
		switch string(body[i : i+4]) {
		case "hvcC":
			return CodecH265, append([]byte{}, body[i+4:]...), true
		case "avcC":
			return CodecH264, append([]byte{}, body[i+4:]...), true
		}
	}
	// Fallback heuristic (looksLikeAvcC).
	if len(body) >= 9 && (body[5]&0x1f) >= 1 {
		spsLen := int(binary.BigEndian.Uint16(body[6:8]))
		if spsLen > 0 && 8+spsLen <= len(body) && (body[8]&0x1f) == 7 {
			return CodecH264, append([]byte{}, body...), true
		}
	}
	// Android treats an unrecognized VideoConfig as HEVC and forwards the body.
	return CodecH265, append([]byte{}, body...), true
}

// LengthPrefixedToAnnexB rewrites 4-byte NAL length prefixes to 00 00 00 01
// start codes when the buffer validates as a complete length-prefixed stream
// (ScreenStream.lengthPrefixedToAnnexB). Otherwise the payload is untouched.
func LengthPrefixedToAnnexB(payload []byte) []byte {
	if len(payload) < 4 {
		return payload
	}
	total := 0
	for total+4 <= len(payload) {
		n := int(binary.BigEndian.Uint32(payload[total : total+4]))
		if n <= 0 || total+4+n > len(payload) {
			return payload
		}
		total += 4 + n
	}
	if total != len(payload) {
		return payload
	}
	out := append([]byte{}, payload...)
	total = 0
	for total+4 <= len(payload) {
		n := int(binary.BigEndian.Uint32(payload[total : total+4]))
		out[total] = 0
		out[total+1] = 0
		out[total+2] = 0
		out[total+3] = 1
		total += 4 + n
	}
	return out
}

// IsKeyframe scans an Annex B stream for an IDR (AVC NAL 5) or IRAP
// (HEVC types 16..21) NAL unit (video_buffer.hpp annexB).
func IsKeyframe(codec VideoCodec, annexB []byte) bool {
	start := -1
	for i := 0; i+3 < len(annexB); i++ {
		if annexB[i] == 0 && annexB[i+1] == 0 && annexB[i+2] == 0 && annexB[i+3] == 1 {
			if start >= 0 && nalIsKeyframe(codec, annexB[start:i]) {
				return true
			}
			start = i + 4
			i += 3
		}
	}
	if start >= 0 {
		return nalIsKeyframe(codec, annexB[start:])
	}
	return false
}

func nalIsKeyframe(codec VideoCodec, nal []byte) bool {
	if len(nal) == 0 {
		return false
	}
	switch codec {
	case CodecH264:
		return nal[0]&0x1f == 5
	case CodecH265:
		t := (nal[0] >> 1) & 63
		return t >= 16 && t <= 21
	}
	return false
}
