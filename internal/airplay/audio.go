package airplay

import (
	"crypto/cipher"
	"crypto/hkdf" //nolint:all
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// Audio RTP reception (AudioStream.kt).
//
// Wire layout per datagram:
//
//	12-byte RTP header (clear) | ciphertext | 16-byte Poly1305 tag | 8-byte LE nonce
//
// AAD = wire bytes [4..12). Nonce = 4 zero bytes + the trailing 8 LE bytes.
// The reassembled clear packet is header(12) + plaintext.
const (
	rtpHeaderLen = 12

	// RTPHeaderLen is the clear RTP header size preceding the payload.
	RTPHeaderLen       = rtpHeaderLen
	rtpTagLen          = 16
	rtpNonceLen        = 8
	rtpTailLen         = rtpTagLen + rtpNonceLen
	audioDatagramBytes = 4096
	audioErrorBackoff  = 2 * time.Millisecond
)

// AudioFormat describes one negotiated audio stream.
type AudioFormat struct {
	StreamType   int // 100/101/102
	PayloadType  int
	AudioType    string // default/media/telephony/speechRecognition/alert/compatibility
	RtpClockRate uint32
	SampleRate   int
	Channels     int
	IsOpus       bool
	IsAac        bool
}

// TimestampMicros converts an RTP timestamp to microseconds.
func (f AudioFormat) TimestampMicros(sample uint32) uint64 {
	return uint64(sample&0xffffffff) * 1_000_000 / uint64(f.RtpClockRate)
}

// AudioFormatFromBits maps SETUP audioFormat bits to a format
// (AudioStreamCodec.fromFormatBits).
func AudioFormatFromBits(bits uint64, payloadType int, audioType string) AudioFormat {
	f := AudioFormat{PayloadType: payloadType, AudioType: audioType}
	switch {
	case bits&(0x400000|0x800000) != 0 && bits&0x70000000 == 0:
		// AAC-LC stereo
		f.IsAac = true
		f.Channels = 2
		if bits&0x800000 != 0 {
			f.SampleRate = 48000
			f.RtpClockRate = 48000
		} else {
			f.SampleRate = 44100
			f.RtpClockRate = 44100
		}
		return f
	case bits&0x70000000 != 0:
		f.IsOpus = true
		f.SampleRate = 48000
		switch {
		case bits&0x40000000 != 0:
			f.RtpClockRate = 48000
		case bits&0x20000000 != 0:
			f.RtpClockRate = 24000
		default:
			f.RtpClockRate = 16000
		}
		return f
	}
	// LPCM table (bits → rate, channels).
	pcmMap := []struct {
		bit      uint64
		rate     int
		channels int
	}{
		{0x4, 8000, 1}, {0x8, 8000, 2},
		{0x10, 16000, 1}, {0x20, 16000, 2},
		{0x40, 24000, 1}, {0x80, 24000, 2},
		{0x100, 32000, 1}, {0x200, 32000, 2},
		{0x400, 44100, 1}, {0x800, 44100, 2},
		{0x4000, 48000, 1}, {0x8000, 48000, 2},
	}
	for _, m := range pcmMap {
		if bits&m.bit != 0 {
			f.SampleRate = m.rate
			f.Channels = m.channels
			f.RtpClockRate = uint32(m.rate)
			return f
		}
	}
	f.SampleRate = 44100
	f.Channels = 2
	f.RtpClockRate = 44100
	return f
}

// AudioListener receives decrypted audio RTP packets.
type AudioListener interface {
	// OnRtp delivers header(12)+plaintext. sample is the RTP timestamp.
	OnRtp(format AudioFormat, packet []byte, sample uint32)
	// OnError reports datagrams that failed to authenticate.
	OnError(err error)
}

// AudioStream owns the audio data/control UDP sockets for one stream.
type AudioStream struct {
	format   AudioFormat
	listener AudioListener
	aead     cipher.AEAD
	dataConn *net.UDPConn
	ctrlConn *net.UDPConn

	closeOnce sync.Once
	closed    chan struct{}
}

// NewAudioStream binds the data/control sockets and prepares the cipher.
func NewAudioStream(format AudioFormat, key []byte, listener AudioListener) (*AudioStream, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	dataAddr := &net.UDPAddr{IP: net.IPv6unspecified, Port: 0}
	dataConn, err := net.ListenUDP("udp", dataAddr)
	if err != nil {
		return nil, err
	}
	ctrlConn, err := net.ListenUDP("udp", dataAddr)
	if err != nil {
		_ = dataConn.Close()
		return nil, err
	}
	return &AudioStream{
		format:   format,
		listener: listener,
		aead:     aead,
		dataConn: dataConn,
		ctrlConn: ctrlConn,
		closed:   make(chan struct{}),
	}, nil
}

// DataPort returns the bound data port.
func (s *AudioStream) DataPort() int {
	if addr, ok := s.dataConn.LocalAddr().(*net.UDPAddr); ok {
		return addr.Port
	}
	return 0
}

// ControlPort returns the bound control port.
func (s *AudioStream) ControlPort() int {
	if addr, ok := s.ctrlConn.LocalAddr().(*net.UDPAddr); ok {
		return addr.Port
	}
	return 0
}

// Serve runs the receive loops; it returns when the stream is closed.
func (s *AudioStream) Serve() {
	go s.drainControl()
	buf := make([]byte, audioDatagramBytes)
	consecutiveErrors := 0
	for {
		select {
		case <-s.closed:
			return
		default:
		}
		n, _, err := s.dataConn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			consecutiveErrors++
			if consecutiveErrors > 3 {
				time.Sleep(audioErrorBackoff)
			}
			continue
		}
		consecutiveErrors = 0
		packet, sample, err := s.decryptDatagram(buf[:n])
		if err != nil {
			s.listener.OnError(err)
			continue
		}
		s.listener.OnRtp(s.format, packet, sample)
	}
}

// decryptDatagram opens one sealed RTP datagram.
func (s *AudioStream) decryptDatagram(wire []byte) ([]byte, uint32, error) {
	if len(wire) < rtpHeaderLen+rtpTailLen {
		return nil, 0, errors.New("audio packet shorter than RTP header plus tail")
	}
	nonce := make([]byte, 12)
	copy(nonce[4:], wire[len(wire)-rtpNonceLen:])
	aad := wire[4:rtpHeaderLen]
	ciphertext := wire[rtpHeaderLen : len(wire)-rtpTailLen]
	plaintext, err := s.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, 0, fmt.Errorf("audio authentication failed: %w", err)
	}
	sample := binary.BigEndian.Uint32(wire[4:8])
	out := make([]byte, 0, rtpHeaderLen+len(plaintext))
	out = append(out, wire[:rtpHeaderLen]...)
	out = append(out, plaintext...)
	return out, sample, nil
}

func (s *AudioStream) drainControl() {
	buf := make([]byte, 2048)
	for {
		select {
		case <-s.closed:
			return
		default:
		}
		if _, err := s.ctrlConn.Read(buf); err != nil {
			return
		}
	}
}

// Close shuts down the sockets.
func (s *AudioStream) Close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.dataConn.Close()
		_ = s.ctrlConn.Close()
	})
}

// AacAccessUnit extracts the first RFC 3640 AU from an AAC RTP payload
// (MediaCodecSupport.aacAccessUnit). Returns nil when malformed.
func AacAccessUnit(payload []byte) []byte {
	if len(payload) < 4 {
		return nil
	}
	headersSize := int(binary.BigEndian.Uint16(payload[0:2]))
	if (headersSize&0x7) != 0 || headersSize == 0 {
		return nil
	}
	auHeadersEnd := 2 + headersSize/8
	if auHeadersEnd+2 > len(payload) {
		return nil
	}
	auSize := int(binary.BigEndian.Uint16(payload[2:4]) >> 3 & 0x1fff)
	start := auHeadersEnd
	if start+auSize > len(payload) || auSize == 0 {
		return nil
	}
	return payload[start : start+auSize]
}

// AdtsFrame wraps a raw AAC access unit in a 7-byte ADTS header so that
// external decoders (ffmpeg) can consume it.
func AdtsFrame(aac []byte, sampleRate int, channels int) []byte {
	var rateIndex int
	switch sampleRate {
	case 96000:
		rateIndex = 0
	case 88200:
		rateIndex = 1
	case 64000:
		rateIndex = 2
	case 48000:
		rateIndex = 3
	case 44100:
		rateIndex = 4
	case 32000:
		rateIndex = 5
	case 24000:
		rateIndex = 6
	case 22050:
		rateIndex = 7
	case 16000:
		rateIndex = 8
	case 12000:
		rateIndex = 9
	case 11025:
		rateIndex = 10
	case 8000:
		rateIndex = 11
	default:
		rateIndex = 4
	}
	ch := channels
	if ch < 1 {
		ch = 1
	}
	if ch > 7 {
		ch = 7
	}
	length := len(aac) + 7
	out := make([]byte, 7, length)
	out[0] = 0xFF
	out[1] = 0xF1 // MPEG-4, no CRC
	out[2] = byte(1<<6 | rateIndex<<2 | ch>>2)
	out[3] = byte((ch&3)<<6 | length>>11)
	out[4] = byte(length >> 3)
	out[5] = byte((length&7)<<5 | 0x1F)
	out[6] = 0xFC
	return append(out, aac...)
}

// DeriveDataStreamInputKey derives the microphone uplink key.
func DeriveDataStreamInputKey(shared []byte, connectionID string) ([]byte, error) {
	return derive32(shared, DataStreamSalt+connectionID, DataStreamInputKey)
}

// derive32 is the shared HKDF-SHA512 helper.
func derive32(shared []byte, salt, info string) ([]byte, error) {
	out := make([]byte, 32)
	if _, err := hkdf.Key(sha512.New, shared, []byte(salt), info, 32); err != nil {
		return nil, err
	}
	return out, nil
}
