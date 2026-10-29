package iap2

import (
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// Control-session framing (Iap2CsmFramer.kt): 0x4040 messages, no CRC.
//
//	0x40 0x40 | u16 totalLength | u16 messageId | body
//
// Body parameters are TLVs: u16 length (incl. 4-byte header) | u16 parameter
// id | payload. Strings are NUL-terminated UTF-8; scalars are big-endian.
const (
	csmStart        = 0x4040
	csmHeaderBytes  = 6
	csmMaxFrame     = 0xffff
	csmMaxBodyBytes = 65529
)

// CsmFrame is one control-session message.
type CsmFrame struct {
	MessageID uint16
	Body      []byte
}

// Parameter is one TLV body entry.
type Parameter struct {
	ID    uint16
	Value []byte
}

// EncodeParameters serialises TLV parameters back to back.
func EncodeParameters(params ...Parameter) []byte {
	var out []byte
	for _, p := range params {
		var head [4]byte
		binary.BigEndian.PutUint16(head[0:], uint16(4+len(p.Value)))
		binary.BigEndian.PutUint16(head[2:], p.ID)
		out = append(out, head[:]...)
		out = append(out, p.Value...)
	}
	return out
}

// DecodeParameters parses concatenated TLVs preserving order.
func DecodeParameters(body []byte) ([]Parameter, error) {
	var out []Parameter
	pos := 0
	for pos < len(body) {
		if pos+4 > len(body) {
			return nil, errors.New("iap2: truncated parameter header")
		}
		length := int(binary.BigEndian.Uint16(body[pos:]))
		if length < 4 || pos+length > len(body) {
			return nil, errors.New("iap2: bad parameter length")
		}
		out = append(out, Parameter{
			ID:    binary.BigEndian.Uint16(body[pos+2:]),
			Value: append([]byte{}, body[pos+4:pos+length]...),
		})
		pos += length
	}
	return out, nil
}

// ParamString decodes a NUL-terminated string parameter.
func ParamString(p []byte) string {
	for i, b := range p {
		if b == 0 {
			return string(p[:i])
		}
	}
	return string(p)
}

// StringParam encodes a NUL-terminated string.
func StringParam(s string) []byte { return append([]byte(s), 0) }

// U16List encodes back-to-back big-endian u16 values.
func U16List(values ...uint16) []byte {
	out := make([]byte, 2*len(values))
	for i, v := range values {
		binary.BigEndian.PutUint16(out[i*2:], v)
	}
	return out
}

// U16ListParam decodes a u16 list parameter.
func U16ListParam(p []byte) []uint16 {
	out := make([]uint16, 0, len(p)/2)
	for i := 0; i+2 <= len(p); i += 2 {
		out = append(out, binary.BigEndian.Uint16(p[i:]))
	}
	return out
}

// CsmFramer reassembles 0x4040 frames from arbitrary chunks, resynchronising
// past garbage (Iap2CsmFramer.offer/drain).
type CsmFramer struct {
	mu  sync.Mutex
	buf []byte
	out []CsmFrame
}

// Offer feeds raw control-session bytes.
func (f *CsmFramer) Offer(data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.buf = append(f.buf, data...)
	for {
		if len(f.buf) < csmHeaderBytes {
			return
		}
		if f.buf[0] != 0x40 || f.buf[1] != 0x40 {
			f.buf = f.buf[1:]
			continue
		}
		total := int(binary.BigEndian.Uint16(f.buf[2:4]))
		if total < csmHeaderBytes || total > csmMaxFrame {
			f.buf = f.buf[1:]
			continue
		}
		if len(f.buf) < total {
			return
		}
		f.out = append(f.out, CsmFrame{
			MessageID: binary.BigEndian.Uint16(f.buf[4:6]),
			Body:      append([]byte{}, f.buf[csmHeaderBytes:total]...),
		})
		f.buf = f.buf[total:]
		if len(f.out) > 1024 {
			f.out = f.out[len(f.out)-1024:]
		}
	}
}

// Drain pops reassembled frames.
func (f *CsmFramer) Drain() []CsmFrame {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.out
	f.out = nil
	return out
}

// EncodeFrame serialises one CSM frame.
func EncodeFrame(id uint16, body []byte) []byte {
	total := csmHeaderBytes + len(body)
	out := make([]byte, csmHeaderBytes, total)
	binary.BigEndian.PutUint16(out[0:], csmStart)
	binary.BigEndian.PutUint16(out[2:], uint16(total))
	binary.BigEndian.PutUint16(out[4:], id)
	return append(out, body...)
}

// SplitForLink chunks a CSM frame into link-payload sized pieces
// (Iap2CsmFramer.splitForLink).
func SplitForLink(frame []byte, maxPayload int) [][]byte {
	if maxPayload <= 0 || len(frame) <= maxPayload {
		return [][]byte{frame}
	}
	var out [][]byte
	for pos := 0; pos < len(frame); pos += maxPayload {
		end := pos + maxPayload
		if end > len(frame) {
			end = len(frame)
		}
		out = append(out, frame[pos:end])
	}
	return out
}

// CsmChannel couples the link engine to the control-session framer
// (Iap2CsmChannel.kt): session-10 payloads are framed, session-12 payloads
// pass through as file-transfer packets.
type CsmChannel struct {
	link      *LinkEngine
	framer    *CsmFramer
	mu        sync.Mutex
	fileQueue [][]byte
	closed    bool
}

// NewCsmChannel wires a channel over the link engine.
func NewCsmChannel(link *LinkEngine) *CsmChannel {
	return &CsmChannel{link: link, framer: &CsmFramer{}}
}

// Ingest feeds control-session bytes received from the link.
func (c *CsmChannel) Ingest(payload []byte) {
	c.framer.Offer(payload)
}

// IngestFileTransfer feeds session-12 bytes.
func (c *CsmChannel) IngestFileTransfer(payload []byte) {
	c.mu.Lock()
	if len(c.fileQueue) > 256 {
		c.fileQueue = c.fileQueue[1:]
	}
	c.fileQueue = append(c.fileQueue, append([]byte{}, payload...))
	c.mu.Unlock()
}

// Recv waits for the next control-session frame.
func (c *CsmChannel) Recv(timeout time.Duration) (*CsmFrame, error) {
	deadline := time.Now().Add(timeout)
	for {
		if frames := c.framer.Drain(); len(frames) > 0 {
			f := frames[0]
			// Re-queue the rest.
			c.framer.mu.Lock()
			c.framer.out = append(frames[1:], c.framer.out...)
			c.framer.mu.Unlock()
			return &f, nil
		}
		if c.link.IsDead() {
			return nil, c.link.DeadError()
		}
		if time.Now().After(deadline) {
			return nil, nil
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Send transmits one control-session frame, splitting for the link MTU.
func (c *CsmChannel) Send(id uint16, body []byte) error {
	frame := EncodeFrame(id, body)
	for _, chunk := range SplitForLink(frame, c.link.PeerMaxControlPayloadBytes()) {
		if err := c.link.Send(chunk); err != nil {
			return err
		}
	}
	return nil
}

// SendFileTransfer sends raw session-12 bytes (a [id][kind][payload] packet).
func (c *CsmChannel) SendFileTransfer(packet []byte) error {
	return c.link.SendFileTransfer(packet)
}

// RecvFileTransfer pops a queued file-transfer packet.
func (c *CsmChannel) RecvFileTransfer(timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		c.mu.Lock()
		if len(c.fileQueue) > 0 {
			out := c.fileQueue[0]
			c.fileQueue = c.fileQueue[1:]
			c.mu.Unlock()
			return out, nil
		}
		c.mu.Unlock()
		if c.link.IsDead() {
			return nil, c.link.DeadError()
		}
		if time.Now().After(deadline) {
			return nil, nil
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// FileTransferSupported reports whether the peer advertised session 12.
func (c *CsmChannel) FileTransferSupported() bool {
	c.link.mu.Lock()
	defer c.link.mu.Unlock()
	if c.link.peerSync == nil {
		return false
	}
	for _, s := range c.link.peerSync.Sessions {
		if s.Kind == 1 && s.Version >= 1 && s.Version <= 2 {
			return true
		}
	}
	return false
}
