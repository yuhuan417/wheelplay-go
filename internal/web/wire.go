// Package web implements the browser-facing LAN server: HTTP/HTTPS static
// assets, the /stream WebSocket protocol v1, touch leasing,
// and WebCodecs wire framing. It is a Go port of WheelPlay's common/web
// Kotlin sources.
package web

import (
	"encoding/binary"
	"errors"
)

// Binary frame magics (all little-endian u32 at offset 0).
const (
	magicWVC1 = 0x31435657 // video (WebCodecs)
)

// WVC1 config message (WebCodecsWire.kt CONFIG_HEADER_BYTES = 20):
//
//	0 u32 magic | 4 u8 type=1 | 5 u8 streamType | 6 u8 flags | 7 u8 reserved
//	8 u32 width | 12 u32 height | 16 u8 codecId | 17..20 reserved | 20.. avcC/hvcC
const wvc1ConfigHeader = 20

// WVC1 frame message (FRAME_HEADER_BYTES = 16):
//
//	0 u32 magic | 4 u8 type=2 | 5 u8 streamType | 6 u8 flags(bit0 keyframe)
//	7 reserved | 8 u64 ptsUs | 16.. Annex B
const wvc1FrameHeader = 16

// WVC1 flag bits and codec ids.
const (
	wvc1FlagKeyframe = 1
	codecIDH264      = 1
	codecIDH265      = 2
)

// BuildWVC1Config encodes a video configuration message.
func BuildWVC1Config(streamType byte, codec int, width, height int, codecData []byte) []byte {
	out := make([]byte, wvc1ConfigHeader, wvc1ConfigHeader+len(codecData))
	binary.LittleEndian.PutUint32(out[0:], magicWVC1)
	out[4] = 1
	out[5] = streamType
	out[6] = 0
	out[7] = 0
	binary.LittleEndian.PutUint32(out[8:], uint32(maxInt(0, width)))
	binary.LittleEndian.PutUint32(out[12:], uint32(maxInt(0, height)))
	if codec == 2 {
		out[16] = codecIDH265
	} else {
		out[16] = codecIDH264
	}
	return append(out, codecData...)
}

// BuildWVC1Frame encodes a video frame message.
func BuildWVC1Frame(streamType byte, keyframe bool, ptsUs uint64, annexB []byte) []byte {
	out := make([]byte, wvc1FrameHeader, wvc1FrameHeader+len(annexB))
	binary.LittleEndian.PutUint32(out[0:], magicWVC1)
	out[4] = 2
	out[5] = streamType
	if keyframe {
		out[6] = wvc1FlagKeyframe
	}
	binary.LittleEndian.PutUint64(out[8:], ptsUs)
	return append(out, annexB...)
}

// WVC1Config is a parsed config message.
type WVC1Config struct {
	StreamType byte
	Codec      int // 1=H264, 2=H265
	Width      int
	Height     int
	CodecData  []byte
}

// ParseWVC1Config decodes a config message.
func ParseWVC1Config(buf []byte) (*WVC1Config, error) {
	if len(buf) < wvc1ConfigHeader {
		return nil, errors.New("wvc1: config too short")
	}
	if binary.LittleEndian.Uint32(buf[0:]) != magicWVC1 || buf[4] != 1 {
		return nil, errors.New("wvc1: not a config message")
	}
	return &WVC1Config{
		StreamType: buf[5],
		Codec:      int(buf[16]),
		Width:      int(binary.LittleEndian.Uint32(buf[8:])),
		Height:     int(binary.LittleEndian.Uint32(buf[12:])),
		CodecData:  buf[wvc1ConfigHeader:],
	}, nil
}

// WVC1Frame is a parsed frame message.
type WVC1Frame struct {
	StreamType byte
	Keyframe   bool
	PtsUs      uint64
	Payload    []byte
}

// ParseWVC1Frame decodes a frame message.
func ParseWVC1Frame(buf []byte) (*WVC1Frame, error) {
	if len(buf) < wvc1FrameHeader {
		return nil, errors.New("wvc1: frame too short")
	}
	if binary.LittleEndian.Uint32(buf[0:]) != magicWVC1 || buf[4] != 2 {
		return nil, errors.New("wvc1: not a frame message")
	}
	return &WVC1Frame{
		StreamType: buf[5],
		Keyframe:   buf[6]&wvc1FlagKeyframe != 0,
		PtsUs:      binary.LittleEndian.Uint64(buf[8:]),
		Payload:    buf[wvc1FrameHeader:],
	}, nil
}

// AvcParameterSets extracts the SPS/PPS from an avcC record
// (MediaCodecSupport.avcParameterSets): [1 cfg][1 flags][1 spsLen...]
// layout: byte0 version, byte1 profile..., byte5 = lengthSizeMinusOne|0xFC,
// byte6 = SPS count|0xE0, then u16 BE length + SPS, byte = PPS count, ...
func AvcParameterSets(data []byte) (spsList, ppsList [][]byte, ok bool) {
	if len(data) < 8 {
		return nil, nil, false
	}
	pos := 5
	spsCount := int(data[pos] & 0x1F)
	pos++
	for i := 0; i < spsCount; i++ {
		if pos+2 > len(data) {
			return nil, nil, false
		}
		n := int(binary.BigEndian.Uint16(data[pos:]))
		pos += 2
		if pos+n > len(data) {
			return nil, nil, false
		}
		spsList = append(spsList, data[pos:pos+n])
		pos += n
	}
	if pos >= len(data) {
		return nil, nil, false
	}
	ppsCount := int(data[pos])
	pos++
	for i := 0; i < ppsCount; i++ {
		if pos+2 > len(data) {
			return nil, nil, false
		}
		n := int(binary.BigEndian.Uint16(data[pos:]))
		pos += 2
		if pos+n > len(data) {
			return nil, nil, false
		}
		ppsList = append(ppsList, data[pos:pos+n])
		pos += n
	}
	return spsList, ppsList, true
}

// HevcCodecSpecificData validates an hvcC record and extracts the VPS/SPS/PPS
// NAL arrays (MediaCodecSupport.hevcCodecSpecificData). Layout: 23-byte fixed
// header, array count at byte 22, then per array: 1 kind byte, u16 BE count,
// per NAL u16 BE length + NAL.
func HevcCodecSpecificData(data []byte) (nals [][]byte, ok bool) {
	const fixedRecordSize = 23
	if len(data) < fixedRecordSize || data[0] != 1 {
		return nil, false
	}
	count := int(data[22])
	pos := fixedRecordSize
	for i := 0; i < count; i++ {
		if pos+3 > len(data) {
			return nil, false
		}
		kind := data[pos] & 0x3F
		n := int(binary.BigEndian.Uint16(data[pos+1:]))
		pos += 3
		for j := 0; j < n; j++ {
			if pos+2 > len(data) {
				return nil, false
			}
			nalLen := int(binary.BigEndian.Uint16(data[pos:]))
			pos += 2
			if pos+nalLen > len(data) || nalLen < 2 {
				return nil, false
			}
			nal := data[pos : pos+nalLen]
			if (nal[0]>>1)&0x3F != kind {
				return nil, false
			}
			nals = append(nals, nal)
			pos += nalLen
		}
	}
	return nals, true
}

// ValidHevcConfig mirrors WebVideoSource.validHevcConfig.
func ValidHevcConfig(data []byte) bool {
	if len(data) < 23 || data[0] != 1 {
		return false
	}
	profile := data[1]
	if profile&0xE0 != 0 { // progressive/interlaced/non-packed flags must be 0
		return false
	}
	if profile&0x1F == 0 || data[12] == 0 {
		return false
	}
	nals, ok := HevcCodecSpecificData(data)
	if !ok {
		return false
	}
	hasVPS, hasSPS, hasPPS := false, false, false
	for _, nal := range nals {
		switch (nal[0] >> 1) & 0x3F {
		case 32:
			hasVPS = true
		case 33:
			hasSPS = true
		case 34:
			hasPPS = true
		}
	}
	return hasVPS && hasSPS && hasPPS
}

// ValidAvcConfig mirrors WebVideoSource's H264 check.
func ValidAvcConfig(data []byte) bool {
	sps, pps, ok := AvcParameterSets(data)
	return ok && len(sps) > 0 && sps[0] != nil && len(sps[0]) >= 4 && len(pps) > 0
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
