// Package bplist implements the minimal Apple binary plist ("bplist00") codec
// used by the AirPlay/CarPlay RTSP payloads. It is a faithful port of
// WheelPlay's BplistCodec.kt.
package bplist

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
)

// Magic is the binary plist v0/0 header.
var Magic = []byte("bplist00")

// Dict is an insertion-ordered string-keyed plist dictionary. The Kotlin
// codec decodes dicts into LinkedHashMaps and re-encodes them in insertion
// order, so order must be preserved here as well.
type Dict struct {
	keys []string
	vals map[string]any
}

// NewDict creates an empty ordered dictionary.
func NewDict() *Dict { return &Dict{vals: make(map[string]any)} }

// Set appends or replaces a key, preserving first-insertion order.
func (d *Dict) Set(key string, value any) *Dict {
	if _, ok := d.vals[key]; !ok {
		d.keys = append(d.keys, key)
	}
	d.vals[key] = value
	return d
}

// Get returns the value for key.
func (d *Dict) Get(key string) (any, bool) {
	v, ok := d.vals[key]
	return v, ok
}

// Len returns the number of entries.
func (d *Dict) Len() int { return len(d.keys) }

// Keys returns the keys in insertion order.
func (d *Dict) Keys() []string { return d.keys }

// StringDict returns a nested dict.
func (d *Dict) StringDict(key string) *Dict {
	v, _ := d.Get(key)
	if sub, ok := v.(*Dict); ok {
		return sub
	}
	return nil
}

// String returns a string value.
func (d *Dict) String(key string) string {
	v, _ := d.Get(key)
	s, _ := v.(string)
	return s
}

// Uint returns an integer value (plist integers decode to uint64).
func (d *Dict) Uint(key string) uint64 {
	v, _ := d.Get(key)
	u, _ := v.(uint64)
	return u
}

// Bool returns a boolean value.
func (d *Dict) Bool(key string) bool {
	v, _ := d.Get(key)
	b, _ := v.(bool)
	return b
}

// Array returns an array value.
func (d *Dict) Array(key string) []any {
	v, _ := d.Get(key)
	a, _ := v.([]any)
	return a
}

// ErrMalformed is returned for structurally invalid plists.
var ErrMalformed = errors.New("bplist: malformed binary plist")

type decoder struct {
	buf         []byte
	offsetSize  int
	refSize     int
	offsetTable int
}

// Decode parses a bplist00 payload. Integers decode to uint64, reals to
// float64, strings to string, data to []byte, arrays to []any and dicts to
// *Dict (string keys only).
func Decode(buf []byte) (any, error) {
	if len(buf) < len(Magic)+32 {
		return nil, fmt.Errorf("%w: too short (%d bytes)", ErrMalformed, len(buf))
	}
	for i, b := range Magic {
		if buf[i] != b {
			return nil, fmt.Errorf("%w: bad magic", ErrMalformed)
		}
	}
	t := buf[len(buf)-32:]
	d := &decoder{
		buf:         buf,
		offsetSize:  int(t[6]),
		refSize:     int(t[7]),
		offsetTable: int(binary.BigEndian.Uint64(t[24:32])),
	}
	if d.offsetSize < 1 || d.offsetSize > 8 || d.refSize < 1 || d.refSize > 8 {
		return nil, fmt.Errorf("%w: bad table sizes", ErrMalformed)
	}
	numObjects := binary.BigEndian.Uint64(t[8:16])
	top := int(binary.BigEndian.Uint64(t[16:24]))
	if top >= len(buf) {
		return nil, fmt.Errorf("%w: top object out of range", ErrMalformed)
	}
	return d.object(top, numObjects, 0)
}

func (d *decoder) offset(ref int) (int, error) {
	if ref < 0 || uint64(ref) >= math.MaxInt {
		return 0, fmt.Errorf("%w: bad ref", ErrMalformed)
	}
	pos := d.offsetTable + ref*d.offsetSize
	if pos+d.offsetSize > len(d.buf)-32 {
		return 0, fmt.Errorf("%w: offset out of range", ErrMalformed)
	}
	return int(d.readBE(pos, d.offsetSize)), nil
}

func (d *decoder) readBE(pos, size int) uint64 {
	var v uint64
	for i := 0; i < size; i++ {
		v = v<<8 | uint64(d.buf[pos+i])
	}
	return v
}

func (d *decoder) object(ref int, numObjects uint64, depth int) (any, error) {
	if depth > 64 {
		return nil, fmt.Errorf("%w: nesting too deep", ErrMalformed)
	}
	off, err := d.offset(ref)
	if err != nil {
		return nil, err
	}
	if off >= len(d.buf)-32 {
		return nil, fmt.Errorf("%w: object out of range", ErrMalformed)
	}
	marker := d.buf[off]
	switch marker >> 4 {
	case 0x0:
		if marker == 0x00 {
			return nil, nil // null singleton
		}
		if marker == 0x08 {
			return false, nil
		}
		if marker == 0x09 {
			return true, nil
		}
		if marker == 0x0F {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: unsupported singleton %#x", ErrMalformed, marker)
	case 0x1:
		size := 1 << (marker & 0x0F)
		if off+1+size > len(d.buf)-32 {
			return nil, fmt.Errorf("%w: integer out of range", ErrMalformed)
		}
		return d.readBE(off+1, size), nil
	case 0x2:
		size := 1 << (marker & 0x0F)
		if off+1+size > len(d.buf)-32 {
			return nil, fmt.Errorf("%w: real out of range", ErrMalformed)
		}
		switch size {
		case 4:
			return float64(math.Float32frombits(uint32(d.readBE(off+1, 4)))), nil
		case 8:
			return math.Float64frombits(d.readBE(off+1, 8)), nil
		}
		return nil, fmt.Errorf("%w: unsupported real size %d", ErrMalformed, size)
	case 0x4, 0x5, 0x6, 0xA, 0xD:
		count, pos, err := d.count(off)
		if err != nil {
			return nil, err
		}
		switch marker >> 4 {
		case 0x4:
			if pos+count > len(d.buf)-32 {
				return nil, fmt.Errorf("%w: data out of range", ErrMalformed)
			}
			out := make([]byte, count)
			copy(out, d.buf[pos:pos+count])
			return out, nil
		case 0x5:
			if pos+count > len(d.buf)-32 {
				return nil, fmt.Errorf("%w: ascii string out of range", ErrMalformed)
			}
			for _, b := range d.buf[pos : pos+count] {
				if b > 0x7F {
					return nil, fmt.Errorf("%w: non-ascii in ascii string", ErrMalformed)
				}
			}
			return string(d.buf[pos : pos+count]), nil
		case 0x6:
			if pos+count*2 > len(d.buf)-32 {
				return nil, fmt.Errorf("%w: utf16 string out of range", ErrMalformed)
			}
			units := make([]uint16, count)
			for i := range units {
				units[i] = uint16(d.readBE(pos+i*2, 2))
			}
			return decodeUTF16BE(units), nil
		case 0xA:
			if uint64(count) > numObjects {
				return nil, fmt.Errorf("%w: array too large", ErrMalformed)
			}
			out := make([]any, count)
			for i := 0; i < count; i++ {
				r, err := d.refAt(pos + i*d.refSize)
				if err != nil {
					return nil, err
				}
				v, err := d.object(r, numObjects, depth+1)
				if err != nil {
					return nil, err
				}
				out[i] = v
			}
			return out, nil
		case 0xD:
			if uint64(count) > numObjects {
				return nil, fmt.Errorf("%w: dict too large", ErrMalformed)
			}
			keysPos := pos
			valsPos := pos + count*d.refSize
			out := NewDict()
			for i := 0; i < count; i++ {
				kr, err := d.refAt(keysPos + i*d.refSize)
				if err != nil {
					return nil, err
				}
				vr, err := d.refAt(valsPos + i*d.refSize)
				if err != nil {
					return nil, err
				}
				kv, err := d.object(kr, numObjects, depth+1)
				if err != nil {
					return nil, err
				}
				vv, err := d.object(vr, numObjects, depth+1)
				if err != nil {
					return nil, err
				}
				ks, ok := kv.(string)
				if !ok {
					return nil, fmt.Errorf("%w: non-string dict key", ErrMalformed)
				}
				out.Set(ks, vv)
			}
			return out, nil
		}
	}
	return nil, fmt.Errorf("%w: unsupported marker %#x", ErrMalformed, marker)
}

func (d *decoder) refAt(pos int) (int, error) {
	if pos+d.refSize > len(d.buf)-32 {
		return 0, fmt.Errorf("%w: ref out of range", ErrMalformed)
	}
	return int(d.readBE(pos, d.refSize)), nil
}

// count decodes the length nibble (0x0F escapes into a following int marker).
func (d *decoder) count(off int) (int, int, error) {
	marker := d.buf[off]
	nibble := int(marker & 0x0F)
	if nibble != 0x0F {
		return nibble, off + 1, nil
	}
	if off+1 >= len(d.buf)-32 {
		return 0, 0, fmt.Errorf("%w: truncated extended count", ErrMalformed)
	}
	intMarker := d.buf[off+1]
	if intMarker>>4 != 0x1 {
		return 0, 0, fmt.Errorf("%w: bad extended count marker", ErrMalformed)
	}
	size := 1 << (intMarker & 0x0F)
	if off+2+size > len(d.buf)-32 {
		return 0, 0, fmt.Errorf("%w: extended count out of range", ErrMalformed)
	}
	return int(d.readBE(off+2, size)), off + 2 + size, nil
}

func decodeUTF16BE(units []uint16) string {
	runes := make([]rune, 0, len(units))
	for i := 0; i < len(units); i++ {
		u := units[i]
		if u >= 0xD800 && u < 0xDC00 && i+1 < len(units) {
			lo := units[i+1]
			if lo >= 0xDC00 && lo < 0xE000 {
				runes = append(runes, ((rune(u)-0xD800)<<10|(rune(lo)-0xDC00))+0x10000)
				i++
				continue
			}
		}
		runes = append(runes, rune(u))
	}
	return string(runes)
}

// Encode serialises value (bool, uint64/int64, float64, string, []byte,
// []any, *Dict) into a bplist00 payload, mirroring the Kotlin encoder
// including its quirks: negative int64 values become doubles, and dicts are
// written in insertion order. Object references use the smallest width that
// fits the object count (1/2/4 bytes), so large trees re-encode once.
func Encode(value any) ([]byte, error) {
	for _, width := range []int{1, 2, 4} {
		out, count, err := encodeWithRefWidth(value, width)
		if err != nil {
			return nil, err
		}
		if count <= refWidthLimit(width) {
			return out, nil
		}
	}
	// Unreachable: width 4 accepts everything that fits in memory.
	return nil, errors.New("bplist: too many objects")
}

func refWidthLimit(width int) int {
	switch width {
	case 1:
		return 0xFF
	case 2:
		return 0xFFFF
	}
	return int(^uint(0) >> 1)
}

func encodeWithRefWidth(value any, refWidth int) ([]byte, int, error) {
	e := &encoder{refWidth: refWidth}
	nodes := make([]int, 0, 8)
	top, err := e.appendValue(value, &nodes)
	if err != nil {
		return nil, 0, err
	}
	out := make([]byte, 0, len(e.bodies)+len(Magic)+64)
	out = append(out, Magic...)
	offsets := make([]int, len(e.bodies))
	for i, b := range e.bodies {
		offsets[i] = len(out)
		out = append(out, b...)
	}
	maxRef := len(e.bodies) - 1
	maxOffset := len(out)
	offsetSize, refSize := tableSize(maxOffset), tableSize(maxRef)
	tableAt := len(out)
	var scratch [8]byte
	for _, off := range offsets {
		putBE(scratch[:offsetSize], uint64(off))
		out = append(out, scratch[:offsetSize]...)
	}
	trailer := make([]byte, 32)
	trailer[6] = byte(offsetSize)
	trailer[7] = byte(refSize)
	putBE(trailer[8:16], uint64(len(e.bodies)))
	putBE(trailer[16:24], uint64(top))
	putBE(trailer[24:32], uint64(tableAt))
	out = append(out, trailer...)
	return out, len(e.bodies), nil
}

// tableSize picks 1, 2 or 4 bytes for table entries (Kotlin: exceeds
// 0xFF → 2, exceeds 0xFFFF → 4).
func tableSize(max int) int {
	switch {
	case max > 0xFFFF:
		return 4
	case max > 0xFF:
		return 2
	}
	return 1
}

func putBE(dst []byte, v uint64) {
	for i := len(dst) - 1; i >= 0; i-- {
		dst[i] = byte(v)
		v >>= 8
	}
}

type encoder struct {
	bodies   [][]byte
	refWidth int
}

// putRef appends one object reference with the encoder's ref width.
func (e *encoder) putRef(dst []byte, ref int) []byte {
	var scratch [4]byte
	putBE(scratch[:e.refWidth], uint64(ref))
	return append(dst, scratch[:e.refWidth]...)
}

func (e *encoder) appendValue(value any, nodes *[]int) (int, error) {
	// Containers must be emitted after their children.
	var body []byte
	var err error
	switch v := value.(type) {
	case nil:
		body = []byte{0x00}
	case bool:
		body, err = encodeScalar(v)
	case uint64:
		body, err = encodeScalar(v)
	case uint:
		body, err = encodeScalar(uint64(v))
	case uint32:
		body, err = encodeScalar(uint64(v))
	case uint16:
		body, err = encodeScalar(uint64(v))
	case uint8:
		body, err = encodeScalar(uint64(v))
	case int64:
		body, err = encodeScalar(v)
	case int:
		body, err = encodeScalar(int64(v))
	case int32:
		body, err = encodeScalar(int64(v))
	case int16:
		body, err = encodeScalar(int64(v))
	case int8:
		body, err = encodeScalar(int64(v))
	case float64:
		body, err = encodeReal(v)
	case float32:
		body, err = encodeReal(float64(v))
	case string:
		body, err = encodeString(v)
	case []byte:
		body, err = encodeSized(0x40, len(v))
		if err == nil {
			body = append(body, v...)
		}
	case []any:
		body, err = encodeSized(0xA0, len(v))
		if err != nil {
			break
		}
		var refs []byte
		for _, item := range v {
			ref, rerr := e.appendValue(item, nodes)
			if rerr != nil {
				return 0, rerr
			}
			refs = e.putRef(refs, ref)
		}
		body = append(body, refs...)
	case *Dict:
		body, err = encodeSized(0xD0, v.Len())
		if err != nil {
			break
		}
		entries := make([]struct {
			kref, vref int
		}, v.Len())
		for i, k := range v.keys {
			kref, kerr := e.appendValue(k, nodes)
			if kerr != nil {
				return 0, kerr
			}
			vref, verr := e.appendValue(v.vals[k], nodes)
			if verr != nil {
				return 0, verr
			}
			entries[i].kref = kref
			entries[i].vref = vref
		}
		for _, ent := range entries {
			body = e.putRef(body, ent.kref)
		}
		for _, ent := range entries {
			body = e.putRef(body, ent.vref)
		}
	default:
		return 0, fmt.Errorf("bplist: unsupported value type %T", value)
	}
	if err != nil {
		return 0, err
	}
	ref := len(e.bodies)
	e.bodies = append(e.bodies, body)
	*nodes = append(*nodes, ref)
	return ref, nil
}

func encodeInt(v uint64) ([]byte, error) {
	var log int
	switch {
	case v > 0xFFFFFFFF:
		log = 3
	case v > 0xFFFF:
		log = 2
	case v > 0xFF:
		log = 1
	default:
		log = 0
	}
	size := 1 << log
	out := make([]byte, size+1)
	out[0] = 0x10 | byte(log)
	putBE(out[1:], v)
	return out, nil
}

// encodeScalar serialises non-container leaf values.
func encodeScalar(value any) ([]byte, error) {
	switch v := value.(type) {
	case nil:
		return []byte{0x00}, nil
	case bool:
		if v {
			return []byte{0x09}, nil
		}
		return []byte{0x08}, nil
	case uint64:
		return encodeInt(v)
	case int64:
		if v < 0 {
			// Kotlin quirk: negative Long values encode as doubles.
			return encodeReal(float64(v))
		}
		return encodeInt(uint64(v))
	case float64:
		return encodeReal(v)
	case float32:
		return encodeReal(float64(v))
	case string:
		return encodeString(v)
	}
	return nil, fmt.Errorf("bplist: unsupported scalar type %T", value)
}

func encodeReal(v float64) ([]byte, error) {
	out := make([]byte, 9)
	out[0] = 0x23
	binary.BigEndian.PutUint64(out[1:], math.Float64bits(v))
	return out, nil
}

func encodeString(s string) ([]byte, error) {
	ascii := true
	for _, r := range s {
		if r > 0x7F {
			ascii = false
			break
		}
	}
	if ascii {
		body, err := encodeSized(0x50, len(s))
		if err != nil {
			return nil, err
		}
		return append(body, s...), nil
	}
	units := encodeUTF16BE(s)
	body, err := encodeSized(0x60, len(units))
	if err != nil {
		return nil, err
	}
	for _, u := range units {
		body = append(body, byte(u>>8), byte(u))
	}
	return body, nil
}

func encodeUTF16BE(s string) []uint16 {
	var units []uint16
	for _, r := range s {
		if r >= 0x10000 {
			r -= 0x10000
			units = append(units, uint16(0xD800+(r>>10)), uint16(0xDC00+(r&0x3FF)))
		} else {
			units = append(units, uint16(r))
		}
	}
	return units
}

func encodeSized(typeNibble, count int) ([]byte, error) {
	if count < 0 {
		return nil, errors.New("bplist: negative length")
	}
	if count < 0x0F {
		return []byte{byte(typeNibble) | byte(count)}, nil
	}
	out := []byte{byte(typeNibble) | 0x0F}
	var log int
	switch {
	case count > 0xFFFF:
		log = 2
	case count > 0xFF:
		log = 1
	default:
		log = 0
	}
	out = append(out, 0x10|byte(log))
	size := 1 << log
	var scratch [8]byte
	putBE(scratch[:size], uint64(count))
	return append(out, scratch[:size]...), nil
}

// SortedKeys is a helper for tests and diagnostics.
func SortedKeys(d *Dict) []string {
	keys := append([]string(nil), d.Keys()...)
	sort.Strings(keys)
	return keys
}
