// Package tlv8 implements HomeKit-style TLV8 encoding used by the AirPlay
// pair-setup/pair-verify endpoints. Port of Tlv8Codec.kt.
package tlv8

// Type identifiers used by the pairing protocol.
const (
	Method        = 0x00
	Identifier    = 0x01
	Salt          = 0x02
	PublicKey     = 0x03
	Proof         = 0x04
	EncryptedData = 0x05
	State         = 0x06
	Error         = 0x07
	Signature     = 0x0a
)

// ErrorAuth is the authentication-failure TLV error code.
const ErrorAuth = 0x02

const fragmentSize = 255

// Decode parses concatenated TLV8 records. A repeated type is joined onto the
// previous value only when that previous value is a whole number of full
// 255-byte fragments (the fragmentation rule); otherwise it is a new item of
// the same type and overwrites the old one. The 0xFF 0x00 separator emitted by
// Encode is a zero-length item of type 0xFF and therefore naturally resets.
func Decode(buf []byte) (map[byte][]byte, error) {
	out := make(map[byte][]byte)
	var i int
	for i < len(buf) {
		if i+2 > len(buf) {
			return nil, errTruncated
		}
		typ := buf[i]
		length := int(buf[i+1])
		i += 2
		if i+length > len(buf) {
			return nil, errTruncated
		}
		value := buf[i : i+length]
		i += length
		if prev, ok := out[typ]; ok && len(prev) > 0 && len(prev)%fragmentSize == 0 {
			out[typ] = append(append([]byte{}, prev...), value...)
		} else {
			out[typ] = append([]byte{}, value...)
		}
	}
	return out, nil
}

var errTruncated = &tlvError{"truncated tlv8"}

type tlvError struct{ msg string }

func (e *tlvError) Error() string { return "tlv8: " + e.msg }

// Item is a single TLV8 entry.
type Item struct {
	Type  byte
	Value []byte
}

// Encode serialises items in the given order, fragmenting values over
// 255 bytes and inserting an explicit 0xFF 0x00 separator between two
// consecutive items of the same type (matching the Kotlin encoder).
func Encode(items ...Item) ([]byte, error) {
	var out []byte
	for i, item := range items {
		if i > 0 && items[i-1].Type == item.Type {
			out = append(out, 0xFF, 0x00)
		}
		value := item.Value
		if len(value) == 0 {
			out = append(out, item.Type, 0x00)
			continue
		}
		for len(value) > fragmentSize {
			out = append(out, item.Type, fragmentSize)
			out = append(out, value[:fragmentSize]...)
			value = value[fragmentSize:]
		}
		out = append(out, item.Type, byte(len(value)))
		out = append(out, value...)
	}
	return out, nil
}

// Get returns the value for typ or nil.
func Get(m map[byte][]byte, typ byte) []byte {
	return m[typ]
}
