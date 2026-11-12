package airplay

import (
	"encoding/binary"
	"fmt"
	"math"
)

// HID report encoding (AirPlayHid.kt). Touch reports are 2 fixed slots of
// 6 bytes: [slot][down][x u16 LE][y u16 LE]. Coordinates arrive normalized
// 0..1 and are scaled by the negotiated display size before encoding.

const (
	touchContacts  = 2
	bytesPerFinger = 6
)

// Contact is one normalized touch contact.
type Contact struct {
	ID   int
	X    float64
	Y    float64
	Down bool
}

// TouchReport encodes up to two contacts into the 12-byte HID report.
// Slots must not shift when the first of two fingers lifts: each contact id
// maps to its own fixed slot.
func TouchReport(contacts []Contact, width, height int) ([]byte, error) {
	if len(contacts) > touchContacts {
		return nil, fmt.Errorf("hid: at most %d contacts", touchContacts)
	}
	report := make([]byte, touchContacts*bytesPerFinger)
	for id := 0; id < touchContacts; id++ {
		report[id*bytesPerFinger] = byte(id)
	}
	for _, c := range contacts {
		if c.ID < 0 || c.ID >= touchContacts {
			return nil, fmt.Errorf("hid: contact id %d out of range", c.ID)
		}
		off := c.ID * bytesPerFinger
		report[off] = byte(c.ID)
		if c.Down {
			report[off+1] = 0x01
		}
		x := math.Round(clampCoord(c.X) * float64(width))
		y := math.Round(clampCoord(c.Y) * float64(height))
		binary.LittleEndian.PutUint16(report[off+2:], uint16(x))
		binary.LittleEndian.PutUint16(report[off+4:], uint16(y))
	}
	return report, nil
}

func clampCoord(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// KnobReport encodes the 4-byte knob report: [buttons][x][y][wheel].
// Buttons: bit0 select, bit1 home, bit2 back.
func KnobReport(selectBtn, home, back bool, x, y, wheel int) []byte {
	var buttons byte
	if selectBtn {
		buttons |= 0x01
	}
	if home {
		buttons |= 0x02
	}
	if back {
		buttons |= 0x04
	}
	return []byte{buttons, clampByte(x), clampByte(y), clampByte(wheel)}
}

func clampByte(v int) byte {
	if v < -127 {
		v = -127
	}
	if v > 127 {
		v = 127
	}
	return byte(int8(v))
}

// MediaCommand indices (NowPlayingState.kt MediaCommand).
const (
	MediaPlay   = 1
	MediaPause  = 2
	MediaToggle = 3
	MediaNext   = 4
	MediaPrev   = 5
)

// MediaReport is the 1-byte consumer report for a pressed media key.
func MediaReport(index byte) []byte { return []byte{index} }

// TelephonyReport is the 1-byte telephony key report.
func TelephonyReport(index byte) []byte { return []byte{index} }

// hidDescriptor builds a report descriptor from raw segments.
func hidDescriptor(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// MultitouchDescriptor builds the touch HID report descriptor with the
// display pixel size embedded as 16-bit logical maxima (AirPlayHid.kt).
func MultitouchDescriptor(xMax, yMax int) []byte {
	head := []byte{
		0x05, 0x0D, // usage page digitizers
		0x09, 0x04, // usage touch screen
		0xA1, 0x01, // collection application
	}
	var fingers []byte
	for i := 0; i < touchContacts; i++ {
		fingers = append(fingers,
			0x05, 0x0D, // usage page digitizers
			0x09, 0x22, // usage finger
			0xA1, 0x02, // collection logical
			0x09, 0x38, // usage tip pressure
			0x75, 0x08, // report size 8
			0x95, 0x01, // report count 1
			0x81, 0x02, // input data, value, absolute
			0x15, 0x00, // logical min 0
			0x25, 0x01, // logical max 1
			0x09, 0x33, // usage tip switch
			0x75, 0x01, // report size 1
			0x95, 0x01, // report count 1
			0x81, 0x02, // input
			0x75, 0x07, // report size 7 (padding)
			0x95, 0x01,
			0x81, 0x03, // input const
			0x05, 0x01, // usage page generic desktop
			0x26, byte(xMax), byte(xMax>>8), // logical max 16-bit LE
			0x09, 0x30, // usage X
			0x75, 0x10, // report size 16
			0x95, 0x01,
			0x81, 0x02,
			0x26, byte(yMax), byte(yMax>>8), // logical max 16-bit LE
			0x09, 0x31, // usage Y
			0x81, 0x02,
			0xC0, // end collection
		)
	}
	tail := []byte{0xC0}
	return hidDescriptor(head, fingers, tail)
}

// KnobDescriptor builds the knob report descriptor (Consumer page Home).
func KnobDescriptor() []byte {
	return hidDescriptor([]byte{
		0x05, 0x0C, // usage page consumer
		0x09, 0x01, // usage consumer control
		0xA1, 0x01,
		0x0A, 0x23, 0x02, // usage ac home
		0x0A, 0x24, 0x02, // usage ac back
		0x15, 0x81, // logical min -127
		0x25, 0x7F, // logical max 127
		0x75, 0x08,
		0x95, 0x01,
		0x81, 0x02,
		0x09, 0x38, // usage wheel
		0x81, 0x06,
		0x09, 0x30, // usage X
		0x81, 0x02,
		0x09, 0x31, // usage Y
		0x81, 0x02,
		0xC0,
	})
}

// MediaDescriptor builds the media (consumer) report descriptor.
func MediaDescriptor() []byte {
	return hidDescriptor([]byte{
		0x05, 0x0C,
		0x09, 0x01,
		0xA1, 0x01,
		0x0A, 0x00, 0x00, // 0
		0x0A, 0xB0, 0x00, // play
		0x0A, 0xB1, 0x00, // pause
		0x0A, 0xCD, 0x00, // play/pause toggle
		0x0A, 0xB5, 0x00, // scan next
		0x0A, 0xB6, 0x00, // scan previous
		0x0A, 0x02, 0x09, // menu
		0x15, 0x00,
		0x25, 0x06,
		0x75, 0x08,
		0x95, 0x01,
		0x81, 0x00,
		0xC0,
	})
}

// TelephonyDescriptor builds the telephony report descriptor.
func TelephonyDescriptor() []byte {
	return hidDescriptor([]byte{
		0x05, 0x0B, // usage page telephony
		0x09, 0x01,
		0xA1, 0x01,
		0x0A, 0x00, 0x00,
		0x0A, 0x20, 0x00, // hook switch
		0x0A, 0x21, 0x00, // flash
		0x0A, 0x26, 0x00, // redial
		0x0A, 0x2F, 0x00, // speed dial
		0x0A, 0xB0, 0x00, // get line
		0x0A, 0x2A, 0x00, // hold
		0x15, 0x00,
		0x25, 0x07,
		0x75, 0x08,
		0x95, 0x01,
		0x81, 0x00,
		0xC0,
	})
}
