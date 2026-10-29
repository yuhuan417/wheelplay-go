package tlv8

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	items := []Item{
		{Type: State, Value: []byte{0x01}},
		{Type: PublicKey, Value: bytes.Repeat([]byte{0xAB}, 300)},
		{Type: Identifier, Value: []byte("user@example")},
	}
	buf, err := Encode(items...)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Decode(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m[State], []byte{0x01}) {
		t.Fatal("state mismatch")
	}
	if len(m[PublicKey]) != 300 {
		t.Fatalf("fragmented value length %d", len(m[PublicKey]))
	}
	if string(m[Identifier]) != "user@example" {
		t.Fatal("identifier mismatch")
	}
}

func TestFragmentationLayout(t *testing.T) {
	v := bytes.Repeat([]byte{0x01}, 600)
	buf, err := Encode(Item{Type: 0x03, Value: v})
	if err != nil {
		t.Fatal(err)
	}
	// 255 + 255 + 90 bytes of payload with 3 headers.
	if len(buf) != (255+2)*2+90+2 {
		t.Fatalf("unexpected layout length %d", len(buf))
	}
	m, err := Decode(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m[0x03], v) {
		t.Fatal("fragment join mismatch")
	}
}

func TestEmptyValue(t *testing.T) {
	buf, err := Encode(Item{Type: Method, Value: nil})
	if err != nil {
		t.Fatal(err)
	}
	m, err := Decode(buf)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := m[Method]; !ok || len(v) != 0 {
		t.Fatalf("empty value: %v", v)
	}
}

func TestSeparatorBetweenSameTypes(t *testing.T) {
	buf, err := Encode(
		Item{Type: 0x01, Value: []byte("a")},
		Item{Type: 0x01, Value: []byte("b")},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x01, 0x01, 'a', 0xFF, 0x00, 0x01, 0x01, 'b'}
	if !bytes.Equal(buf, want) {
		t.Fatalf("separator encoding: %x", buf)
	}
}

func TestTruncated(t *testing.T) {
	if _, err := Decode([]byte{0x01, 0x05, 'a'}); err == nil {
		t.Fatal("expected truncation error")
	}
}
