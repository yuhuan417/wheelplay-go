package bplist

import (
	"bytes"
	"math"
	"reflect"
	"testing"
)

func TestRoundTripScalars(t *testing.T) {
	d := NewDict()
	d.Set("int8", uint64(1))
	d.Set("int16", uint64(0x1234))
	d.Set("int32", uint64(0x12345678))
	d.Set("int64", uint64(0x1234567890))
	d.Set("huge", uint64(0xFFFFFFFFFFFFFFFF))
	d.Set("neg", int64(-5))
	d.Set("real", 3.5)
	d.Set("yes", true)
	d.Set("no", false)
	d.Set("text", "hello")
	d.Set("unicode", "你好")
	d.Set("data", []byte{1, 2, 3, 0xFF})
	d.Set("arr", []any{uint64(1), "two"})
	sub := NewDict()
	sub.Set("k", uint64(7))
	d.Set("sub", sub)

	buf, err := Encode(d)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Decode(buf)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := v.(*Dict)
	if !ok {
		t.Fatalf("expected dict, got %T", v)
	}
	if !reflect.DeepEqual(got.Keys(), d.Keys()) {
		t.Fatalf("key order changed: %v vs %v", got.Keys(), d.Keys())
	}
	if got.Uint("huge") != 0xFFFFFFFFFFFFFFFF {
		t.Fatalf("huge mismatch")
	}
	if got.Uint("int64") != 0x1234567890 {
		t.Fatalf("int64 mismatch")
	}
	if got.String("unicode") != "你好" {
		t.Fatalf("utf16 round trip failed: %q", got.String("unicode"))
	}
	if b, _ := got.Get("data"); !bytes.Equal(b.([]byte), []byte{1, 2, 3, 0xFF}) {
		t.Fatalf("data mismatch")
	}
	if got.StringDict("sub").Uint("k") != 7 {
		t.Fatalf("nested dict mismatch")
	}
	if r, _ := got.Get("neg"); r.(float64) != -5 {
		t.Fatalf("negative should encode as real, got %T %v", r, r)
	}
}

func TestIntMarkerSizes(t *testing.T) {
	cases := []struct {
		v    uint64
		size int
	}{
		{0, 2}, {0xFF, 2}, {0x100, 3}, {0xFFFF, 3}, {0x10000, 5}, {0xFFFFFFFF, 5}, {0x100000000, 9},
	}
	for _, c := range cases {
		buf, err := Encode(c.v)
		if err != nil {
			t.Fatal(err)
		}
		if len(buf) != len(Magic)+c.size+1+32 { // +1 = single-entry offset table
			t.Fatalf("value %#x produced %d byte body, want %d", c.v, len(buf)-len(Magic)-32, c.size)
		}
		v, err := Decode(buf)
		if err != nil || v.(uint64) != c.v {
			t.Fatalf("round trip %#x failed: %v %v", c.v, v, err)
		}
	}
}

func TestExtendedCount(t *testing.T) {
	big := bytes.Repeat([]byte{0xAB}, 300)
	buf, err := Encode(big)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Decode(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(v.([]byte), big) {
		t.Fatal("large data round trip failed")
	}
}

func TestReal32(t *testing.T) {
	// A 4-byte real must decode even though the encoder always writes doubles.
	body := []byte{0x22, 0x40, 0x48, 0xF5, 0xC3} // 3.14f
	out := []byte{}
	out = append(out, Magic...)
	out = append(out, body...)
	out = append(out, byte(len(Magic))) // offset table: object at offset 8
	trailer := make([]byte, 32)
	trailer[6] = 1
	trailer[7] = 1
	trailer[8] = 1 // numObjects
	trailer[16] = 0
	putBE(trailer[24:32], uint64(len(Magic)+len(body)))
	out = append(out, trailer...)
	v, err := Decode(out)
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(v.(float64)-3.14) > 0.001 {
		t.Fatalf("real32 decode: %v", v)
	}
}

func TestRejectGarbage(t *testing.T) {
	if _, err := Decode([]byte("not a plist")); err == nil {
		t.Fatal("expected error")
	}
	buf, _ := Encode(uint64(1))
	bad := append([]byte{}, buf...)
	bad[len(Magic)+1] ^= 0xFF
	if _, err := Decode(bad); err != nil {
		t.Logf("flipping payload byte may still decode: %v", err)
	}
}

func TestUnsignedStreamConnectionID(t *testing.T) {
	// streamConnectionID can exceed 2^63; it must round trip via uint64.
	id := uint64(0x8000000000000001)
	buf, err := Encode(id)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Decode(buf)
	if err != nil {
		t.Fatal(err)
	}
	if v.(uint64) != id {
		t.Fatalf("uint64 id corrupted: %x", v.(uint64))
	}
}
