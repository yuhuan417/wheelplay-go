package airplay

import (
	"crypto/hmac"
	"crypto/sha512"
	"testing"
)

func TestDeriveDataStreamKeyReturnsHKDFOutput(t *testing.T) {
	shared := []byte("pair-setup shared secret")
	salt := []byte("Pair-Setup-Encrypt-Salt")
	info := "Pair-Setup-Encrypt-Info"

	prkMAC := hmac.New(sha512.New, salt)
	_, _ = prkMAC.Write(shared)
	prk := prkMAC.Sum(nil)
	blockMAC := hmac.New(sha512.New, prk)
	_, _ = blockMAC.Write([]byte(info))
	_, _ = blockMAC.Write([]byte{1})
	want := blockMAC.Sum(nil)[:32]

	got, err := DeriveKey(shared, string(salt), info)
	if err != nil {
		t.Fatal(err)
	}
	if !hmac.Equal(got, want) {
		t.Fatalf("DeriveKey returned %x, want HKDF output %x", got, want)
	}
}

func TestDeriveKeyReturnsHKDFOutput(t *testing.T) {
	shared := []byte("pair-verify shared secret")
	salt := "DataStream-Salt12345"
	info := "DataStream-Output-Encryption-Key"

	prkMAC := hmac.New(sha512.New, []byte(salt))
	_, _ = prkMAC.Write(shared)
	prk := prkMAC.Sum(nil)
	blockMAC := hmac.New(sha512.New, prk)
	_, _ = blockMAC.Write([]byte(info))
	_, _ = blockMAC.Write([]byte{1})
	want := blockMAC.Sum(nil)[:32]

	got, err := DeriveKey(shared, salt, info)
	if err != nil {
		t.Fatal(err)
	}
	if !hmac.Equal(got, want) {
		t.Fatalf("DeriveKey returned %x, want HKDF output %x", got, want)
	}
}

func TestEventsReadKeyMatchesReferenceLabel(t *testing.T) {
	if EventsReadKey != "Events-Read-Encryption-Key" {
		t.Fatalf("event read HKDF label = %q", EventsReadKey)
	}
	shared := []byte("pair-verify shared secret")
	want, err := DeriveKey(shared, EventsSalt, "Events-Read-Encryption-Key")
	if err != nil {
		t.Fatal(err)
	}
	got, err := DeriveKey(shared, EventsSalt, EventsReadKey)
	if err != nil {
		t.Fatal(err)
	}
	if !hmac.Equal(got, want) {
		t.Fatal("event read key differs from the reference HKDF label")
	}
}
