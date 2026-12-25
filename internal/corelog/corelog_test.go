package corelog

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriterFiltersRoutineLogs(t *testing.T) {
	var output bytes.Buffer
	writer := Writer{Destination: &output}
	for _, message := range []string{
		"airplay rtsp: POST /feedback\n",
		"airplay screen frames type=110 count=30\n",
		"browser websocket disconnected reason=going away\n",
		`video decoder report detail={"errors":0}`,
		"pair-setup state 1 response 2 authError=false",
		"iap2 transport ended: RFCOMM socket poll error: 0x20",
	} {
		if _, err := writer.Write([]byte(message)); err != nil {
			t.Fatal(err)
		}
	}
	if output.Len() != 0 {
		t.Fatalf("routine logs were written: %q", output.String())
	}
}

func TestWriterPreservesCoreErrors(t *testing.T) {
	var output bytes.Buffer
	writer := Writer{Destination: &output}
	message := "controller: failed RFCOMM connect: device or resource busy\n"
	if n, err := writer.Write([]byte(message)); err != nil || n != len(message) {
		t.Fatalf("Write() = %d, %v", n, err)
	}
	if output.String() != message {
		t.Fatalf("logged %q, want %q", output.String(), message)
	}
}

func TestErrorRecordExcludesNormalIAP2Handoff(t *testing.T) {
	if IsCoreError("iap2 transport ended: RFCOMM socket poll error: 0x20") {
		t.Fatal("normal iAP2 handoff was classified as a core error")
	}
}

func TestErrorRecord(t *testing.T) {
	if got := ErrorRecord("codec configured"); got != nil {
		t.Fatalf("routine record = %q", got)
	}
	for _, msg := range []string{
		"browser video decoder failed",
		"iap2 link dead: iap2: no ack for sequence 108",
		"iap2 transport ended: RFCOMM peer closed",
		"recovering wireless: No AirPlay TCP after CarPlay StartSession",
		"Prepared Bluetooth session did not start CarPlay",
		"bluetooth preconnect ended while idle: iap2: link closed",
	} {
		if got := string(ErrorRecord(msg)); got != msg {
			t.Fatalf("error record(%q) = %q, want %q", msg, got, msg)
		}
	}
}

func TestIsSessionEvent(t *testing.T) {
	for _, msg := range []string{
		"iap2 bluetooth: tx=0x4301 carplay-start-session",
		"airplay tcp connected; startup watchdog cleared",
		"browser websocket connected remote=192.168.50.109:1234 secure=true",
		"wheelplay-go running: http=8080 https=8443 airplay=7000",
		"recovering wireless: AirPlay session ended",
	} {
		if !IsSessionEvent(msg) {
			t.Fatalf("IsSessionEvent(%q) = false, want true", msg)
		}
	}
	for _, msg := range []string{
		"airplay rtsp: POST /feedback",
		"airplay screen frames type=110 count=30",
		`video decoder report detail={"errors":0}`,
		"   ",
	} {
		if IsSessionEvent(msg) {
			t.Fatalf("IsSessionEvent(%q) = true, want false", msg)
		}
	}
}

func TestSessionLogFiltersAndRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.log")
	sl, err := OpenSessionLog(path, 160)
	if err != nil {
		t.Fatal(err)
	}
	defer sl.Close()

	if _, err := sl.Write([]byte("airplay screen frames type=110 count=30\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := sl.Write([]byte("2026/12/25 04:00:00 iap2 bluetooth: tx=0x4301 carplay-start-session\n")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "screen frames") {
		t.Fatalf("noise leaked into session log: %q", text)
	}
	if !strings.Contains(text, "iap2 bluetooth: tx=0x4301 carplay-start-session") {
		t.Fatalf("lifecycle event missing from session log: %q", text)
	}
	if strings.Contains(text, "2026/12/25 04:00:00") {
		t.Fatalf("std log timestamp was not stripped: %q", text)
	}

	// Write enough lines to trigger rotation into session.log.1.
	for i := 0; i < 4; i++ {
		if _, err := sl.Write([]byte("airplay tcp connected; startup watchdog cleared\n")); err != nil {
			t.Fatal(err)
		}
	}
	rotated, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatalf("expected rotated file %s.1: %v", path, err)
	}
	if len(rotated) == 0 {
		t.Fatal("rotated session log is empty")
	}
}
