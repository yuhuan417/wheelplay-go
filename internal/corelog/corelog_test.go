package corelog

import (
	"bytes"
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
	} {
		if got := string(ErrorRecord(msg)); got != msg {
			t.Fatalf("error record(%q) = %q, want %q", msg, got, msg)
		}
	}
}
