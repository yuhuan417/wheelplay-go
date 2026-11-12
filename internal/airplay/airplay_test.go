package airplay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/binary"
	"net"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"

	"wheelplay-go/internal/bplist"
	"wheelplay-go/internal/tlv8"
)

func TestControlCipherRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	enc, err := NewControlCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := NewControlCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("wheelplay"), 5000) // > maxPayload to force chunking
	framed, err := enc.SealAll(payload)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint16(framed[:controlHeaderSize]); got != maxPayload {
		t.Fatalf("control frame header is %d, want plaintext length %d", got, maxPayload)
	}
	if len(framed) <= len(payload) {
		t.Fatalf("framed size %d suspicious", len(framed))
	}
	// Feed in odd chunks to exercise the streaming decoder.
	var out []byte
	pos := 0
	for pos < len(framed) {
		n := 700
		if pos+n > len(framed) {
			n = len(framed) - pos
		}
		plain, err := dec.Offer(framed[pos : pos+n])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, plain...)
		pos += n
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("round trip mismatch: got %d bytes want %d", len(out), len(payload))
	}
}

func TestControlCipherCorrupt(t *testing.T) {
	key := make([]byte, 32)
	enc, _ := NewControlCipher(key)
	dec, _ := NewControlCipher(key)
	framed, _ := enc.SealAll([]byte("hello"))
	framed[2] ^= 0xFF
	if _, err := dec.Offer(framed); err == nil {
		t.Fatal("expected auth failure")
	}
}

func TestIapTunnelUsesPlaintextLengthInFrameHeader(t *testing.T) {
	key := bytes.Repeat([]byte{0x41}, 32)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("iAP2")
	pkg := make([]byte, iapPackageHeader+len(payload))
	binary.BigEndian.PutUint32(pkg[:4], uint32(len(pkg)))
	binary.BigEndian.PutUint32(pkg[iapMessageTypeOff:iapMessageTypeOff+4], iapMsgTypeComm)
	copy(pkg[iapPackageHeader:], payload)
	header := make([]byte, iapFrameHeaderLen)
	binary.LittleEndian.PutUint16(header, uint16(len(pkg)))
	sealed := aead.Seal(nil, Nonce64(0), pkg, header)

	tunnel := &IapTunnel{aead: aead, readBuf: append(header, sealed...)}
	got, err := tunnel.drainLocked()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("decrypted tunnel payload %q, want %q", got, payload)
	}
}

func TestRTSPFraming(t *testing.T) {
	wire := []byte("POST /pair-verify RTSP/1.0\r\nContent-Length: 3\r\nContent-Type: application/pairing+tlv8\r\nCSeq: 7\r\n\r\nabc")
	req, consumed, err := ParseRequest(wire)
	if err != nil {
		t.Fatal(err)
	}
	if consumed != len(wire) {
		t.Fatalf("consumed %d of %d", consumed, len(wire))
	}
	if req.Method != "POST" || req.Path != "/pair-verify" || string(req.Body) != "abc" {
		t.Fatalf("bad parse: %+v", req)
	}
	if req.Headers["cseq"] != "7" {
		t.Fatalf("cseq lost: %v", req.Headers)
	}
	resp := BuildResponse(req, 200, StatusText(200), ContentTypePairingTLV8, []byte("ok"))
	out := string(resp)
	if !bytes.Contains(resp, []byte("CSeq: 7\r\n")) || !bytes.Contains(resp, []byte("Content-Length: 2\r\n")) {
		t.Fatalf("bad response: %q", out)
	}
}

func TestPartialRequest(t *testing.T) {
	wire := []byte("GET /info RTSP/1.0\r\nContent-Length: 5\r\n\r\n")
	req, _, err := ParseRequest(wire)
	if err != nil || req != nil {
		t.Fatalf("expected nil request while body incomplete: %v %v", req, err)
	}
	full := append(wire, []byte("12345")...)
	req, consumed, err := ParseRequest(full)
	if err != nil || req == nil || consumed != len(full) {
		t.Fatalf("expected complete request: %v %v", req, err)
	}
}

// clientPairVerify simulates the phone's side of pair-verify M1..M3.
func clientPairVerify(t *testing.T, conn interface{ Write([]byte) (int, error) }, readResp func() []byte, clientSeed []byte, clientID string, clientPub ed25519.PublicKey, clientPriv ed25519.PrivateKey) (shared []byte) {
	t.Helper()
	clientEphPriv := make([]byte, 32)
	for i := range clientEphPriv {
		clientEphPriv[i] = byte(i + 1)
	}
	clientEphPub, err := curve25519.X25519(clientEphPriv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	m1, err := tlv8.Encode(tlv8.Item{Type: tlv8.State, Value: []byte{1}}, tlv8.Item{Type: tlv8.PublicKey, Value: clientEphPub})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRTSP(conn, "POST", "/pair-verify", m1); err != nil {
		t.Fatal(err)
	}
	m2 := parseTLVBody(t, readResp())
	accEphPub := m2[tlv8.PublicKey]
	shared, err = curve25519.X25519(clientEphPriv, accEphPub)
	if err != nil {
		t.Fatal(err)
	}
	encKey, err := DeriveKey(shared, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info")
	if err != nil {
		t.Fatal(err)
	}
	var signMsg bytes.Buffer
	signMsg.Write(clientEphPub)
	signMsg.Write([]byte(clientID))
	signMsg.Write(accEphPub)
	sig := ed25519.Sign(clientPriv, signMsg.Bytes())
	inner, err := tlv8.Encode(
		tlv8.Item{Type: tlv8.Identifier, Value: []byte(clientID)},
		tlv8.Item{Type: tlv8.Signature, Value: sig},
	)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealMessage(encKey, "PV-Msg03", inner)
	if err != nil {
		t.Fatal(err)
	}
	m3, err := tlv8.Encode(tlv8.Item{Type: tlv8.State, Value: []byte{3}}, tlv8.Item{Type: tlv8.EncryptedData, Value: sealed})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRTSP(conn, "POST", "/pair-verify", m3); err != nil {
		t.Fatal(err)
	}
	m4 := parseTLVBody(t, readResp())
	if m4[tlv8.Error] != nil {
		t.Fatalf("pair-verify rejected: %v", m4[tlv8.Error])
	}
	return shared
}

func writeRTSP(w interface{ Write([]byte) (int, error) }, method, path string, body []byte) error {
	req := &Request{Method: method, Path: path, Version: "RTSP/1.0", Headers: map[string]string{"cseq": "1"}}
	_, err := w.Write(BuildResponse(req, 0, "", ContentTypePairingTLV8, body))
	return err
}

func parseTLVBody(t *testing.T, resp []byte) map[byte][]byte {
	t.Helper()
	req, consumed, err := ParseRequest(resp)
	if err != nil || req == nil {
		t.Fatalf("bad response: %v", err)
	}
	_ = consumed
	m, err := tlv8.Decode(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPairVerifyRoundTrip(t *testing.T) {
	accIdentity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	clientPub, clientPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	store := NewPairingStore()
	store.Put("controller-1", clientPub)

	acc, err := NewPairVerify(accIdentity, store)
	if err != nil {
		t.Fatal(err)
	}
	clientEphPriv := make([]byte, 32)
	for i := range clientEphPriv {
		clientEphPriv[i] = byte(i + 1)
	}
	clientEphPub, _ := curve25519.X25519(clientEphPriv, curve25519.Basepoint)

	m1, _ := tlv8.Encode(tlv8.Item{Type: tlv8.State, Value: []byte{1}}, tlv8.Item{Type: tlv8.PublicKey, Value: clientEphPub})
	m2, err := acc.Handle(m1)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := tlv8.Decode(m2)
	accEphPub := parsed[tlv8.PublicKey]
	shared, err := curve25519.X25519(clientEphPriv, accEphPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shared, acc.Shared()) {
		t.Fatal("shared secrets differ")
	}
	encKey, _ := DeriveKey(shared, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info")
	inner, _ := tlv8.Decode(parsed[tlv8.EncryptedData])
	_ = inner
	sealedDec, err := openSealed(encKey, "PV-Msg02", parsed[tlv8.EncryptedData])
	if err != nil {
		t.Fatal(err)
	}
	sub, _ := tlv8.Decode(sealedDec)
	if string(sub[tlv8.Identifier]) != accIdentity.PairingID {
		t.Fatalf("accessory id mismatch: %s", sub[tlv8.Identifier])
	}
	// Client M3 (same long-term key the store knows).
	clientIdentityPriv := clientPriv
	var signMsg bytes.Buffer
	signMsg.Write(clientEphPub)
	signMsg.Write([]byte("controller-1"))
	signMsg.Write(accEphPub)
	sig := ed25519.Sign(clientIdentityPriv, signMsg.Bytes())
	inner3, _ := tlv8.Encode(
		tlv8.Item{Type: tlv8.Identifier, Value: []byte("controller-1")},
		tlv8.Item{Type: tlv8.Signature, Value: sig},
	)
	sealed3, _ := sealMessage(encKey, "PV-Msg03", inner3)
	m3, _ := tlv8.Encode(tlv8.Item{Type: tlv8.State, Value: []byte{3}}, tlv8.Item{Type: tlv8.EncryptedData, Value: sealed3})
	m4, err := acc.Handle(m3)
	if err != nil {
		t.Fatal(err)
	}
	parsed4, _ := tlv8.Decode(m4)
	if parsed4[tlv8.Error] != nil {
		t.Fatal("verify rejected")
	}
	if !acc.IsVerified() || acc.ControllerID() != "controller-1" {
		t.Fatal("verify state wrong")
	}
	read, write := acc.ControlKeys()
	if len(read) != 32 || len(write) != 32 {
		t.Fatal("control keys missing")
	}
	// Keys must match the client-side derivation (cross-named).
	clientRead, err := DeriveKey(shared, ControlSalt, ControlWrite)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read, clientRead) {
		t.Fatal("accessory read key does not match phone write key")
	}
}

func TestScreenFrameDecryptAndAnnexB(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i ^ 7)
	}
	aead, _ := chacha20poly1305.New(key)

	// Build a length-prefixed NAL frame: one IDR NAL.
	nal := []byte{0x65, 0x88, 0x84, 0x21, 0xA0} // NAL type 5
	body := make([]byte, 0, 4+len(nal))
	var lenPrefix [4]byte
	binary.BigEndian.PutUint32(lenPrefix[:], uint32(len(nal)))
	body = append(body, lenPrefix[:]...)
	body = append(body, nal...)

	header := make([]byte, screenHeaderLen)
	binary.LittleEndian.PutUint32(header[0:4], uint32(len(body)))
	header[4] = screenOpVideoFrame
	binary.LittleEndian.PutUint32(header[8:12], 0)   // fraction
	binary.LittleEndian.PutUint32(header[12:16], 12) // seconds → 12s
	nonce := Nonce64(0)
	sealed := aead.Seal(nil, nonce, body, header)

	// Verify PTS math: 12s * 1e6 + (0 * 1e6)>>32.
	if got := screenPts(header); got != 12_000_000 {
		t.Fatalf("pts = %d", got)
	}

	stream, err := NewScreenStream(nil, key, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := stream.aead.Open(nil, Nonce64(0), sealed, header)
	if err != nil {
		t.Fatal(err)
	}
	annexB := LengthPrefixedToAnnexB(plaintext)
	want := append([]byte{0, 0, 0, 1}, nal...)
	if !bytes.Equal(annexB, want) {
		t.Fatalf("annexb mismatch: %x", annexB)
	}
	if !IsKeyframe(CodecH264, annexB) {
		t.Fatal("IDR not detected")
	}
	if IsKeyframe(CodecH264, []byte{0, 0, 0, 1, 0x41}) {
		t.Fatal("non-IDR detected as keyframe")
	}
	// Already-Annex-B payload must be untouched.
	if !bytes.Equal(LengthPrefixedToAnnexB(want), want) {
		t.Fatal("annexb payload was modified")
	}
}

func TestDetectVideoConfig(t *testing.T) {
	avcC := []byte{0x01, 0x64, 0x00, 0x1F, 0xFF, 0xE1, 0x00, 0x08}
	body := append([]byte{0, 0, 0, 0}, []byte("dummyavcC")...)
	body = append(body, avcC...)
	codec, data, ok := detectVideoConfig(body)
	if !ok || codec != CodecH264 || !bytes.Equal(data, avcC) {
		t.Fatalf("avcC detection failed: %v %v %v", codec, data, ok)
	}
	body2 := append([]byte{0, 0, 0, 0}, []byte("xxhvcCyy")...)
	body2 = append(body2, []byte{1, 2, 3}...)
	codec, data, ok = detectVideoConfig(body2)
	// Everything after the fourcc counts as codec data.
	want2 := append([]byte("yy"), 1, 2, 3)
	if !ok || codec != CodecH265 || !bytes.Equal(data, want2) {
		t.Fatalf("hvcC detection failed: %v %x", codec, data)
	}
	unknown := []byte{0, 0, 0, 0, 1, 2, 3, 4}
	codec, data, ok = detectVideoConfig(unknown)
	if !ok || codec != CodecH265 || !bytes.Equal(data, unknown) {
		t.Fatalf("Android-compatible fallback failed: %v %x", codec, data)
	}
}

func TestScreenStreamReportsFrameDecryptError(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	closed := make(chan error, 1)
	stream, err := NewScreenStream(server, make([]byte, chacha20poly1305.KeySize), nil, func(err error) {
		closed <- err
	})
	if err != nil {
		t.Fatal(err)
	}
	go stream.Serve()
	header := make([]byte, screenHeaderLen)
	binary.LittleEndian.PutUint32(header, chacha20poly1305.Overhead)
	header[4] = screenOpVideoFrame
	if _, err := client.Write(append(header, make([]byte, chacha20poly1305.Overhead)...)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-closed:
		if err == nil {
			t.Fatal("screen frame decrypt failure was not reported")
		}
	case <-time.After(time.Second):
		t.Fatal("screen stream did not stop after bad frame tag")
	}
}

func TestAudioFormatBits(t *testing.T) {
	f := AudioFormatFromBits(0x800000, 102, "media")
	if !f.IsAac || f.SampleRate != 48000 || f.Channels != 2 {
		t.Fatalf("aac48: %+v", f)
	}
	f = AudioFormatFromBits(0x40000000, 100, "telephony")
	if !f.IsOpus || f.RtpClockRate != 48000 || f.SampleRate != 48000 || f.Channels != 1 {
		t.Fatalf("opus48: %+v", f)
	}
	f = AudioFormatFromBits(0x10000000, 100, "telephony")
	if f.RtpClockRate != 16000 || f.SampleRate != 48000 {
		t.Fatalf("opus16: %+v", f)
	}
	f = AudioFormatFromBits(0x800, 100, "default")
	if f.SampleRate != 44100 || f.Channels != 2 {
		t.Fatalf("pcm44 stereo: %+v", f)
	}
	f = AudioFormatFromBits(0x4, 100, "default")
	if f.SampleRate != 8000 || f.Channels != 1 {
		t.Fatalf("pcm8 mono: %+v", f)
	}
	if f.TimestampMicros(48000) != 6_000_000 {
		t.Fatalf("timestamp: %d", f.TimestampMicros(48000))
	}
	f = AudioFormatFromBits(0x0c, 100, "default")
	if f.SampleRate != 44100 || f.Channels != 2 {
		t.Fatalf("non-exact PCM format should use native fallback: %+v", f)
	}
}

func TestTouchReport(t *testing.T) {
	report, err := TouchReport([]Contact{{ID: 0, X: 0.5, Y: 0.25, Down: true}}, 800, 600)
	if err != nil {
		t.Fatal(err)
	}
	if len(report) != 12 {
		t.Fatalf("report size %d", len(report))
	}
	if report[0] != 0 || report[1] != 1 {
		t.Fatalf("slot0: %x", report[:2])
	}
	if x := binary.LittleEndian.Uint16(report[2:4]); x != 400 {
		t.Fatalf("x = %d", x)
	}
	if y := binary.LittleEndian.Uint16(report[4:6]); y != 150 {
		t.Fatalf("y = %d", y)
	}
	// Slot 1 retains its report ID even while released.
	if report[6] != 1 || report[7] != 0 {
		t.Fatalf("slot1 should be id=1/down=0: %x", report[6:8])
	}
	// Two contacts keep their own slots.
	report, err = TouchReport([]Contact{
		{ID: 1, X: 1, Y: 1, Down: true},
		{ID: 0, X: 0, Y: 0, Down: false},
	}, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	if report[6] != 1 || report[7] != 1 {
		t.Fatal("slot1 down missing")
	}
	if report[1] != 0 {
		t.Fatal("slot0 should be up")
	}
	if _, err := TouchReport([]Contact{{ID: 2}}, 10, 10); err == nil {
		t.Fatal("id 2 must be rejected")
	}
}

func TestTouchReportRoundsPixelCoordinatesLikeAndroid(t *testing.T) {
	report, err := TouchReport([]Contact{{ID: 0, X: 0.5, Y: 0.5, Down: true}}, 801, 601)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint16(report[2:4]); got != 401 {
		t.Fatalf("x = %d, want rounded 401", got)
	}
	if got := binary.LittleEndian.Uint16(report[4:6]); got != 301 {
		t.Fatalf("y = %d, want rounded 301", got)
	}
}

func TestSafeArea(t *testing.T) {
	rect, err := ParseSafeRect("5,10,15,20")
	if err != nil {
		t.Fatal(err)
	}
	if rect.Encode() != "5,10,15,20" {
		t.Fatalf("encode: %s", rect.Encode())
	}
	insets := rect.ToInsets(Display{WidthPixels: 800, HeightPixels: 600})
	if insets.Left != 40 || insets.Top != 60 {
		t.Fatalf("insets: %+v", insets)
	}
	if _, err := ParseSafeRect("bad"); err == nil {
		t.Fatal("expected parse error")
	}
	w, h, ok := ParseSafeAreaKey("safe_area_1280x720")
	if !ok || w != 1280 || h != 720 {
		t.Fatalf("key parse: %v", ok)
	}
}

func TestDisplaySizeValidation(t *testing.T) {
	if SanitizeFps(29) != 30 || SanitizeFps(61) != 60 || SanitizeFps(57) != 55 {
		t.Fatal("fps sanitize")
	}
	if SanitizePhysicalMM(0) != 1 || SanitizePhysicalMM(3000) != 2000 {
		t.Fatal("mm sanitize")
	}
}

func TestInfoPlistStructure(t *testing.T) {
	cfg := DefaultConfig("AA:BB:CC:DD:EE:FF")
	cfg.Hevc = true
	out, err := BuildInfoPlist(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	v, err := bplist.Decode(out)
	if err != nil {
		t.Fatal(err)
	}
	d := v.(*bplist.Dict)
	if d.Uint("features") != carplayFeatures {
		t.Fatalf("features: %x", d.Uint("features"))
	}
	if d.String("deviceID") != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("deviceID: %s", d.String("deviceID"))
	}
	displays := d.Array("displays")
	if len(displays) != 1 {
		t.Fatalf("displays: %d", len(displays))
	}
	disp := displays[0].(*bplist.Dict)
	if disp.Uint("widthPixels") != 1280 || disp.Uint("heightPixels") != 720 {
		t.Fatalf("display size: %v", disp)
	}
	if d.StringDict("hevcInfo") == nil {
		t.Fatal("hevcInfo missing")
	}
	// No audio features when audio is disabled.
	cfg.AudioEnabled = false
	out, _ = BuildInfoPlist(&cfg)
	v, _ = bplist.Decode(out)
	d = v.(*bplist.Dict)
	if d.Uint("features") != carplayFeatures&^uint64(0x10004540a00) {
		t.Fatalf("audio-disabled features: %x", d.Uint("features"))
	}
	if len(d.Array("audioFormats")) != 0 {
		t.Fatal("audioFormats should be absent")
	}
}

func TestInfoPlistAdvertisesWheelPlayAudioFormatsWithoutMicrophone(t *testing.T) {
	cfg := DefaultConfig("AA:BB:CC:DD:EE:FF")
	out, err := BuildInfoPlist(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	v, err := bplist.Decode(out)
	if err != nil {
		t.Fatal(err)
	}
	wantOpus := map[string]bool{
		"default": true, "alert": true, "telephony": true, "speechRecognition": true,
	}
	seen := map[string]bool{}
	seenWirelessDefault := false
	seenAudioTypes := map[string]bool{}
	formats := v.(*bplist.Dict).Array("audioFormats")
	for _, raw := range formats {
		format := raw.(*bplist.Dict)
		typ, audioType := format.Uint("type"), format.String("audioType")
		seenAudioTypes[strconv.FormatUint(typ, 10)+"/"+audioType] = true
		hasOpus := format.Uint("audioOutputFormats")&0x70000000 != 0
		if typ == 100 && wantOpus[audioType] && !hasOpus {
			t.Fatalf("Opus missing for type=%d audioType=%s", typ, audioType)
		}
		if hasOpus && typ == 100 && wantOpus[audioType] {
			seen[audioType] = true
		}
		if typ == 101 && audioType == "default" {
			seenWirelessDefault = hasOpus
		}
		if typ == 100 && audioType == "media" && hasOpus {
			t.Fatal("Android does not advertise Opus for type=100 media")
		}
		wantAAC := uint64(aacLc44k)
		if cfg.Entertainment48k {
			wantAAC = aacLc48k
		}
		if typ == 102 && audioType == "media" && format.Uint("audioOutputFormats") != wantAAC {
			t.Fatalf("type=102 media formats = %#x, want %#x", format.Uint("audioOutputFormats"), wantAAC)
		}
	}
	for audioType := range wantOpus {
		if !seen[audioType] {
			t.Fatalf("missing Android Opus capability for %s", audioType)
		}
	}
	if !seenWirelessDefault {
		t.Fatal("type=101 default must advertise the Opus formats")
	}
	pcm := uint64(pcmVoiceMask | pcmStereo48k)
	pcmMono := uint64(pcmMonoBase | pcmMono48kExtra)
	wantFormats := []struct {
		typ    uint64
		name   string
		output uint64
	}{
		{100, "compatibility", pcm},
		{101, "compatibility", pcm},
		{100, "default", pcm | opusFormats},
		{100, "alert", pcm | opusFormats},
		{100, "media", pcm},
		{100, "telephony", pcmMono | opusFormats},
		{100, "speechRecognition", pcmMono | opusFormats},
		{101, "default", pcm | opusFormats},
		{102, "media", aacLc48k},
	}
	if len(formats) != len(wantFormats) {
		t.Fatalf("wheelplay audio format count = %d, want %d", len(formats), len(wantFormats))
	}
	for i, want := range wantFormats {
		got := formats[i].(*bplist.Dict)
		if got.Uint("type") != want.typ || got.String("audioType") != want.name ||
			got.Uint("audioOutputFormats") != want.output {
			t.Errorf("audioFormats[%d] = (%d, %q, %#x), want (%d, %q, %#x)", i,
				got.Uint("type"), got.String("audioType"), got.Uint("audioOutputFormats"),
				want.typ, want.name, want.output)
		}
		if _, ok := got.Get("audioInputFormats"); ok {
			t.Errorf("audioFormats[%d] unexpectedly advertises microphone input", i)
		}
		key := strconv.FormatUint(want.typ, 10) + "/" + want.name
		if !seenAudioTypes[key] {
			t.Errorf("missing wheelplay audio format %s", key)
		}
	}
	latencies := v.(*bplist.Dict).Array("audioLatencies")
	wantLatencies := []struct {
		typ  uint64
		name string
	}{
		{100, ""}, {100, "default"}, {100, "media"}, {100, "telephony"}, {100, "speechRecognition"},
		{100, "alert"}, {101, ""}, {101, "default"}, {102, "default"},
	}
	if len(latencies) != len(wantLatencies) {
		t.Fatalf("wheelplay audio latency count = %d, want %d", len(latencies), len(wantLatencies))
	}
	for i, want := range wantLatencies {
		got := latencies[i].(*bplist.Dict)
		if got.Uint("type") != want.typ || got.String("audioType") != want.name ||
			got.Uint("inputLatencyMicros") != 0 || got.Uint("outputLatencyMicros") != 0 {
			t.Errorf("audioLatencies[%d] = (%d, %q, %d, %d), want (%d, %q, 0, 0)", i,
				got.Uint("type"), got.String("audioType"), got.Uint("inputLatencyMicros"),
				got.Uint("outputLatencyMicros"), want.typ, want.name)
		}
	}
}

func TestHidUUIDMatchesAndroidHexEncoding(t *testing.T) {
	if got := fmtHexUID(TouchHidUID); got != "2a2a2a2a" {
		t.Fatalf("touch HID UUID = %q, want Android-compatible 2a2a2a2a", got)
	}
}

func TestUnsignedPlistDecimal(t *testing.T) {
	d := bplist.NewDict()
	d.Set("streamConnectionID", uint64(0x8000000000000001))
	if unsignedPlistDecimal(d, "streamConnectionID") != "9223372036854775809" {
		t.Fatal("decimal conversion")
	}
	if unsignedPlistDecimal(d, "missing") != "" {
		t.Fatal("missing key")
	}
}

func TestSrpClientProofMismatch(t *testing.T) {
	srp, err := NewSrpServer()
	if err != nil {
		t.Fatal(err)
	}
	a := make([]byte, 384)
	a[0] = 0x01
	if _, _, err := srp.Verify(a, make([]byte, 64)); err == nil {
		t.Fatal("expected proof mismatch")
	}
}

func TestSRPExchangeEndToEnd(t *testing.T) {
	// Drive the server with a real client implementation of the same spec.
	srp, err := NewSrpServerWith(
		[]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		func() []byte {
			b := make([]byte, 32)
			for i := range b {
				b[i] = byte(i + 3)
			}
			return b
		}())
	if err != nil {
		t.Fatal(err)
	}
	clientA := func() []byte {
		b := make([]byte, 32)
		for i := range b {
			b[i] = byte(i + 100)
		}
		return pad384Bytes(bigExp(srpG, b))
	}()
	// The client-side proof needs the client's private key; emulate by
	// computing M1 through the same public formulas.
	clientPriv := make([]byte, 32)
	for i := range clientPriv {
		clientPriv[i] = byte(i + 100)
	}
	m1, sessionKey := clientSrpM1(t, srp.salt, clientPriv, srp.PublicB())
	_, m2, err := srp.Verify(clientA, m1)
	if err != nil {
		t.Fatalf("server verify: %v", err)
	}
	// M2 must equal SHA512(pad(A) | M1 | K).
	hn := sha512.Sum512(pad384(srpN))
	hg := sha512.Sum512(pad384(srpG))
	_ = hn
	_ = hg
	var m2Input bytes.Buffer
	m2Input.Write(pad384Bytes(clientA))
	m2Input.Write(m1)
	m2Input.Write(sessionKey)
	expect := sha512.Sum512(m2Input.Bytes())
	if !bytes.Equal(m2, expect[:]) {
		t.Fatal("server proof mismatch")
	}
}
