package controller

import (
	"bytes"
	"testing"

	"wheelplay-go/internal/airplay"
)

func TestMediaStreamClassificationMatchesWheelPlay(t *testing.T) {
	for _, audioType := range []string{"media", "MEDIA"} {
		if !isMediaPlayback(airplay.AudioFormat{AudioType: audioType, PayloadType: 100}) {
			t.Errorf("%s stream should be media", audioType)
		}
	}
	for _, audioType := range []string{"default", "alert", "compatibility", "telephony", "speechRecognition"} {
		if isMediaPlayback(airplay.AudioFormat{AudioType: audioType, PayloadType: airplay.StreamAudioHQ}) {
			t.Errorf("%s stream should not be media", audioType)
		}
	}
	if !isMediaPlayback(airplay.AudioFormat{AudioType: "unknown", PayloadType: airplay.StreamAudioHQ}) {
		t.Fatal("unknown high-quality stream should be classified as media")
	}
}

type audioTestWriter struct{ bytes.Buffer }

func TestDecodeAACPassesPayloadToADTSLikeWheelPlay(t *testing.T) {
	writer := &audioTestWriter{}
	state := &audioDecodeState{decoder: &FfmpegDecoder{
		stdin: writer, sampleRate: 48000, channels: 2,
	}}
	payload := []byte{0x11, 0x22, 0x33}
	_, rate, channels, err := decodeAudio(state, airplay.AudioFormat{
		IsAac: true, SampleRate: 48000, Channels: 2,
	}, payload)
	if err != nil {
		t.Fatal(err)
	}
	if rate != 48000 || channels != 2 {
		t.Fatalf("AAC PCM format = %dHz/%dch, want 48000Hz/2ch", rate, channels)
	}
	if got := writer.Bytes(); len(got) != 7+len(payload) || !bytes.Equal(got[7:], payload) {
		t.Fatalf("ffmpeg input = %x, want ADTS header followed by payload %x", got, payload)
	}
}

func TestFfmpegDecoderPreservesNegotiatedSampleRate(t *testing.T) {
	decoder := &FfmpegDecoder{stdin: &audioTestWriter{}, sampleRate: 48000, channels: 2}
	_, rate, channels, err := decoder.Decode([]byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	if rate != 48000 || channels != 2 {
		t.Fatalf("AAC PCM format = %dHz/%dch, want 48000Hz/2ch", rate, channels)
	}
}

func TestDecodeLPCMConvertsNetworkSamplesToLittleEndian(t *testing.T) {
	format := airplay.AudioFormat{SampleRate: 44100, Channels: 2}
	pcm, rate, channels, err := decodeAudio(&audioDecodeState{}, format, []byte{0x12, 0x34, 0xab, 0xcd})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pcm, []byte{0x34, 0x12, 0xcd, 0xab}) || rate != 44100 || channels != 2 {
		t.Fatalf("LPCM decode = %x %dHz/%dch", pcm, rate, channels)
	}
}

func TestDecodeOpusProducesMono48kPcm(t *testing.T) {
	state := &audioDecodeState{}
	pcm, rate, channels, err := decodeAudio(state, airplay.AudioFormat{
		IsOpus: true, SampleRate: 48000, Channels: 1,
	}, []byte{0x48, 0x00, 0x00, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	if rate != 48000 || channels != 1 {
		t.Fatalf("Opus PCM format = %dHz/%dch, want 48000Hz/1ch", rate, channels)
	}
	if len(pcm) != 960*2 {
		t.Fatalf("decoded %d bytes, want 20 ms mono s16le (1920 bytes)", len(pcm))
	}
}
