package airplay

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"wheelplay-go/internal/bplist"
)

type tunnelTestListener struct {
	data chan []byte
	err  chan error
}

func (l *tunnelTestListener) OnIap(data []byte)  { l.data <- append([]byte(nil), data...) }
func (l *tunnelTestListener) OnClosed(err error) { l.err <- err }

func TestIapTunnelHandlerStartsAfterSetupResponse(t *testing.T) {
	engine := NewMediaEngine(nil, nil, nil, nil)
	called := false
	engine.SetIapTunnelHandler(func(*TunnelBridge) bool {
		called = true
		return true
	})
	session := &Session{id: "session-1", sharedSecret: make([]byte, 32)}
	t.Cleanup(func() { engine.OnSessionClosed(session) })

	params := bplist.NewDict()
	params.Set("clientTypeUUID", IapDataStreamUUID)
	params.Set("seed", uint64(17))
	if _, ok := engine.OnDataStream(session, params); !ok {
		t.Fatal("iAP tunnel setup was rejected")
	}
	if called {
		t.Fatal("iAP2 control handler started before SETUP response was sent")
	}

	engine.OnSetupResponseSent(session)
	if !called {
		t.Fatal("iAP2 control handler was not started after SETUP response")
	}
}

func TestTunnelBridgeOverflowCloseIsIdempotent(t *testing.T) {
	bridge := NewTunnelBridge(nil, nil)
	data := make([]byte, bridgeMaxPendingBytes+1)
	err := bridge.Ingest(data)
	if err == nil {
		t.Fatal("expected pending buffer overflow")
	}
	bridge.MarkFailed(err)
	bridge.Close()
	if _, err := bridge.Recv(1, time.Millisecond); err == nil {
		t.Fatal("expected terminal bridge error")
	}
}

func TestIapTunnelAcceptsIPv4AndIPv6Peers(t *testing.T) {
	for _, tc := range []struct {
		name string
		addr string
	}{
		{name: "ipv4", addr: "127.0.0.1"},
		{name: "ipv6", addr: "::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tunnel, err := NewIapTunnel(net.IPv4zero, make([]byte, 32), nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "ipv6" && tunnel.ln6 == nil {
				t.Skip("IPv6 listener is unavailable")
			}
			go tunnel.Serve()
			peer, err := net.DialTimeout("tcp", net.JoinHostPort(tc.addr, strconv.Itoa(tunnel.Port())), time.Second)
			if err != nil {
				tunnel.Close()
				t.Fatal(err)
			}
			defer peer.Close()
			if !tunnel.AwaitPeer(time.Second) {
				tunnel.Close()
				t.Fatal("tunnel did not accept the peer")
			}
			_ = peer.Close()
			if tunnel.IsClosed() {
				t.Fatal("peer EOF closed the tunnel listener")
			}
			peer2, err := net.DialTimeout("tcp", net.JoinHostPort(tc.addr, strconv.Itoa(tunnel.Port())), time.Second)
			if err != nil {
				tunnel.Close()
				t.Fatalf("tunnel did not accept a replacement peer: %v", err)
			}
			_ = peer2.Close()
			tunnel.Close()
			select {
			case <-tunnel.done:
			case <-time.After(time.Second):
				t.Fatal("tunnel did not stop after Close")
			}
		})
	}
}

func TestIapTunnelRetainsPackageFragmentAcrossFrames(t *testing.T) {
	key := make([]byte, chacha20poly1305.KeySize)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("iAP2 fragment")
	pkg := make([]byte, iapPackageHeader+len(payload))
	binary.BigEndian.PutUint32(pkg[:4], uint32(len(pkg)))
	binary.BigEndian.PutUint32(pkg[iapMessageTypeOff:iapMessageTypeOff+4], iapMsgTypeComm)
	copy(pkg[iapPackageHeader:], payload)
	cut := iapPackageHeader + 4
	tunnel := &IapTunnel{aead: aead}
	for counter, part := range [][]byte{pkg[:cut], pkg[cut:]} {
		header := make([]byte, iapFrameHeaderLen)
		binary.LittleEndian.PutUint16(header, uint16(len(part)))
		tunnel.readBuf = append(header, aead.Seal(nil, Nonce64(uint64(counter)), part, header)...)
		got, err := tunnel.drainLocked()
		if err != nil {
			t.Fatal(err)
		}
		if counter == 0 && len(got) != 0 {
			t.Fatalf("incomplete package produced %q", got)
		}
		if counter == 1 && string(got) != string(payload) {
			t.Fatalf("reassembled package body %q, want %q", got, payload)
		}
	}
}

func TestIapTunnelReportsDecryptionErrors(t *testing.T) {
	key := make([]byte, chacha20poly1305.KeySize)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	listener := &tunnelTestListener{data: make(chan []byte, 1), err: make(chan error, 1)}
	tunnel, err := NewIapTunnel(net.IPv4zero, key, listener)
	if err != nil {
		t.Fatal(err)
	}
	go tunnel.Serve()
	peer, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tunnel.Port())), time.Second)
	if err != nil {
		tunnel.Close()
		t.Fatal(err)
	}
	defer peer.Close()
	if !tunnel.AwaitPeer(time.Second) {
		tunnel.Close()
		t.Fatal("tunnel did not accept peer")
	}
	header := make([]byte, iapFrameHeaderLen)
	sealed := aead.Seal(nil, Nonce64(0), []byte("bad tag"), header)
	sealed[len(sealed)-1] ^= 0xff
	if _, err := peer.Write(append(header, sealed...)); err != nil {
		tunnel.Close()
		t.Fatal(err)
	}
	select {
	case got := <-listener.err:
		if got == nil || errors.Is(got, io.EOF) {
			t.Fatalf("expected decryption error, got %v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("decryption error was not reported")
	}
	tunnel.Close()
}
