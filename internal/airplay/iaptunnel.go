package airplay

import (
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// IapTunnel is the receive-only type-130 DataStream transport (IapTunnel.kt).
// The phone connects over TCP; the stream is ChaCha20-Poly1305 framed:
//
//	[u16 LE length][ciphertext][16B tag]
//
// Decrypted bytes carry APTransportPackage records:
//
//	[u32 BE size (includes header)][... 32-byte header ...]
//
// Only message type 0x636f6d6d ("comm", u32 BE at header offset 16) is
// forwarded; its body (bytes [32, size)) is emitted as raw iAP2.
const (
	iapFrameHeaderLen = 2
	iapTagSize        = 16
	iapPackageHeader  = 32
	iapMessageTypeOff = 16
	iapMsgTypeComm    = 0x636f6d6d
	iapMaxPackage     = 4 * 1024 * 1024
	iapReadChunkBytes = 16 * 1024
)

// IapTunnelListener receives decrypted iAP2 bytes.
type IapTunnelListener interface {
	OnIap(data []byte)
	OnClosed(err error)
}

// IapTunnel owns the listener socket for one data stream.
type IapTunnel struct {
	key      []byte
	listener IapTunnelListener
	ln       net.Listener
	ln6      net.Listener

	mu          sync.Mutex
	peer        net.Conn
	aead        cipher.AEAD
	readCounter uint64
	readBuf     []byte
	packageBuf  []byte
	peerOnce    sync.Once
	peerCh      chan struct{}
	done        chan struct{}
	closed      bool
	onClosed    func(err error)
	closedMu    sync.Mutex
}

// NewIapTunnel binds the data port. On Linux both families can bind the same
// port when v6only is disabled; the second bind is best effort.
func NewIapTunnel(bindIP net.IP, key []byte, listener IapTunnelListener) (*IapTunnel, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	addr := &net.TCPAddr{IP: bindIP}
	ln, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return nil, err
	}
	t := &IapTunnel{
		key:      append([]byte{}, key...),
		listener: listener,
		ln:       ln,
		aead:     aead,
		peerCh:   make(chan struct{}),
		done:     make(chan struct{}),
	}
	if bindIP.To4() != nil {
		// Secondary listener on the opposite family, best effort.
		if ln6, err := net.ListenTCP("tcp6", &net.TCPAddr{Port: ln.Addr().(*net.TCPAddr).Port}); err == nil {
			t.ln6 = ln6
		}
	}
	return t, nil
}

// Port returns the bound port.
func (t *IapTunnel) Port() int {
	return t.ln.Addr().(*net.TCPAddr).Port
}

// Serve accepts the phone connection and pumps decrypted frames.
func (t *IapTunnel) Serve() {
	listeners := []net.Listener{t.ln}
	if t.ln6 != nil {
		listeners = append(listeners, t.ln6)
	}
	accepted := make(chan net.Conn)
	acceptErrors := make(chan error, len(listeners))
	for _, listener := range listeners {
		go func(listener net.Listener) {
			for {
				conn, err := listener.Accept()
				if err != nil {
					select {
					case acceptErrors <- err:
					case <-t.done:
					}
					return
				}
				select {
				case accepted <- conn:
				case <-t.done:
					_ = conn.Close()
					return
				}
			}
		}(listener)
	}

	failed := 0
	for {
		select {
		case conn := <-accepted:
			if !t.registerPeer(conn) {
				continue
			}
			t.resetPeerState()
			if err := t.readLoop(conn); err != nil {
				t.finish(err)
				return
			}
			t.clearPeer(conn)
		case err := <-acceptErrors:
			failed++
			if failed == len(listeners) {
				t.finish(err)
				return
			}
		case <-t.done:
			return
		}
	}
}

// AwaitPeer blocks until the phone connects or the tunnel closes.
func (t *IapTunnel) AwaitPeer(timeout time.Duration) bool {
	if timeout <= 0 {
		select {
		case <-t.peerCh:
			return true
		default:
			return false
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-t.peerCh:
		return true
	case <-t.done:
		return false
	case <-timer.C:
		return false
	}
}

func (t *IapTunnel) registerPeer(conn net.Conn) bool {
	t.mu.Lock()
	if t.peer != nil {
		t.mu.Unlock()
		_ = conn.Close()
		return false
	}
	t.peer = conn
	t.mu.Unlock()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	t.peerOnce.Do(func() { close(t.peerCh) })
	return true
}

func (t *IapTunnel) resetPeerState() {
	t.mu.Lock()
	t.readCounter = 0
	t.readBuf = nil
	t.packageBuf = nil
	t.mu.Unlock()
}

func (t *IapTunnel) clearPeer(conn net.Conn) {
	_ = conn.Close()
	t.mu.Lock()
	if t.peer == conn {
		t.peer = nil
	}
	t.mu.Unlock()
}

func (t *IapTunnel) readLoop(conn net.Conn) error {
	buf := make([]byte, iapReadChunkBytes)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			t.mu.Lock()
			t.readBuf = append(t.readBuf, buf[:n]...)
			out, parseErr := t.drainLocked()
			t.mu.Unlock()
			if parseErr != nil {
				return parseErr
			}
			if len(out) > 0 {
				t.listener.OnIap(out)
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// drainLocked decrypts frames and extracts comm records.
func (t *IapTunnel) drainLocked() ([]byte, error) {
	var out []byte
	for {
		if len(t.readBuf) < iapFrameHeaderLen {
			break
		}
		payloadLen := int(binary.LittleEndian.Uint16(t.readBuf[:2]))
		if payloadLen > maxPayload {
			return out, fmt.Errorf("iAP tunnel: bad frame length %d", payloadLen)
		}
		total := iapFrameHeaderLen + payloadLen + iapTagSize
		if len(t.readBuf) < total {
			break
		}
		nonce := Nonce64(t.readCounter)
		plaintext, err := t.aead.Open(nil, nonce, t.readBuf[iapFrameHeaderLen:total], t.readBuf[:iapFrameHeaderLen])
		if err != nil {
			return out, err
		}
		t.readCounter++
		t.readBuf = t.readBuf[total:]
		t.packageBuf = append(t.packageBuf, plaintext...)
		packageData, err := t.drainPackagesLocked()
		if err != nil {
			return out, err
		}
		out = append(out, packageData...)
	}
	if len(t.readBuf) > 0 {
		t.readBuf = append([]byte{}, t.readBuf...)
	} else {
		t.readBuf = nil
	}
	return out, nil
}

// drainPackagesLocked extracts complete APTransportPackage records while retaining a fragment.
func (t *IapTunnel) drainPackagesLocked() ([]byte, error) {
	var out []byte
	pos := 0
	for pos+iapPackageHeader <= len(t.packageBuf) {
		size := int(binary.BigEndian.Uint32(t.packageBuf[pos : pos+4]))
		if size < iapPackageHeader || size > iapMaxPackage {
			return out, fmt.Errorf("iAP tunnel: invalid APTransportPackage size %d", size)
		}
		if pos+size > len(t.packageBuf) {
			break
		}
		msgType := binary.BigEndian.Uint32(t.packageBuf[pos+iapMessageTypeOff : pos+iapMessageTypeOff+4])
		if msgType == iapMsgTypeComm {
			out = append(out, t.packageBuf[pos+iapPackageHeader:pos+size]...)
		}
		pos += size
	}
	t.packageBuf = append(t.packageBuf[:0], t.packageBuf[pos:]...)
	return out, nil
}

func (t *IapTunnel) finish(err error) {
	t.Close()
	if l := t.listener; l != nil {
		if cl, ok := l.(interface{ OnClosed(error) }); ok {
			cl.OnClosed(err)
		}
	}
	if t.onClosed != nil {
		t.onClosed(err)
	}
}

// Close shuts the tunnel down.
func (t *IapTunnel) Close() {
	t.closedMu.Lock()
	if t.closed {
		t.closedMu.Unlock()
		return
	}
	t.closed = true
	close(t.done)
	t.closedMu.Unlock()
	t.closeListeners()
	t.mu.Lock()
	peer := t.peer
	t.mu.Unlock()
	if peer != nil {
		_ = peer.Close()
	}
}

func (t *IapTunnel) closeListeners() {
	_ = t.ln.Close()
	if t.ln6 != nil {
		_ = t.ln6.Close()
	}
}

// IsClosed reports whether the tunnel shut down.
func (t *IapTunnel) IsClosed() bool {
	t.closedMu.Lock()
	defer t.closedMu.Unlock()
	return t.closed
}

var _ = io.EOF
