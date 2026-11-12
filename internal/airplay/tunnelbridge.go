package airplay

import (
	"errors"
	"io"
	"sync"
	"time"
)

// TunnelBridge is the full-duplex iAP2 bridge over the wireless link
// (AirPlayIapTunnelStream.kt). Inbound bytes arrive from the IapTunnel;
// outbound bytes are sent through the AirPlay event channel as
// iAPSendMessage commands.
const (
	bridgeMaxPendingBytes    = 1_048_576
	bridgePeerConnectTimeout = 15 * time.Second
	bridgeEventReadyTimeout  = 10 * time.Second
	bridgeRecvPollInterval   = 100 * time.Millisecond
)

// ErrTunnelClosed is returned after the bridge fails or closes.
var ErrTunnelClosed = errors.New("iap tunnel closed")

// TunnelBridge implements a blocking duplex byte stream.
type TunnelBridge struct {
	tunnel *IapTunnel
	send   func(data []byte) error

	mu        sync.Mutex
	closeOnce sync.Once
	inbound   [][]byte
	failed    error
	closed    bool
	waiters   chan struct{}
	pending   int
	closedCh  chan struct{}
}

// NewTunnelBridge wires the inbound tunnel to an outbound send callback.
func NewTunnelBridge(tunnel *IapTunnel, send func(data []byte) error) *TunnelBridge {
	b := &TunnelBridge{
		tunnel:   tunnel,
		send:     send,
		waiters:  make(chan struct{}, 1),
		closedCh: make(chan struct{}),
	}
	return b
}

// Ingest queues bytes received from the tunnel.
func (b *TunnelBridge) Ingest(data []byte) error {
	b.mu.Lock()
	if b.failed != nil || b.closed {
		b.mu.Unlock()
		return ErrTunnelClosed
	}
	b.pending += len(data)
	if b.pending > bridgeMaxPendingBytes {
		err := errors.New("iap tunnel pending buffer overflow")
		b.failed = err
		b.closed = true
		b.mu.Unlock()
		b.closeOnce.Do(func() { close(b.closedCh) })
		b.wake()
		return err
	}
	chunk := append([]byte{}, data...)
	b.inbound = append(b.inbound, chunk)
	b.mu.Unlock()
	b.wake()
	return nil
}

func (b *TunnelBridge) wake() {
	select {
	case b.waiters <- struct{}{}:
	default:
	}
}

// Send transmits bytes toward the phone via the event channel.
func (b *TunnelBridge) Send(data []byte) error {
	// Require the tunnel peer before the first send (15 s wait).
	if b.tunnel != nil && !b.tunnel.AwaitPeer(bridgePeerConnectTimeout) {
		return errors.New("iap tunnel peer did not connect")
	}
	b.mu.Lock()
	failed, closed := b.failed, b.closed
	b.mu.Unlock()
	if failed != nil {
		return failed
	}
	if closed {
		return ErrTunnelClosed
	}
	return b.send(data)
}

// Recv pops up to maxBytes with a timeout. Empty result + nil error means
// the timeout elapsed; a non-nil error is terminal.
func (b *TunnelBridge) Recv(maxBytes int, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		b.mu.Lock()
		if b.failed != nil {
			err := b.failed
			b.mu.Unlock()
			return nil, err
		}
		if b.closed {
			b.mu.Unlock()
			return nil, ErrTunnelClosed
		}
		if len(b.inbound) > 0 {
			first := b.inbound[0]
			if len(first) <= maxBytes {
				b.inbound = b.inbound[1:]
				b.pending -= len(first)
				b.mu.Unlock()
				return first, nil
			}
			out := first[:maxBytes]
			b.inbound[0] = first[maxBytes:]
			b.pending -= maxBytes
			b.mu.Unlock()
			return append([]byte{}, out...), nil
		}
		b.mu.Unlock()

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, nil
		}
		wait := remaining
		if wait > bridgeRecvPollInterval {
			wait = bridgeRecvPollInterval
		}
		timer := time.NewTimer(wait)
		select {
		case <-b.waiters:
			timer.Stop()
		case <-timer.C:
		case <-b.closedCh:
			timer.Stop()
		}
	}
}

// MarkFailed records a terminal failure and closes the bridge.
func (b *TunnelBridge) MarkFailed(err error) {
	b.mu.Lock()
	if b.failed == nil {
		b.failed = err
	}
	alreadyClosed := b.closed
	b.closed = true
	b.mu.Unlock()
	if !alreadyClosed {
		b.closeOnce.Do(func() { close(b.closedCh) })
	}
	b.wake()
}

// Close marks the bridge closed without an error.
func (b *TunnelBridge) Close() { b.MarkFailed(nil) }

var _ = io.EOF
