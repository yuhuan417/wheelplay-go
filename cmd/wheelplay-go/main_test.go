package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"wheelplay-go/internal/config"
)

func TestChooseDisplaySize(t *testing.T) {
	cfg := config.Default()
	if width, height := chooseDisplaySize(&cfg); width != 960 || height != 748 {
		t.Fatalf("default display size = %dx%d, want 960x748", width, height)
	}
	cfg.DisplayLastWidth, cfg.DisplayLastHeight = 1600, 900
	if width, height := chooseDisplaySize(&cfg); width != 960 || height != 540 {
		t.Fatalf("saved display size = %dx%d, want 960x540", width, height)
	}
	cfg.DisplayLastWidth, cfg.DisplayLastHeight = 1182, 920
	if width, height := chooseDisplaySize(&cfg); width != 960 || height != 748 {
		t.Fatalf("Tesla display size = %dx%d, want 960x748", width, height)
	}
}

func TestBluetoothSocketStreamCloseWakesBlockedRecv(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	if err := unix.SetNonblock(fds[0], true); err != nil {
		_ = unix.Close(fds[0])
		t.Fatal(err)
	}
	var closed atomic.Int32
	stream, err := newBluetoothSocketStream(fds[0], func() { closed.Add(1) })
	if err != nil {
		_ = unix.Close(fds[0])
		t.Fatal(err)
	}

	recvErr := make(chan error, 1)
	go func() {
		_, err := stream.Recv(1024, 5*time.Second)
		recvErr <- err
	}()
	time.Sleep(25 * time.Millisecond)

	start := time.Now()
	if err := stream.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 500*time.Millisecond {
		t.Fatalf("Close() waited too long for blocked Recv: %s", elapsed)
	}
	if closed.Load() != 1 {
		t.Fatalf("onClose count = %d, want 1", closed.Load())
	}
	select {
	case err := <-recvErr:
		if err == nil {
			t.Fatal("Recv() must return an error after Close()")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked Recv() did not return after Close()")
	}
}

type stubStream struct{}

func (stubStream) Send([]byte) error                       { return nil }
func (stubStream) Recv(int, time.Duration) ([]byte, error) { return nil, nil }
func (stubStream) Close() error                            { return nil }

func TestRFCOMMOpenerSettlesAndRetriesEBUSY(t *testing.T) {
	var attempts atomic.Int32
	var firstAt time.Time
	opener := &rfcommOpener{
		channel:      1,
		closeSettle:  40 * time.Millisecond,
		busyRetryGap: 20 * time.Millisecond,
		connectFn: func(ctx context.Context, mac net.HardwareAddr, channel uint8, timeout time.Duration, onClose func()) (iap2Stream, error) {
			n := attempts.Add(1)
			if n == 1 {
				firstAt = time.Now()
			}
			if n < 3 {
				return nil, fmt.Errorf("RFCOMM connect: %w", unix.EBUSY)
			}
			return stubStream{}, nil
		},
	}
	closedAt := time.Now()
	opener.markClosed()
	stream, err := opener.OpenContext(context.Background(), "AA:BB:CC:DD:EE:FF", time.Second)
	if err != nil {
		t.Fatalf("OpenContext() failed: %v", err)
	}
	if stream == nil {
		t.Fatal("OpenContext() returned nil stream")
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("connect attempts = %d, want 3", got)
	}
	if waited := firstAt.Sub(closedAt); waited < 35*time.Millisecond {
		t.Fatalf("post-close settle = %s, want >= 35ms", waited)
	}
}

func TestRFCOMMOpenerCancelsDuringBusyWait(t *testing.T) {
	opener := &rfcommOpener{
		channel:      1,
		closeSettle:  time.Millisecond,
		busyRetryGap: 2 * time.Second,
		connectFn: func(ctx context.Context, mac net.HardwareAddr, channel uint8, timeout time.Duration, onClose func()) (iap2Stream, error) {
			return nil, fmt.Errorf("RFCOMM connect: %w", unix.EBUSY)
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	start := time.Now()
	_, err := opener.OpenContext(ctx, "AA:BB:CC:DD:EE:FF", 5*time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("OpenContext() error = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancelled OpenContext() took %s", elapsed)
	}
}
