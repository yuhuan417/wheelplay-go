package main

import (
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"wheelplay-go/internal/iap2"
)

// iap2Stream is the transport interface the controller opener returns.
type iap2Stream = iap2.DuplexStream

// tcpStream adapts a TCP connection (development against a simulated phone).
type tcpStream struct{ conn net.Conn }

func (t tcpStream) Send(data []byte) error {
	_, err := t.conn.Write(data)
	return err
}

func (t tcpStream) Recv(maxBytes int, timeout time.Duration) ([]byte, error) {
	_ = t.conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, maxBytes)
	n, err := t.conn.Read(buf)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil, nil
		}
		return nil, err
	}
	return buf[:n], nil
}

func (t tcpStream) Close() error { return t.conn.Close() }

// ttyStream adapts an RFCOMM serial device (BlueZ `rfcomm connect`).
type ttyStream struct{ file *os.File }

func (t ttyStream) Send(data []byte) error {
	_, err := t.file.Write(data)
	return err
}

func (t ttyStream) Recv(maxBytes int, timeout time.Duration) ([]byte, error) {
	buf := make([]byte, maxBytes)
	n, err := t.file.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (t ttyStream) Close() error { return t.file.Close() }

// bluetoothSocketStream carries RFCOMM data directly over its AF_BLUETOOTH fd.
// Close wakes any goroutine blocked in Poll via wakeR/wakeW, initiates RFCOMM
// DISC with Shutdown(SHUT_RDWR), waits for in-flight syscalls to leave fd, and
// only then closes fd so the kernel releases the DLC immediately without fd
// reuse races.
type bluetoothSocketStream struct {
	fd      int
	wakeR   int
	wakeW   int
	onClose func()

	mu     sync.Mutex
	closed bool
	active int
	cond   *sync.Cond

	once sync.Once
	err  error
}

func newBluetoothSocketStream(fd int, onClose func()) (*bluetoothSocketStream, error) {
	var wake [2]int
	if err := unix.Pipe2(wake[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		return nil, fmt.Errorf("RFCOMM wake pipe: %w", err)
	}
	s := &bluetoothSocketStream{
		fd:      fd,
		wakeR:   wake[0],
		wakeW:   wake[1],
		onClose: onClose,
	}
	s.cond = sync.NewCond(&s.mu)
	return s, nil
}

func (s *bluetoothSocketStream) acquire() (int, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.fd < 0 {
		return -1, -1, false
	}
	s.active++
	return s.fd, s.wakeR, true
}

func (s *bluetoothSocketStream) release() {
	s.mu.Lock()
	s.active--
	if s.closed && s.active == 0 {
		s.cond.Broadcast()
	}
	s.mu.Unlock()
}

func (s *bluetoothSocketStream) Send(data []byte) error {
	fd, wakeR, ok := s.acquire()
	if !ok {
		return fmt.Errorf("RFCOMM socket closed")
	}
	defer s.release()
	for len(data) > 0 {
		if err := s.wait(fd, wakeR, unix.POLLOUT, 5*time.Second); err != nil {
			return err
		}
		n, err := unix.Write(fd, data)
		if err == unix.EINTR || err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("RFCOMM socket write returned zero")
		}
		data = data[n:]
	}
	return nil
}

func (s *bluetoothSocketStream) Recv(maxBytes int, timeout time.Duration) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("RFCOMM read size must be positive")
	}
	fd, wakeR, ok := s.acquire()
	if !ok {
		return nil, fmt.Errorf("RFCOMM socket closed")
	}
	defer s.release()
	deadline := time.Now().Add(timeout)
	buf := make([]byte, maxBytes)
	for {
		if err := s.wait(fd, wakeR, unix.POLLIN, time.Until(deadline)); err != nil {
			if err == errPollTimeout {
				return nil, nil
			}
			return nil, err
		}
		n, err := unix.Read(fd, buf)
		if err == unix.EINTR || err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, fmt.Errorf("RFCOMM peer closed")
		}
		return buf[:n], nil
	}
}

func (s *bluetoothSocketStream) wait(fd, wakeR int, events int16, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return errPollTimeout
		}
		ms := int(remaining / time.Millisecond)
		if ms < 1 {
			ms = 1
		}
		fds := []unix.PollFd{
			{Fd: int32(fd), Events: events},
			{Fd: int32(wakeR), Events: unix.POLLIN},
		}
		_, err := unix.Poll(fds, ms)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if fds[1].Revents != 0 {
			return fmt.Errorf("RFCOMM socket closed")
		}
		if fds[0].Revents == 0 {
			return errPollTimeout
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return fmt.Errorf("RFCOMM socket poll error: %#x", fds[0].Revents)
		}
		return nil
	}
}

var errPollTimeout = fmt.Errorf("RFCOMM socket poll timed out")

func (s *bluetoothSocketStream) Close() error {
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		fd := s.fd
		wakeW := s.wakeW
		s.mu.Unlock()

		if wakeW >= 0 {
			_, _ = unix.Write(wakeW, []byte{1})
		}
		if fd >= 0 {
			_ = unix.Shutdown(fd, unix.SHUT_RDWR)
		}

		s.mu.Lock()
		for s.active > 0 {
			s.cond.Wait()
		}
		s.fd = -1
		wakeR := s.wakeR
		s.wakeR = -1
		s.wakeW = -1
		s.mu.Unlock()

		if fd >= 0 {
			s.err = unix.Close(fd)
		}
		if wakeR >= 0 {
			_ = unix.Close(wakeR)
		}
		if wakeW >= 0 {
			_ = unix.Close(wakeW)
		}
		if s.onClose != nil {
			s.onClose()
		}
	})
	return s.err
}

// loadIap2Mfi builds the iAP2 MFi authenticator from the offline assets.
func loadIap2Mfi(pkcs8, cert []byte) (iap2.MfiAuthenticator, error) {
	return iap2.LoadLocalMfi(pkcs8, cert)
}

// airplayMfiAdapter adapts the iap2 authenticator to the airplay interface.
type airplayMfiAdapter struct{ inner iap2.MfiAuthenticator }

func (a airplayMfiAdapter) ProtocolMajor() int { return 3 }

func (a airplayMfiAdapter) ReadCertificate(max int) ([]byte, error) {
	return a.inner.ReadCertificate(max)
}

func (a airplayMfiAdapter) SignChallenge(digest []byte) ([]byte, error) {
	return a.inner.SignChallenge(digest)
}

var _ = fmt.Sprintf
