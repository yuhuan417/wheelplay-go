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
type bluetoothSocketStream struct {
	fd   int
	once sync.Once
	err  error
}

func (s *bluetoothSocketStream) Send(data []byte) error {
	for len(data) > 0 {
		if err := s.wait(unix.POLLOUT, 5*time.Second); err != nil {
			return err
		}
		n, err := unix.Write(s.fd, data)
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
	deadline := time.Now().Add(timeout)
	buf := make([]byte, maxBytes)
	for {
		if err := s.wait(unix.POLLIN, time.Until(deadline)); err != nil {
			if err == errPollTimeout {
				return nil, nil
			}
			return nil, err
		}
		n, err := unix.Read(s.fd, buf)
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

func (s *bluetoothSocketStream) wait(events int16, timeout time.Duration) error {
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
		fds := []unix.PollFd{{Fd: int32(s.fd), Events: events}}
		_, err := unix.Poll(fds, ms)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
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
	s.once.Do(func() { s.err = unix.Close(s.fd) })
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
