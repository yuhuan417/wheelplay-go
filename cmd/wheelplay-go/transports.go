package main

import (
	"fmt"
	"net"
	"os"
	"time"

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
