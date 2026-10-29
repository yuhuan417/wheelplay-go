package iap2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// MFi authentication over the CSM control session (Iap2MfiAuthenticationClient.kt).
const (
	maximumChallengeBytes  = 128
	maxCsmCertificateBytes = 65525
	mfiDefaultTimeout      = 30 * time.Second
)

// MfiAuthenticator abstracts the offline MFi credential
// (LocalMfiAuthenticationClient): the certificate is DER, the challenge is a
// 32-byte digest signed NONEwithECDSA and returned as raw r||s.
type MfiAuthenticator interface {
	ReadCertificate(max int) ([]byte, error)
	SignChallenge(digest []byte) ([]byte, error)
}

// LocalMfiAuth is the offline credential loaded from identity.pk8 +
// certificate.p7b.
type LocalMfiAuth struct {
	Private *ecdsa.PrivateKey
	CertDER []byte
}

// ReadCertificate returns the DER certificate.
func (m *LocalMfiAuth) ReadCertificate(max int) ([]byte, error) {
	if len(m.CertDER) > max {
		return nil, errors.New("mfi: certificate too large")
	}
	return m.CertDER, nil
}

// SignChallenge signs the 32-byte digest, converting to raw r||s.
func (m *LocalMfiAuth) SignChallenge(digest []byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errors.New("mfi: challenge digest must be 32 bytes")
	}
	r, s, err := ecdsa.Sign(randReader, m.Private, digest)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

// LoadLocalMfi parses a PKCS#8 EC key and matching DER certificate.
func LoadLocalMfi(pkcs8, certDER []byte) (*LocalMfiAuth, error) {
	key, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("mfi: bad private key: %w", err)
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("mfi: expected a P-256 EC key")
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("mfi: bad certificate: %w", err)
	}
	certPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || certPub.X.Cmp(ec.X) != 0 || certPub.Y.Cmp(ec.Y) != 0 {
		return nil, errors.New("mfi: certificate does not match the private key")
	}
	return &LocalMfiAuth{Private: ec, CertDER: append([]byte{}, certDER...)}, nil
}

// RunMfiAuthentication answers the phone's 0xAA00/0xAA02 until 0xAA05.
func RunMfiAuthentication(session *Iap2Session, mfi MfiAuthenticator, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = mfiDefaultTimeout
	}
	cert, err := mfi.ReadCertificate(maxCsmCertificateBytes)
	if err != nil {
		return err
	}
	// The accessory pushes its certificate immediately and re-sends the
	// cached copy on every 0xAA00 (Iap2MfiAuthenticationClient.run).
	if err := session.Send(MsgAuthCertificate, EncodeParameters(Parameter{ID: 0, Value: cert})); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return errors.New("iap2: mfi authentication timed out")
		}
		frame, err := session.Recv(remaining)
		if err != nil {
			return err
		}
		if frame == nil {
			return errors.New("iap2: mfi authentication timed out")
		}
		switch frame.MessageID {
		case MsgRequestAuthCertificate:
			if err := session.Send(MsgAuthCertificate, EncodeParameters(Parameter{ID: 0, Value: cert})); err != nil {
				return err
			}
		case MsgRequestAuthChallenge:
			params, perr := DecodeParameters(frame.Body)
			if perr != nil || len(params) == 0 || len(params[0].Value) < 1 || len(params[0].Value) > maximumChallengeBytes {
				return errors.New("iap2: bad mfi challenge")
			}
			challenge := params[0].Value
			sig, serr := mfi.SignChallenge(challenge)
			if serr != nil {
				return serr
			}
			if err := session.Send(MsgAuthResponse, EncodeParameters(Parameter{ID: 0, Value: sig})); err != nil {
				return err
			}
		case MsgAuthSucceeded:
			return nil
		case MsgAuthFailed:
			return errors.New("iap2: mfi authentication failed")
		default:
			return fmt.Errorf("iap2: unexpected message %#x during mfi authentication", frame.MessageID)
		}
	}
}

// RawECDSASig converts r,s to the 64-byte raw form (helper for callers that
// hold DER signatures).
func RawECDSASig(r, s *big.Int) []byte {
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}
