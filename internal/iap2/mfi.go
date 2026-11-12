package iap2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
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
	CertDER []byte // original MFi certificate payload (DER certificate or PKCS#7 bundle)
}

// ReadCertificate returns the certificate payload unchanged for the wire protocol.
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

// LoadLocalMfi parses a PKCS#8 EC key and verifies it against a DER or PKCS#7 certificate.
// It retains the original certificate bytes because MFiSAP sends the provisioned .p7b payload.
func LoadLocalMfi(pkcs8, certDER []byte) (*LocalMfiAuth, error) {
	key, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("mfi: bad private key: %w", err)
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("mfi: expected a P-256 EC key")
	}
	certs, err := parseMfiCertificates(certDER)
	if err != nil {
		return nil, fmt.Errorf("mfi: bad certificate: %w", err)
	}
	matched := false
	for _, cert := range certs {
		certPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if ok && certPub.X.Cmp(ec.X) == 0 && certPub.Y.Cmp(ec.Y) == 0 {
			matched = true
			break
		}
	}
	if !matched {
		return nil, errors.New("mfi: certificate does not match the private key")
	}
	return &LocalMfiAuth{Private: ec, CertDER: append([]byte{}, certDER...)}, nil
}

var (
	pkcs7SignedDataOID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
)

func parseMfiCertificates(data []byte) ([]*x509.Certificate, error) {
	if cert, err := x509.ParseCertificate(data); err == nil {
		return []*x509.Certificate{cert}, nil
	}
	type contentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}
	var info contentInfo
	if rest, err := asn1.Unmarshal(data, &info); err != nil || len(rest) != 0 ||
		!info.ContentType.Equal(pkcs7SignedDataOID) || info.Content.Class != 2 || info.Content.Tag != 0 {
		return nil, errors.New("unsupported certificate encoding")
	}
	type signedData struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		ContentInfo      asn1.RawValue
		Certificates     asn1.RawValue `asn1:"optional,tag:0"`
		SignerInfos      asn1.RawValue
	}
	var signed signedData
	if rest, err := asn1.Unmarshal(info.Content.Bytes, &signed); err != nil || len(rest) != 0 {
		return nil, errors.New("invalid PKCS#7 signed data")
	}
	if signed.Certificates.Class != 2 || signed.Certificates.Tag != 0 {
		return nil, errors.New("PKCS#7 bundle contains no certificates")
	}
	var certs []*x509.Certificate
	remaining := signed.Certificates.Bytes
	for len(remaining) > 0 {
		var raw asn1.RawValue
		next, err := asn1.Unmarshal(remaining, &raw)
		if err != nil || len(next) == len(remaining) {
			return nil, errors.New("invalid certificate in PKCS#7 bundle")
		}
		cert, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
		remaining = next
	}
	if len(certs) == 0 {
		return nil, errors.New("PKCS#7 bundle contains no certificates")
	}
	return certs, nil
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
			// PlayPort answers the phone's explicit certificate request; an
			// unsolicited 0xAA01 can make iOS reject the authentication flow.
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
