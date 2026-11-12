package domain

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Tencent Cloud API 3.0 signing (TencentCloudApi.kt).
//
// The app builds and runs offline, so no SDK is used: the canonical request,
// the string to sign and the signing key chain are implemented here. Secrets
// never reach the log.
const (
	// TencentCloudHost is the DNSPod API endpoint host.
	TencentCloudHost = "dnspod.tencentcloudapi.com"

	tencentCloudService       = "dnspod"
	tencentCloudVersion       = "2021-03-23"
	tencentCloudAlgorithm     = "TC3-HMAC-SHA256"
	tencentCloudContentType   = "application/json; charset=utf-8"
	tencentCloudSignedHeaders = "content-type;host"
)

// TencentCloudEndpoint is overridable in tests.
var TencentCloudEndpoint = "https://" + TencentCloudHost

// TencentCanonicalRequest builds the canonical request for one signed POST.
func TencentCanonicalRequest(host string, payload []byte) string {
	return "POST\n" +
		"/\n" +
		"\n" +
		"content-type:" + tencentCloudContentType + "\n" +
		"host:" + host + "\n" +
		"\n" +
		tencentCloudSignedHeaders + "\n" +
		sha256Hex(payload)
}

// TencentStringToSign builds the string to sign for one timestamp.
func TencentStringToSign(date string, timestamp int64, canonicalRequest string) string {
	return fmt.Sprintf("%s\n%d\n%s/%s/tc3_request\n%s",
		tencentCloudAlgorithm, timestamp, date, tencentCloudService, sha256Hex([]byte(canonicalRequest)))
}

// TencentSignature derives the signing key chain and signs the string.
func TencentSignature(secretKey, date, stringToSign string) string {
	secretDate := hmacSHA256([]byte("TC3"+secretKey), date)
	secretService := hmacSHA256(secretDate, tencentCloudService)
	secretSigning := hmacSHA256(secretService, "tc3_request")
	return hex.EncodeToString(hmacSHA256(secretSigning, stringToSign))
}

// TencentAuthorization returns the Authorization header value (split out so
// the signing can be tested without network access).
func TencentAuthorization(secretID, secretKey, host string, timestamp int64, payload []byte) string {
	date := time.Unix(timestamp, 0).UTC().Format("2006-01-02")
	canonical := TencentCanonicalRequest(host, payload)
	signature := TencentSignature(secretKey, date, TencentStringToSign(date, timestamp, canonical))
	return fmt.Sprintf("%s Credential=%s/%s/%s/tc3_request, SignedHeaders=%s, Signature=%s",
		tencentCloudAlgorithm, secretID, date, tencentCloudService, tencentCloudSignedHeaders, signature)
}

func sha256Hex(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, message string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(message))
	return mac.Sum(nil)
}

// callTencentCloud performs one signed POST and returns the response body.
// Error responses still carry a JSON reason, so a non-2xx status with an
// "Error" object is returned to the caller for parsing.
func callTencentCloud(client *http.Client, cfg OwnDomainConfig, action string, payload []byte) ([]byte, error) {
	endpoint, err := url.Parse(TencentCloudEndpoint)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	host := endpoint.Host
	timestamp := time.Now().Unix()
	req, err := http.NewRequest(http.MethodPost, endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Host = host
	req.Header.Set("Content-Type", tencentCloudContentType)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", tencentCloudVersion)
	req.Header.Set("X-TC-Timestamp", fmt.Sprintf("%d", timestamp))
	req.Header.Set("Authorization", TencentAuthorization(cfg.SecretID, cfg.SecretKey, host, timestamp, payload))
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("无法通过 HTTPS 连接 DNSPod（%v）", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if (resp.StatusCode < 200 || resp.StatusCode >= 300) && !bytes.Contains(body, []byte(`"Error"`)) {
		return body, fmt.Errorf("DNSPod HTTP %d", resp.StatusCode)
	}
	return body, nil
}
