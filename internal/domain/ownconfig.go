package domain

import (
	"fmt"
	"regexp"
	"strings"
)

// OwnDomainConfig is the DNSPod (Tencent Cloud) zone record used for the
// Tesla-compatible HTTPS endpoint and its Let's Encrypt certificate
// (OwnDomainConfig.kt).
//
// Zone is the domain managed in DNSPod (example.com) and Record is the host
// inside it (car, or @/empty for the apex); together they form Domain.
type OwnDomainConfig struct {
	Enabled   bool   `json:"enabled"`
	Zone      string `json:"zone"`
	Record    string `json:"record"`
	SecretID  string `json:"secretId"`
	SecretKey string `json:"secretKey"`
	Email     string `json:"email"`
}

// RecordHost is the host part sent to DNSPod: @ for the apex.
func (c *OwnDomainConfig) RecordHost() string {
	host := strings.ToLower(strings.TrimSpace(c.Record))
	if host == "" {
		return "@"
	}
	return host
}

// ChallengeHost is the TXT record name used for the ACME DNS-01 challenge.
func (c *OwnDomainConfig) ChallengeHost() string {
	host := c.RecordHost()
	if host == "@" {
		return "_acme-challenge"
	}
	return "_acme-challenge." + host
}

// Domain is the FQDN the certificate is issued for.
func (c *OwnDomainConfig) Domain() string {
	zone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.Zone)), ".")
	if zone == "" {
		return ""
	}
	host := c.RecordHost()
	if host == "@" {
		return zone
	}
	return strings.ToLower(host) + "." + zone
}

// Each field validates on its own so a half-filled configuration can be
// stored; an empty field is a missing piece, not a format error.
var (
	zonePattern   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	recordPattern = regexp.MustCompile(`^[A-Za-z0-9@]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	secretPattern = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)
	emailPattern  = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
)

// ZoneError validates only the main domain.
func (c *OwnDomainConfig) ZoneError() error {
	zone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.Zone)), ".")
	if zone != "" && !zonePattern.MatchString(zone) {
		return fmt.Errorf("域名格式不对，请填写 DNSPod 中托管的主域名，例如 example.com")
	}
	return nil
}

// RecordError validates only the host record.
func (c *OwnDomainConfig) RecordError() error {
	host := c.RecordHost()
	if host != "@" && !recordPattern.MatchString(host) {
		return fmt.Errorf("主机记录只能包含字母、数字、连字符；留空或 @ 表示主域名")
	}
	return nil
}

// SecretIDError validates only the SecretId format.
func (c *OwnDomainConfig) SecretIDError() error {
	if c.SecretID != "" && !secretPattern.MatchString(c.SecretID) {
		return fmt.Errorf("SecretId 格式不对，请在腾讯云访问管理控制台创建 API 密钥")
	}
	return nil
}

// SecretKeyError validates only the SecretKey format.
func (c *OwnDomainConfig) SecretKeyError() error {
	if c.SecretKey != "" && !secretPattern.MatchString(c.SecretKey) {
		return fmt.Errorf("SecretKey 格式不对，请重新复制 API 密钥")
	}
	return nil
}

// EmailError validates the optional notification address.
func (c *OwnDomainConfig) EmailError() error {
	if c.Email != "" && !emailPattern.MatchString(c.Email) {
		return fmt.Errorf("证书邮箱格式不对")
	}
	return nil
}

// MissingRequiredField names the first missing piece, or "" when complete.
func (c *OwnDomainConfig) MissingRequiredField() string {
	switch {
	case strings.TrimSpace(c.Zone) == "":
		return "请先填写 DNSPod 主域名"
	case strings.TrimSpace(c.SecretID) == "":
		return "请先填写腾讯云 SecretId"
	case strings.TrimSpace(c.SecretKey) == "":
		return "请先填写腾讯云 SecretKey"
	}
	return ""
}

// Validate applies the full OwnDomainConfig rules, used when enabling and by
// the scheduler.
func (c *OwnDomainConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if missing := c.MissingRequiredField(); missing != "" {
		return fmt.Errorf("%s（四项都填好后才能启用）", missing)
	}
	for _, err := range []error{c.ZoneError(), c.RecordError(), c.SecretIDError(), c.SecretKeyError(), c.EmailError()} {
		if err != nil {
			return err
		}
	}
	return nil
}

// Normalize trims the fields and lowercases the names, matching what the
// settings screen stores.
func (c *OwnDomainConfig) Normalize() {
	c.Zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.Zone)), ".")
	c.Record = strings.ToLower(strings.TrimSpace(c.Record))
	c.SecretID = strings.TrimSpace(c.SecretID)
	c.SecretKey = strings.TrimSpace(c.SecretKey)
	c.Email = strings.TrimSpace(c.Email)
}
