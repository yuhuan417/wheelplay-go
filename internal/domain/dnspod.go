package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/go-acme/lego/v4/challenge/dns01"
)

// DNSPod record operations on top of the signed Tencent Cloud API
// (DnspodApi.kt). DNS-01 validation reads the TXT record from public
// resolvers, so the TTL is kept short.
const (
	dnspodTTL         = 600
	dnspodRecordA     = "A"
	dnspodRecordTXT   = "TXT"
	dnspodDefaultLine = "默认"
)

// DnspodRecord is one record returned by DescribeRecordList.
type DnspodRecord struct {
	ID    int64
	Value string
}

type dnspodEnvelope struct {
	Response struct {
		Error *struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		} `json:"Error"`
		RecordList []struct {
			RecordID int64  `json:"RecordId"`
			Value    string `json:"Value"`
		} `json:"RecordList"`
		RecordID int64 `json:"RecordId"`
	} `json:"Response"`
}

// DnspodAddressPayload builds a CreateRecord body for an A record.
func DnspodAddressPayload(zone, host, address string) map[string]any {
	return map[string]any{
		"Domain":     zone,
		"SubDomain":  host,
		"RecordType": dnspodRecordA,
		"RecordLine": dnspodDefaultLine,
		"Value":      address,
		"TTL":        dnspodTTL,
	}
}

// DnspodModifyPayload builds a ModifyRecord body for an A record.
func DnspodModifyPayload(zone, host string, recordID int64, address string) map[string]any {
	return map[string]any{
		"Domain":     zone,
		"RecordId":   recordID,
		"SubDomain":  host,
		"RecordType": dnspodRecordA,
		"RecordLine": dnspodDefaultLine,
		"Value":      address,
		"TTL":        dnspodTTL,
	}
}

// DnspodListPayload builds a DescribeRecordList body. Empty results are normal
// while the challenge record is being (re)created.
func DnspodListPayload(zone, host, recordType string) map[string]any {
	return map[string]any{
		"Domain":       zone,
		"SubDomain":    host,
		"RecordType":   recordType,
		"ErrorOnEmpty": "no",
	}
}

// DnspodTXTPayload builds a CreateRecord body for the challenge TXT record.
func DnspodTXTPayload(zone, host, value string) map[string]any {
	return map[string]any{
		"Domain":     zone,
		"SubDomain":  host,
		"RecordType": dnspodRecordTXT,
		"RecordLine": dnspodDefaultLine,
		"Value":      value,
		"TTL":        dnspodTTL,
	}
}

// DnspodDeletePayload builds a DeleteRecord body.
func DnspodDeletePayload(zone string, recordID int64) map[string]any {
	return map[string]any{
		"Domain":   zone,
		"RecordId": recordID,
	}
}

func dnspodCall(client *http.Client, cfg OwnDomainConfig, action string, payload any) (*dnspodEnvelope, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	raw, err := callTencentCloud(client, cfg, action, body)
	if err != nil {
		return nil, err
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("DNSPod 返回了无法解析的内容: %w", err)
	}
	responseRaw, ok := root["Response"]
	if !ok {
		return nil, errors.New("DNSPod 返回了无法解析的内容")
	}
	var envelope dnspodEnvelope
	if err := json.Unmarshal(responseRaw, &envelope.Response); err != nil {
		return nil, fmt.Errorf("DNSPod 返回了无法解析的内容: %w", err)
	}
	if e := envelope.Response.Error; e != nil {
		message := e.Code
		if e.Message != "" {
			message = e.Code + " " + e.Message
		}
		return nil, fmt.Errorf("DNSPod %s", message)
	}
	return &envelope, nil
}

func dnspodList(client *http.Client, cfg OwnDomainConfig, host, recordType string) ([]DnspodRecord, error) {
	envelope, err := dnspodCall(client, cfg, "DescribeRecordList", DnspodListPayload(cfg.Zone, host, recordType))
	if err != nil {
		return nil, err
	}
	records := make([]DnspodRecord, 0, len(envelope.Response.RecordList))
	for _, item := range envelope.Response.RecordList {
		if item.RecordID == 0 {
			continue
		}
		records = append(records, DnspodRecord{ID: item.RecordID, Value: item.Value})
	}
	return records, nil
}

// DnspodUpdateAddress points host.zone at address, modifying the existing A
// record when there is one and creating it otherwise.
func DnspodUpdateAddress(client *http.Client, cfg OwnDomainConfig, address string) error {
	cfg.Normalize()
	if cfg.Zone == "" {
		return errors.New("DNSPod 主域名未配置")
	}
	host := cfg.RecordHost()
	records, err := dnspodList(client, cfg, host, dnspodRecordA)
	if err != nil {
		return err
	}
	for _, record := range records {
		if record.Value == address {
			return nil
		}
	}
	if len(records) == 0 {
		if _, err := dnspodCall(client, cfg, "CreateRecord", DnspodAddressPayload(cfg.Zone, host, address)); err != nil {
			return err
		}
		return nil
	}
	if _, err := dnspodCall(client, cfg, "ModifyRecord", DnspodModifyPayload(cfg.Zone, host, records[0].ID, address)); err != nil {
		return err
	}
	return nil
}

// DnspodSetChallengeTXT publishes the DNS-01 challenge, replacing any stale
// value with the same name.
func DnspodSetChallengeTXT(client *http.Client, cfg OwnDomainConfig, value string) error {
	return dnspodSetChallengeTXT(client, cfg, cfg.ChallengeHost(), value)
}

func dnspodSetChallengeTXT(client *http.Client, cfg OwnDomainConfig, host, value string) error {
	cfg.Normalize()
	records, err := dnspodList(client, cfg, host, dnspodRecordTXT)
	if err != nil {
		return err
	}
	exists := false
	for _, record := range records {
		if record.Value == value {
			exists = true
			continue
		}
		// Best effort: a stale record that cannot be removed must not block
		// publishing the new value.
		_, _ = dnspodCall(client, cfg, "DeleteRecord", DnspodDeletePayload(cfg.Zone, record.ID))
	}
	if exists {
		return nil
	}
	_, err = dnspodCall(client, cfg, "CreateRecord", DnspodTXTPayload(cfg.Zone, host, value))
	return err
}

// DnspodClearChallengeTXT removes every TXT record at the challenge name.
func DnspodClearChallengeTXT(client *http.Client, cfg OwnDomainConfig) error {
	return dnspodClearChallengeTXT(client, cfg, cfg.ChallengeHost())
}

func dnspodClearChallengeTXT(client *http.Client, cfg OwnDomainConfig, host string) error {
	cfg.Normalize()
	records, err := dnspodList(client, cfg, host, dnspodRecordTXT)
	if err != nil {
		return err
	}
	for _, record := range records {
		_, _ = dnspodCall(client, cfg, "DeleteRecord", DnspodDeletePayload(cfg.Zone, record.ID))
	}
	return nil
}

// dnspodProvider adapts the record operations to lego's DNS-01 challenge.
// Propagation checks use public recursive nameservers (configured by the
// caller) so they do not depend on the board's own resolver.
type dnspodProvider struct {
	cfg         OwnDomainConfig
	client      *http.Client
	propagation time.Duration
}

// Present publishes the challenge TXT record.
func (p *dnspodProvider) Present(domain, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	return DnspodSetChallengeTXT(p.client, p.cfg, info.Value)
}

// CleanUp removes the challenge TXT record.
func (p *dnspodProvider) CleanUp(domain, token, keyAuth string) error {
	return DnspodClearChallengeTXT(p.client, p.cfg)
}

// Timeout reports how long lego should wait for the record to propagate.
func (p *dnspodProvider) Timeout() (time.Duration, time.Duration) {
	if p.propagation > 0 {
		return p.propagation, 5 * time.Second
	}
	return 2 * time.Minute, 5 * time.Second
}
