package domain

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type dnspodRequest struct {
	Action        string
	Payload       map[string]any
	Authorization string
}

// dnspodServer starts a fake Tencent Cloud endpoint. handler returns the
// "Response" object for an action.
func dnspodServer(t *testing.T, handler func(action string, payload map[string]any) any) (string, *[]dnspodRequest) {
	t.Helper()
	calls := new([]dnspodRequest)
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		call := dnspodRequest{
			Action:        r.Header.Get("X-TC-Action"),
			Payload:       payload,
			Authorization: r.Header.Get("Authorization"),
		}
		mu.Lock()
		*calls = append(*calls, call)
		mu.Unlock()
		response := handler(call.Action, payload)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"Response": response})
	}))
	t.Cleanup(server.Close)
	return server.URL, calls
}

// failingDnspod makes every call fail with an API error.
func failingDnspod(t *testing.T) string {
	t.Helper()
	endpoint, _ := dnspodServer(t, func(string, map[string]any) any {
		return map[string]any{"Error": map[string]any{
			"Code": "AuthFailure.SignatureFailure", "Message": "signature mismatch",
		}}
	})
	return endpoint
}

func testDnspodConfig() OwnDomainConfig {
	return OwnDomainConfig{
		Enabled: true, Zone: "example.com", Record: "car",
		SecretID: "AKIDabcdefghijklmn", SecretKey: "abcdefghijklmnopqrst",
	}
}

func withEndpoint(t *testing.T, endpoint string) {
	t.Helper()
	saved := TencentCloudEndpoint
	TencentCloudEndpoint = endpoint
	t.Cleanup(func() { TencentCloudEndpoint = saved })
}

func TestTencentAuthorizationShape(t *testing.T) {
	timestamp := int64(1551113065)
	payload := []byte(`{"Domain":"example.com"}`)
	auth := TencentAuthorization("AKIDabcdefghijklmn", "abcdefghijklmnopqrst", TencentCloudHost, timestamp, payload)
	date := time.Unix(timestamp, 0).UTC().Format("2006-01-02")
	wantPrefix := "TC3-HMAC-SHA256 Credential=AKIDabcdefghijklmn/" + date + "/dnspod/tc3_request, " +
		"SignedHeaders=content-type;host, Signature="
	if !strings.HasPrefix(auth, wantPrefix) {
		t.Fatalf("authorization: %s", auth)
	}
	signature := strings.TrimPrefix(auth, wantPrefix)
	if len(signature) != 64 || strings.Trim(signature, "0123456789abcdef") != "" {
		t.Fatalf("signature must be hex sha256: %q", signature)
	}
	// Cross-checked against an independent implementation of TC3.
	if signature != "4aa40074a2c3140bf1a12dbaa2a6903726ab3610bdbc980d9c1f27a771cbf155" {
		t.Fatalf("signature: %s", signature)
	}
	// Deterministic for the same input, different for a different payload.
	if again := TencentAuthorization("AKIDabcdefghijklmn", "abcdefghijklmnopqrst", TencentCloudHost, timestamp, payload); again != auth {
		t.Fatal("signing must be deterministic")
	}
	if other := TencentAuthorization("AKIDabcdefghijklmn", "abcdefghijklmnopqrst", TencentCloudHost, timestamp, []byte(`{"Domain":"x"}`)); other == auth {
		t.Fatal("payload must be signed")
	}

	canonical := TencentCanonicalRequest(TencentCloudHost, payload)
	for _, marker := range []string{
		"POST\n/\n\n", "content-type:application/json; charset=utf-8",
		"host:dnspod.tencentcloudapi.com", "content-type;host", sha256Hex(payload),
	} {
		if !strings.Contains(canonical, marker) {
			t.Fatalf("canonical request missing %q:\n%s", marker, canonical)
		}
	}
}

func TestDnspodUpdateAddressCreatesRecord(t *testing.T) {
	endpoint, calls := dnspodServer(t, func(action string, payload map[string]any) any {
		switch action {
		case "DescribeRecordList":
			return map[string]any{"RecordList": []any{}}
		case "CreateRecord":
			return map[string]any{"RecordId": 42}
		}
		t.Errorf("unexpected action %s", action)
		return map[string]any{}
	})
	withEndpoint(t, endpoint)

	if err := DnspodUpdateAddress(http.DefaultClient, testDnspodConfig(), "6.6.6.6"); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 2 {
		t.Fatalf("calls: %+v", *calls)
	}
	create := (*calls)[1]
	if create.Action != "CreateRecord" {
		t.Fatalf("action: %s", create.Action)
	}
	for key, want := range map[string]any{
		"Domain": "example.com", "SubDomain": "car", "RecordType": "A",
		"RecordLine": "默认", "Value": "6.6.6.6", "TTL": float64(600),
	} {
		if create.Payload[key] != want {
			t.Fatalf("%s: %v, want %v", key, create.Payload[key], want)
		}
	}
	if !strings.Contains(create.Authorization, "Signature=") {
		t.Fatal("request must be signed")
	}
}

func TestDnspodUpdateAddressSkipsIdenticalValue(t *testing.T) {
	endpoint, calls := dnspodServer(t, func(action string, payload map[string]any) any {
		if action != "DescribeRecordList" {
			t.Errorf("unexpected action %s", action)
		}
		return map[string]any{"RecordList": []any{
			map[string]any{"RecordId": 7, "Value": "6.6.6.6"},
		}}
	})
	withEndpoint(t, endpoint)

	if err := DnspodUpdateAddress(http.DefaultClient, testDnspodConfig(), "6.6.6.6"); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 {
		t.Fatalf("an unchanged record must not be written: %+v", *calls)
	}
}

func TestDnspodUpdateAddressModifiesExisting(t *testing.T) {
	endpoint, calls := dnspodServer(t, func(action string, payload map[string]any) any {
		switch action {
		case "DescribeRecordList":
			return map[string]any{"RecordList": []any{
				map[string]any{"RecordId": 7, "Value": "10.0.0.2"},
			}}
		case "ModifyRecord":
			return map[string]any{"RecordId": 7}
		}
		t.Errorf("unexpected action %s", action)
		return map[string]any{}
	})
	withEndpoint(t, endpoint)

	if err := DnspodUpdateAddress(http.DefaultClient, testDnspodConfig(), "6.6.6.6"); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 2 || (*calls)[1].Action != "ModifyRecord" {
		t.Fatalf("calls: %+v", *calls)
	}
	if got := (*calls)[1].Payload["RecordId"]; got != float64(7) {
		t.Fatalf("record id: %v", got)
	}
}

func TestDnspodSetChallengeTxtReplacesStaleValue(t *testing.T) {
	endpoint, calls := dnspodServer(t, func(action string, payload map[string]any) any {
		switch action {
		case "DescribeRecordList":
			if payload["SubDomain"] != "_acme-challenge.car" || payload["RecordType"] != "TXT" {
				t.Errorf("challenge lookup: %+v", payload)
			}
			return map[string]any{"RecordList": []any{
				map[string]any{"RecordId": 1, "Value": "stale"},
				map[string]any{"RecordId": 2, "Value": "fresh"},
			}}
		case "DeleteRecord":
			return map[string]any{}
		case "CreateRecord":
			t.Error("an already published value must not be created twice")
		}
		return map[string]any{}
	})
	withEndpoint(t, endpoint)

	if err := DnspodSetChallengeTXT(http.DefaultClient, testDnspodConfig(), "fresh"); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 2 || (*calls)[1].Action != "DeleteRecord" {
		t.Fatalf("calls: %+v", *calls)
	}
	if got := (*calls)[1].Payload["RecordId"]; got != float64(1) {
		t.Fatalf("stale record: %v", got)
	}
}

func TestDnspodSetChallengeTxtCreatesWhenMissing(t *testing.T) {
	endpoint, calls := dnspodServer(t, func(action string, payload map[string]any) any {
		switch action {
		case "DescribeRecordList":
			return map[string]any{"RecordList": []any{}}
		case "CreateRecord":
			return map[string]any{"RecordId": 9}
		}
		return map[string]any{}
	})
	withEndpoint(t, endpoint)

	if err := DnspodSetChallengeTXT(http.DefaultClient, testDnspodConfig(), "fresh"); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 2 {
		t.Fatalf("calls: %+v", *calls)
	}
	create := (*calls)[1]
	if create.Action != "CreateRecord" || create.Payload["RecordType"] != "TXT" ||
		create.Payload["Value"] != "fresh" || create.Payload["TTL"] != float64(600) {
		t.Fatalf("create: %+v", create)
	}
}

func TestDnspodClearChallengeTxtDeletesEveryRecord(t *testing.T) {
	endpoint, calls := dnspodServer(t, func(action string, payload map[string]any) any {
		switch action {
		case "DescribeRecordList":
			return map[string]any{"RecordList": []any{
				map[string]any{"RecordId": 1, "Value": "a"},
				map[string]any{"RecordId": 2, "Value": "b"},
			}}
		case "DeleteRecord":
			return map[string]any{}
		}
		return map[string]any{}
	})
	withEndpoint(t, endpoint)

	if err := DnspodClearChallengeTXT(http.DefaultClient, testDnspodConfig()); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 3 {
		t.Fatalf("calls: %+v", *calls)
	}
}

func TestDnspodErrorIsSurfaced(t *testing.T) {
	endpoint, _ := dnspodServer(t, func(string, map[string]any) any {
		return map[string]any{"Error": map[string]any{
			"Code": "AuthFailure.SignatureFailure", "Message": "signature mismatch",
		}}
	})
	withEndpoint(t, endpoint)

	err := DnspodUpdateAddress(http.DefaultClient, testDnspodConfig(), "6.6.6.6")
	if err == nil || !strings.Contains(err.Error(), "AuthFailure.SignatureFailure") {
		t.Fatalf("error: %v", err)
	}
}

func TestDnspodRequiresZone(t *testing.T) {
	if err := DnspodUpdateAddress(http.DefaultClient, OwnDomainConfig{}, "6.6.6.6"); err == nil {
		t.Fatal("an empty zone must be rejected before calling the API")
	}
}
