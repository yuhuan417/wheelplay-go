package probe

import (
	"bytes"
	"strings"
	"testing"
)

func TestConnmanAnswerCarriesStatusAndCacheHeaders(t *testing.T) {
	answer, ok := HTTPAnswer("connman.vn.cloud.tesla.cn:80", "/online/status.html")
	if !ok {
		t.Fatal("connman probe must be answered")
	}
	if answer.Status != 200 || !answer.Connman {
		t.Fatalf("answer: %+v", answer)
	}
	if len(answer.Body) != 46 {
		t.Fatalf("body must be the 46-byte production page, got %d", len(answer.Body))
	}
	if !bytes.Equal(answer.Body, ConnmanStatusBody) {
		t.Fatal("body mismatch")
	}
}

func TestEveryProbeNameIsAnswered(t *testing.T) {
	for _, host := range Hosts() {
		path := "/"
		if host == AppleHost {
			path = ApplePath
		}
		answer, ok := HTTPAnswer(host, path)
		if !ok {
			t.Fatalf("%s must be answered", host)
		}
		if host == ChromiumHost {
			if answer.Status != 204 {
				t.Fatalf("chromium path: %+v", answer)
			}
			continue
		}
		if host == AppleHost {
			if answer.Status != 503 || len(answer.Body) != 0 {
				t.Fatalf("Apple response: %+v", answer)
			}
			continue
		}
		if answer.Status != 200 || len(answer.Body) == 0 {
			t.Fatalf("%s: %+v", host, answer)
		}
	}
	if len(Hosts()) != 9 {
		t.Fatalf("expected nine names, got %d", len(Hosts()))
	}
}

func TestExtraNamesGetTheOnlinePage(t *testing.T) {
	for _, host := range ExtraProbeHosts {
		answer, ok := HTTPAnswer(host, "/anything")
		if !ok {
			t.Fatalf("%s must be answered", host)
		}
		if answer.Connman {
			t.Fatalf("%s must not get the ConnMan headers", host)
		}
		if !bytes.Equal(answer.Body, OnlineBody) {
			t.Fatalf("%s body: %q", host, answer.Body)
		}
	}
}

func TestChromiumHostAlwaysGetsAnEmpty204(t *testing.T) {
	for _, path := range []string{"/generate_204", "/gen_204", "/generate_204?x=1", "/anything"} {
		answer, ok := HTTPAnswer("ConnectivityCheck.GStatic.com.", path)
		if !ok {
			t.Fatalf("%s must be answered", path)
		}
		if answer.Status != 204 || len(answer.Body) != 0 {
			t.Fatalf("%s: %+v", path, answer)
		}
	}
}

func TestAppleHotspotCheckReportsNoInternet(t *testing.T) {
	answer, ok := HTTPAnswer(AppleHost, ApplePath+"?x=1")
	if !ok || answer.Status != 503 || len(answer.Body) != 0 {
		t.Fatalf("Apple hotspot response: %+v %v", answer, ok)
	}
	if _, ok := HTTPAnswer(AppleHost, "/other"); ok {
		t.Fatal("unrelated Apple paths must not be intercepted")
	}
	if !IsProbeHost("connectivitycheck.gstatic.com") {
		t.Fatal("Chromium connectivity check must remain locally handled")
	}
}

func TestStatusPathFallbackForIPAccess(t *testing.T) {
	answer, ok := HTTPAnswer("6.6.6.6:80", StatusPath)
	if !ok || !answer.Connman {
		t.Fatalf("status path fallback: %+v %v", answer, ok)
	}
	if _, ok := HTTPAnswer("6.6.6.6:80", "/"); ok {
		t.Fatal("normal page hit must not be intercepted")
	}
	if _, ok := HTTPAnswer("example.com", "/stream"); ok {
		t.Fatal("normal page hit must not be intercepted")
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"WWW.BAIDU.CN:80":          "www.baidu.cn",
		"www.qq.com.":              "www.qq.com",
		" captive.apple.com:8080 ": "captive.apple.com",
		"":                         "",
	}
	for in, want := range cases {
		if got := NormalizeHost(in); got != want {
			t.Fatalf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestProbeHostLookupIsCaseAndDotInsensitive(t *testing.T) {
	if !IsProbeHost("WWW.TESLA.CN.") {
		t.Fatal("names must match case and trailing dot insensitively")
	}
	if IsProbeHost("www.tesla.com") {
		t.Fatal("unrelated name must not match")
	}
	if !strings.Contains(string(ConnmanStatusBody), "</html>") {
		t.Fatal("body sanity")
	}
}
