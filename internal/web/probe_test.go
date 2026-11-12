package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wheelplay-go/internal/probe"
)

func probeServer(t *testing.T) (*Server, *int64) {
	t.Helper()
	session := NewSession(nil, 1280, 720)
	server := NewServer(session, false)
	counter := new(int64)
	server.SetProbeCounter(counter)
	return server, counter
}

func TestConnmanCheckIsAnsweredByHost(t *testing.T) {
	server, counter := probeServer(t)
	req := httptest.NewRequest(http.MethodGet, "http://connman.vn.cloud.tesla.cn/online/status.html", nil)
	req.Host = "connman.vn.cloud.tesla.cn:80"
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status: %d", rec.Code)
	}
	if got := rec.Header().Get(probe.StatusHeader); got != probe.StatusHeaderValue {
		t.Fatalf("X-ConnMan-Status: %q", got)
	}
	if got := rec.Header().Get(probe.CacheHeader); got != probe.CacheHeaderValue {
		t.Fatalf("X-Cache: %q", got)
	}
	if rec.Body.Len() != 46 {
		t.Fatalf("body length: %d", rec.Body.Len())
	}
	if *counter != 1 {
		t.Fatalf("counter: %d", *counter)
	}
}

func TestEveryCheckNameGetsTheRightBody(t *testing.T) {
	server, _ := probeServer(t)
	for _, host := range probe.Hosts() {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/anything", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status: %d", host, rec.Code)
		}
		if host == probe.ChromiumHost {
			if !strings.Contains(rec.Body.String(), "online") {
				t.Fatalf("%s body: %q", host, rec.Body.String())
			}
			continue
		}
		if rec.Body.Len() == 0 {
			t.Fatalf("%s: empty body", host)
		}
	}
}

func TestChromiumGenerate204IsEmpty(t *testing.T) {
	server, _ := probeServer(t)
	req := httptest.NewRequest(http.MethodGet, "http://connectivitycheck.gstatic.com/generate_204", nil)
	req.Host = "connectivitycheck.gstatic.com"
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status: %d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("204 must have an empty body")
	}
}

func TestStatusPathFallbackAndNormalPages(t *testing.T) {
	server, counter := probeServer(t)

	req := httptest.NewRequest(http.MethodGet, "http://6.6.6.6/online/status.html", nil)
	req.Host = "6.6.6.6:80"
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get(probe.StatusHeader) != "online" {
		t.Fatalf("IP fallback: %d %q", rec.Code, rec.Header().Get(probe.StatusHeader))
	}

	req = httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Host = "example.com"
	rec = httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("normal page status: %d", rec.Code)
	}
	if rec.Header().Get(probe.StatusHeader) != "" {
		t.Fatal("normal pages must not carry the probe header")
	}
	if *counter != 1 {
		t.Fatalf("only the check must be counted, got %d", *counter)
	}
}

func TestProbeAnswerIgnoresMethod(t *testing.T) {
	server, _ := probeServer(t)
	req := httptest.NewRequest(http.MethodPost, "http://www.qq.com/", nil)
	req.Host = "www.qq.com"
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status: %d", rec.Code)
	}
	if body, _ := io.ReadAll(rec.Body); !strings.Contains(string(body), "online") {
		t.Fatalf("body: %q", body)
	}
}
