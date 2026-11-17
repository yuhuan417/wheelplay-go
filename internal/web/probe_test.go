package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTeslaAndChromiumChecksUseNormalRouting(t *testing.T) {
	server := NewServer(NewSession(nil, 1280, 720), false)
	for _, target := range []string{
		"http://connman.vn.cloud.tesla.cn/online/status.html",
		"http://connectivitycheck.gstatic.com/generate_204",
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s response: %d %q", target, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-ConnMan-Status") != "" || rec.Header().Get("X-Cache") != "" {
			t.Fatalf("%s was given a synthetic probe response", target)
		}
	}
}
