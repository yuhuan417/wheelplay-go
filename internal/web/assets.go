package web

import (
	"embed"
	"strings"
)

// Static assets served to the car browser. They are the WheelPlay car-page
// assets (index.html/app.js/style.css/browser-audio.js/audio-worklet.js)
// ported unchanged from the Android app because the WebSocket protocol v1 is
// byte-compatible with this Go server.
//
//go:embed assets/*
var assetFS embed.FS

type staticFile struct {
	data        []byte
	contentType string
}

func staticAsset(path string) (staticFile, bool) {
	name := map[string]string{
		"/":                 "assets/index.html",
		"/index.html":       "assets/index.html",
		"/app.js":           "assets/app.js",
		"/style.css":        "assets/style.css",
		"/browser-audio.js": "assets/browser-audio.js",
		"/audio-worklet.js": "assets/audio-worklet.js",
	}[path]
	if name == "" {
		return staticFile{}, false
	}
	data, err := assetFS.ReadFile(name)
	if err != nil {
		return staticFile{}, false
	}
	contentType := "application/octet-stream"
	switch {
	case strings.HasSuffix(name, ".html"):
		contentType = "text/html; charset=utf-8"
	case strings.HasSuffix(name, ".js"):
		contentType = "text/javascript; charset=utf-8"
	case strings.HasSuffix(name, ".css"):
		contentType = "text/css; charset=utf-8"
	}
	return staticFile{data: data, contentType: contentType}, true
}
