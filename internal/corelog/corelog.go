// Package corelog filters routine status output while preserving actionable errors.
package corelog

import (
	"bytes"
	"io"
	"strings"
)

var errorMarkers = []string{
	"fatal", "error:", " error ", "error=", "failed", "failure", "timed out", "timeout",
	"refused", "rejected", "unsupported", "invalid", "resource busy", "reset by peer",
	"peer closed", "no ack", "link dead", "link closed", "control channel closed",
	"tunnel closed", "recovering wireless", "no airplay tcp", "did not start carplay",
	"did not offer carplay",
	"address already in use", "not configured", "not ready", "unavailable", "must differ",
	"must be between", "data dir:", "identity:", "http listen:", "失败", "错误",
	"超时", "拒绝", "不可用",
}

var sessionNoiseMarkers = []string{
	"post /feedback",
	"screen frames",
	"video decoder report",
}

var sessionLifecycleMarkers = []string{
	"wheelplay-go running",
	"shutting down",
	"controller:",
	"status:",
	"recovering wireless",
	"bluetooth preconnect",
	"browser ",
	"iap2 ",
	"airplay ",
	"pair-setup",
	"pair-verify",
	"auth-setup",
	"info request",
	"screen stream ",
	"event channel",
	"wireless ",
	"display size",
	"video config",
	"video recovery",
	"carplay dhcp:",
	"bonjour:",
	"renew ",
	"renew:",
	"hostapd:",
	"mfi:",
	"acme:",
}

// IsCoreError reports whether a log message describes a failure that needs attention.
func IsCoreError(message string) bool {
	lower := strings.ToLower(message)
	if strings.Contains(lower, "autherror=false") || strings.Contains(lower, "poll error: 0x20") {
		return false
	}
	for _, marker := range errorMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// IsSessionEvent reports whether a log message belongs in the persistent
// CarPlay session diagnostic log.
func IsSessionEvent(message string) bool {
	lower := strings.ToLower(strings.TrimSpace(message))
	if lower == "" {
		return false
	}
	for _, noise := range sessionNoiseMarkers {
		if strings.Contains(lower, noise) {
			return false
		}
	}
	if IsCoreError(message) {
		return true
	}
	for _, marker := range sessionLifecycleMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// Writer forwards only core-error log records to its destination.
type Writer struct{ Destination io.Writer }

func (w Writer) Write(p []byte) (int, error) {
	if IsCoreError(string(p)) && w.Destination != nil {
		if _, err := w.Destination.Write(p); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// ErrorRecord returns one trimmed record suitable for persistent diagnostics,
// or nil for routine status messages.
func ErrorRecord(message string) []byte {
	if !IsCoreError(message) {
		return nil
	}
	return bytes.TrimSpace([]byte(message))
}
