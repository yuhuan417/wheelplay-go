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
	"peer closed", "no ack", "link dead",
	"address already in use", "not configured", "not ready", "unavailable", "must differ",
	"must be between", "data dir:", "identity:", "http listen:", "失败", "错误",
	"超时", "拒绝", "不可用",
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
