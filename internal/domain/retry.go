package domain

import (
	"strings"
	"time"
)

// Failure backoff (OwnDomainManager.kt): a fresh uplink usually only needs a
// moment before DNS resolves, so the first retry is one minute. DNS/connect
// failures clear up quickly and back off gently; TLS resets and ACME
// rejections usually need a network-level fix and keep the longer ladder.
const (
	RetryFirst        = 60 * time.Second
	RetryTransientMax = 10 * time.Minute
	RetryHardMax      = 30 * time.Minute
)

var transientFailureMarkers = []string{
	"resolve host",
	"unknownhost",
	"unable to resolve",
	"no address associated",
	"timed out",
	"timeout",
	"connectexception",
	"connection refused",
	"network is unreachable",
	"no route to host",
	"socketexception",
	"socket closed",
	"no such host",
	"i/o timeout",
	"connection reset",
}

// IsTransientFailure reports whether a failure is likely to clear on its own
// once the new uplink settles (DNS not ready yet, TCP just came up) rather
// than needing human intervention (TLS reset, ACME problem).
func IsTransientFailure(message string) bool {
	lower := strings.ToLower(message)
	for _, marker := range transientFailureMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// RetryDelay is the backoff for the n-th consecutive failure.
func RetryDelay(consecutiveFailures int, transient bool) time.Duration {
	steps := []time.Duration{RetryFirst, 300 * time.Second, 900 * time.Second, 1800 * time.Second}
	capDelay := RetryHardMax
	if transient {
		steps = []time.Duration{RetryFirst, 120 * time.Second, 300 * time.Second, 600 * time.Second}
		capDelay = RetryTransientMax
	}
	index := consecutiveFailures - 1
	if index < 0 {
		index = 0
	}
	if index >= len(steps) {
		index = len(steps) - 1
	}
	delay := steps[index]
	if delay > capDelay {
		return capDelay
	}
	return delay
}
