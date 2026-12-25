package corelog

import (
	"os"
	"strings"
	"sync"
	"time"
)

const defaultSessionLogMaxBytes = 512 * 1024

// SessionLog persists low-frequency CarPlay lifecycle events and core errors
// to a bounded, fsynced file so sudden power-offs and no-RTC reboots never
// erase startup/handshake diagnostics.
type SessionLog struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	file     *os.File
	size     int64
}

// OpenSessionLog opens (or creates) path for persistent session event logging,
// rotating to path+".1" once the file would exceed maxBytes.
func OpenSessionLog(path string, maxBytes int64) (*SessionLog, error) {
	if maxBytes <= 0 {
		maxBytes = defaultSessionLogMaxBytes
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	var size int64
	if stat, err := file.Stat(); err == nil {
		size = stat.Size()
	}
	return &SessionLog{
		path:     path,
		maxBytes: maxBytes,
		file:     file,
		size:     size,
	}, nil
}

// Write filters lines through IsSessionEvent, stamps them with UTC RFC3339,
// rotates when exceeding maxBytes, and fsyncs accepted records to disk.
func (s *SessionLog) Write(p []byte) (int, error) {
	if s == nil {
		return len(p), nil
	}
	lines := strings.Split(string(p), "\n")
	var entries []string
	now := time.Now().UTC().Format(time.RFC3339)
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || !IsSessionEvent(line) {
			continue
		}
		line = stripStdLogTimestamp(line)
		entries = append(entries, now+" "+line+"\n")
	}
	if len(entries) == 0 {
		return len(p), nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return len(p), nil
	}
	wrote := false
	for _, entry := range entries {
		if s.size > 0 && s.size+int64(len(entry)) > s.maxBytes {
			if err := s.rotateLocked(); err != nil {
				return 0, err
			}
		}
		n, err := s.file.WriteString(entry)
		if err != nil {
			return 0, err
		}
		s.size += int64(n)
		wrote = true
	}
	if wrote {
		if err := s.file.Sync(); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// Log records a single message into the session log.
func (s *SessionLog) Log(message string) {
	if s == nil {
		return
	}
	_, _ = s.Write([]byte(message))
}

// Close closes the underlying log file.
func (s *SessionLog) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}

func (s *SessionLog) rotateLocked() error {
	if err := s.file.Close(); err != nil {
		return err
	}
	s.file = nil
	if err := os.Rename(s.path, s.path+".1"); err != nil && !os.IsNotExist(err) {
		return err
	}
	file, err := os.OpenFile(s.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	s.file = file
	s.size = 0
	return nil
}

func stripStdLogTimestamp(line string) string {
	// Strip Go log.LstdFlags prefix: "YYYY/MM/DD HH:MM:SS ".
	if len(line) > 20 &&
		line[4] == '/' && line[7] == '/' &&
		line[10] == ' ' &&
		line[13] == ':' && line[16] == ':' &&
		line[19] == ' ' {
		return strings.TrimSpace(line[20:])
	}
	return line
}
