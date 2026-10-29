package airplay

import (
	"fmt"
	"strconv"
	"strings"
)

// RTSP message framing (RtspMessage.kt): HTTP/RTSP-style text headers with a
// binary body, delimited by CRLFCRLF, body length from content-length.

// ContentTypes used on the RTSP control socket.
const (
	ContentTypeBinaryPlist = "application/x-apple-binary-plist"
	ContentTypePairingTLV8 = "application/pairing+tlv8"
	ContentTypeOctetStream = "application/octet-stream"
)

// Stream type constants (AirPlaySession.kt).
const (
	StreamScreenMain    = 110
	StreamScreenCluster = 111
	StreamAudioMain     = 100
	StreamAudioAlt      = 101
	StreamAudioHQ       = 102
	StreamData          = 130
)

// Request is a parsed RTSP/HTTP request or response.
type Request struct {
	Method  string
	Path    string
	Version string
	Headers map[string]string
	Body    []byte
	// Response fields (when built as a response or when parsing one).
	Status int
}

// ParseRequest parses one complete message from buf. Returns nil when more
// data is needed. Leftover bytes handling is the caller's job.
func ParseRequest(buf []byte) (*Request, int, error) {
	headerEnd := -1
	for i := 0; i+3 < len(buf); i++ {
		if buf[i] == '\r' && buf[i+1] == '\n' && buf[i+2] == '\r' && buf[i+3] == '\n' {
			headerEnd = i
			break
		}
	}
	if headerEnd < 0 {
		return nil, 0, nil
	}
	head := string(buf[:headerEnd])
	lines := strings.Split(head, "\r\n")
	if len(lines) == 0 {
		return nil, 0, fmt.Errorf("rtsp: empty message")
	}
	req := &Request{Headers: map[string]string{}}
	first := strings.SplitN(lines[0], " ", 3)
	if len(first) == 3 {
		req.Method = first[0]
		req.Path = first[1]
		req.Version = first[2]
	} else if len(first) == 2 {
		req.Method = first[0]
		req.Path = first[1]
	} else {
		return nil, 0, fmt.Errorf("rtsp: bad request line %q", lines[0])
	}
	for _, line := range lines[1:] {
		colon := strings.Index(line, ":")
		if colon <= 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(line[:colon]))
		value := strings.TrimSpace(line[colon+1:])
		req.Headers[name] = value
	}
	contentLength := 0
	if cl, ok := req.Headers["content-length"]; ok {
		n, err := strconv.Atoi(strings.TrimSpace(cl))
		if err != nil || n < 0 {
			return nil, 0, fmt.Errorf("rtsp: bad content-length %q", cl)
		}
		contentLength = n
	}
	bodyStart := headerEnd + 4
	if len(buf) < bodyStart+contentLength {
		return nil, 0, nil
	}
	req.Body = append([]byte{}, buf[bodyStart:bodyStart+contentLength]...)
	return req, bodyStart + contentLength, nil
}

// BuildResponse formats an RTSP response echoing the request's CSeq.
func BuildResponse(req *Request, status int, statusText, contentType string, body []byte) []byte {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("%s %d %s\r\n", req.Version, status, statusText))
	if req != nil {
		if cseq, ok := req.Headers["cseq"]; ok {
			b.WriteString("CSeq: " + cseq + "\r\n")
		}
	}
	if contentType != "" {
		b.WriteString("Content-Type: " + contentType + "\r\n")
	}
	b.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(body)))
	b.WriteString("\r\n")
	out := []byte(b.String())
	out = append(out, body...)
	return out
}

// Status text table (RtspMessage.kt).
func StatusText(status int) string {
	switch status {
	case 200:
		return "OK"
	case 400:
		return "Bad Request"
	case 404:
		return "Not Found"
	case 500:
		return "Internal Server Error"
	}
	return "Unknown"
}

// EventCommand builds an outbound event-channel command frame:
// POST /command with a binary plist body (AirPlaySession.kt).
func EventCommand(cseq int, body []byte) []byte {
	var b strings.Builder
	b.WriteString("POST /command RTSP/1.0\r\n")
	b.WriteString("Content-Type: " + ContentTypeBinaryPlist + "\r\n")
	b.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(body)))
	b.WriteString(fmt.Sprintf("CSeq: %d\r\n", cseq))
	b.WriteString("\r\n")
	out := []byte(b.String())
	return append(out, body...)
}
