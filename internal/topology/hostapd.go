package topology

import (
	"os"
	"strconv"
	"strings"
)

// APIdentity is the hotspot identity read from the hostapd configuration —
// this is what 0x5703/0x4301 hands to the iPhone.
type APIdentity struct {
	SSID       string
	Passphrase string
	Channel    int
}

// ReadHostapdIdentity parses the ssid/wpa_passphrase/channel from a
// hostapd.conf.
func ReadHostapdIdentity(path string) (APIdentity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return APIdentity{}, err
	}
	id := APIdentity{Channel: 0}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		switch strings.TrimSpace(key) {
		case "ssid":
			id.SSID = strings.TrimSpace(value)
		case "wpa_passphrase":
			id.Passphrase = strings.TrimSpace(value)
		case "channel":
			if ch, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
				id.Channel = ch
			}
		}
	}
	if id.SSID == "" {
		return APIdentity{}, os.ErrInvalid
	}
	return id, nil
}
