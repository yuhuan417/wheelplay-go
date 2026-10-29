package airplay

import (
	"encoding/binary"
	"net"
	"sync"
	"time"
)

// NtpClock implements the accessory-driven media clock sync (NtpClock.kt).
//
// Packet format (32 bytes): [0]=0x80, [1]=payload type (210 request /
// 211 response), [2..4)=u16 BE 7, then three 8-byte BE NTP64 timestamps at
// offsets 8 (originate/T1), 16 (receive/T2), 24 (transmit/T3).
const (
	ntpPacketBytes  = 32
	ntpPtRequest    = 210
	ntpPtResponse   = 211
	ntpOriginateOff = 8
	ntpReceiveOff   = 16
	ntpTransmitOff  = 24
)

const (
	ntpRequestInterval = 1 * time.Second
	ntpStepThresholdNs = int64(0.128 * 1e9)
	ntpSlewGain        = 1.0 / 8.0
	ntpDelayWindow     = 8
)

var processStart = time.Now()

func monotonicNanos() int64 { return time.Since(processStart).Nanoseconds() }

// NtpClock keeps the accessory clock aligned with the phone's media clock.
// offsetNs maps the monotonic clock into the phone's NTP domain.
type NtpClock struct {
	conn *net.UDPConn

	mu        sync.Mutex
	offsetNs  int64
	synced    bool
	pendingT1 uint64
	rtts      [ntpDelayWindow]float64
	rttIdx    int

	closeOnce sync.Once
	closed    chan struct{}
}

// NewNtpClock binds the timing UDP socket, seeded from the wall clock so
// timestamps are sane before the first sync.
func NewNtpClock() (*NtpClock, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified})
	if err != nil {
		return nil, err
	}
	const ntpEpochOffsetNs = int64(2_208_988_800) * 1e9 // 1900→1970
	now := time.Now()
	c := &NtpClock{
		conn:     conn,
		closed:   make(chan struct{}),
		offsetNs: now.UnixNano() + ntpEpochOffsetNs - monotonicNanos(),
	}
	return c, nil
}

// Port returns the bound UDP port.
func (c *NtpClock) Port() int {
	if addr, ok := c.conn.LocalAddr().(*net.UDPAddr); ok {
		return addr.Port
	}
	return 0
}

// Start launches the responder and the 1 Hz requester toward the phone.
func (c *NtpClock) Start(peer *net.UDPAddr) {
	go c.receiveLoop()
	go c.requestLoop(peer)
}

func (c *NtpClock) receiveLoop() {
	buf := make([]byte, 2048)
	for {
		n, from, err := c.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n != ntpPacketBytes {
			continue
		}
		packet := buf[:n]
		switch packet[1] {
		case ntpPtRequest:
			t2 := c.nowNtp()
			resp := make([]byte, ntpPacketBytes)
			resp[0] = 0x80
			resp[1] = ntpPtResponse
			binary.BigEndian.PutUint16(resp[2:4], 7)
			copy(resp[ntpOriginateOff:], packet[ntpOriginateOff:ntpOriginateOff+8])
			binary.BigEndian.PutUint64(resp[ntpReceiveOff:], t2)
			binary.BigEndian.PutUint64(resp[ntpTransmitOff:], c.nowNtp())
			_, _ = c.conn.WriteToUDP(resp, from)
		case ntpPtResponse:
			t1 := binary.BigEndian.Uint64(packet[ntpOriginateOff:])
			t2 := binary.BigEndian.Uint64(packet[ntpReceiveOff:])
			t3 := binary.BigEndian.Uint64(packet[ntpTransmitOff:])
			c.applySample(t1, t2, t3)
		}
	}
}

func (c *NtpClock) requestLoop(peer *net.UDPAddr) {
	ticker := time.NewTicker(ntpRequestInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-ticker.C:
			req := make([]byte, ntpPacketBytes)
			req[0] = 0x80
			req[1] = ntpPtRequest
			binary.BigEndian.PutUint16(req[2:4], 7)
			t1 := c.nowNtp()
			binary.BigEndian.PutUint64(req[ntpOriginateOff:], t1)
			c.mu.Lock()
			c.pendingT1 = t1
			c.mu.Unlock()
			_, _ = c.conn.WriteToUDP(req, peer)
		}
	}
}

// applySample implements the delay-window gate, stepping above 128 ms and
// slewing at 1/8 otherwise (NtpClock.kt).
func (c *NtpClock) applySample(t1, t2, t3 uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pendingT1 != 0 && t1 != c.pendingT1 {
		return
	}
	t4Nanos := monotonicNanos() + c.offsetNs
	t1ns := ntp64ToNanos(t1)
	t2ns := ntp64ToNanos(t2)
	t3ns := ntp64ToNanos(t3)
	delta := ((t2ns - t1ns) + (t3ns - t4Nanos)) / 2
	rtt := float64((t4Nanos - t1ns) - (t3ns - t2ns))
	if rtt < 0 {
		return
	}
	// Accept only when this sample's RTT is not worse than any recent one.
	for i := 0; i < ntpDelayWindow; i++ {
		if c.rtts[i] > 0 && rtt > c.rtts[i] {
			return
		}
	}
	c.rtts[c.rttIdx] = rtt
	c.rttIdx = (c.rttIdx + 1) % ntpDelayWindow

	if !c.synced || abs64(delta) > ntpStepThresholdNs {
		c.offsetNs += delta
		c.synced = true
	} else {
		c.offsetNs += int64(float64(delta) * ntpSlewGain)
	}
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// nowNtp returns "now" in the phone's NTP domain.
func (c *NtpClock) nowNtp() uint64 {
	c.mu.Lock()
	offset := c.offsetNs
	c.mu.Unlock()
	return nanosToNtp64(monotonicNanos() + offset)
}

// SyncedNtp exposes the current synced time for /feedback.
func (c *NtpClock) SyncedNtp() uint64 { return c.nowNtp() }

// IsSynced reports whether any sample has been applied.
func (c *NtpClock) IsSynced() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.synced
}

// ntp64ToNanos converts an unsigned NTP64 value to nanos.
func ntp64ToNanos(v uint64) int64 {
	secs := v >> 32
	frac := v & 0xFFFFFFFF
	return int64(secs)*1e9 + int64(frac*1e9>>32)
}

func nanosToNtp64(nanos int64) uint64 {
	secs := uint64(nanos / 1e9)
	frac := uint64(uint64(nanos%1e9) << 32 / 1e9)
	return secs<<32 | frac
}

// Close shuts the clock down.
func (c *NtpClock) Close() {
	c.closeOnce.Do(func() {
		close(c.closed)
		_ = c.conn.Close()
	})
}
