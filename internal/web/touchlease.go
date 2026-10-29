package web

import (
	"math"
	"sync"
	"time"

	"wheelplay-go/internal/airplay"
)

// TouchLease guards the single touch-controlling browser and forwards
// contacts to the AirPlay session (TouchLease.kt).
//
// Semantics: contacts are rebuilt into two fixed HID slots so slots do not
// shift when the first of two fingers lifts; a held touch is force-released
// after 1500 ms without traffic (the server watchdog calls Expire).
type TouchLease struct {
	mu        sync.Mutex
	owner     any
	lastTouch time.Time
	pressed   bool
	delegate  func([]airplay.Contact) bool
}

// SetDelegate installs the AirPlay touch sender.
func (t *TouchLease) SetDelegate(fn func([]airplay.Contact) bool) {
	t.mu.Lock()
	t.delegate = fn
	t.mu.Unlock()
}

// Claim grants the lease to client when free (or already owned).
func (t *TouchLease) Claim(client any) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.owner == nil || t.owner == client {
		t.owner = client
		return true
	}
	return false
}

// HasOwner reports whether any browser holds the lease.
func (t *TouchLease) HasOwner() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.owner != nil
}

// OwnerIs reports whether client holds the lease.
func (t *TouchLease) OwnerIs(client any) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.owner == client
}

// Touch validates and forwards one contact frame.
func (t *TouchLease) Touch(client any, contacts []Contact, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.owner != client || len(contacts) > 2 {
		return false
	}
	seen := map[int]bool{}
	for _, c := range contacts {
		if math.IsNaN(c.X) || math.IsInf(c.X, 0) || math.IsNaN(c.Y) || math.IsInf(c.Y, 0) {
			return false
		}
		if c.X < 0 || c.X > 1 || c.Y < 0 || c.Y > 1 {
			return false
		}
		if c.ID < 0 || c.ID > 1 || seen[c.ID] {
			return false
		}
		seen[c.ID] = true
	}
	full := make([]airplay.Contact, 2)
	for id := 0; id < 2; id++ {
		full[id] = airplay.Contact{ID: id}
	}
	for _, c := range contacts {
		full[c.ID] = airplay.Contact{ID: c.ID, X: c.X, Y: c.Y, Down: c.Down}
	}
	accepted := false
	if t.delegate != nil {
		accepted = t.delegate(full)
	}
	pressed := accepted && (full[0].Down || full[1].Down)
	t.pressed = pressed
	t.lastTouch = now
	return accepted
}

// Expire force-releases held fingers after the timeout (1500 ms).
func (t *TouchLease) Expire(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.pressed && now.Sub(t.lastTouch) > 1500*time.Millisecond {
		t.releaseLocked()
	}
}

// Drop releases the lease when the owning browser disconnects.
func (t *TouchLease) Drop(client any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.owner == client {
		t.releaseLocked()
		t.owner = nil
	}
}

func (t *TouchLease) releaseLocked() {
	if t.delegate != nil {
		_ = t.delegate([]airplay.Contact{})
	}
	t.pressed = false
}

// Contact is one browser touch contact with normalized coordinates.
type Contact struct {
	ID   int     `json:"id"`
	X    float64 `json:"x"`
	Y    float64 `json:"y"`
	Down bool    `json:"down"`
}
