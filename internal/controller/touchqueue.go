package controller

import (
	"sync"

	"wheelplay-go/internal/airplay"
)

// TouchDispatchQueue coalesces consecutive move reports while all contacts
// are down, preserving press/lift order (TouchDispatchQueue.kt).
type TouchDispatchQueue struct {
	mu          sync.Mutex
	entries     [][]airplay.Contact
	established []string // signatures of drained entries
	cond        *sync.Cond
	closed      bool
}

// NewTouchDispatchQueue builds the queue.
func NewTouchDispatchQueue() *TouchDispatchQueue {
	q := &TouchDispatchQueue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// signature is the ordered contact-id list when every contact is down and
// the list is non-empty; otherwise nil (a boundary event).
func touchSignature(contacts []airplay.Contact) string {
	if len(contacts) == 0 {
		return ""
	}
	allDown := true
	ids := make([]byte, 0, len(contacts))
	for _, c := range contacts {
		if !c.Down {
			allDown = false
			break
		}
		ids = append(ids, byte('0'+c.ID))
	}
	if !allDown {
		return ""
	}
	return string(ids)
}

// Enqueue adds one contact frame, merging consecutive moves with the same
// signature as both the queue tail and the tail's predecessor.
func (q *TouchDispatchQueue) Enqueue(contacts []airplay.Contact) {
	sig := touchSignature(contacts)
	frame := append([]airplay.Contact{}, contacts...)
	q.mu.Lock()
	defer q.mu.Unlock()
	// Kotlin TouchDispatchQueue: merge only when the new signature equals
	// both the tail's and the tail's predecessor's signature.
	if sig != "" && len(q.entries) >= 2 {
		tailSig := touchSignature(q.entries[len(q.entries)-1])
		prevSig := touchSignature(q.entries[len(q.entries)-2])
		if tailSig == sig && prevSig == sig {
			q.entries[len(q.entries)-1] = frame
			q.cond.Signal()
			return
		}
	}
	const maxPending = 64
	if len(q.entries) >= maxPending {
		q.entries = q.entries[1:]
	}
	q.entries = append(q.entries, frame)
	q.cond.Signal()
}

// Drain pops the next frame, blocking until one arrives.
func (q *TouchDispatchQueue) Drain() []airplay.Contact {
	q.mu.Lock()
	defer q.mu.Unlock()
	for {
		if len(q.entries) > 0 {
			frame := q.entries[0]
			q.entries = q.entries[1:]
			q.established = append(q.established, touchSignature(frame))
			if len(q.established) > 16 {
				q.established = q.established[len(q.established)-16:]
			}
			return frame
		}
		if q.closed {
			return nil
		}
		q.cond.Wait()
	}
}

// Reset clears pending state (session restart).
func (q *TouchDispatchQueue) Reset() {
	q.mu.Lock()
	q.entries = nil
	q.established = nil
	q.mu.Unlock()
}

// Close wakes all waiters.
func (q *TouchDispatchQueue) Close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.cond.Broadcast()
}

// Pending reports the queue depth (diagnostics).
func (q *TouchDispatchQueue) Pending() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.entries)
}
