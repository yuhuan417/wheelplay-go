package topology

import (
	"context"
	"errors"
	"sync"
	"time"
)

// RenewScheduler drives periodic certificate renewal over the Bluetooth
// tether: reuse a system-managed PAN when present, run the domain check, and
// disconnect only a PAN connection created by this scheduler.
type RenewScheduler struct {
	Tether       *BtTether
	Interval     time.Duration // normal check cadence, usually 6 h
	NextInterval func() time.Duration
	OnlyIdle     bool // skip while a CarPlay session is streaming

	Busy   func() bool  // reports an active CarPlay session
	Renew  func() error // domain.CheckOnce
	Logger func(string)

	force     chan struct{}
	stopCh    chan struct{}
	mu        sync.Mutex
	running   bool
	lastError string
	lastAt    time.Time
	stopped   bool
}

// NewRenewScheduler wires the scheduler.
func NewRenewScheduler(tether *BtTether, interval time.Duration, onlyIdle bool, busy func() bool, renew func() error, logger func(string)) *RenewScheduler {
	if logger == nil {
		logger = func(string) {}
	}
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	return &RenewScheduler{
		Tether:   tether,
		Interval: interval,
		OnlyIdle: onlyIdle,
		Busy:     busy,
		Renew:    renew,
		Logger:   logger,
		force:    make(chan struct{}, 1),
		stopCh:   make(chan struct{}),
	}
}

// Run executes the loop until Stop.
func (s *RenewScheduler) Run() {
	for {
		select {
		case <-s.stopCh:
			return
		default:
		}
		s.runRenewal()
		timer := time.NewTimer(s.nextInterval())
		select {
		case <-s.stopCh:
			timer.Stop()
			return
		case <-s.force:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (s *RenewScheduler) nextInterval() time.Duration {
	interval := s.Interval
	if s.NextInterval != nil {
		interval = s.NextInterval()
	}
	if interval <= 0 {
		return 6 * time.Hour
	}
	return interval
}

// RenewNow forces one renewal attempt (e.g. after wake).
func (s *RenewScheduler) RenewNow() {
	select {
	case s.force <- struct{}{}:
	default:
	}
}

// Stop terminates the loop.
func (s *RenewScheduler) Stop() {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	s.mu.Unlock()
	close(s.stopCh)
}

// Status reports the last renewal outcome.
func (s *RenewScheduler) Status() (time.Time, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastAt, s.lastError
}

// RenewalBusy reports whether a forced or scheduled renewal is queued or running.
func (s *RenewScheduler) RenewalBusy() bool {
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	return running || len(s.force) > 0
}

func (s *RenewScheduler) runRenewal() {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()

	if s.OnlyIdle && s.Busy != nil && s.Busy() {
		s.Logger("renew: skipped, CarPlay session active")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	iface, err := s.Tether.Connect(ctx)
	if err != nil {
		s.record(err)
		return
	}
	defer s.Tether.Disconnect()

	if !s.Tether.HasInternet() {
		s.record(errors.New("蓝牙 tether 已连接但没有外网（请确认 iPhone 热点已开启）"))
		return
	}
	s.Logger("renew: internet via " + iface + ", running domain check")
	if s.Renew != nil {
		if err := s.Renew(); err != nil {
			s.record(err)
			return
		}
	}
	s.record(nil)
}

func (s *RenewScheduler) record(err error) {
	s.mu.Lock()
	s.lastAt = time.Now()
	if err != nil {
		s.lastError = err.Error()
	} else {
		s.lastError = ""
	}
	s.mu.Unlock()
	if err != nil {
		s.Logger("renew failed: " + err.Error())
	} else {
		s.Logger("renew: ok")
	}
}
