package web

import (
	"sort"
	"sync"
	"time"
)

// VideoPerformance accumulates per-name timing rings and counters
// (VideoPerformance.kt): 240-sample rings, fps over a 2 s window.
type VideoPerformance struct {
	mu       sync.Mutex
	counters map[string]int64
	rates    map[string][]time.Time
	timings  map[string]*timingRing
}

type timingRing struct {
	samples []float64 // ms
	pos     int
	full    bool
}

const perfRingSize = 240
const perfRateWindow = 2 * time.Second

// NewVideoPerformance creates the collector.
func NewVideoPerformance() *VideoPerformance {
	return &VideoPerformance{
		counters: make(map[string]int64),
		rates:    make(map[string][]time.Time),
		timings:  make(map[string]*timingRing),
	}
}

// Count increments a named counter.
func (p *VideoPerformance) Count(name string) {
	p.mu.Lock()
	p.counters[name]++
	p.mu.Unlock()
}

// Record adds one named rate event.
func (p *VideoPerformance) Record(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	list := p.rates[name]
	list = append(list, now)
	cutoff := now.Add(-perfRateWindow)
	i := 0
	for i < len(list) && list[i].Before(cutoff) {
		i++
	}
	list = list[i:]
	if len(list) > perfRingSize {
		list = list[len(list)-perfRingSize:]
	}
	p.rates[name] = list
}

// Timing adds one named timing sample in milliseconds.
func (p *VideoPerformance) Timing(name string, millis float64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ring := p.timings[name]
	if ring == nil {
		ring = &timingRing{}
		p.timings[name] = ring
	}
	if len(ring.samples) < perfRingSize {
		ring.samples = append(ring.samples, millis)
	} else {
		ring.samples[ring.pos] = millis
		ring.pos = (ring.pos + 1) % perfRingSize
		ring.full = true
	}
}

// TimingSummary is the mean/p95 pair.
type TimingSummary struct {
	MeanMs float64 `json:"meanMs"`
	P95Ms  float64 `json:"p95Ms"`
}

// Snapshot builds the status.performance JSON structure.
func (p *VideoPerformance) Snapshot() map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	counts := make(map[string]int64, len(p.counters))
	for k, v := range p.counters {
		counts[k] = v
	}
	fps := make(map[string]float64, len(p.rates))
	for k, list := range p.rates {
		fps[k] = float64(len(list)) / perfRateWindow.Seconds()
	}
	timings := make(map[string]TimingSummary, len(p.timings))
	for k, ring := range p.timings {
		samples := append([]float64{}, ring.samples...)
		sort.Float64s(samples)
		var sum float64
		for _, v := range samples {
			sum += v
		}
		mean := 0.0
		if len(samples) > 0 {
			mean = sum / float64(len(samples))
		}
		p95 := 0.0
		if len(samples) > 0 {
			idx := int(float64(len(samples))*0.95+0.999999) - 1
			if idx < 0 {
				idx = 0
			}
			if idx >= len(samples) {
				idx = len(samples) - 1
			}
			p95 = samples[idx]
		}
		timings[k] = TimingSummary{MeanMs: mean, P95Ms: p95}
	}
	return map[string]any{
		"counts":  counts,
		"fps":     fps,
		"timings": timings,
	}
}
