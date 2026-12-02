package datapath

import (
	"context"
	"sync"
)

// Sim is an in-memory controller used by tests and by `mode: sim` demos.
type Sim struct {
	mu       sync.Mutex
	verdicts map[string]Verdict
	counters map[string]Counters
}

func NewSim() *Sim {
	return &Sim{verdicts: map[string]Verdict{}, counters: map[string]Counters{}}
}

func (s *Sim) Name() string                        { return "sim" }
func (s *Sim) Setup(context.Context, Config) error { return nil }
func (s *Sim) Teardown(context.Context) error      { return nil }
func (s *Sim) Health(context.Context) error        { return nil }

func (s *Sim) Apply(_ context.Context, dev Device, v Verdict) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.verdicts[dev.IP] = v
	return nil
}

func (s *Sim) Stats(context.Context) (map[string]Counters, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]Counters, len(s.counters))
	for k, v := range s.counters {
		out[k] = v
	}
	return out, nil
}

func (s *Sim) Verdict(ip string) Verdict {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verdicts[ip]
}

// SetCounters lets tests inject traffic.
func (s *Sim) SetCounters(ip string, c Counters) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counters[ip] = c
}
