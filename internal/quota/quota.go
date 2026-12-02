// Package quota keeps per-device daily byte counters with a configurable local
// day boundary. It is deliberately storage-agnostic: the daemon snapshots it to
// SQLite and restores it on restart.
package quota

import (
	"sync"
	"time"
)

type Limits struct {
	DownBytes        int64
	UpBytes          int64
	ThrottleAtPct    int
	BlockAtPct       int
	ThrottleRateKbps int
}

type Usage struct {
	Day  string `json:"day"`
	Down int64  `json:"down"`
	Up   int64  `json:"up"`
}

func (u Usage) Total() int64 { return u.Down + u.Up }

type Tracker struct {
	mu    sync.Mutex
	tz    *time.Location
	reset time.Duration
	day   string
	data  map[string]*Usage
}

func New(tz *time.Location, reset time.Duration) *Tracker {
	return &Tracker{tz: tz, reset: reset, data: map[string]*Usage{}}
}

func (t *Tracker) DayKey(now time.Time) string {
	return now.In(t.tz).Add(-t.reset).Format("2006-01-02")
}

// rollLocked resets every counter when the quota day changes. It returns true
// when a reset happened.
func (t *Tracker) rollLocked(now time.Time) bool {
	day := t.DayKey(now)
	if t.day == "" {
		t.day = day
		return false
	}
	if day == t.day {
		return false
	}
	t.day = day
	for _, u := range t.data {
		u.Day = day
		u.Down, u.Up = 0, 0
	}
	return true
}

// Add records traffic for a device. Negative values are ignored.
func (t *Tracker) Add(device string, down, up int64, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rollLocked(now)
	if down < 0 {
		down = 0
	}
	if up < 0 {
		up = 0
	}
	u := t.data[device]
	if u == nil {
		u = &Usage{Day: t.day}
		t.data[device] = u
	}
	u.Down += down
	u.Up += up
}

// Set replaces a device's counters (used when restoring from SQLite or when the
// datapath counters are cumulative rather than deltas).
func (t *Tracker) Set(device string, down, up int64, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rollLocked(now)
	u := t.data[device]
	if u == nil {
		u = &Usage{}
		t.data[device] = u
	}
	u.Day = t.day
	u.Down, u.Up = down, up
}

func (t *Tracker) Get(device string, now time.Time) Usage {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rollLocked(now)
	if u := t.data[device]; u != nil {
		return *u
	}
	return Usage{Day: t.day}
}

// Snapshot returns a copy of all counters for the current day.
func (t *Tracker) Snapshot(now time.Time) map[string]Usage {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rollLocked(now)
	out := make(map[string]Usage, len(t.data))
	for k, v := range t.data {
		out[k] = *v
	}
	return out
}

func (t *Tracker) Reset(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.day = t.DayKey(now)
	for _, u := range t.data {
		u.Day = t.day
		u.Down, u.Up = 0, 0
	}
}

// State is the quota verdict for one device.
type State struct {
	Usage    Usage  `json:"usage"`
	Pct      int    `json:"pct"`
	Stage    string `json:"stage"` // ok | throttle | block
	RateKbps int    `json:"rate_kbps,omitempty"`
}

func (t *Tracker) State(device string, l Limits, now time.Time) State {
	u := t.Get(device, now)
	pct := 0
	if l.DownBytes > 0 {
		pct = max(pct, int(u.Down*100/l.DownBytes))
	}
	if l.UpBytes > 0 {
		pct = max(pct, int(u.Up*100/l.UpBytes))
	}
	s := State{Usage: u, Pct: pct, Stage: "ok"}
	switch {
	case l.BlockAtPct > 0 && pct >= l.BlockAtPct:
		s.Stage = "block"
	case l.ThrottleAtPct > 0 && pct >= l.ThrottleAtPct:
		s.Stage = "throttle"
		s.RateKbps = l.ThrottleRateKbps
	}
	return s
}
