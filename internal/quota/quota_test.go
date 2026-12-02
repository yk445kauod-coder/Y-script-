package quota

import (
	"sync"
	"testing"
	"time"
)

func cairo(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Africa/Cairo")
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func TestDailyReset(t *testing.T) {
	loc := cairo(t)
	tr := New(loc, 6*time.Hour) // day starts 06:00 local
	at := time.Date(2026, 12, 2, 12, 0, 0, 0, loc)
	tr.Add("d1", 100, 20, at)
	if got := tr.Get("d1", at); got.Down != 100 || got.Up != 20 {
		t.Fatalf("got %+v", got)
	}
	// 05:59 next day still belongs to the same quota day
	before := time.Date(2026, 12, 3, 5, 59, 0, 0, loc)
	if got := tr.Get("d1", before); got.Down != 100 {
		t.Fatalf("should not reset before 06:00: %+v", got)
	}
	after := time.Date(2026, 12, 3, 6, 0, 0, 0, loc)
	if got := tr.Get("d1", after); got.Down != 0 || got.Up != 0 {
		t.Fatalf("should reset at 06:00: %+v", got)
	}
}

func TestStages(t *testing.T) {
	loc := cairo(t)
	tr := New(loc, 0)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, loc)
	l := Limits{DownBytes: 1000, UpBytes: 0, ThrottleAtPct: 80, BlockAtPct: 100, ThrottleRateKbps: 256}

	tr.Set("d1", 799, 0, now)
	if s := tr.State("d1", l, now); s.Stage != "ok" {
		t.Fatalf("799 -> %s", s.Stage)
	}
	tr.Set("d1", 800, 0, now)
	if s := tr.State("d1", l, now); s.Stage != "throttle" || s.RateKbps != 256 {
		t.Fatalf("800 -> %+v", s)
	}
	tr.Set("d1", 1000, 0, now)
	if s := tr.State("d1", l, now); s.Stage != "block" {
		t.Fatalf("1000 -> %+v", s)
	}
}

func TestUploadLimitCounts(t *testing.T) {
	loc := cairo(t)
	tr := New(loc, 0)
	now := time.Now().In(loc)
	l := Limits{DownBytes: 1000, UpBytes: 100, ThrottleAtPct: 50, BlockAtPct: 100}
	tr.Set("d1", 0, 100, now)
	if s := tr.State("d1", l, now); s.Pct != 100 || s.Stage != "block" {
		t.Fatalf("upload should hit 100%%: %+v", s)
	}
}

func TestConcurrentAdds(t *testing.T) {
	loc := cairo(t)
	tr := New(loc, 0)
	now := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				tr.Add("d1", 1, 1, now)
			}
		}()
	}
	wg.Wait()
	if got := tr.Get("d1", now); got.Down != 5000 || got.Up != 5000 {
		t.Fatalf("lost updates: %+v", got)
	}
}
