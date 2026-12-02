package store

import (
	"path/filepath"
	"testing"
	"time"

	"names/internal/quota"
)

func TestRoundTrip(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "names.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Now().UTC().Truncate(time.Second)
	if err := st.UpsertDevice(Device{ID: "d1", MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.50.10", Name: "Laptop", Group: "students", FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertDevice(Device{ID: "d1", MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.50.11", Name: "Laptop", Group: "students", FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	devs, err := st.ListDevices()
	if err != nil || len(devs) != 1 || devs[0].IP != "192.168.50.11" {
		t.Fatalf("devices=%+v err=%v", devs, err)
	}

	if err := st.PutLease("aa:bb:cc:dd:ee:01", "192.168.50.11", "laptop", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCounters("2026-12-02", map[string]quota.Usage{"d1": {Day: "2026-12-02", Down: 10, Up: 2}}); err != nil {
		t.Fatal(err)
	}
	m, err := st.LoadCounters("2026-12-02")
	if err != nil || m["d1"].Down != 10 {
		t.Fatalf("counters=%+v err=%v", m, err)
	}

	if err := st.AddEvent("block", "d1", "quota exhausted"); err != nil {
		t.Fatal(err)
	}
	evs, err := st.ListEvents(10)
	if err != nil || len(evs) != 1 || evs[0].Kind != "block" {
		t.Fatalf("events=%+v err=%v", evs, err)
	}
}
