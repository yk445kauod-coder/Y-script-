package dhcp

import (
	"net"
	"testing"
	"time"
)

func TestAllocatorSequentialAndReuse(t *testing.T) {
	a, err := NewAllocator(net.ParseIP("192.168.50.100"), net.ParseIP("192.168.50.102"), time.Hour, map[string]string{
		"aa:bb:cc:dd:ee:99": "192.168.50.101",
	})
	if err != nil {
		t.Fatal(err)
	}
	if ip := a.Offer("aa:bb:cc:dd:ee:01", nil); ip.String() != "192.168.50.100" {
		t.Fatalf("first=%v", ip)
	}
	if ip := a.Offer("aa:bb:cc:dd:ee:02", nil); ip.String() != "192.168.50.102" {
		t.Fatalf("second should skip reservation, got %v", ip)
	}
	if ip := a.Offer("aa:bb:cc:dd:ee:99", nil); ip.String() != "192.168.50.101" {
		t.Fatalf("reserved=%v", ip)
	}
	// same MAC keeps its lease
	if ip := a.Offer("aa:bb:cc:dd:ee:01", nil); ip.String() != "192.168.50.100" {
		t.Fatalf("reuse=%v", ip)
	}
	// pool exhausted
	if ip := a.Offer("aa:bb:cc:dd:ee:03", nil); ip != nil {
		t.Fatalf("expected exhaustion, got %v", ip)
	}
}

func TestRequestedIP(t *testing.T) {
	a, _ := NewAllocator(net.ParseIP("10.0.0.10"), net.ParseIP("10.0.0.20"), time.Hour, nil)
	if ip := a.Offer("aa:bb:cc:dd:ee:01", net.ParseIP("10.0.0.15")); ip.String() != "10.0.0.15" {
		t.Fatalf("requested=%v", ip)
	}
	// a different MAC cannot steal it
	if ip := a.Offer("aa:bb:cc:dd:ee:02", net.ParseIP("10.0.0.15")); ip.String() == "10.0.0.15" {
		t.Fatal("stole an active lease")
	}
}

func TestRelease(t *testing.T) {
	a, _ := NewAllocator(net.ParseIP("10.0.0.10"), net.ParseIP("10.0.0.10"), time.Hour, nil)
	if ip := a.Offer("aa:bb:cc:dd:ee:01", nil); ip == nil {
		t.Fatal("no lease")
	}
	a.Release("aa:bb:cc:dd:ee:01")
	if ip := a.Offer("aa:bb:cc:dd:ee:02", nil); ip == nil {
		t.Fatal("released address not reusable")
	}
}
