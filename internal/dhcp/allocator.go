package dhcp

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

type lease struct {
	ip      uint32
	expires time.Time
}

// Allocator hands out IPv4 addresses from a range, honouring static MAC
// reservations from the policy file.
type Allocator struct {
	mu       sync.Mutex
	start    uint32
	end      uint32
	leaseTTL time.Duration
	reserved map[string]uint32 // normalized MAC -> IP
	byMAC    map[string]lease
	byIP     map[uint32]string
	now      func() time.Time
}

func NewAllocator(start, end net.IP, ttl time.Duration, reserved map[string]string) (*Allocator, error) {
	s := ip4ToUint(start)
	e := ip4ToUint(end)
	if s == 0 || e == 0 || e < s {
		return nil, fmt.Errorf("dhcp: invalid range %v-%v", start, end)
	}
	a := &Allocator{
		start: s, end: e, leaseTTL: ttl,
		reserved: map[string]uint32{},
		byMAC:    map[string]lease{},
		byIP:     map[uint32]string{},
		now:      time.Now,
	}
	for mac, ip := range reserved {
		u := ip4ToUint(net.ParseIP(ip))
		if u < s || u > e {
			return nil, fmt.Errorf("dhcp: reservation %s=%s outside pool", mac, ip)
		}
		a.reserved[normalizeMAC(mac)] = u
		a.byIP[u] = normalizeMAC(mac)
	}
	return a, nil
}

// Offer returns the address for mac, preferring the requested address when it
// is free or already owned by this MAC.
func (a *Allocator) Offer(mac string, requested net.IP) net.IP {
	a.mu.Lock()
	defer a.mu.Unlock()
	mac = normalizeMAC(mac)
	now := a.now()

	if ip, ok := a.reserved[mac]; ok {
		a.byMAC[mac] = lease{ip: ip, expires: now.Add(a.leaseTTL)}
		return uintToIP4(ip)
	}
	if l, ok := a.byMAC[mac]; ok && now.Before(l.expires) {
		l.expires = now.Add(a.leaseTTL)
		a.byMAC[mac] = l
		return uintToIP4(l.ip)
	}
	req := ip4ToUint(requested)
	if req >= a.start && req <= a.end && a.freeLocked(req, mac) {
		a.assignLocked(mac, req, now)
		return uintToIP4(req)
	}
	for ip := a.start; ip <= a.end; ip++ {
		if a.freeLocked(ip, mac) {
			a.assignLocked(mac, ip, now)
			return uintToIP4(ip)
		}
	}
	return nil // pool exhausted
}

func (a *Allocator) assignLocked(mac string, ip uint32, now time.Time) {
	if old, ok := a.byMAC[mac]; ok {
		delete(a.byIP, old.ip)
	}
	a.byMAC[mac] = lease{ip: ip, expires: now.Add(a.leaseTTL)}
	a.byIP[ip] = mac
}

func (a *Allocator) freeLocked(ip uint32, mac string) bool {
	owner, used := a.byIP[ip]
	if !used {
		return true
	}
	if owner == mac {
		return true
	}
	l, ok := a.byMAC[owner]
	if ok && a.now().After(l.expires) {
		delete(a.byMAC, owner)
		delete(a.byIP, ip)
		return true
	}
	return false
}

func (a *Allocator) Release(mac string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	mac = normalizeMAC(mac)
	if l, ok := a.byMAC[mac]; ok {
		if _, reserved := a.reserved[mac]; !reserved {
			delete(a.byIP, l.ip)
		}
		delete(a.byMAC, mac)
	}
}

// Lease returns the current lease for a MAC.
func (a *Allocator) Lease(mac string) (net.IP, time.Time, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	l, ok := a.byMAC[normalizeMAC(mac)]
	if !ok {
		return nil, time.Time{}, false
	}
	return uintToIP4(l.ip), l.expires, true
}

// Snapshot lists active leases sorted by IP.
func (a *Allocator) Snapshot() map[string]net.IP {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]net.IP{}
	for mac, l := range a.byMAC {
		out[mac] = uintToIP4(l.ip)
	}
	return out
}

func (a *Allocator) Count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.byMAC)
}

// Used returns the number of addresses currently allocated, for tests.
func (a *Allocator) Used() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	ips := make([]uint32, 0, len(a.byIP))
	for ip := range a.byIP {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i] < ips[j] })
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = uintToIP4(ip).String()
	}
	return out
}

func normalizeMAC(m string) string {
	hw, err := net.ParseMAC(m)
	if err != nil {
		return m
	}
	return hw.String()
}

func ip4ToUint(ip net.IP) uint32 {
	v4 := ip.To4()
	if v4 == nil {
		return 0
	}
	return binary.BigEndian.Uint32(v4)
}

func uintToIP4(u uint32) net.IP {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, u)
	return ip
}
