// Package blocklist implements domain allow/deny matching plus best-effort IP
// learning from DNS answers. Allow rules always win over block rules.
package blocklist

import (
	"net"
	"strings"
	"sync"
	"time"

	"names/internal/policy"
)

type ipEntry struct {
	reason  string
	expires time.Time
}

type Matcher struct {
	mu         sync.RWMutex
	block      map[string]string // normalized suffix -> reason
	allow      map[string]bool
	blockExact map[string]string
	allowExact map[string]bool
	blockAll   bool
	ips        map[string]ipEntry
	ipTTLCap   time.Duration
	maxLearn   int // skip answers larger than this (shared CDN addresses)
}

func New() *Matcher {
	return &Matcher{
		block:      map[string]string{},
		allow:      map[string]bool{},
		blockExact: map[string]string{},
		allowExact: map[string]bool{},
		ips:        map[string]ipEntry{},
		ipTTLCap:   10 * time.Minute,
		maxLearn:   8,
	}
}

func (m *Matcher) SetIPTTLCap(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d > 0 {
		m.ipTTLCap = d
	}
}

// AddBlock adds a domain pattern (suffix semantics, "=host" for exact, "*" for all).
func (m *Matcher) AddBlock(pattern, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addBlockLocked(pattern, reason)
}

func (m *Matcher) addBlockLocked(pattern, reason string) {
	p := policy.NormalizeDomain(pattern)
	if p == "" {
		return
	}
	switch {
	case p == "*":
		m.blockAll = true
	case strings.HasPrefix(p, "="):
		m.blockExact[strings.TrimPrefix(p, "=")] = reason
	default:
		m.block[strings.TrimPrefix(p, "*.")] = reason
	}
}

// AddAllow adds an allow pattern; allow beats block.
func (m *Matcher) AddAllow(pattern string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addAllowLocked(pattern)
}

func (m *Matcher) addAllowLocked(pattern string) {
	p := policy.NormalizeDomain(pattern)
	if p == "" {
		return
	}
	if strings.HasPrefix(p, "=") {
		m.allowExact[strings.TrimPrefix(p, "=")] = true
		return
	}
	m.allow[strings.TrimPrefix(p, "*.")] = true
}

// AddCategory installs a named domain list.
func (m *Matcher) AddCategory(name string, patterns []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range patterns {
		m.addBlockLocked(p, "category:"+name)
	}
}

// ReplaceCategory swaps a category atomically. Categories are re-applied from
// policy on reload, so the caller rebuilds the Matcher instead of calling this
// repeatedly.
func (m *Matcher) Replace(block, allow []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.block = map[string]string{}
	m.allow = map[string]bool{}
	m.blockExact = map[string]string{}
	m.allowExact = map[string]bool{}
	m.blockAll = false
	for _, p := range block {
		m.addBlockLocked(p, "policy")
	}
	for _, p := range allow {
		m.addAllowLocked(p)
	}
}

// Match reports whether host is blocked, and why.
func (m *Matcher) Match(host string) (bool, string) {
	h := policy.NormalizeDomain(host)
	if h == "" {
		return false, ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.matchAllowLocked(h) {
		return false, ""
	}
	return m.matchBlockLocked(h)
}

func (m *Matcher) matchAllowLocked(h string) bool {
	if m.allowExact[h] {
		return true
	}
	if len(m.allow) > 0 {
		if _, ok := lookupSuffix(m.allow, h); ok {
			return true
		}
	}
	return false
}

func (m *Matcher) matchBlockLocked(h string) (bool, string) {
	if r, ok := m.blockExact[h]; ok {
		return true, r
	}
	if len(m.block) > 0 {
		if r, ok := lookupSuffix(m.block, h); ok {
			return true, r
		}
	}
	if m.blockAll {
		return true, "all domains"
	}
	return false, ""
}

// Learn stores IPs returned for a blocked domain. Large answer sets (shared
// CDN edges) are skipped because blocking the IP would hit unrelated domains.
func (m *Matcher) Learn(domain string, ips []string, ttl time.Duration, now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(ips) == 0 || len(ips) > m.maxLearn {
		return 0
	}
	if ttl <= 0 || ttl > m.ipTTLCap {
		ttl = m.ipTTLCap
	}
	n := 0
	for _, raw := range ips {
		ip := net.ParseIP(raw)
		if ip == nil {
			continue
		}
		m.ips[ip.String()] = ipEntry{reason: domain, expires: now.Add(ttl)}
		n++
	}
	return n
}

func (m *Matcher) MatchIP(ip string, now time.Time) (bool, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.ips[ip]
	if !ok || now.After(e.expires) {
		return false, ""
	}
	return true, e.reason
}

// BlockedIPs returns a fresh map of unexpired learned IPs and removes expired
// entries. It is called by the enforcement loop, not on the DNS hot path.
func (m *Matcher) BlockedIPs(now time.Time) map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string, len(m.ips))
	for ip, e := range m.ips {
		if now.After(e.expires) {
			delete(m.ips, ip)
			continue
		}
		out[ip] = e.reason
	}
	return out
}

func (m *Matcher) Len() (blocked, allowed int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.block) + len(m.blockExact), len(m.allow) + len(m.allowExact)
}

// lookupSuffix walks host and every parent domain: a.b.c -> a.b.c, b.c, c.
func lookupSuffix[V any](m map[string]V, h string) (V, bool) {
	cur := h
	for {
		if v, ok := m[cur]; ok {
			return v, true
		}
		i := strings.IndexByte(cur, '.')
		if i < 0 {
			var zero V
			return zero, false
		}
		cur = cur[i+1:]
	}
}
