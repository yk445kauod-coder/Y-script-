package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Load reads and strictly decodes a policy file (unknown fields are rejected so
// a typo cannot silently weaken the policy), then validates it.
func Load(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

func Parse(b []byte) (*Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: decode: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) Validate() error {
	var errs []error
	add := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }

	if p.Version == "" {
		add("version is required")
	}
	if p.Tenant.ID == "" {
		add("tenant.id is required")
	}
	if _, err := time.LoadLocation(p.Settings.Timezone); err != nil {
		add("settings.timezone: %v", err)
	}
	if _, err := ParseClock(p.Settings.ResetAt); err != nil {
		add("settings.reset_at: %v", err)
	}
	if !validAction(p.Settings.DefaultAction, Allow, Block) {
		add("settings.default_action must be allow or block")
	}
	if p.Settings.FailMode != "open" && p.Settings.FailMode != "closed" {
		add("settings.fail_mode must be open or closed")
	}
	if p.Settings.RetentionDays < 0 {
		add("settings.retention_days must be >= 0")
	}
	q := p.Settings.Quota
	if q.DailyDownBytes < 0 || q.DailyUpBytes < 0 {
		add("settings.quota byte limits must be >= 0")
	}
	if q.ThrottleAtPct <= 0 || q.ThrottleAtPct >= 100 {
		add("settings.quota.throttle_at_pct must be 1..99")
	}
	if q.BlockAtPct < q.ThrottleAtPct || q.BlockAtPct > 100 {
		add("settings.quota.block_at_pct must be >= throttle_at_pct and <= 100")
	}
	if p.Settings.DNS.BlockResponse == "" {
		p.Settings.DNS.BlockResponse = "nxdomain"
	}
	switch p.Settings.DNS.BlockResponse {
	case "nxdomain", "zero", "refuse":
	default:
		add("settings.dns.block_response must be nxdomain, zero or refuse")
	}

	groups := map[string]bool{}
	for i := range p.Groups {
		g := &p.Groups[i]
		if g.ID == "" {
			add("groups[%d].id is required", i)
			continue
		}
		if groups[g.ID] {
			add("groups[%d].id %q is duplicated", i, g.ID)
		}
		groups[g.ID] = true
		if g.DefaultAction != "" && !validAction(g.DefaultAction, Allow, Block) {
			add("groups[%d].default_action must be allow or block", i)
		}
		if err := validateQuota(g.Quota); err != nil {
			add("groups[%d].quota: %v", i, err)
		}
		for _, d := range append(append([]string{}, g.AllowDomains...), g.BlockDomains...) {
			if NormalizeDomain(d) == "" {
				add("groups[%d]: empty domain pattern", i)
			}
		}
	}

	ids := map[string]bool{}
	macs := map[string]bool{}
	for i := range p.Devices {
		d := &p.Devices[i]
		if d.ID == "" {
			add("devices[%d].id is required", i)
		}
		if ids[d.ID] {
			add("devices[%d].id %q is duplicated", i, d.ID)
		}
		ids[d.ID] = true
		if _, err := net.ParseMAC(d.MAC); err != nil {
			add("devices[%d].mac: %v", i, err)
		}
		m := strings.ToLower(d.MAC)
		if macs[m] {
			add("devices[%d].mac %q is duplicated", i, d.MAC)
		}
		macs[m] = true
		if d.Group != "" && !groups[d.Group] {
			add("devices[%d].group %q is not defined", i, d.Group)
		}
		if d.IP != "" && net.ParseIP(d.IP) == nil {
			add("devices[%d].ip %q is invalid", i, d.IP)
		}
		if err := validateQuota(d.Quota); err != nil {
			add("devices[%d].quota: %v", i, err)
		}
	}

	ruleIDs := map[string]bool{}
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.ID == "" {
			add("rules[%d].id is required", i)
		}
		if ruleIDs[r.ID] {
			add("rules[%d].id %q is duplicated", i, r.ID)
		}
		ruleIDs[r.ID] = true
		if !validAction(r.Action, Allow, Block, Throttle, Verify) {
			add("rules[%d].action %q is invalid", i, r.Action)
		}
		for _, dev := range r.Match.Devices {
			if !ids[dev] {
				add("rules[%d].match.devices references unknown device %q", i, dev)
			}
		}
		for _, g := range r.Match.Groups {
			if !groups[g] {
				add("rules[%d].match.groups references unknown group %q", i, g)
			}
		}
		for _, c := range r.Match.Categories {
			if _, ok := p.Lists[c]; !ok {
				add("rules[%d].match.categories references unknown list %q", i, c)
			}
		}
		for _, port := range r.Match.Ports {
			if port < 1 || port > 65535 {
				add("rules[%d].match.ports: %d out of range", i, port)
			}
		}
		if r.Schedule != nil {
			if _, err := ParseClock(r.Schedule.From); err != nil {
				add("rules[%d].schedule.from: %v", i, err)
			}
			if _, err := ParseClock(r.Schedule.To); err != nil {
				add("rules[%d].schedule.to: %v", i, err)
			}
			for _, d := range r.Schedule.Days {
				if d < 0 || d > 6 {
					add("rules[%d].schedule.days: %d out of range", i, d)
				}
			}
		}
	}

	if p.Settings.API.Token == "" && !isLoopback(p.Settings.API.Listen) {
		add("settings.api.token is required when the API is not bound to loopback")
	}
	return errors.Join(errs...)
}

func validateQuota(q *QuotaLimits) error {
	if q == nil {
		return nil
	}
	if q.DailyDownBytes < 0 || q.DailyUpBytes < 0 {
		return errors.New("byte limits must be >= 0")
	}
	if q.ThrottleAtPct < 0 || q.ThrottleAtPct >= 100 {
		return errors.New("throttle_at_pct must be 0..99")
	}
	if q.BlockAtPct < q.ThrottleAtPct || q.BlockAtPct > 100 {
		return errors.New("block_at_pct must be >= throttle_at_pct and <= 100")
	}
	return nil
}

func validAction(a Action, allowed ...Action) bool {
	for _, x := range allowed {
		if a == x {
			return true
		}
	}
	return false
}

func isLoopback(addr string) bool {
	if addr == "" {
		return true // default bind is loopback
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// ParseClock parses "HH:MM" into a duration since local midnight.
func ParseClock(s string) (time.Duration, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return 0, fmt.Errorf("want HH:MM, got %q", s)
	}
	h, err := strconv.Atoi(parts[0])
	if err != nil || h < 0 || h > 23 {
		return 0, fmt.Errorf("bad hour in %q", s)
	}
	m, err := strconv.Atoi(parts[1])
	if err != nil || m < 0 || m > 59 {
		return 0, fmt.Errorf("bad minute in %q", s)
	}
	return time.Duration(h)*time.Hour + time.Duration(m)*time.Minute, nil
}
