package policy

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Engine is an immutable, concurrency-safe evaluator. Reload by building a new
// Engine and swapping the pointer.
type Engine struct {
	p     *Policy
	tz    *time.Location
	reset time.Duration
	rules []Rule
}

func NewEngine(p *Policy) (*Engine, error) {
	tz, err := time.LoadLocation(p.Settings.Timezone)
	if err != nil {
		return nil, fmt.Errorf("policy: timezone: %w", err)
	}
	reset, err := ParseClock(p.Settings.ResetAt)
	if err != nil {
		return nil, fmt.Errorf("policy: reset_at: %w", err)
	}
	rules := make([]Rule, 0, len(p.Rules)+8)
	rules = append(rules, p.Rules...)
	for _, g := range p.Groups {
		for _, d := range g.AllowDomains {
			rules = append(rules, Rule{
				ID: "group:" + g.ID + ":allow", Priority: -1000, Action: Allow,
				Match: Match{Groups: []string{g.ID}, Domains: []string{d}},
			})
		}
		for _, d := range g.BlockDomains {
			rules = append(rules, Rule{
				ID: "group:" + g.ID + ":block", Priority: 1000, Action: Block,
				Match: Match{Groups: []string{g.ID}, Domains: []string{d}},
			})
		}
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Priority < rules[j].Priority })
	return &Engine{p: p, tz: tz, reset: reset, rules: rules}, nil
}

func (e *Engine) Policy() *Policy          { return e.p }
func (e *Engine) Location() *time.Location { return e.tz }

// DayKey returns the quota day identifier for t, honouring the configured
// reset time. Example: reset_at 06:00 means 05:59 belongs to the previous day.
func (e *Engine) DayKey(t time.Time) string {
	local := t.In(e.tz).Add(-e.reset)
	return local.Format("2006-01-02")
}

// Device resolves a runtime device reference against the policy inventory.
func (e *Engine) Device(ref DeviceRef) Device {
	for _, d := range e.p.Devices {
		if ref.ID != "" && d.ID == ref.ID {
			return d
		}
		if ref.MAC != "" && strings.EqualFold(d.MAC, ref.MAC) {
			return d
		}
		if ref.IP != "" && d.IP == ref.IP {
			return d
		}
	}
	return Device{ID: ref.ID, MAC: ref.MAC, IP: ref.IP, Group: ref.Group, User: ref.User}
}

func (e *Engine) Evaluate(rt Runtime, req Request) Decision {
	now := req.At
	if now.IsZero() {
		now = rt.Now
	}
	if now.IsZero() {
		now = time.Now()
	}
	dev := e.Device(req.Device)
	group := dev.Group
	if group == "" {
		group = "default"
	}
	host := req.Destination.Host
	if host == "" {
		host = req.Destination.SNI
	}

	if rt.NetworkBlocked {
		return Decision{Action: Block, RuleID: "runtime:network", Reason: "network kill switch is on"}
	}
	if rt.GroupBlocked[group] {
		return Decision{Action: Block, RuleID: "runtime:group:" + group, Reason: "group kill switch is on"}
	}
	if rt.DeviceBlocked[dev.ID] || rt.DeviceBlocked[dev.MAC] {
		return Decision{Action: Block, RuleID: "runtime:device:" + dev.ID, Reason: "device kill switch is on"}
	}
	if dev.Blocked {
		return Decision{Action: Block, RuleID: "device:" + dev.ID, Reason: "device is blocked in policy"}
	}
	if req.Destination.IP != "" {
		if reason, ok := rt.BlockedIPs[req.Destination.IP]; ok {
			return Decision{Action: Block, RuleID: "dns-ip", Reason: "destination IP learned from blocked DNS: " + reason}
		}
	}

	limits := e.limits(dev, group)
	pct := quotaPct(limits, req.Traffic)

	allowRule := ""
	for i := range e.rules {
		r := &e.rules[i]
		if r.Enabled != nil && !*r.Enabled {
			continue
		}
		if !e.matches(r, dev, group, host, req) {
			continue
		}
		if r.Schedule != nil && !scheduleActive(r.Schedule, now.In(e.tz)) {
			continue
		}
		switch r.Action {
		case Allow:
			if r.BypassQuota {
				return Decision{Action: Allow, RuleID: r.ID, Reason: "allow rule bypasses quota", QuotaPct: pct}
			}
			allowRule = r.ID
		case Block, Throttle, Verify:
			d := Decision{Action: r.Action, RuleID: r.ID, Reason: "matched rule " + r.ID, QuotaPct: pct}
			if r.Action == Throttle {
				d.RateKbps = limits.ThrottleRateKbps
			}
			return d
		}
	}

	if pct >= limits.BlockAtPct && limits.BlockAtPct > 0 {
		return Decision{Action: Block, RuleID: "quota:block", Reason: "daily quota exhausted", QuotaPct: pct}
	}
	if pct >= limits.ThrottleAtPct && limits.ThrottleAtPct > 0 {
		return Decision{Action: Throttle, RuleID: "quota:throttle", Reason: "daily quota above throttle threshold",
			QuotaPct: pct, RateKbps: limits.ThrottleRateKbps}
	}
	if allowRule != "" {
		return Decision{Action: Allow, RuleID: allowRule, Reason: "matched allow rule", QuotaPct: pct}
	}

	def := e.p.Settings.DefaultAction
	for _, g := range e.p.Groups {
		if g.ID == group && g.DefaultAction != "" {
			def = g.DefaultAction
		}
	}
	if def == "" {
		def = Allow
	}
	return Decision{Action: def, RuleID: "default", Reason: "default action for group " + group, QuotaPct: pct}
}

func (e *Engine) limits(dev Device, group string) QuotaLimits {
	l := e.p.Settings.Quota
	for _, g := range e.p.Groups {
		if g.ID == group && g.Quota != nil {
			l = mergeQuota(l, *g.Quota)
		}
	}
	if dev.Quota != nil {
		l = mergeQuota(l, *dev.Quota)
	}
	return l
}

func mergeQuota(base, over QuotaLimits) QuotaLimits {
	if over.DailyDownBytes > 0 {
		base.DailyDownBytes = over.DailyDownBytes
	}
	if over.DailyUpBytes > 0 {
		base.DailyUpBytes = over.DailyUpBytes
	}
	if over.ThrottleAtPct > 0 {
		base.ThrottleAtPct = over.ThrottleAtPct
	}
	if over.BlockAtPct > 0 {
		base.BlockAtPct = over.BlockAtPct
	}
	if over.ThrottleRateKbps > 0 {
		base.ThrottleRateKbps = over.ThrottleRateKbps
	}
	return base
}

func quotaPct(l QuotaLimits, t Traffic) int {
	pct := 0
	if l.DailyDownBytes > 0 {
		pct = max(pct, int(t.Down*100/l.DailyDownBytes))
	}
	if l.DailyUpBytes > 0 {
		pct = max(pct, int(t.Up*100/l.DailyUpBytes))
	}
	return pct
}

func (e *Engine) matches(r *Rule, dev Device, group, host string, req Request) bool {
	m := r.Match
	if len(m.Devices) > 0 && !contains(m.Devices, dev.ID) {
		return false
	}
	if len(m.Groups) > 0 && !contains(m.Groups, group) {
		return false
	}
	if len(m.Protocols) > 0 && !containsFold(m.Protocols, req.Destination.Protocol) {
		return false
	}
	if len(m.Ports) > 0 && !containsInt(m.Ports, req.Destination.Port) {
		return false
	}
	if len(m.Domains) > 0 {
		if !anyDomain(m.Domains, host) && !anyDomain(m.Domains, req.Destination.SNI) {
			return false
		}
	}
	if len(m.Categories) > 0 {
		hit := false
		for _, c := range m.Categories {
			if anyDomain(e.p.Lists[c], host) || anyDomain(e.p.Lists[c], req.Destination.SNI) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func scheduleActive(s *Schedule, at time.Time) bool {
	if len(s.Days) > 0 && !containsInt(s.Days, int(at.Weekday())) {
		return false
	}
	from, err1 := ParseClock(s.From)
	to, err2 := ParseClock(s.To)
	if err1 != nil || err2 != nil {
		return false
	}
	cur := time.Duration(at.Hour())*time.Hour + time.Duration(at.Minute())*time.Minute
	if from <= to {
		return cur >= from && cur < to
	}
	return cur >= from || cur < to // overnight window, e.g. 22:00-06:00
}

func anyDomain(patterns []string, host string) bool {
	if host == "" {
		return false
	}
	for _, p := range patterns {
		if MatchDomain(p, host) {
			return true
		}
	}
	return false
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func containsFold(xs []string, v string) bool {
	for _, x := range xs {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func containsInt(xs []int, v int) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// QuotaLimits resolves the effective limits for a device (device override >
// group override > global).
func (e *Engine) QuotaLimits(dev Device) QuotaLimits {
	group := dev.Group
	if group == "" {
		group = "default"
	}
	return e.limits(dev, group)
}
