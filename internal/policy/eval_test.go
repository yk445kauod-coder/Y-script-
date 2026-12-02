package policy

import (
	"testing"
	"time"
)

func basePolicy() *Policy {
	return &Policy{
		Version: "1",
		Tenant:  Tenant{ID: "school-1", Name: "Test School", Kind: "school"},
		Settings: Settings{
			Timezone: "Africa/Cairo", ResetAt: "00:00", DefaultAction: Allow,
			FailMode: "open", RetentionDays: 30,
			Quota: QuotaLimits{DailyDownBytes: 1000, DailyUpBytes: 500, ThrottleAtPct: 80, BlockAtPct: 100, ThrottleRateKbps: 128},
		},
		Groups: []Group{
			{ID: "students", Name: "Students", BlockDomains: []string{"tiktok.com"}},
			{ID: "staff", Name: "Staff", AllowDomains: []string{"youtube.com"}},
		},
		Devices: []Device{
			{ID: "d1", MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.50.10", Name: "Laptop 1", Group: "students"},
			{ID: "d2", MAC: "aa:bb:cc:dd:ee:02", IP: "192.168.50.11", Name: "Staff PC", Group: "staff"},
		},
		Rules: []Rule{
			{ID: "block-games", Priority: 100, Action: Block, Match: Match{Domains: []string{"games.example"}}},
			{ID: "allow-classroom", Priority: 50, Action: Allow, BypassQuota: true, Match: Match{Domains: []string{"classroom.example"}}},
		},
		Lists: map[string][]string{"ads": {"doubleclick.net", "*.adservice.example"}},
	}
}

func mustEngine(t *testing.T, p *Policy) *Engine {
	t.Helper()
	if err := p.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	e, err := NewEngine(p)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	return e
}

func TestMatchDomain(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "www.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"=example.com", "www.example.com", false},
		{"=example.com", "example.com", true},
		{"Example.COM.", "example.com", true},
		{"*", "anything.test", true},
		{"example.com", "notexample.com", false},
		{"", "example.com", false},
	}
	for _, c := range cases {
		if got := MatchDomain(c.pattern, c.host); got != c.want {
			t.Errorf("MatchDomain(%q,%q)=%v want %v", c.pattern, c.host, got, c.want)
		}
	}
}

func TestEvaluatePrecedence(t *testing.T) {
	e := mustEngine(t, basePolicy())
	at := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

	cases := []struct {
		name string
		rt   Runtime
		req  Request
		want Action
		rule string
	}{
		{
			name: "default allow",
			req:  Request{Device: DeviceRef{ID: "d1"}, Destination: Destination{Host: "example.org"}},
			want: Allow, rule: "default",
		},
		{
			name: "device blocked in policy",
			rt:   Runtime{},
			req:  Request{Device: DeviceRef{ID: "d1"}, Destination: Destination{Host: "example.org"}},
			want: Allow, rule: "default",
		},
		{
			name: "group blocklist",
			req:  Request{Device: DeviceRef{ID: "d1"}, Destination: Destination{Host: "www.tiktok.com"}},
			want: Block, rule: "group:students:block",
		},
		{
			name: "group allow beats group block by priority",
			req:  Request{Device: DeviceRef{ID: "d2"}, Destination: Destination{Host: "youtube.com"}},
			want: Allow, rule: "group:staff:allow",
		},
		{
			name: "explicit block rule",
			req:  Request{Device: DeviceRef{ID: "d1"}, Destination: Destination{Host: "games.example"}},
			want: Block, rule: "block-games",
		},
		{
			name: "allow rule bypasses quota",
			req:  Request{Device: DeviceRef{ID: "d1"}, Destination: Destination{Host: "classroom.example"}, Traffic: Traffic{Down: 5000, Up: 5000}},
			want: Allow, rule: "allow-classroom",
		},
		{
			name: "quota throttle",
			req:  Request{Device: DeviceRef{ID: "d1"}, Destination: Destination{Host: "example.org"}, Traffic: Traffic{Down: 850}},
			want: Throttle, rule: "quota:throttle",
		},
		{
			name: "quota block",
			req:  Request{Device: DeviceRef{ID: "d1"}, Destination: Destination{Host: "example.org"}, Traffic: Traffic{Down: 1000}},
			want: Block, rule: "quota:block",
		},
		{
			name: "network kill switch",
			rt:   Runtime{NetworkBlocked: true},
			req:  Request{Device: DeviceRef{ID: "d1"}, Destination: Destination{Host: "example.org"}},
			want: Block, rule: "runtime:network",
		},
		{
			name: "device kill switch by mac",
			rt:   Runtime{DeviceBlocked: map[string]bool{"aa:bb:cc:dd:ee:01": true}},
			req:  Request{Device: DeviceRef{MAC: "aa:bb:cc:dd:ee:01"}, Destination: Destination{Host: "example.org"}},
			want: Block, rule: "runtime:device:d1",
		},
		{
			name: "learned blocked IP",
			rt:   Runtime{BlockedIPs: map[string]string{"203.0.113.9": "tiktok.com"}},
			req:  Request{Device: DeviceRef{ID: "d1"}, Destination: Destination{Host: "cdn.example", IP: "203.0.113.9"}},
			want: Block, rule: "dns-ip",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := c.req
			req.At = at
			got := e.Evaluate(c.rt, req)
			if got.Action != c.want {
				t.Fatalf("action=%v want %v (%s)", got.Action, c.want, got.Reason)
			}
			if got.RuleID != c.rule {
				t.Fatalf("rule=%q want %q", got.RuleID, c.rule)
			}
		})
	}
}

func TestSchedule(t *testing.T) {
	p := basePolicy()
	enabled := true
	p.Rules = append(p.Rules, Rule{
		ID: "homework-hours", Priority: 1, Action: Block, Enabled: &enabled,
		Match:    Match{Domains: []string{"social.example"}},
		Schedule: &Schedule{Days: []int{1, 2, 3, 4, 5}, From: "08:00", To: "14:00"},
	})
	e := mustEngine(t, p)
	loc, _ := time.LoadLocation("Africa/Cairo")
	req := Request{Device: DeviceRef{ID: "d1"}, Destination: Destination{Host: "social.example"}}

	req.At = time.Date(2026, 12, 2, 9, 0, 0, 0, loc) // Wednesday 09:00
	if got := e.Evaluate(Runtime{}, req); got.Action != Block {
		t.Fatalf("inside window: got %v", got.Action)
	}
	req.At = time.Date(2026, 12, 2, 15, 0, 0, 0, loc) // Wednesday 15:00
	if got := e.Evaluate(Runtime{}, req); got.Action != Allow {
		t.Fatalf("outside window: got %v", got.Action)
	}
	req.At = time.Date(2026, 12, 5, 9, 0, 0, 0, loc) // Saturday
	if got := e.Evaluate(Runtime{}, req); got.Action != Allow {
		t.Fatalf("weekend: got %v", got.Action)
	}
}

func TestDayKeyReset(t *testing.T) {
	p := basePolicy()
	p.Settings.ResetAt = "06:00"
	e := mustEngine(t, p)
	loc, _ := time.LoadLocation("Africa/Cairo")
	if got := e.DayKey(time.Date(2026, 12, 2, 5, 59, 0, 0, loc)); got != "2026-12-01" {
		t.Fatalf("05:59 -> %s", got)
	}
	if got := e.DayKey(time.Date(2026, 12, 2, 6, 0, 0, 0, loc)); got != "2026-12-02" {
		t.Fatalf("06:00 -> %s", got)
	}
}

func TestValidateRejectsTyposAndBadRefs(t *testing.T) {
	p := basePolicy()
	p.Devices[0].Group = "ghost"
	p.Rules[0].Match.Categories = []string{"missing-list"}
	p.Settings.Timezone = "Mars/Olympus"
	err := p.Validate()
	if err == nil {
		t.Fatal("expected validation error")
	}
	for _, want := range []string{"ghost", "missing-list", "timezone"} {
		if !containsStr(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestParseRejectsUnknownField(t *testing.T) {
	_, err := Parse([]byte(`{"version":"1","tenant":{"id":"x"},"settings":{"timezone":"Africa/Cairo","reset_at":"00:00","default_action":"allow","fail_mode":"open","retention_days":1,"quota":{"daily_down_bytes":1,"daily_up_bytes":1,"throttle_at_pct":80,"block_at_pct":100,"throttle_rate_kbps":64},"dns":{"upstreams":["1.1.1.1"],"block_response":"nxdomain"},"datapath":{"mode":"sim"},"api":{"listen":"127.0.0.1:0"},"dhcp":{"enabled":false}},"typo_field":true}`))
	if err == nil {
		t.Fatal("expected unknown field error")
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
