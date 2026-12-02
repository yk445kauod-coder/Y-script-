package blocklist

import (
	"testing"
	"time"
)

func TestSuffixAndAllowPrecedence(t *testing.T) {
	m := New()
	m.AddBlock("tiktok.com", "social")
	m.AddBlock("*.doubleclick.net", "ads")
	m.AddAllow("learn.tiktok.com")

	cases := []struct {
		host string
		want bool
	}{
		{"tiktok.com", true},
		{"www.tiktok.com", true},
		{"deep.www.tiktok.com", true},
		{"learn.tiktok.com", false},
		{"nottiktok.com", false},
		{"ad.doubleclick.net", true},
		{"doubleclick.net", true},
	}
	for _, c := range cases {
		got, _ := m.Match(c.host)
		if got != c.want {
			t.Errorf("Match(%q)=%v want %v", c.host, got, c.want)
		}
	}
}

func TestExactAndWildcard(t *testing.T) {
	m := New()
	m.AddBlock("=example.com", "exact")
	m.AddBlock("*", "all")
	if ok, _ := m.Match("example.com"); !ok {
		t.Fatal("exact should match")
	}
	if ok, _ := m.Match("anything.test"); !ok {
		t.Fatal("wildcard should match")
	}
}

func TestIDN(t *testing.T) {
	m := New()
	m.AddBlock("مثال.مصر", "idn")
	ok, reason := m.Match("xn--mgbh0fb.xn--wgbh1c")
	if !ok || reason != "idn" {
		t.Fatalf("punycode host not matched: %v %q", ok, reason)
	}
}

func TestLearnIPAndExpiry(t *testing.T) {
	m := New()
	m.SetIPTTLCap(5 * time.Minute)
	now := time.Now()
	if n := m.Learn("ads.example", []string{"203.0.113.7", "not-an-ip"}, 60*time.Second, now); n != 1 {
		t.Fatalf("learned %d", n)
	}
	if ok, reason := m.MatchIP("203.0.113.7", now); !ok || reason != "ads.example" {
		t.Fatalf("MatchIP=%v %q", ok, reason)
	}
	if ok, _ := m.MatchIP("203.0.113.7", now.Add(2*time.Minute)); ok {
		t.Fatal("IP should expire")
	}
	if len(m.BlockedIPs(now.Add(2*time.Minute))) != 0 {
		t.Fatal("expired IP should be garbage collected")
	}
}

func TestLearnSkipsLargeAnswers(t *testing.T) {
	m := New()
	ips := make([]string, 9)
	for i := range ips {
		ips[i] = "198.51.100." + string(rune('1'+i))
	}
	if n := m.Learn("cdn.example", ips, time.Minute, time.Now()); n != 0 {
		t.Fatalf("should skip shared CDN answer, learned %d", n)
	}
}

func TestCategoryReason(t *testing.T) {
	m := New()
	m.AddCategory("ads", []string{"adservice.example"})
	ok, reason := m.Match("x.adservice.example")
	if !ok || reason != "category:ads" {
		t.Fatalf("got %v %q", ok, reason)
	}
}
