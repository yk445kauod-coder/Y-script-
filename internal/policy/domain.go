package policy

import (
	"strings"

	"golang.org/x/net/idna"
)

// NormalizeDomain lowercases, strips a trailing dot and converts IDN to punycode.
func NormalizeDomain(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return ""
	}
	if ascii, err := idna.Lookup.ToASCII(s); err == nil {
		s = ascii
	}
	return s
}

// MatchDomain reports whether host matches pattern.
//
// "*"              -> every host
// "example.com"    -> example.com and every subdomain
// "*.example.com"  -> example.com and every subdomain (same as above)
// "ads.example.com"-> that host and its subdomains
//
// A leading "=" forces an exact match: "=example.com" does not match a.example.com.
func MatchDomain(pattern, host string) bool {
	p := NormalizeDomain(pattern)
	h := NormalizeDomain(host)
	if p == "" || h == "" {
		return false
	}
	if p == "*" {
		return true
	}
	if strings.HasPrefix(p, "=") {
		return h == strings.TrimPrefix(p, "=")
	}
	p = strings.TrimPrefix(p, "*.")
	if h == p {
		return true
	}
	return strings.HasSuffix(h, "."+p)
}
