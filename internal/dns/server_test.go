package dns

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"names/internal/blocklist"
)

func startUpstream(t *testing.T) (addr string, stop func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		q := req.Question[0]
		if q.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.ParseIP("203.0.113.10")})
		}
		if q.Qtype == dns.TypeHTTPS {
			h := &dns.HTTPS{}
			h.Hdr = dns.RR_Header{Name: q.Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 30}
			h.Priority = 1
			h.Target = "."
			h.Value = append(h.Value, &dns.SVCBAlpn{Alpn: []string{"h2"}})
			h.Value = append(h.Value, &dns.SVCBECHConfig{ECH: []byte{0xfe, 0x0d, 0x01, 0x02}})
			m.Answer = append(m.Answer, h)
		}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go srv.ActivateAndServe()
	return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }
}

func startResolver(t *testing.T, block BlockFunc, learn LearnFunc, resp string) (addr string, s *Server, stop func()) {
	t.Helper()
	s = New(Config{Upstreams: []string{startUpstreamAddr(t)}, BlockResponse: resp, StripECH: true}, block, learn, nil)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: s.Handler()}
	go srv.ActivateAndServe()
	return pc.LocalAddr().String(), s, func() { _ = srv.Shutdown() }
}

// startUpstreamAddr starts a throwaway upstream and registers its cleanup on t.
func startUpstreamAddr(t *testing.T) string {
	a, stop := startUpstream(t)
	t.Cleanup(stop)
	return a
}

func query(t *testing.T, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	c := &dns.Client{Timeout: 2 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestBlockedDomain(t *testing.T) {
	addr, _, stop := startResolver(t, func(_, host string, _ uint16) (bool, string) {
		return host == "blocked.example", "test"
	}, nil, "nxdomain")
	defer stop()
	resp := query(t, addr, "blocked.example", dns.TypeA)
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode=%v", resp.Rcode)
	}
}

func TestZeroResponse(t *testing.T) {
	addr, _, stop := startResolver(t, func(_, _ string, _ uint16) (bool, string) { return true, "test" }, nil, "zero")
	defer stop()
	resp := query(t, addr, "anything.example", dns.TypeA)
	if len(resp.Answer) != 1 {
		t.Fatalf("answers=%v", resp.Answer)
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok || !a.A.Equal(net.IPv4zero) {
		t.Fatalf("answer=%v", resp.Answer[0])
	}
}

func TestStripECH(t *testing.T) {
	addr, _, stop := startResolver(t, nil, nil, "nxdomain")
	defer stop()
	resp := query(t, addr, "example.com", dns.TypeHTTPS)
	if len(resp.Answer) == 0 {
		t.Fatal("no HTTPS answer")
	}
	h, ok := resp.Answer[0].(*dns.HTTPS)
	if !ok {
		t.Fatalf("answer type %T", resp.Answer[0])
	}
	for _, kv := range h.Value {
		if kv.Key() == dns.SVCB_ECHCONFIG {
			t.Fatal("ECH was not stripped")
		}
	}
	if len(h.Value) == 0 {
		t.Fatal("other SVCB parameters were removed too")
	}
}

func TestLearnBlockedIPs(t *testing.T) {
	m := blocklist.New()
	learned := make(chan struct{}, 1)
	addr, _, stop := startResolver(t, func(_, host string, _ uint16) (bool, string) {
		return host == "ads.example", "ads"
	}, func(domain string, ips []string, ttl time.Duration) {
		m.Learn(domain, ips, ttl, time.Now())
		select {
		case learned <- struct{}{}:
		default:
		}
	}, "nxdomain")
	defer stop()

	query(t, addr, "ads.example", dns.TypeA)
	select {
	case <-learned:
	case <-time.After(3 * time.Second):
		t.Fatal("learning callback did not fire")
	}
	if ok, reason := m.MatchIP("203.0.113.10", time.Now()); !ok || reason != "ads.example" {
		t.Fatalf("learned IP missing: %v %q", ok, reason)
	}
}

func TestUpstreamFailure(t *testing.T) {
	s := New(Config{Upstreams: []string{"127.0.0.1:1"}, Timeout: 200 * time.Millisecond}, nil, nil, nil)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: s.Handler()}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	resp := query(t, pc.LocalAddr().String(), "example.com", dns.TypeA)
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode=%v", resp.Rcode)
	}
}

var _ = context.Background
