// Package dns implements the internal recursive-forwarding resolver used as the
// DNS enforcement point: per-device policy, block responses, ECH stripping and
// best-effort IP learning for clients that bypass DNS later.
package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"names/internal/policy"
)

type Config struct {
	Upstreams     []string
	BlockResponse string // nxdomain | zero | refuse
	StripECH      bool
	Timeout       time.Duration
}

type QueryEvent struct {
	DeviceIP string
	Host     string
	QType    uint16
	Blocked  bool
	Reason   string
	Rcode    int
	Millis   int64
}

type BlockFunc func(deviceIP, host string, qtype uint16) (bool, string)
type LearnFunc func(domain string, ips []string, ttl time.Duration)

type Server struct {
	cfg      Config
	block    BlockFunc
	learn    LearnFunc
	onQuery  func(QueryEvent)
	client   *dns.Client
	tcp      *dns.Client
	learnSem chan struct{}
}

func New(cfg Config, block BlockFunc, learn LearnFunc, onQuery func(QueryEvent)) *Server {
	if cfg.BlockResponse == "" {
		cfg.BlockResponse = "nxdomain"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if len(cfg.Upstreams) == 0 {
		cfg.Upstreams = []string{"1.1.1.1:53", "9.9.9.9:53"}
	}
	return &Server{
		cfg: cfg, block: block, learn: learn, onQuery: onQuery,
		client:   &dns.Client{Net: "udp", Timeout: cfg.Timeout},
		tcp:      &dns.Client{Net: "tcp", Timeout: cfg.Timeout},
		learnSem: make(chan struct{}, 4),
	}
}

func (s *Server) Handler() dns.Handler { return dns.HandlerFunc(s.ServeDNS) }

// ListenAndServe starts UDP and TCP listeners on addr. It returns once both are
// bound; shutdown happens through ctx.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("dns udp: %w", err)
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return fmt.Errorf("dns tcp: %w", err)
	}
	udpSrv := &dns.Server{PacketConn: pc, Handler: s.Handler()}
	tcpSrv := &dns.Server{Listener: l, Handler: s.Handler()}
	errCh := make(chan error, 2)
	go func() { errCh <- udpSrv.ActivateAndServe() }()
	go func() { errCh <- tcpSrv.ActivateAndServe() }()
	go func() {
		<-ctx.Done()
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	}()
	select {
	case err := <-errCh:
		if ctx.Err() != nil {
			return nil
		}
		return err
	case <-ctx.Done():
		return nil
	}
}

func (s *Server) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	start := time.Now()
	if len(req.Question) != 1 {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeFormatError)
		_ = w.WriteMsg(m)
		return
	}
	q := req.Question[0]
	host := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	deviceIP := ""
	if addr, ok := w.RemoteAddr().(*net.UDPAddr); ok {
		deviceIP = addr.IP.String()
	} else if addr, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		deviceIP = addr.IP.String()
	}

	if s.block != nil && host != "" {
		if blocked, reason := s.block(deviceIP, host, q.Qtype); blocked {
			if s.learn != nil {
				s.learnAsync(host, reason)
			}
			s.writeBlocked(w, req)
			s.emit(QueryEvent{DeviceIP: deviceIP, Host: host, QType: q.Qtype, Blocked: true,
				Reason: reason, Rcode: s.blockRcode(), Millis: time.Since(start).Milliseconds()})
			return
		}
	}

	resp, err := s.exchange(req)
	if err != nil {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
		s.emit(QueryEvent{DeviceIP: deviceIP, Host: host, QType: q.Qtype,
			Reason: "upstream: " + err.Error(), Rcode: dns.RcodeServerFailure, Millis: time.Since(start).Milliseconds()})
		return
	}
	if s.cfg.StripECH {
		StripECH(resp)
	}
	_ = w.WriteMsg(resp)
	s.emit(QueryEvent{DeviceIP: deviceIP, Host: host, QType: q.Qtype,
		Rcode: resp.Rcode, Millis: time.Since(start).Milliseconds()})
}

func (s *Server) exchange(req *dns.Msg) (*dns.Msg, error) {
	var lastErr error
	for _, up := range s.cfg.Upstreams {
		if !strings.Contains(up, ":") {
			up = net.JoinHostPort(up, "53")
		}
		q := req.Copy()
		q.RecursionDesired = true
		resp, _, err := s.client.Exchange(q, up)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.Truncated {
			if r2, _, err2 := s.tcp.Exchange(q, up); err2 == nil {
				return r2, nil
			}
		}
		return resp, nil
	}
	return nil, lastErr
}

func (s *Server) blockRcode() int {
	switch s.cfg.BlockResponse {
	case "refuse":
		return dns.RcodeRefused
	case "zero":
		return dns.RcodeSuccess
	default:
		return dns.RcodeNameError
	}
}

func (s *Server) writeBlocked(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	q := req.Question[0]
	switch s.cfg.BlockResponse {
	case "zero":
		switch q.Qtype {
		case dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4zero,
			})
		case dns.TypeAAAA:
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: net.IPv6zero,
			})
		default:
			m.Rcode = dns.RcodeNameError
		}
	case "refuse":
		m.Rcode = dns.RcodeRefused
	default:
		m.Rcode = dns.RcodeNameError
	}
	_ = w.WriteMsg(m)
}

func (s *Server) emit(e QueryEvent) {
	if s.onQuery != nil {
		s.onQuery(e)
	}
}

// learnAsync resolves a blocked name upstream only to record its addresses, so
// the datapath can still drop traffic from clients that cached the IP or use
// DoH. The client itself keeps receiving the block response.
func (s *Server) learnAsync(host, reason string) {
	select {
	case s.learnSem <- struct{}{}:
	default:
		return // too many in-flight learning lookups; skip this one
	}
	go func() {
		defer func() { <-s.learnSem }()
		ctx, cancel := context.WithTimeout(context.Background(), s.cfg.Timeout)
		defer cancel()
		var ips []string
		var ttl uint32 = 300
		for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
			m := new(dns.Msg)
			m.SetQuestion(dns.Fqdn(host), t)
			m.RecursionDesired = true
			resp, err := s.exchangeCtx(ctx, m)
			if err != nil || resp == nil {
				continue
			}
			for _, rr := range resp.Answer {
				switch v := rr.(type) {
				case *dns.A:
					ips = append(ips, v.A.String())
					ttl = v.Hdr.Ttl
				case *dns.AAAA:
					ips = append(ips, v.AAAA.String())
					ttl = v.Hdr.Ttl
				}
			}
		}
		if len(ips) > 0 {
			s.learn(host, ips, time.Duration(ttl)*time.Second)
		}
	}()
}

func (s *Server) exchangeCtx(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	for _, up := range s.cfg.Upstreams {
		if !strings.Contains(up, ":") {
			up = net.JoinHostPort(up, "53")
		}
		resp, _, err := s.client.ExchangeContext(ctx, req, up)
		if err == nil {
			return resp, nil
		}
	}
	return nil, context.DeadlineExceeded
}

// StripECH removes echconfig parameters from HTTPS/SVCB answers. It is
// best-effort: RFC 9460 says clients must ignore unknown keys, but a resolver
// cannot prevent a client from using a cached ECHConfig.
func StripECH(m *dns.Msg) int {
	n := 0
	for _, rr := range m.Answer {
		switch v := rr.(type) {
		case *dns.HTTPS:
			n += stripSVCB(&v.SVCB)
		case *dns.SVCB:
			n += stripSVCB(v)
		}
	}
	return n
}

func stripSVCB(s *dns.SVCB) int {
	out := s.Value[:0]
	n := 0
	for _, kv := range s.Value {
		if kv.Key() == dns.SVCB_ECHCONFIG {
			n++
			continue
		}
		out = append(out, kv)
	}
	s.Value = out
	return n
}

// VerdictBlock adapts a policy engine to BlockFunc for one device.
func VerdictBlock(eval func(deviceIP, host string, qtype uint16) policy.Decision) BlockFunc {
	return func(deviceIP, host string, qtype uint16) (bool, string) {
		d := eval(deviceIP, host, qtype)
		return d.Action == policy.Block, d.Reason
	}
}
