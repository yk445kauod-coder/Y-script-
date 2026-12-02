// Package dhcp implements the NAMES DHCPv4 server. It is the DHCP authority for
// Mode A: every client gets NAMES as its default gateway and DNS server.
package dhcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"golang.org/x/net/ipv4"
)

type Config struct {
	ServerIP   net.IP
	SubnetMask net.IPMask
	Gateway    net.IP
	DNS        net.IP
	Lease      time.Duration
	RangeStart net.IP
	RangeEnd   net.IP
	Domain     string
	Reserved   map[string]string // MAC -> IP from policy
	IfIndex    int               // LAN interface index for broadcast replies
}

type LeaseInfo struct {
	MAC         string
	IP          string
	Hostname    string
	Fingerprint string
	Expires     time.Time
}

type Server struct {
	conn    net.PacketConn
	pc      *ipv4.PacketConn
	cfg     Config
	alloc   *Allocator
	onLease func(LeaseInfo)
}

func New(conn net.PacketConn, cfg Config, onLease func(LeaseInfo)) (*Server, error) {
	if cfg.ServerIP == nil || cfg.RangeStart == nil || cfg.RangeEnd == nil {
		return nil, errors.New("dhcp: ServerIP and range are required")
	}
	if cfg.Lease <= 0 {
		cfg.Lease = 8 * time.Hour
	}
	alloc, err := NewAllocator(cfg.RangeStart, cfg.RangeEnd, cfg.Lease, cfg.Reserved)
	if err != nil {
		return nil, err
	}
	srv := &Server{conn: conn, cfg: cfg, alloc: alloc, onLease: onLease}
	if conn != nil {
		srv.pc = ipv4.NewPacketConn(conn)
	}
	return srv, nil
}

func (s *Server) Allocator() *Allocator { return s.alloc }

func (s *Server) Serve(ctx context.Context) error {
	buf := make([]byte, 1500)
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		_ = s.conn.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := s.conn.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		reply, err := s.Handle(buf[:n])
		if err != nil || reply == nil {
			continue
		}
		dst := &net.UDPAddr{IP: net.IPv4bcast, Port: 68}
		if s.cfg.IfIndex > 0 {
			_, _ = s.pc.WriteTo(reply, &ipv4.ControlMessage{IfIndex: s.cfg.IfIndex}, dst)
		} else {
			_, _ = s.conn.WriteTo(reply, dst)
		}
	}
}

// Handle parses one client packet and returns the reply bytes, or nil when the
// packet should be ignored. It is pure so it can be unit-tested.
func (s *Server) Handle(raw []byte) ([]byte, error) {
	req, err := dhcpv4.FromBytes(raw)
	if err != nil {
		return nil, err
	}
	mt := req.MessageType()
	mac := req.ClientHWAddr.String()
	switch mt {
	case dhcpv4.MessageTypeDiscover:
		ip := s.alloc.Offer(mac, req.RequestedIPAddress())
		if ip == nil {
			return nil, nil
		}
		return s.reply(req, dhcpv4.MessageTypeOffer, ip)
	case dhcpv4.MessageTypeRequest:
		want := req.RequestedIPAddress()
		if want == nil {
			want = req.ClientIPAddr
		}
		ip := s.alloc.Offer(mac, want)
		if ip == nil || (want != nil && !want.Equal(ip)) {
			return s.reply(req, dhcpv4.MessageTypeNak, nil)
		}
		if s.onLease != nil {
			s.onLease(LeaseInfo{
				MAC: mac, IP: ip.String(),
				Hostname:    req.HostName(),
				Fingerprint: fingerprint(req),
				Expires:     time.Now().Add(s.cfg.Lease),
			})
		}
		return s.reply(req, dhcpv4.MessageTypeAck, ip)
	case dhcpv4.MessageTypeRelease, dhcpv4.MessageTypeDecline:
		s.alloc.Release(mac)
		return nil, nil
	default:
		return nil, nil
	}
}

func (s *Server) reply(req *dhcpv4.DHCPv4, mt dhcpv4.MessageType, yiaddr net.IP) ([]byte, error) {
	mods := []dhcpv4.Modifier{
		dhcpv4.WithMessageType(mt),
		dhcpv4.WithServerIP(s.cfg.ServerIP),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(s.cfg.ServerIP)),
	}
	if yiaddr != nil {
		mods = append(mods,
			dhcpv4.WithYourIP(yiaddr),
			dhcpv4.WithLeaseTime(uint32(s.cfg.Lease.Seconds())),
			dhcpv4.WithNetmask(s.cfg.SubnetMask),
			dhcpv4.WithRouter(s.cfg.Gateway),
			dhcpv4.WithDNS(s.cfg.DNS),
			dhcpv4.WithOptionCopied(req, dhcpv4.OptionHostName),
		)
		if s.cfg.Domain != "" {
			mods = append(mods, dhcpv4.WithOption(dhcpv4.OptDomainName(s.cfg.Domain)))
		}
	}
	rep, err := dhcpv4.NewReplyFromRequest(req, mods...)
	if err != nil {
		return nil, fmt.Errorf("dhcp: build reply: %w", err)
	}
	return rep.ToBytes(), nil
}

func fingerprint(req *dhcpv4.DHCPv4) string {
	parts := []string{}
	if v := req.Options.Get(dhcpv4.OptionClassIdentifier); len(v) > 0 {
		parts = append(parts, "vendor="+string(v))
	}
	if prl := req.Options.Get(dhcpv4.OptionParameterRequestList); len(prl) > 0 {
		parts = append(parts, fmt.Sprintf("prl=%x", prl))
	}
	if len(parts) == 0 {
		return "unknown"
	}
	return join(parts, ";")
}

func join(xs []string, sep string) string {
	out := ""
	for i, x := range xs {
		if i > 0 {
			out += sep
		}
		out += x
	}
	return out
}
