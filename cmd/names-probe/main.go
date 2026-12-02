// names-probe is a lab tool: DHCP client, DNS query and HTTP fetch from inside
// a network namespace. It is not part of the gateway.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/miekg/dns"

	"names/internal/dhcp"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "dhcp":
		fs := flag.NewFlagSet("dhcp", flag.ExitOnError)
		iface := fs.String("iface", "eth0", "interface to send from")
		fs.Parse(os.Args[2:])
		if err := dhcpProbe(*iface); err != nil {
			fail(err)
		}
	case "dns":
		fs := flag.NewFlagSet("dns", flag.ExitOnError)
		server := fs.String("server", "192.168.50.1:53", "DNS server")
		name := fs.String("name", "example.com", "name to query")
		qtype := fs.String("type", "A", "A or HTTPS")
		fs.Parse(os.Args[2:])
		if err := dnsProbe(*server, *name, *qtype); err != nil {
			fail(err)
		}
	case "http":
		fs := flag.NewFlagSet("http", flag.ExitOnError)
		url := fs.String("url", "http://10.0.0.2:8080/", "URL")
		src := fs.String("src", "", "source IP")
		fs.Parse(os.Args[2:])
		if err := httpProbe(*url, *src); err != nil {
			fail(err)
		}
	case "serve-dns":
		fs := flag.NewFlagSet("serve-dns", flag.ExitOnError)
		addr := fs.String("listen", "10.0.0.2:5353", "listen address")
		ip := fs.String("answer", "203.0.113.10", "A record answer")
		fs.Parse(os.Args[2:])
		if err := serveDNS(*addr, *ip); err != nil {
			fail(err)
		}
	case "serve-http":
		fs := flag.NewFlagSet("serve-http", flag.ExitOnError)
		addr := fs.String("listen", "10.0.0.2:8080", "listen address")
		size := fs.Int("size", 0, "pad the response to this many bytes")
		fs.Parse(os.Args[2:])
		if err := http.ListenAndServe(*addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body := []byte("names-lab-ok\n")
			n := *size
			if v := r.URL.Query().Get("n"); v != "" {
				if x, err := strconv.Atoi(v); err == nil {
					n = x
				}
			}
			if n > len(body) {
				body = append(body, make([]byte, n-len(body))...)
			}
			w.Write(body)
		})); err != nil {
			fail(err)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: names-probe COMMAND [flags]
  dhcp -iface eth0
  dns  -server 192.168.50.1:53 -name example.com [-type A|HTTPS]
  http -url http://10.0.0.2:8080/
  serve-dns  -listen 10.0.0.2:5353 -answer 203.0.113.10
  serve-http -listen 10.0.0.2:8080
`)
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func dhcpProbe(iface string) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 68})
	if err != nil {
		return fmt.Errorf("bind :68 (need root): %w", err)
	}
	defer conn.Close()
	if err := dhcp.EnableBroadcast(conn); err != nil {
		return err
	}
	disc, err := dhcpv4.NewDiscovery(ifi.HardwareAddr, dhcpv4.WithOption(dhcpv4.OptHostName("names-probe")))
	if err != nil {
		return err
	}
	if _, err := conn.WriteToUDP(disc.ToBytes(), &net.UDPAddr{IP: net.IPv4bcast, Port: 67}); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return fmt.Errorf("no DHCP reply: %w", err)
	}
	offer, err := dhcpv4.FromBytes(buf[:n])
	if err != nil {
		return err
	}
	if offer.MessageType() != dhcpv4.MessageTypeOffer {
		return fmt.Errorf("expected OFFER, got %v", offer.MessageType())
	}
	req, err := dhcpv4.NewRequestFromOffer(offer)
	if err != nil {
		return err
	}
	if _, err := conn.WriteToUDP(req.ToBytes(), &net.UDPAddr{IP: net.IPv4bcast, Port: 67}); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err = conn.ReadFromUDP(buf)
	if err != nil {
		return fmt.Errorf("no DHCP ACK: %w", err)
	}
	ack, err := dhcpv4.FromBytes(buf[:n])
	if err != nil {
		return err
	}
	if ack.MessageType() != dhcpv4.MessageTypeAck {
		return fmt.Errorf("expected ACK, got %v", ack.MessageType())
	}
	routers := ack.Router()
	dnsServers := ack.DNS()
	fmt.Printf("ip=%s mask=%s gateway=%v dns=%v lease=%s\n",
		ack.YourIPAddr, net.IP(ack.SubnetMask()).String(), routers, dnsServers, ack.IPAddressLeaseTime(0))
	return nil
}

func dnsProbe(server, name, qtype string) error {
	t := uint16(dns.TypeA)
	if qtype == "HTTPS" {
		t = dns.TypeHTTPS
	}
	c := &dns.Client{Timeout: 5 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), t)
	resp, rtt, err := c.Exchange(m, server)
	if err != nil {
		return err
	}
	fmt.Printf("rcode=%s rtt=%s answers=%d\n", dns.RcodeToString[resp.Rcode], rtt, len(resp.Answer))
	for _, rr := range resp.Answer {
		fmt.Println(rr.String())
	}
	return nil
}

func httpProbe(url, src string) error {
	start := time.Now()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if src != "" {
		ip := net.ParseIP(src)
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{LocalAddr: &net.TCPAddr{IP: ip}, Timeout: 10 * time.Second}
			return d.DialContext(ctx, network, addr)
		}
	}
	cl := &http.Client{Timeout: 30 * time.Second, Transport: tr}
	resp, err := cl.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	n, _ := io.Copy(io.Discard, resp.Body)
	fmt.Printf("status=%d bytes=%d elapsed=%s\n", resp.StatusCode, n, time.Since(start).Round(time.Millisecond))
	return nil
}

func serveDNS(addr, answer string) error {
	ip := net.ParseIP(answer)
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		for _, q := range req.Question {
			switch q.Qtype {
			case dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: ip,
				})
			case dns.TypeHTTPS:
				h := &dns.HTTPS{}
				h.Hdr = dns.RR_Header{Name: q.Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60}
				h.Priority = 1
				h.Target = "."
				h.Value = append(h.Value, &dns.SVCBAlpn{Alpn: []string{"h2"}})
				h.Value = append(h.Value, &dns.SVCBECHConfig{ECH: []byte{0xfe, 0x0d, 0x01, 0x02, 0x03}})
				m.Answer = append(m.Answer, h)
			}
		}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{Addr: addr, Net: "udp", Handler: mux}
	fmt.Println("dns upstream on", addr)
	return srv.ListenAndServe()
}
