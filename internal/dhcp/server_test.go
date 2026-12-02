package dhcp

import (
	"net"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

func testServer(t *testing.T, onLease func(LeaseInfo)) *Server {
	t.Helper()
	s, err := New(nil, Config{
		ServerIP:   net.ParseIP("192.168.50.1"),
		SubnetMask: net.CIDRMask(24, 32),
		Gateway:    net.ParseIP("192.168.50.1"),
		DNS:        net.ParseIP("192.168.50.1"),
		Lease:      time.Hour,
		RangeStart: net.ParseIP("192.168.50.100"),
		RangeEnd:   net.ParseIP("192.168.50.150"),
		Domain:     "school.local",
	}, onLease)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDiscoverOffer(t *testing.T) {
	s := testServer(t, nil)
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")
	discover, err := dhcpv4.NewDiscovery(mac)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.Handle(discover.ToBytes())
	if err != nil {
		t.Fatal(err)
	}
	if raw == nil {
		t.Fatal("no reply")
	}
	rep, err := dhcpv4.FromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if rep.MessageType() != dhcpv4.MessageTypeOffer {
		t.Fatalf("type=%v", rep.MessageType())
	}
	if rep.YourIPAddr.String() != "192.168.50.100" {
		t.Fatalf("yiaddr=%v", rep.YourIPAddr)
	}
	if got := rep.Router(); len(got) != 1 || got[0].String() != "192.168.50.1" {
		t.Fatalf("router=%v", got)
	}
	if got := rep.DNS(); len(got) != 1 || got[0].String() != "192.168.50.1" {
		t.Fatalf("dns=%v", got)
	}
	if rep.ServerIdentifier().String() != "192.168.50.1" {
		t.Fatalf("server id=%v", rep.ServerIdentifier())
	}
	if rep.IPAddressLeaseTime(0) != time.Hour {
		t.Fatalf("lease=%v", rep.IPAddressLeaseTime(0))
	}
}

func TestRequestAckAndLeaseCallback(t *testing.T) {
	var got LeaseInfo
	s := testServer(t, func(li LeaseInfo) { got = li })
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:02")

	discover, _ := dhcpv4.NewDiscovery(mac)
	offerRaw, err := s.Handle(discover.ToBytes())
	if err != nil || offerRaw == nil {
		t.Fatalf("discover: %v", err)
	}
	offer, _ := dhcpv4.FromBytes(offerRaw)

	req, err := dhcpv4.NewRequestFromOffer(offer, dhcpv4.WithOption(dhcpv4.OptHostName("laptop-1")))
	if err != nil {
		t.Fatal(err)
	}
	ackRaw, err := s.Handle(req.ToBytes())
	if err != nil {
		t.Fatal(err)
	}
	ack, err := dhcpv4.FromBytes(ackRaw)
	if err != nil {
		t.Fatal(err)
	}
	if ack.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("type=%v", ack.MessageType())
	}
	if got.MAC != "aa:bb:cc:dd:ee:02" || got.IP != "192.168.50.100" || got.Hostname != "laptop-1" {
		t.Fatalf("callback=%+v", got)
	}
}

func TestNakOnForeignRequest(t *testing.T) {
	s := testServer(t, nil)
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:03")
	// Build a REQUEST for an address outside the pool.
	r, err := dhcpv4.New(
		dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		dhcpv4.WithHwAddr(mac),
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.ParseIP("10.9.9.9"))),
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.Handle(r.ToBytes())
	if err != nil {
		t.Fatal(err)
	}
	rep, err := dhcpv4.FromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if rep.MessageType() != dhcpv4.MessageTypeNak {
		t.Fatalf("expected NAK, got %v", rep.MessageType())
	}
}
