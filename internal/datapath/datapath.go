// Package datapath is the enforcement abstraction. The Linux adapter uses
// nftables for accounting/blocking and tc for throttling; the Windows adapter
// (Phase 1b) implements the same interface over WinDivert + NetNat + NetQoS.
package datapath

import "context"

type Action int

const (
	Allow Action = iota
	Throttle
	Block
)

type Verdict struct {
	Action   Action `json:"action"`
	RateKbps int    `json:"rate_kbps,omitempty"`
}

type Device struct {
	ID  string
	MAC string
	IP  string
}

type Counters struct {
	Down int64 `json:"down"`
	Up   int64 `json:"up"`
}

type Config struct {
	LANInterface string
	WANInterface string
	GatewayIP    string
	Subnet       string // CIDR, e.g. 192.168.50.0/24
	NAT          bool
	Table        string
	BlockQUIC    bool
	BlockDoT     bool
	ForceDNS     bool
}

type Controller interface {
	Name() string
	Setup(ctx context.Context, cfg Config) error
	Apply(ctx context.Context, dev Device, v Verdict) error
	Stats(ctx context.Context) (map[string]Counters, error)
	Health(ctx context.Context) error
	Teardown(ctx context.Context) error
}
