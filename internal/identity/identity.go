// Package identity is the seam between "a packet arrived from 192.168.50.23"
// and "this is a person or a managed device". Phase 1 only ships DeviceSource;
// a captive portal, 802.1X or SSO implements Source later without touching the
// policy engine or the datapath.
package identity

import (
	"context"
	"strings"
)

type Kind string

const (
	KindDevice Kind = "device"
	KindUser   Kind = "user"
)

type Identity struct {
	ID       string `json:"id"`
	Kind     Kind   `json:"kind"`
	TenantID string `json:"tenant_id,omitempty"`
	MAC      string `json:"mac,omitempty"`
	IP       string `json:"ip,omitempty"`
	User     string `json:"user,omitempty"`
	DeviceID string `json:"device_id,omitempty"`
}

type Hint struct {
	MAC      string
	IP       string
	Username string
	Portal   string
}

type Source interface {
	Name() string
	Resolve(ctx context.Context, hint Hint) (Identity, error)
}

// DeviceSource binds the quota to the device. It is intentionally honest about
// its limit: a phone that rotates its MAC gets a new identity.
type DeviceSource struct{}

func (DeviceSource) Name() string { return "device" }

func (DeviceSource) Resolve(_ context.Context, hint Hint) (Identity, error) {
	mac := strings.ToLower(strings.TrimSpace(hint.MAC))
	return Identity{
		ID:   "mac:" + mac,
		Kind: KindDevice,
		MAC:  mac,
		IP:   hint.IP,
	}, nil
}
