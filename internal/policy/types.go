// Package policy implements NAMES Policy-as-Data: loading, validation and the
// pure evaluation function behind the Decision API.
package policy

import "time"

type Action string

const (
	Allow    Action = "allow"
	Block    Action = "block"
	Throttle Action = "throttle"
	Verify   Action = "verify"
)

type Policy struct {
	Version  string              `json:"version"`
	Tenant   Tenant              `json:"tenant"`
	Settings Settings            `json:"settings"`
	Groups   []Group             `json:"groups"`
	Devices  []Device            `json:"devices"`
	Rules    []Rule              `json:"rules"`
	Lists    map[string][]string `json:"lists,omitempty"`
}

type Tenant struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"` // school | company | hospital | isp
}

type Settings struct {
	Timezone      string       `json:"timezone"`
	ResetAt       string       `json:"reset_at"` // local HH:MM, day boundary
	DefaultAction Action       `json:"default_action"`
	FailMode      string       `json:"fail_mode"` // open | closed
	RetentionDays int          `json:"retention_days"`
	Quota         QuotaLimits  `json:"quota"`
	DNS           DNSSettings  `json:"dns"`
	DataPath      DataPath     `json:"datapath"`
	API           APISettings  `json:"api"`
	DHCP          DHCPSettings `json:"dhcp"`
	ZTE           ZTESettings  `json:"zte"`
}

type QuotaLimits struct {
	DailyDownBytes   int64 `json:"daily_down_bytes"`
	DailyUpBytes     int64 `json:"daily_up_bytes"`
	ThrottleAtPct    int   `json:"throttle_at_pct"`
	BlockAtPct       int   `json:"block_at_pct"`
	ThrottleRateKbps int   `json:"throttle_rate_kbps"`
}

type DNSSettings struct {
	Upstreams     []string `json:"upstreams"`
	BlockResponse string   `json:"block_response"` // nxdomain | zero | refuse
	StripECH      bool     `json:"strip_ech"`
	BlockDoT      bool     `json:"block_dot"`
}

type DataPath struct {
	Mode         string `json:"mode"` // auto | sim | nftables | windivert
	LANInterface string `json:"lan_interface"`
	WANInterface string `json:"wan_interface"`
	BlockQUIC    bool   `json:"block_quic"` // drop UDP/443 to force TCP
	BlockDoT     bool   `json:"block_dot"`  // drop TCP+UDP/853
	ForceDNS     bool   `json:"force_dns"`  // drop forwarded port 53
}

type APISettings struct {
	Listen string `json:"listen"`
	Token  string `json:"token"`
}

type DHCPSettings struct {
	Enabled    bool   `json:"enabled"`
	Interface  string `json:"interface"`
	RangeStart string `json:"range_start"`
	RangeEnd   string `json:"range_end"`
	SubnetMask string `json:"subnet_mask"`
	Gateway    string `json:"gateway"`
	DNSServer  string `json:"dns_server"`
	LeaseHours int    `json:"lease_hours"`
}

// ZTESettings is the Mode B adapter configuration. Passwords should normally
// come from the ZTE_PASSWORD environment variable; the field exists for
// lab/offline deployments and is stored locally only.
type ZTESettings struct {
	Enabled         bool   `json:"enabled"`
	BaseURL         string `json:"base_url"`
	Username        string `json:"username"`
	Password        string `json:"password,omitempty"`
	LoginPath       string `json:"login_path,omitempty"`
	LoginAction     string `json:"login_action,omitempty"`
	UsernameField   string `json:"username_field,omitempty"`
	PasswordField   string `json:"password_field,omitempty"`
	CSRFField       string `json:"csrf_field,omitempty"`
	DHCPOnPath      string `json:"dhcp_on_path,omitempty"`
	DHCPOffPath     string `json:"dhcp_off_path,omitempty"`
	AutoRestoreDHCP bool   `json:"auto_restore_dhcp,omitempty"`
}

type Group struct {
	ID            string       `json:"id"`
	Name          string       `json:"name"`
	DefaultAction Action       `json:"default_action,omitempty"`
	Quota         *QuotaLimits `json:"quota,omitempty"`
	AllowDomains  []string     `json:"allow_domains,omitempty"`
	BlockDomains  []string     `json:"block_domains,omitempty"`
}

type Device struct {
	ID      string       `json:"id"`
	MAC     string       `json:"mac"`
	IP      string       `json:"ip,omitempty"`
	Name    string       `json:"name"`
	Group   string       `json:"group"`
	User    string       `json:"user,omitempty"`
	Blocked bool         `json:"blocked,omitempty"`
	Static  bool         `json:"static,omitempty"`
	Quota   *QuotaLimits `json:"quota,omitempty"`
}

type Rule struct {
	ID          string    `json:"id"`
	Priority    int       `json:"priority"` // lower wins
	Action      Action    `json:"action"`
	Enabled     *bool     `json:"enabled,omitempty"`
	BypassQuota bool      `json:"bypass_quota,omitempty"`
	Match       Match     `json:"match"`
	Schedule    *Schedule `json:"schedule,omitempty"`
}

type Match struct {
	Devices    []string `json:"devices,omitempty"` // device IDs
	Groups     []string `json:"groups,omitempty"`
	Domains    []string `json:"domains,omitempty"`
	Categories []string `json:"categories,omitempty"`
	Protocols  []string `json:"protocols,omitempty"` // tcp | udp
	Ports      []int    `json:"ports,omitempty"`
}

type Schedule struct {
	Days []int  `json:"days"` // 0=Sunday .. 6=Saturday
	From string `json:"from"`
	To   string `json:"to"`
}

// Runtime state is not part of the signed policy file.
type Runtime struct {
	NetworkBlocked bool
	GroupBlocked   map[string]bool
	DeviceBlocked  map[string]bool
	BlockedIPs     map[string]string // destination IP -> reason, learned from DNS
	Now            time.Time
}

type DeviceRef struct {
	ID    string `json:"id,omitempty"`
	MAC   string `json:"mac,omitempty"`
	IP    string `json:"ip,omitempty"`
	Group string `json:"group,omitempty"`
	User  string `json:"user,omitempty"`
}

type Destination struct {
	Host     string `json:"host,omitempty"`
	IP       string `json:"ip,omitempty"`
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	SNI      string `json:"sni,omitempty"`
}

type Traffic struct {
	Down int64 `json:"down"`
	Up   int64 `json:"up"`
}

type Request struct {
	Device      DeviceRef
	Destination Destination
	Traffic     Traffic
	At          time.Time
}

type Decision struct {
	Action   Action `json:"action"`
	RuleID   string `json:"rule_id,omitempty"`
	Reason   string `json:"reason"`
	RateKbps int    `json:"rate_kbps,omitempty"`
	QuotaPct int    `json:"quota_pct,omitempty"`
}
