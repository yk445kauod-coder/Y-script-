// Package daemon wires the policy engine, DHCP, DNS, datapath and local API into
// one process. It is the thing that runs as a Windows service or a systemd unit.
package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"names/internal/api"
	"names/internal/blocklist"
	"names/internal/config"
	"names/internal/datapath"
	"names/internal/dhcp"
	"names/internal/dns"
	"names/internal/policy"
	"names/internal/quota"
	"names/internal/store"
)

type Daemon struct {
	cfg     *config.Config
	version string
	log     *slog.Logger
	started time.Time

	st      *store.Store
	eng     atomic.Pointer[policy.Engine]
	pol     atomic.Pointer[policy.Policy]
	tracker *quota.Tracker
	matcher *blocklist.Matcher
	dp      datapath.Controller

	mu             sync.Mutex
	networkBlocked bool
	deviceBlocked  map[string]bool
	verdicts       map[string]policy.Decision
	applied        map[string]datapath.Verdict
	lastCounters   map[string]datapath.Counters
	refs           map[string]policy.DeviceRef
	stages         map[string]string
	staticSeen     map[string]bool
	lastSeen       map[string]time.Time

	dhcpPC    net.PacketConn
	dhcpSrv   *dhcp.Server
	dnsSrv    *dns.Server
	apiSrv    *api.Server
	cancel    context.CancelFunc
	emergency bool
}

func New(cfg *config.Config, version string, log *slog.Logger) (*Daemon, error) {
	p, err := policy.Load(cfg.Policy)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(cfg.DB)
	if err != nil {
		return nil, err
	}
	d := &Daemon{
		cfg: cfg, version: version, log: log, started: time.Now(),
		st: st, tracker: quota.New(mustLocation(p.Settings.Timezone), mustReset(p.Settings.ResetAt)),
		matcher: blocklist.New(), deviceBlocked: map[string]bool{},
		verdicts: map[string]policy.Decision{}, applied: map[string]datapath.Verdict{},
		lastCounters: map[string]datapath.Counters{}, refs: map[string]policy.DeviceRef{},
		stages: map[string]string{}, staticSeen: map[string]bool{}, lastSeen: map[string]time.Time{},
	}
	d.pol.Store(p)
	if err := d.reloadEngine(); err != nil {
		st.Close()
		return nil, err
	}
	day := d.eng.Load().DayKey(time.Now())
	saved, err := st.LoadCounters(day)
	if err != nil {
		st.Close()
		return nil, err
	}
	for id, u := range saved {
		d.tracker.Set(id, u.Down, u.Up, time.Now())
	}
	d.seedRefs(p)

	mode := cfg.DataPathMode
	if mode == "" {
		mode = p.Settings.DataPath.Mode
	}
	dp, err := d.newDatapath(mode)
	if err != nil {
		st.Close()
		return nil, err
	}
	d.dp = dp
	if err := dp.Setup(context.Background(), datapath.Config{
		LANInterface: firstNonEmpty(cfg.LANInterface, p.Settings.DataPath.LANInterface),
		WANInterface: firstNonEmpty(cfg.WANInterface, p.Settings.DataPath.WANInterface),
		GatewayIP:    p.Settings.DHCP.Gateway,
		Subnet:       subnetOf(p),
		NAT:          true,
		Table:        "names",
		BlockQUIC:    p.Settings.DataPath.BlockQUIC,
		BlockDoT:     p.Settings.DataPath.BlockDoT,
		ForceDNS:     p.Settings.DataPath.ForceDNS,
	}); err != nil {
		st.Close()
		return nil, err
	}

	apiAddr := firstNonEmpty(cfg.APIListen, p.Settings.API.Listen, "127.0.0.1:8080")
	token := firstNonEmpty(cfg.APIToken, p.Settings.API.Token)
	d.apiSrv = api.New(apiAddr, token, d)
	return d, nil
}

func (d *Daemon) newDatapath(mode string) (datapath.Controller, error) {
	switch strings.ToLower(mode) {
	case "", "auto":
		if runtime.GOOS == "linux" {
			return datapath.NewNFTables(), nil
		}
		d.log.Warn("no native datapath for this OS yet; using simulation (policy is evaluated, traffic is not enforced)")
		return datapath.NewSim(), nil
	case "sim":
		return datapath.NewSim(), nil
	case "nftables":
		if runtime.GOOS != "linux" {
			return nil, fmt.Errorf("datapath nftables is Linux-only")
		}
		return datapath.NewNFTables(), nil
	case "windivert":
		return nil, fmt.Errorf("datapath windivert is not implemented in this build; see docs/07-windows.md")
	default:
		return nil, fmt.Errorf("unknown datapath mode %q", mode)
	}
}

func (d *Daemon) reloadEngine() error {
	p := d.pol.Load()
	block, err := d.st.ListDomains("block")
	if err != nil {
		return err
	}
	allow, err := d.st.ListDomains("allow")
	if err != nil {
		return err
	}
	eng, err := buildEngine(p, block, allow)
	if err != nil {
		return err
	}
	d.eng.Store(eng)
	return nil
}

func buildEngine(p *policy.Policy, block, allow []string) (*policy.Engine, error) {
	cp := *p
	rules := append([]policy.Rule{}, p.Rules...)
	for _, dom := range allow {
		rules = append(rules, policy.Rule{
			ID: "user:allow:" + dom, Priority: -900, Action: policy.Allow,
			Match: policy.Match{Domains: []string{dom}},
		})
	}
	for _, dom := range block {
		rules = append(rules, policy.Rule{
			ID: "user:block:" + dom, Priority: 900, Action: policy.Block,
			Match: policy.Match{Domains: []string{dom}},
		})
	}
	cp.Rules = rules
	return policy.NewEngine(&cp)
}

func (d *Daemon) seedRefs(p *policy.Policy) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, dev := range p.Devices {
		if dev.IP == "" {
			continue
		}
		d.refs[dev.IP] = policy.DeviceRef{ID: dev.ID, MAC: dev.MAC, IP: dev.IP, Group: dev.Group, User: dev.User}
	}
}

// Run starts every listener and blocks until ctx is cancelled.
func (d *Daemon) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	d.cancel = cancel
	d.log.Info("run begin", "ctx_err", ctx.Err())
	go func() {
		<-runCtx.Done()
		d.log.Warn("run context done", "err", runCtx.Err())
	}()

	if err := d.startDHCP(runCtx); err != nil {
		d.log.Warn("dhcp not started", "err", err)
	}
	go func() {
		if err := d.startDNS(runCtx); err != nil {
			d.log.Warn("dns not started", "err", err)
		}
	}()
	go func() {
		if err := d.apiSrv.ListenAndServe(); err != nil {
			d.log.Error("api stopped", "err", err)
		}
	}()
	d.startCloud(runCtx)
	d.log.Info("names started", "version", d.version, "policy", d.cfg.Policy, "mode", d.dp.Name())

	tick := time.NewTicker(2 * time.Second)
	persist := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	defer persist.Stop()
	for {
		select {
		case <-runCtx.Done():
			d.shutdown()
			return nil
		case <-tick.C:
			d.enforceOnce(runCtx)
		case <-persist.C:
			d.persistCounters()
		}
	}
}

func (d *Daemon) startDHCP(ctx context.Context) error {
	p := d.pol.Load()
	s := p.Settings.DHCP
	if !s.Enabled {
		return nil
	}
	pc, err := net.ListenPacket("udp4", d.cfg.DHCPListen)
	if err != nil {
		return err
	}
	if err := dhcp.EnableBroadcast(pc); err != nil {
		d.log.Warn("dhcp broadcast option", "err", err)
	}
	lanIface := firstNonEmpty(d.cfg.LANInterface, s.Interface, p.Settings.DataPath.LANInterface)
	if err := dhcp.BindToDevice(pc, lanIface); err != nil {
		d.log.Warn("dhcp bind to device", "err", err)
	}
	ifIndex := 0
	if lanIface != "" {
		if ifi, err := net.InterfaceByName(lanIface); err == nil {
			ifIndex = ifi.Index
		}
	}
	reserved := map[string]string{}
	for _, dev := range p.Devices {
		if dev.Static && dev.IP != "" {
			reserved[dev.MAC] = dev.IP
		}
	}
	srv, err := dhcp.New(pc, dhcp.Config{
		ServerIP:   net.ParseIP(s.Gateway),
		SubnetMask: net.IPMask(net.ParseIP(s.SubnetMask).To4()),
		Gateway:    net.ParseIP(s.Gateway),
		DNS:        net.ParseIP(s.DNSServer),
		Lease:      time.Duration(s.LeaseHours) * time.Hour,
		RangeStart: net.ParseIP(s.RangeStart),
		RangeEnd:   net.ParseIP(s.RangeEnd),
		Domain:     "school.local",
		Reserved:   reserved,
		IfIndex:    ifIndex,
	}, d.onLease)
	if err != nil {
		pc.Close()
		return err
	}
	d.dhcpPC, d.dhcpSrv = pc, srv
	go func() {
		if err := srv.Serve(ctx); err != nil {
			d.log.Error("dhcp stopped", "err", err)
		}
	}()
	return nil
}

func (d *Daemon) startDNS(ctx context.Context) error {
	p := d.pol.Load()
	d.dnsSrv = dns.New(dns.Config{
		Upstreams:     p.Settings.DNS.Upstreams,
		BlockResponse: p.Settings.DNS.BlockResponse,
		StripECH:      p.Settings.DNS.StripECH,
		Timeout:       2 * time.Second,
	}, d.dnsBlock, func(domain string, ips []string, ttl time.Duration) {
		d.matcher.Learn(domain, ips, ttl, time.Now())
	}, func(e dns.QueryEvent) {
		if e.Blocked {
			d.log.Debug("dns blocked", "ip", e.DeviceIP, "host", e.Host, "reason", e.Reason)
		}
	})
	return d.dnsSrv.ListenAndServe(ctx, d.cfg.DNSListen)
}

func (d *Daemon) dnsBlock(deviceIP, host string, _ uint16) (bool, string) {
	ref := d.refForIP(deviceIP)
	dec := d.eng.Load().Evaluate(d.runtime(), policy.Request{
		Device: ref, Destination: policy.Destination{Host: host, Protocol: "udp", Port: 53}, At: time.Now(),
	})
	return dec.Action == policy.Block, dec.Reason
}

func (d *Daemon) onLease(li dhcp.LeaseInfo) {
	ref := d.refForMAC(li.MAC)
	ref.IP = li.IP
	ref.MAC = li.MAC

	d.mu.Lock()
	for ip, r := range d.refs {
		if r.MAC != "" && strings.EqualFold(r.MAC, li.MAC) && ip != li.IP {
			delete(d.refs, ip)
		}
	}
	d.refs[li.IP] = ref
	d.lastSeen[ref.ID] = time.Now()
	d.mu.Unlock()

	name := ref.ID
	if dev := d.eng.Load().Device(ref); dev.Name != "" {
		name = dev.Name
	} else if li.Hostname != "" {
		name = li.Hostname
	}
	_ = d.st.UpsertDevice(store.Device{ID: ref.ID, MAC: li.MAC, IP: li.IP, Name: name, Group: ref.Group, User: ref.User})
	_ = d.st.PutLease(li.MAC, li.IP, li.Hostname, li.Expires)
	_ = d.st.AddEvent("lease", li.MAC, li.IP+" "+li.Hostname)
	_ = d.dp.Apply(context.Background(), datapath.Device{ID: ref.ID, MAC: li.MAC, IP: li.IP}, datapath.Verdict{Action: datapath.Allow})
}

func (d *Daemon) refForIP(ip string) policy.DeviceRef {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r, ok := d.refs[ip]; ok {
		return r
	}
	r := policy.DeviceRef{ID: "ip:" + ip, IP: ip, Group: "unknown"}
	d.refs[ip] = r
	if !d.staticSeen[ip] {
		d.staticSeen[ip] = true
		_ = d.st.AddEvent("static_ip", ip, "traffic seen without a DHCP lease")
	}
	return r
}

func (d *Daemon) refForMAC(mac string) policy.DeviceRef {
	for _, dev := range d.pol.Load().Devices {
		if strings.EqualFold(dev.MAC, mac) {
			return policy.DeviceRef{ID: dev.ID, MAC: dev.MAC, IP: dev.IP, Group: dev.Group, User: dev.User}
		}
	}
	return policy.DeviceRef{ID: "mac:" + strings.ToLower(mac), MAC: mac, Group: "unknown"}
}

func (d *Daemon) runtime() policy.Runtime {
	d.mu.Lock()
	rt := policy.Runtime{
		NetworkBlocked: d.networkBlocked,
		DeviceBlocked:  map[string]bool{},
		GroupBlocked:   map[string]bool{},
		BlockedIPs:     d.matcher.BlockedIPs(time.Now()),
		Now:            time.Now(),
	}
	for k, v := range d.deviceBlocked {
		rt.DeviceBlocked[k] = v
	}
	d.mu.Unlock()
	return rt
}

// enforceOnce reads datapath counters, updates quotas and applies verdicts.
func (d *Daemon) enforceOnce(ctx context.Context) {
	stats, err := d.dp.Stats(ctx)
	if err != nil {
		d.log.Warn("datapath stats", "err", err)
		return
	}
	now := time.Now()
	eng := d.eng.Load()

	d.mu.Lock()
	for ip, c := range stats {
		ref, ok := d.refs[ip]
		if !ok {
			ref = policy.DeviceRef{ID: "ip:" + ip, IP: ip, Group: "unknown"}
			d.refs[ip] = ref
			if !d.staticSeen[ip] {
				d.staticSeen[ip] = true
				_ = d.st.AddEvent("static_ip", ip, "traffic seen without a DHCP lease")
			}
		}
		prev := d.lastCounters[ip]
		down, up := c.Down-prev.Down, c.Up-prev.Up
		if down < 0 {
			down = c.Down
		}
		if up < 0 {
			up = c.Up
		}
		d.tracker.Add(ref.ID, down, up, now)
		d.lastCounters[ip] = c
		d.lastSeen[ref.ID] = now
	}
	refs := make([]policy.DeviceRef, 0, len(d.refs))
	for _, r := range d.refs {
		if r.IP != "" {
			refs = append(refs, r)
		}
	}
	rt := policy.Runtime{
		NetworkBlocked: d.networkBlocked,
		DeviceBlocked:  map[string]bool{},
		GroupBlocked:   map[string]bool{},
		BlockedIPs:     d.matcher.BlockedIPs(now),
		Now:            now,
	}
	for k, v := range d.deviceBlocked {
		rt.DeviceBlocked[k] = v
	}
	d.mu.Unlock()

	for _, ref := range refs {
		dev := eng.Device(ref)
		u := d.tracker.Get(ref.ID, now)
		dec := eng.Evaluate(rt, policy.Request{
			Device: ref, Traffic: policy.Traffic{Down: u.Down, Up: u.Up}, At: now,
		})
		d.applyVerdict(ctx, ref, dec)

		lim := eng.QuotaLimits(dev)
		st := d.tracker.State(ref.ID, quota.Limits{
			DownBytes: lim.DailyDownBytes, UpBytes: lim.DailyUpBytes,
			ThrottleAtPct: lim.ThrottleAtPct, BlockAtPct: lim.BlockAtPct, ThrottleRateKbps: lim.ThrottleRateKbps,
		}, now)
		d.mu.Lock()
		prev := d.stages[ref.ID]
		d.stages[ref.ID] = st.Stage
		d.mu.Unlock()
		if prev != st.Stage {
			_ = d.st.AddEvent("quota:"+st.Stage, ref.ID, fmt.Sprintf("%d%% of daily quota", st.Pct))
		}
	}
}

func (d *Daemon) applyVerdict(ctx context.Context, ref policy.DeviceRef, dec policy.Decision) {
	v := datapath.Verdict{Action: mapAction(dec.Action), RateKbps: dec.RateKbps}
	d.mu.Lock()
	prev, ok := d.applied[ref.ID]
	d.applied[ref.ID] = v
	d.verdicts[ref.ID] = dec
	d.mu.Unlock()
	if ok && prev == v {
		return
	}
	if err := d.dp.Apply(ctx, datapath.Device{ID: ref.ID, MAC: ref.MAC, IP: ref.IP}, v); err != nil {
		d.log.Warn("datapath apply", "device", ref.ID, "ip", ref.IP, "err", err)
	}
}

func mapAction(a policy.Action) datapath.Action {
	switch a {
	case policy.Block, policy.Verify:
		return datapath.Block
	case policy.Throttle:
		return datapath.Throttle
	default:
		return datapath.Allow
	}
}

func (d *Daemon) persistCounters() {
	eng := d.eng.Load()
	day := eng.DayKey(time.Now())
	if err := d.st.SaveCounters(day, d.tracker.Snapshot(time.Now())); err != nil {
		d.log.Warn("persist counters", "err", err)
	}
	p := d.pol.Load()
	if p.Settings.RetentionDays > 0 {
		_ = d.st.Prune(time.Now().AddDate(0, 0, -p.Settings.RetentionDays))
	}
}

func (d *Daemon) shutdown() {
	d.log.Info("shutting down", "emergency", d.emergency)
	if d.dhcpPC != nil {
		_ = d.dhcpPC.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = d.apiSrv.Shutdown(ctx)
	d.persistCounters()
	p := d.pol.Load()
	if p.Settings.FailMode == "closed" && !d.emergency {
		d.mu.Lock()
		refs := make([]policy.DeviceRef, 0, len(d.refs))
		for _, r := range d.refs {
			refs = append(refs, r)
		}
		d.mu.Unlock()
		for _, r := range refs {
			_ = d.dp.Apply(ctx, datapath.Device{ID: r.ID, MAC: r.MAC, IP: r.IP}, datapath.Verdict{Action: datapath.Block})
		}
		d.log.Warn("fail-closed: applied block rules before exit")
	}
	_ = d.st.Close()
	d.log.Info("names stopped")
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func subnetOf(p *policy.Policy) string {
	gw := net.ParseIP(p.Settings.DHCP.Gateway)
	mask := net.ParseIP(p.Settings.DHCP.SubnetMask)
	if gw == nil || mask == nil {
		return ""
	}
	m := net.IPMask(mask.To4())
	return (&net.IPNet{IP: gw.Mask(m), Mask: m}).String()
}

func mustLocation(tz string) *time.Location {
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return time.UTC
	}
	return loc
}

func mustReset(s string) time.Duration {
	d, err := policy.ParseClock(s)
	if err != nil {
		return 0
	}
	return d
}
