package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"names/internal/api"
	"names/internal/datapath"
	"names/internal/policy"
	"names/internal/quota"
	"names/internal/store"
	"names/internal/zte"
)

func (d *Daemon) Status(context.Context) api.Status {
	now := time.Now()
	eng := d.eng.Load()
	d.mu.Lock()
	devices, blocked, throttled := 0, 0, 0
	for _, r := range d.refs {
		if r.IP == "" {
			continue
		}
		devices++
		if v, ok := d.verdicts[r.ID]; ok {
			switch v.Action {
			case policy.Block, policy.Verify:
				blocked++
			case policy.Throttle:
				throttled++
			}
		}
	}
	nb := d.networkBlocked
	d.mu.Unlock()
	ok := true
	var errText string
	if err := d.dp.Health(context.Background()); err != nil {
		ok = false
		errText = err.Error()
	}
	p := d.pol.Load()
	return api.Status{
		Version: d.version, UptimeSeconds: int64(time.Since(d.started).Seconds()),
		Mode: d.dp.Name(), FailMode: p.Settings.FailMode, NetworkBlocked: nb,
		Devices: devices, Blocked: blocked, Throttled: throttled,
		DatapathOK: ok, DatapathError: errText, Today: eng.DayKey(now), PolicyVersion: p.Version,
	}
}

func (d *Daemon) Devices(context.Context) []api.DeviceView {
	now := time.Now()
	eng := d.eng.Load()
	d.mu.Lock()
	refs := make([]policy.DeviceRef, 0, len(d.refs))
	for _, r := range d.refs {
		refs = append(refs, r)
	}
	out := make([]api.DeviceView, 0, len(refs))
	for _, ref := range refs {
		dev := eng.Device(ref)
		u := d.tracker.Get(ref.ID, now)
		lim := eng.QuotaLimits(dev)
		st := d.tracker.State(ref.ID, quota.Limits{
			DownBytes: lim.DailyDownBytes, UpBytes: lim.DailyUpBytes,
			ThrottleAtPct: lim.ThrottleAtPct, BlockAtPct: lim.BlockAtPct, ThrottleRateKbps: lim.ThrottleRateKbps,
		}, now)
		v := d.verdicts[ref.ID]
		out = append(out, api.DeviceView{
			ID: ref.ID, MAC: ref.MAC, IP: ref.IP, Name: dev.Name, Group: ref.Group, User: ref.User,
			Blocked: v.Action == policy.Block, Static: dev.Static,
			Unknown: strings.HasPrefix(ref.ID, "ip:") || strings.HasPrefix(ref.ID, "mac:"),
			Down:    u.Down, Up: u.Up, QuotaPct: st.Pct, Stage: st.Stage,
			Action: string(v.Action), Reason: v.Reason, LastSeen: d.lastSeen[ref.ID],
		})
	}
	d.mu.Unlock()
	return out
}

func (d *Daemon) Reports(_ context.Context, days int) (api.Report, error) {
	if days <= 0 || days > 90 {
		days = 7
	}
	eng := d.eng.Load()
	now := time.Now()
	from := eng.DayKey(now.AddDate(0, 0, -days+1))
	usage, err := d.st.UsageSince(from)
	if err != nil {
		return api.Report{}, err
	}
	p := d.pol.Load()
	names := map[string]string{}
	groups := map[string]string{}
	for _, dev := range p.Devices {
		names[dev.ID] = dev.Name
		groups[dev.ID] = dev.Group
	}
	rep := api.Report{Days: days, From: from, To: eng.DayKey(now), Rows: []api.ReportRow{}}
	for _, u := range usage {
		rep.Rows = append(rep.Rows, api.ReportRow{
			Day: u.Day, Device: u.Device, Name: names[u.Device], Group: groups[u.Device],
			Down: u.Down, Up: u.Up,
		})
		rep.TotalDown += u.Down
		rep.TotalUp += u.Up
	}
	sort.SliceStable(rep.Rows, func(i, j int) bool {
		if rep.Rows[i].Day == rep.Rows[j].Day {
			return rep.Rows[i].Down > rep.Rows[j].Down
		}
		return rep.Rows[i].Day > rep.Rows[j].Day
	})
	return rep, nil
}

// UpdateDevice edits the policy inventory entry for a discovered device. A
// device that only exists at runtime (mac:/ip:) is added to the inventory so a
// group or a friendly name survives the next lease.
func (d *Daemon) UpdateDevice(ctx context.Context, id string, upd api.DeviceUpdate) error {
	d.mu.Lock()
	ref, ok := d.refByIDLocked(id)
	d.mu.Unlock()
	if !ok {
		return fmt.Errorf("unknown device %q", id)
	}
	if ref.MAC == "" && (upd.IP == nil || *upd.IP == "") && ref.IP == "" {
		return fmt.Errorf("device has no MAC or IP; cannot add it to the inventory")
	}
	raw, err := json.Marshal(d.pol.Load())
	if err != nil {
		return err
	}
	var p policy.Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	idx := -1
	for i := range p.Devices {
		dev := p.Devices[i]
		if (ref.ID != "" && dev.ID == ref.ID) ||
			(ref.MAC != "" && strings.EqualFold(dev.MAC, ref.MAC)) ||
			(ref.IP != "" && dev.IP == ref.IP) {
			idx = i
			break
		}
	}
	if idx < 0 {
		if ref.MAC == "" {
			return fmt.Errorf("static-IP device without a MAC cannot be added; give it a DHCP lease first")
		}
		devID := ref.ID
		if strings.HasPrefix(devID, "mac:") || strings.HasPrefix(devID, "ip:") {
			devID = ref.MAC
		}
		p.Devices = append(p.Devices, policy.Device{ID: devID, MAC: ref.MAC, IP: ref.IP})
		idx = len(p.Devices) - 1
	}
	dev := &p.Devices[idx]
	if upd.Name != nil {
		dev.Name = *upd.Name
	}
	if upd.Group != nil {
		dev.Group = *upd.Group
	}
	if upd.User != nil {
		dev.User = *upd.User
	}
	if upd.IP != nil {
		dev.IP = *upd.IP
	}
	if upd.Static != nil {
		dev.Static = *upd.Static
	}
	body, err := json.MarshalIndent(&p, "", "  ")
	if err != nil {
		return err
	}
	if err := d.SavePolicy(ctx, body); err != nil {
		return err
	}
	return d.st.AddEvent("device:update", id, "inventory updated")
}

func (d *Daemon) SetDeviceBlocked(ctx context.Context, id string, blocked bool) error {
	d.mu.Lock()
	ref, ok := d.refByIDLocked(id)
	if !ok {
		d.mu.Unlock()
		return fmt.Errorf("unknown device %q", id)
	}
	d.deviceBlocked[id] = blocked
	d.mu.Unlock()

	if blocked {
		d.applyVerdict(ctx, ref, policy.Decision{Action: policy.Block, RuleID: "runtime:device", Reason: "manual kill switch"})
	} else {
		d.reapply(ctx, ref)
	}
	kind := "unblock"
	if blocked {
		kind = "block"
	}
	_ = d.st.AddEvent(kind, id, "manual device switch")
	return nil
}

func (d *Daemon) SetNetworkBlocked(ctx context.Context, blocked bool) error {
	d.mu.Lock()
	d.networkBlocked = blocked
	refs := make([]policy.DeviceRef, 0, len(d.refs))
	for _, r := range d.refs {
		refs = append(refs, r)
	}
	d.mu.Unlock()
	for _, ref := range refs {
		if blocked {
			d.applyVerdict(ctx, ref, policy.Decision{Action: policy.Block, RuleID: "runtime:network", Reason: "network kill switch"})
		} else {
			d.reapply(ctx, ref)
		}
	}
	kind := "network:unblock"
	if blocked {
		kind = "network:block"
	}
	_ = d.st.AddEvent(kind, "", "manual network switch")
	return nil
}

func (d *Daemon) reapply(ctx context.Context, ref policy.DeviceRef) {
	eng := d.eng.Load()
	u := d.tracker.Get(ref.ID, time.Now())
	dec := eng.Evaluate(d.runtime(), policy.Request{Device: ref, Traffic: policy.Traffic{Down: u.Down, Up: u.Up}})
	d.applyVerdict(ctx, ref, dec)
}

func (d *Daemon) refByIDLocked(id string) (policy.DeviceRef, bool) {
	for _, r := range d.refs {
		if r.ID == id {
			return r, true
		}
	}
	for _, dev := range d.pol.Load().Devices {
		if dev.ID == id {
			return policy.DeviceRef{ID: dev.ID, MAC: dev.MAC, IP: dev.IP, Group: dev.Group, User: dev.User}, true
		}
	}
	return policy.DeviceRef{}, false
}

func (d *Daemon) Blocklist(context.Context) (block, allow []string) {
	block, _ = d.st.ListDomains("block")
	allow, _ = d.st.ListDomains("allow")
	return
}

func (d *Daemon) AddDomain(_ context.Context, kind, domain string) error {
	if kind != "block" && kind != "allow" {
		return errors.New("kind must be block or allow")
	}
	dom := policy.NormalizeDomain(domain)
	if dom == "" || strings.ContainsAny(dom, " /") {
		return errors.New("invalid domain")
	}
	if err := d.st.AddDomain(kind, dom); err != nil {
		return err
	}
	if err := d.reloadEngine(); err != nil {
		return err
	}
	_ = d.st.AddEvent("domain:"+kind, "", dom)
	return nil
}

func (d *Daemon) RemoveDomain(_ context.Context, kind, domain string) error {
	if kind != "block" && kind != "allow" {
		return errors.New("kind must be block or allow")
	}
	dom := policy.NormalizeDomain(domain)
	if err := d.st.RemoveDomain(kind, dom); err != nil {
		return err
	}
	_ = d.st.AddEvent("domain:un"+kind, "", dom)
	return d.reloadEngine()
}

func (d *Daemon) Events(_ context.Context, limit int) ([]store.Event, error) {
	return d.st.ListEvents(limit)
}

func (d *Daemon) Decide(_ context.Context, req policy.Request) policy.Decision {
	if req.At.IsZero() {
		req.At = time.Now()
	}
	return d.eng.Load().Evaluate(d.runtime(), req)
}

func (d *Daemon) Reload(context.Context) error {
	p, err := policy.Load(d.cfg.Policy)
	if err != nil {
		return err
	}
	d.pol.Store(p)
	if err := d.reloadEngine(); err != nil {
		return err
	}
	d.seedRefs(p)
	_ = d.st.AddEvent("policy:reload", "", p.Version)
	return nil
}

// Emergency removes every datapath rule and stops DHCP/DNS so the original
// router can take over again. The admin still has to re-enable DHCP on it.
func (d *Daemon) Emergency(ctx context.Context) error {
	d.emergency = true
	d.mu.Lock()
	d.networkBlocked = false
	d.mu.Unlock()
	if zcfg := d.pol.Load().Settings.ZTE; zcfg.Enabled && zcfg.AutoRestoreDHCP {
		if err := zte.NewHTTP(zcfg).SetDHCP(ctx, true); err != nil {
			d.log.Warn("zte: could not re-enable DHCP automatically", "err", err)
		} else {
			d.log.Info("zte: DHCP re-enabled on the router")
		}
	}
	if d.cancel != nil {
		d.cancel()
	}
	if d.dhcpPC != nil {
		_ = d.dhcpPC.Close()
	}
	err := d.dp.Teardown(ctx)
	_ = d.st.AddEvent("emergency", "", "datapath torn down; re-enable DHCP on the router")
	d.log.Warn("EMERGENCY: datapath removed. Re-enable DHCP on the original router, then stop NAMES.")
	return err
}

var _ datapath.Controller = (*datapath.Sim)(nil)
