package daemon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"names/internal/api"
	"names/internal/datapath"
	"names/internal/policy"
	"names/internal/quota"
	"names/internal/store"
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
