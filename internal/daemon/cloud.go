package daemon

import (
	"context"
	"encoding/json"
	"time"

	"names/internal/api"
	"names/internal/cloud"
)

type nodeStatus struct {
	Version        string `json:"version"`
	PolicyVersion  string `json:"policy_version"`
	Mode           string `json:"mode"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
	NetworkBlocked bool   `json:"network_blocked"`
	Devices        any    `json:"devices"`
	Reports        any    `json:"reports,omitempty"`
}

func (d *Daemon) startCloud(ctx context.Context) {
	cfg := d.cfg.Cloud
	if cfg.URL == "" || cfg.Token == "" {
		return
	}
	secs := cfg.PollSeconds
	if secs < 15 {
		secs = 60
	}
	c := cloud.New(cfg.URL, cfg.Token)
	go func() {
		t := time.NewTicker(time.Duration(secs) * time.Second)
		defer t.Stop()
		d.cloudOnce(ctx, c)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				d.cloudOnce(ctx, c)
			}
		}
	}()
}

func (d *Daemon) cloudOnce(ctx context.Context, c *cloud.Client) {
	pr, err := c.FetchPolicy(ctx)
	if err != nil {
		d.log.Warn("cloud: policy pull failed; keeping local policy", "err", err)
	} else if pr.Version != "" && pr.Version != d.pol.Load().Version {
		if err := d.SavePolicy(ctx, pr.Policy); err != nil {
			d.log.Warn("cloud: policy rejected; keeping local policy", "err", err)
		} else {
			d.log.Info("cloud: policy applied", "version", pr.Version)
		}
	}
	reports, _ := d.Reports(ctx, 7)
	st := nodeStatus{
		Version: d.version, PolicyVersion: d.pol.Load().Version, Mode: d.dp.Name(),
		UptimeSeconds:  int64(time.Since(d.started).Seconds()),
		NetworkBlocked: d.networkBlockedNow(), Devices: d.Devices(ctx), Reports: reports,
	}
	if err := c.PushStatus(ctx, st); err != nil {
		d.log.Warn("cloud: status push failed", "err", err)
	}
	d.applyCloudCommands(ctx, c)
}

func (d *Daemon) applyCloudCommands(ctx context.Context, c *cloud.Client) {
	cmds, err := c.FetchCommands(ctx)
	if err != nil {
		d.log.Warn("cloud: command pull failed", "err", err)
		return
	}
	var ack []int64
	for _, cmd := range cmds {
		switch cmd.Kind {
		case "network_block":
			var p struct {
				Blocked bool `json:"blocked"`
			}
			if json.Unmarshal(cmd.Payload, &p) == nil {
				if err := d.SetNetworkBlocked(ctx, p.Blocked); err != nil {
					d.log.Warn("cloud: network_block failed", "err", err)
					continue
				}
			}
		case "device_block":
			var p struct {
				ID      string `json:"id"`
				Blocked bool   `json:"blocked"`
			}
			if json.Unmarshal(cmd.Payload, &p) == nil {
				if err := d.SetDeviceBlocked(ctx, p.ID, p.Blocked); err != nil {
					d.log.Warn("cloud: device_block failed", "err", err)
					continue
				}
			}
		case "device_update":
			var p struct {
				ID     string  `json:"id"`
				Name   *string `json:"name"`
				Group  *string `json:"group"`
				User   *string `json:"user"`
				IP     *string `json:"ip"`
				Static *bool   `json:"static"`
			}
			if json.Unmarshal(cmd.Payload, &p) == nil {
				if err := d.UpdateDevice(ctx, p.ID, api.DeviceUpdate{
					Name: p.Name, Group: p.Group, User: p.User, IP: p.IP, Static: p.Static,
				}); err != nil {
					d.log.Warn("cloud: device_update failed", "err", err)
					continue
				}
			}
		case "emergency":
			if err := d.Emergency(ctx); err != nil {
				d.log.Warn("cloud: emergency failed", "err", err)
				continue
			}
		case "zte_dhcp":
			var p struct {
				Enabled bool `json:"enabled"`
			}
			if json.Unmarshal(cmd.Payload, &p) == nil {
				if err := d.ZTESetDHCP(ctx, p.Enabled); err != nil {
					d.log.Warn("cloud: zte_dhcp failed", "err", err)
					continue
				}
			}
		case "reload":
			if err := d.Reload(ctx); err != nil {
				d.log.Warn("cloud: reload failed", "err", err)
				continue
			}
		default:
			d.log.Warn("cloud: unknown command", "kind", cmd.Kind)
		}
		ack = append(ack, cmd.ID)
	}
	if err := c.AckCommands(ctx, ack); err != nil {
		d.log.Warn("cloud: ack failed", "err", err)
	}
}

func (d *Daemon) networkBlockedNow() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.networkBlocked
}
