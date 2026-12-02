package datapath

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// NFTables implements the Linux data plane used by the lab and by mini-PC
// deployments: nftables counters + sets, tc policing, and masquerade.
type NFTables struct {
	mu        sync.Mutex
	cfg       Config
	nft       string
	tc        string
	verdicts  map[string]Verdict // ip -> verdict
	classIDs  map[string]int
	nextClass int
}

func NewNFTables() *NFTables {
	return &NFTables{verdicts: map[string]Verdict{}, classIDs: map[string]int{}, nextClass: 100}
}

func (n *NFTables) Name() string { return "nftables" }

func (n *NFTables) Setup(ctx context.Context, cfg Config) error {
	if cfg.LANInterface == "" {
		return fmt.Errorf("datapath: lan_interface is required")
	}
	if cfg.Table == "" {
		cfg.Table = "names"
	}
	n.cfg = cfg
	n.nft = findBinary("nft", "/usr/sbin/nft")
	n.tc = findBinary("tc", "/usr/sbin/tc")
	if n.nft == "" {
		return fmt.Errorf("datapath: nft binary not found")
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
		return fmt.Errorf("datapath: enable ip_forward: %w", err)
	}
	script := fmt.Sprintf(`add table inet %[1]s
add set inet %[1]s up { type ipv4_addr ; flags timeout ; counter ; }
add set inet %[1]s down { type ipv4_addr ; flags timeout ; counter ; }
add set inet %[1]s blocked { type ipv4_addr ; flags timeout ; }
add set inet %[1]s seen { type ipv4_addr ; flags dynamic,timeout ; }
add chain inet %[1]s acct { type filter hook forward priority -10 ; policy accept ; }
add rule inet %[1]s acct ip saddr @up counter
add rule inet %[1]s acct ip daddr @down counter
add chain inet %[1]s enforce { type filter hook forward priority 0 ; policy accept ; }
add rule inet %[1]s enforce ip saddr @blocked counter drop
add rule inet %[1]s enforce ip daddr @blocked counter drop
`, cfg.Table)
	if cfg.ForceDNS {
		script += fmt.Sprintf("add rule inet %s enforce meta l4proto { tcp, udp } th dport 53 drop\n", cfg.Table)
	}
	if cfg.BlockDoT {
		script += fmt.Sprintf("add rule inet %s enforce meta l4proto { tcp, udp } th dport 853 drop\n", cfg.Table)
	}
	if cfg.BlockQUIC {
		script += fmt.Sprintf("add rule inet %s enforce meta l4proto udp th dport 443 drop\n", cfg.Table)
	}
	if cfg.Subnet != "" {
		script += fmt.Sprintf("add rule inet %s acct ip saddr %s update @seen { ip saddr timeout 1h }\n", cfg.Table, cfg.Subnet)
		script += fmt.Sprintf("add rule inet %s enforce ip saddr %s accept\n", cfg.Table, cfg.Subnet)
	}
	if err := n.nftExec(ctx, script); err != nil {
		return err
	}
	if cfg.NAT && cfg.WANInterface != "" {
		nat := fmt.Sprintf(`add table ip %[1]s_nat
add chain ip %[1]s_nat post { type nat hook postrouting priority 100 ; }
add rule ip %[1]s_nat post oifname "%[2]s" masquerade
`, cfg.Table, cfg.WANInterface)
		if err := n.nftExec(ctx, nat); err != nil {
			return err
		}
	}
	if n.tc != "" {
		_ = n.run(ctx, n.tc, "qdisc", "add", "dev", cfg.LANInterface, "handle", "ffff:", "ingress")
		_ = n.run(ctx, n.tc, "qdisc", "add", "dev", cfg.LANInterface, "root", "handle", "1:", "htb", "default", "30")
		_ = n.run(ctx, n.tc, "class", "add", "dev", cfg.LANInterface, "parent", "1:", "classid", "1:1", "htb", "rate", "1gbit")
		_ = n.run(ctx, n.tc, "class", "add", "dev", cfg.LANInterface, "parent", "1:1", "classid", "1:30", "htb", "rate", "1gbit", "ceil", "1gbit")
	}
	return nil
}

func (n *NFTables) Apply(ctx context.Context, dev Device, v Verdict) error {
	if dev.IP == "" {
		return fmt.Errorf("datapath: device %s has no IP", dev.ID)
	}
	n.mu.Lock()
	prev, had := n.verdicts[dev.IP]
	n.verdicts[dev.IP] = v
	n.mu.Unlock()

	switch v.Action {
	case Block:
		if err := n.nftExec(ctx, fmt.Sprintf("add element inet %s blocked { %s timeout 24h }\n", n.cfg.Table, dev.IP)); err != nil {
			return err
		}
	case Allow, Throttle:
		_ = n.nftExec(ctx, fmt.Sprintf("delete element inet %s blocked { %s }\n", n.cfg.Table, dev.IP))
	}
	if had && prev.Action == Block && v.Action != Block {
		// element already removed above
	}
	// Ensure accounting elements exist for every managed device.
	if err := n.nftExec(ctx, fmt.Sprintf("add element inet %s up { %s timeout 7d }\nadd element inet %s down { %s timeout 7d }\n",
		n.cfg.Table, dev.IP, n.cfg.Table, dev.IP)); err != nil {
		return err
	}
	if v.Action == Throttle || (had && prev.Action == Throttle) {
		return n.rebuildTC(ctx)
	}
	return nil
}

func (n *NFTables) Stats(ctx context.Context) (map[string]Counters, error) {
	out := map[string]Counters{}
	up, err := n.setCounters(ctx, "up")
	if err != nil {
		return nil, err
	}
	down, err := n.setCounters(ctx, "down")
	if err != nil {
		return nil, err
	}
	for ip, c := range up {
		x := out[ip]
		x.Up = c
		out[ip] = x
	}
	for ip, c := range down {
		x := out[ip]
		x.Down = c
		out[ip] = x
	}
	// IPs that sent traffic but are not managed yet: they must surface so the
	// daemon can flag static-IP devices and apply a verdict.
	if seen, err := n.setValues(ctx, "seen"); err == nil {
		for _, ip := range seen {
			if _, ok := out[ip]; !ok {
				out[ip] = Counters{}
			}
		}
	}
	return out, nil
}

func (n *NFTables) setValues(ctx context.Context, set string) ([]string, error) {
	raw, err := n.nftOutput(ctx, "-j", "list", "set", "inet", n.cfg.Table, set)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Nftables []map[string]struct {
			Elem []struct {
				Elem struct {
					Val string `json:"val"`
				} `json:"elem"`
			} `json:"elem"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var out []string
	for _, item := range doc.Nftables {
		s, ok := item["set"]
		if !ok {
			continue
		}
		for _, e := range s.Elem {
			if e.Elem.Val != "" {
				out = append(out, e.Elem.Val)
			}
		}
	}
	return out, nil
}

func (n *NFTables) setCounters(ctx context.Context, set string) (map[string]int64, error) {
	raw, err := n.nftOutput(ctx, "-j", "list", "set", "inet", n.cfg.Table, set)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Nftables []map[string]struct {
			Elem []struct {
				Elem struct {
					Val     string `json:"val"`
					Counter struct {
						Bytes int64 `json:"bytes"`
					} `json:"counter"`
				} `json:"elem"`
			} `json:"elem"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("datapath: parse nft json: %w", err)
	}
	out := map[string]int64{}
	for _, item := range doc.Nftables {
		s, ok := item["set"]
		if !ok {
			continue
		}
		for _, e := range s.Elem {
			if e.Elem.Val != "" {
				out[e.Elem.Val] = e.Elem.Counter.Bytes
			}
		}
	}
	return out, nil
}

func (n *NFTables) Health(ctx context.Context) error {
	_, err := n.nftOutput(ctx, "list", "table", "inet", n.cfg.Table)
	return err
}

func (n *NFTables) Teardown(ctx context.Context) error {
	_ = n.nftExec(ctx, fmt.Sprintf("delete table inet %s\ndelete table ip %s_nat\n", n.cfg.Table, n.cfg.Table))
	if n.tc != "" {
		_ = n.run(ctx, n.tc, "filter", "del", "dev", n.cfg.LANInterface, "parent", "ffff:")
		_ = n.run(ctx, n.tc, "qdisc", "del", "dev", n.cfg.LANInterface, "root")
		_ = n.run(ctx, n.tc, "qdisc", "del", "dev", n.cfg.LANInterface, "ingress")
	}
	return nil
}

func (n *NFTables) rebuildTC(ctx context.Context) error {
	if n.tc == "" {
		return nil
	}
	_ = n.run(ctx, n.tc, "filter", "del", "dev", n.cfg.LANInterface, "parent", "ffff:")
	_ = n.run(ctx, n.tc, "filter", "del", "dev", n.cfg.LANInterface, "parent", "1:")
	n.mu.Lock()
	defer n.mu.Unlock()
	for ip, v := range n.verdicts {
		if v.Action != Throttle {
			continue
		}
		rate := strconv.Itoa(v.RateKbps) + "kbit"
		if v.RateKbps <= 0 {
			rate = "1mbit"
		}
		id, ok := n.classIDs[ip]
		if !ok {
			id = n.nextClass
			n.nextClass++
			n.classIDs[ip] = id
		}
		classid := fmt.Sprintf("1:%d", id)
		// Egress toward the client is shaped (download). Policing drops cause
		// TCP collapse, so use an HTB class per device instead.
		if err := n.run(ctx, n.tc, "class", "replace", "dev", n.cfg.LANInterface, "parent", "1:",
			"classid", classid, "htb", "rate", rate, "ceil", rate, "burst", "64k", "cburst", "64k"); err != nil {
			return err
		}
		if err := n.run(ctx, n.tc, "filter", "add", "dev", n.cfg.LANInterface, "parent", "1:",
			"protocol", "ip", "flower", "dst_ip", ip, "flowid", classid); err != nil {
			return err
		}
		// Upload has no cheap shaping target on a one-armed gateway, so cap it
		// with a policer; TCP is less sensitive to loss in this direction.
		if err := n.run(ctx, n.tc, "filter", "add", "dev", n.cfg.LANInterface, "parent", "ffff:",
			"protocol", "ip", "flower", "src_ip", ip, "action", "police", "rate", rate, "burst", "64k", "drop"); err != nil {
			return err
		}
	}
	return nil
}

func (n *NFTables) nftExec(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, n.nft, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft -f -: %w: %s", err, stderr.String())
	}
	return nil
}

func (n *NFTables) nftOutput(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, n.nft, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, stderr.String())
	}
	return out, nil
}

func (n *NFTables) run(ctx context.Context, bin string, args ...string) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w: %s", bin, strings.Join(args, " "), err, stderr.String())
	}
	return nil
}

func findBinary(name, fallback string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	if _, err := os.Stat(fallback); err == nil {
		return fallback
	}
	return ""
}
