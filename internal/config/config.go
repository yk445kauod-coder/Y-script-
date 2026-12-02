// Package config loads the small runtime file that points at the policy and
// holds deployment-specific paths. The policy itself stays portable.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type Config struct {
	Policy       string `json:"policy"`
	DB           string `json:"db"`
	APIListen    string `json:"api_listen,omitempty"`
	APIToken     string `json:"api_token,omitempty"`
	DataPathMode string `json:"datapath_mode,omitempty"`
	LANInterface string `json:"lan_interface,omitempty"`
	WANInterface string `json:"wan_interface,omitempty"`
	DHCPListen   string `json:"dhcp_listen,omitempty"`
	DNSListen    string `json:"dns_listen,omitempty"`
	LogLevel     string `json:"log_level,omitempty"`
	Cloud        Cloud  `json:"cloud,omitempty"`
}

type Cloud struct {
	URL         string `json:"url,omitempty"`
	Token       string `json:"token,omitempty"`
	PollSeconds int    `json:"poll_seconds,omitempty"`
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	dir := filepath.Dir(path)
	c.Policy = resolve(dir, c.Policy, "policy.json")
	c.DB = resolve(dir, c.DB, "names.db")
	if c.DHCPListen == "" {
		c.DHCPListen = ":67"
	}
	if c.DNSListen == "" {
		c.DNSListen = ":53"
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.Policy == "" {
		return nil, fmt.Errorf("config: policy path is required")
	}
	return &c, nil
}

func resolve(dir, v, def string) string {
	if v == "" {
		return ""
	}
	if filepath.IsAbs(v) {
		return v
	}
	return filepath.Join(dir, v)
}
