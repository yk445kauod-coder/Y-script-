package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadResolvesRelativePaths(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "names.json")
	os.WriteFile(p, []byte(`{"policy":"policy.json","db":"data/names.db"}`), 0o644)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Policy != filepath.Join(dir, "policy.json") {
		t.Fatalf("policy=%s", c.Policy)
	}
	if c.DHCPListen != ":67" || c.DNSListen != ":53" {
		t.Fatalf("defaults: %+v", c)
	}
}
