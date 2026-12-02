package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"names/internal/ai"
	"names/internal/policy"
	"names/internal/zte"
)

func (d *Daemon) Policy(context.Context) ([]byte, error) {
	return json.MarshalIndent(d.pol.Load(), "", "  ")
}

func (d *Daemon) ValidatePolicy(_ context.Context, body []byte) error {
	_, err := policy.Parse(body)
	return err
}

func (d *Daemon) SavePolicy(_ context.Context, body []byte) error {
	p, err := policy.Parse(body)
	if err != nil {
		return err
	}
	path := d.cfg.Policy
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".policy-*.json")
	if err != nil {
		return fmt.Errorf("policy: write: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if old, err := os.ReadFile(path); err == nil {
		_ = os.WriteFile(path+".bak", old, 0o600)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("policy: replace: %w", err)
	}
	d.pol.Store(p)
	if err := d.reloadEngine(); err != nil {
		return err
	}
	d.seedRefs(p)
	_ = d.st.AddEvent("policy:save", "", p.Version)
	return nil
}

func (d *Daemon) AIProviders() []string {
	return ai.New().Providers()
}

func (d *Daemon) AITranslate(ctx context.Context, instruction string) (ai.Translation, error) {
	if instruction == "" {
		return ai.Translation{}, fmt.Errorf("instruction is required")
	}
	return ai.New().TranslatePolicy(ctx, instruction)
}

func (d *Daemon) AIClassify(ctx context.Context, domain string) (ai.Classification, error) {
	if domain == "" {
		return ai.Classification{}, fmt.Errorf("domain is required")
	}
	return ai.New().ClassifyDomain(ctx, domain)
}

func (d *Daemon) ZTEStatus(ctx context.Context) zte.Info {
	cfg := d.pol.Load().Settings.ZTE
	if !cfg.Enabled || cfg.BaseURL == "" {
		return zte.Info{Error: "zte adapter is disabled"}
	}
	return zte.NewHTTP(cfg).Probe(ctx)
}

func (d *Daemon) ZTESetDHCP(ctx context.Context, enabled bool) error {
	cfg := d.pol.Load().Settings.ZTE
	return zte.NewHTTP(cfg).SetDHCP(ctx, enabled)
}
