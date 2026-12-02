// Package zte is the Mode B adapter seam for ZTE routers. Consumer ZTE
// firmware has no stable API, so the HTTP adapter is intentionally small and
// driven by endpoints the administrator supplies for their model/firmware.
// A mock adapter and Probe make the control flow testable without a router.
package zte

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"names/internal/policy"
)

type Info struct {
	Reachable bool   `json:"reachable"`
	Status    int    `json:"status,omitempty"`
	Title     string `json:"title,omitempty"`
	Server    string `json:"server,omitempty"`
	Error     string `json:"error,omitempty"`
}

type Adapter interface {
	Probe(ctx context.Context) Info
	SetDHCP(ctx context.Context, enabled bool) error
}

type HTTP struct {
	cfg      policy.ZTESettings
	http     *http.Client
	mu       sync.Mutex
	loggedIn bool
}

func NewHTTP(cfg policy.ZTESettings) *HTTP {
	jar, _ := cookiejar.New(nil)
	return &HTTP{cfg: cfg, http: &http.Client{Timeout: 12 * time.Second, Jar: jar}}
}

func (h *HTTP) Probe(ctx context.Context) Info {
	base := strings.TrimRight(h.cfg.BaseURL, "/")
	if base == "" {
		return Info{Error: "zte.base_url is empty"}
	}
	if err := h.ensureLogin(ctx); err != nil {
		return Info{Error: err.Error()}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/", nil)
	if err != nil {
		return Info{Error: err.Error()}
	}
	h.auth(req)
	resp, err := h.http.Do(req)
	if err != nil {
		return Info{Error: err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	return Info{
		Reachable: resp.StatusCode < 500,
		Status:    resp.StatusCode,
		Title:     htmlTitle(string(body)),
		Server:    resp.Header.Get("Server"),
	}
}

func (h *HTTP) SetDHCP(ctx context.Context, enabled bool) error {
	if !h.cfg.Enabled {
		return fmt.Errorf("zte adapter is disabled")
	}
	path := h.cfg.DHCPOnPath
	value := "1"
	if !enabled {
		path = h.cfg.DHCPOffPath
		value = "0"
	}
	if path == "" {
		return fmt.Errorf("zte: dhcp_on_path/dhcp_off_path is not configured for this model")
	}
	if err := h.ensureLogin(ctx); err != nil {
		return err
	}
	form := url.Values{"enable": {value}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(h.cfg.BaseURL, "/")+"/"+strings.TrimLeft(path, "/"),
		strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.auth(req)
	resp, err := h.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("zte: dhcp %v: %s", enabled, resp.Status)
	}
	return nil
}

func (h *HTTP) auth(req *http.Request) {
	if h.cfg.LoginPath != "" {
		return
	}
	if h.cfg.Username != "" {
		req.SetBasicAuth(h.cfg.Username, h.password())
	}
}

func (h *HTTP) password() string {
	if v := os.Getenv("ZTE_PASSWORD"); v != "" {
		return v
	}
	return h.cfg.Password
}

// ensureLogin logs into the router's web UI once and keeps the session cookie.
// ZTE firmware differs by model, so field names and the CSRF input are
// configurable; an empty login_path keeps the older basic-auth behaviour.
func (h *HTTP) ensureLogin(ctx context.Context) error {
	if h.cfg.LoginPath == "" {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.loggedIn {
		return nil
	}
	base := strings.TrimRight(h.cfg.BaseURL, "/")
	loginURL := base + "/" + strings.TrimLeft(h.cfg.LoginPath, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loginURL, nil)
	if err != nil {
		return err
	}
	resp, err := h.http.Do(req)
	if err != nil {
		return fmt.Errorf("zte: login page: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("zte: login page: %s", resp.Status)
	}

	form := url.Values{}
	action := h.cfg.LoginAction
	if action == "" {
		action = "login"
	}
	form.Set("action", action)
	userField := h.cfg.UsernameField
	if userField == "" {
		userField = "Username"
	}
	passField := h.cfg.PasswordField
	if passField == "" {
		passField = "Password"
	}
	form.Set(userField, h.cfg.Username)
	form.Set(passField, h.password())
	if h.cfg.CSRFField != "" {
		form.Set(h.cfg.CSRFField, hiddenValue(string(body), h.cfg.CSRFField))
	}

	req, err = http.NewRequestWithContext(ctx, http.MethodPost, loginURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = h.http.Do(req)
	if err != nil {
		return fmt.Errorf("zte: login: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("zte: login: %s", resp.Status)
	}
	h.loggedIn = true
	return nil
}

var inputTag = regexp.MustCompile(`(?is)<input\b[^>]*>`)

func hiddenValue(body, name string) string {
	for _, tag := range inputTag.FindAllString(body, -1) {
		if !strings.Contains(strings.ToLower(tag), "hidden") {
			continue
		}
		if attr(tag, "name") == name {
			return attr(tag, "value")
		}
	}
	return ""
}

func attr(tag, name string) string {
	re := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(name) + `\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))`)
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	for i := 2; i < len(m); i++ {
		if m[i] != "" {
			return m[i]
		}
	}
	return ""
}

func htmlTitle(s string) string {
	lower := strings.ToLower(s)
	i := strings.Index(lower, "<title>")
	if i < 0 {
		return ""
	}
	j := strings.Index(lower[i:], "</title>")
	if j < 0 {
		return ""
	}
	t := s[i+len("<title>") : i+j]
	var out strings.Builder
	_ = xml.EscapeText(&out, []byte(strings.TrimSpace(t)))
	return out.String()
}

// Mock is used by lab tests and by deployments that have not mapped their
// router's endpoints yet. It records calls instead of touching a device.
type Mock struct {
	DHCPEnabled bool
	Calls       []bool
	ProbeInfo   Info
}

func (m *Mock) Probe(context.Context) Info {
	if m.ProbeInfo.Title == "" && m.ProbeInfo.Error == "" {
		return Info{Reachable: true, Status: 200, Title: "ZTE Mock"}
	}
	return m.ProbeInfo
}

func (m *Mock) SetDHCP(_ context.Context, enabled bool) error {
	m.DHCPEnabled = enabled
	m.Calls = append(m.Calls, enabled)
	return nil
}
