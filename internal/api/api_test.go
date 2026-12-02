package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"names/internal/ai"
	"names/internal/policy"
	"names/internal/store"
	"names/internal/zte"
)

type fakeBackend struct {
	policyJSON []byte
	saved      []byte
	blocked    bool
	lastID     string
	lastUpdate DeviceUpdate
}

func (f *fakeBackend) Status(context.Context) Status { return Status{Mode: "sim", PolicyVersion: "v1"} }
func (f *fakeBackend) Devices(context.Context) []DeviceView {
	return []DeviceView{{ID: "aa:bb:cc:dd:ee:ff", MAC: "aa:bb:cc:dd:ee:ff", IP: "192.168.50.10"}}
}
func (f *fakeBackend) UpdateDevice(_ context.Context, id string, upd DeviceUpdate) error {
	f.lastID, f.lastUpdate = id, upd
	return nil
}
func (f *fakeBackend) Reports(context.Context, int) (Report, error) {
	return Report{Days: 1, From: "2026-12-02", To: "2026-12-02", TotalDown: 10, TotalUp: 2,
		Rows: []ReportRow{{Day: "2026-12-02", Device: "aa", Name: "PC", Down: 10, Up: 2}}}, nil
}
func (f *fakeBackend) SetDeviceBlocked(_ context.Context, _ string, b bool) error {
	f.blocked = b
	return nil
}
func (f *fakeBackend) SetNetworkBlocked(_ context.Context, b bool) error {
	f.blocked = b
	return nil
}
func (f *fakeBackend) Blocklist(context.Context) ([]string, []string)  { return []string{"x.com"}, nil }
func (f *fakeBackend) AddDomain(context.Context, string, string) error { return nil }
func (f *fakeBackend) RemoveDomain(context.Context, string, string) error {
	return nil
}
func (f *fakeBackend) Events(context.Context, int) ([]store.Event, error) { return nil, nil }
func (f *fakeBackend) Decide(context.Context, policy.Request) policy.Decision {
	return policy.Decision{Action: policy.Allow}
}
func (f *fakeBackend) Reload(context.Context) error    { return nil }
func (f *fakeBackend) Emergency(context.Context) error { return nil }
func (f *fakeBackend) Policy(context.Context) ([]byte, error) {
	return f.policyJSON, nil
}
func (f *fakeBackend) ValidatePolicy(_ context.Context, body []byte) error {
	if !bytes.Contains(body, []byte(`"tenant"`)) {
		return errors.New("tenant is required")
	}
	return nil
}
func (f *fakeBackend) SavePolicy(_ context.Context, body []byte) error {
	f.saved = append([]byte(nil), body...)
	f.policyJSON = body
	return nil
}
func (f *fakeBackend) AIProviders() []string { return []string{"workers-ai"} }
func (f *fakeBackend) AITranslate(context.Context, string) (ai.Translation, error) {
	return ai.Translation{Rules: []policy.Rule{{ID: "ai-1", Action: policy.Block}}}, nil
}
func (f *fakeBackend) AIClassify(context.Context, string) (ai.Classification, error) {
	return ai.Classification{Category: "education", Confidence: 0.9}, nil
}
func (f *fakeBackend) ZTEStatus(context.Context) zte.Info {
	return zte.Info{Reachable: true, Status: 200, Title: "ZTE"}
}
func (f *fakeBackend) ZTESetDHCP(context.Context, bool) error { return nil }

func newTestServer(b Backend) *httptest.Server {
	s := New("127.0.0.1:0", "secret", b)
	return httptest.NewServer(s.srv.Handler)
}

func do(t *testing.T, srv *httptest.Server, method, path, token string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, srv.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	return resp, out
}

func TestAuthAndHealth(t *testing.T) {
	srv := newTestServer(&fakeBackend{policyJSON: []byte(`{"tenant":{"id":"t"}}`)})
	defer srv.Close()

	if resp, _ := do(t, srv, http.MethodGet, "/healthz", "", nil); resp.StatusCode != 200 {
		t.Fatalf("health = %d", resp.StatusCode)
	}
	if resp, _ := do(t, srv, http.MethodGet, "/api/status", "", nil); resp.StatusCode != 401 {
		t.Fatalf("unauth status = %d", resp.StatusCode)
	}
	if resp, _ := do(t, srv, http.MethodGet, "/api/status", "secret", nil); resp.StatusCode != 200 {
		t.Fatalf("auth status = %d", resp.StatusCode)
	}
}

func TestPolicyEndpoints(t *testing.T) {
	b := &fakeBackend{policyJSON: []byte(`{"tenant":{"id":"t"},"rules":[]}`)}
	srv := newTestServer(b)
	defer srv.Close()

	resp, out := do(t, srv, http.MethodGet, "/api/policy", "secret", nil)
	if resp.StatusCode != 200 || out["tenant"] == nil {
		t.Fatalf("get policy: %d %v", resp.StatusCode, out)
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/policy/validate", "secret", map[string]any{"rules": []any{}}); resp.StatusCode != 400 {
		t.Fatalf("invalid validate = %d", resp.StatusCode)
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/policy/validate", "secret", map[string]any{"tenant": map[string]any{"id": "t"}}); resp.StatusCode != 200 {
		t.Fatalf("valid validate = %d", resp.StatusCode)
	}
	newPolicy := map[string]any{"tenant": map[string]any{"id": "t2"}, "rules": []any{}}
	if resp, _ := do(t, srv, http.MethodPut, "/api/policy", "secret", newPolicy); resp.StatusCode != 200 {
		t.Fatalf("put policy = %d", resp.StatusCode)
	}
	if len(b.saved) == 0 {
		t.Fatal("policy not saved")
	}
}

func TestReportsAndDeviceUpdate(t *testing.T) {
	b := &fakeBackend{policyJSON: []byte(`{"tenant":{"id":"t"}}`)}
	srv := newTestServer(b)
	defer srv.Close()

	resp, out := do(t, srv, http.MethodGet, "/api/reports?days=1", "secret", nil)
	if resp.StatusCode != 200 || out["total_down"] != float64(10) {
		t.Fatalf("reports: %d %v", resp.StatusCode, out)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/reports?days=1&format=csv", nil)
	req.Header.Set("Authorization", "Bearer secret")
	csvResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	csvResp.Body.Close()
	if csvResp.StatusCode != 200 || csvResp.Header.Get("Content-Type") != "text/csv; charset=utf-8" {
		t.Fatalf("csv: %d %q", csvResp.StatusCode, csvResp.Header.Get("Content-Type"))
	}
	if resp, _ := do(t, srv, http.MethodPost, "/api/devices/aa", "secret", map[string]any{"name": "Lab PC", "group": ""}); resp.StatusCode != 200 {
		t.Fatalf("device update = %d", resp.StatusCode)
	}
	if b.lastID != "aa" || b.lastUpdate.Name == nil || *b.lastUpdate.Name != "Lab PC" || b.lastUpdate.Group == nil || *b.lastUpdate.Group != "" {
		t.Fatalf("device update payload = %q %+v", b.lastID, b.lastUpdate)
	}
}

func TestControlAndAdapters(t *testing.T) {
	b := &fakeBackend{policyJSON: []byte(`{"tenant":{"id":"t"}}`)}
	srv := newTestServer(b)
	defer srv.Close()

	resp, out := do(t, srv, http.MethodPost, "/api/network/block", "secret", map[string]any{"blocked": true})
	if resp.StatusCode != 200 || out["ok"] != true {
		t.Fatalf("network block: %d %v", resp.StatusCode, out)
	}
	if !b.blocked {
		t.Fatal("backend not blocked")
	}
	if resp, _ := do(t, srv, http.MethodGet, "/api/zte", "secret", nil); resp.StatusCode != 200 {
		t.Fatalf("zte = %d", resp.StatusCode)
	}
	if resp, out := do(t, srv, http.MethodGet, "/api/ai/providers", "secret", nil); resp.StatusCode != 200 || out["providers"] == nil {
		t.Fatalf("providers = %d %v", resp.StatusCode, out)
	}
}
