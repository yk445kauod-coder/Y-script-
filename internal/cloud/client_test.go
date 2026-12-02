package cloud

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientRoundTrip(t *testing.T) {
	var gotStatus map[string]any
	var acked []int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Node-Token") != "node-secret" {
			t.Errorf("%s missing node token", r.URL.Path)
		}
		switch r.URL.Path {
		case "/api/node/policy":
			_, _ = w.Write([]byte(`{"version":"v2","policy":{"version":"v2","tenant":{"id":"t"},"settings":{"timezone":"Africa/Cairo"},"groups":[],"devices":[],"rules":[]}}`))
		case "/api/node/status":
			_ = json.NewDecoder(r.Body).Decode(&gotStatus)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/node/commands":
			_, _ = w.Write([]byte(`{"commands":[{"id":7,"kind":"network_block","payload":{"blocked":true}}]}`))
		case "/api/node/commands/ack":
			var b struct {
				IDs []int64 `json:"ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			acked = append(acked, b.IDs...)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "node-secret")
	pr, err := c.FetchPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if pr.Version != "v2" || len(pr.Policy) == 0 {
		t.Fatalf("policy = %+v", pr)
	}
	if err := c.PushStatus(context.Background(), map[string]any{"policy_version": "v2"}); err != nil {
		t.Fatal(err)
	}
	if gotStatus["policy_version"] != "v2" {
		t.Fatalf("status = %+v", gotStatus)
	}
	cmds, err := c.FetchCommands(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 1 || cmds[0].Kind != "network_block" {
		t.Fatalf("commands = %+v", cmds)
	}
	if err := c.AckCommands(context.Background(), []int64{cmds[0].ID}); err != nil {
		t.Fatal(err)
	}
	if len(acked) != 1 || acked[0] != 7 {
		t.Fatalf("acked = %v", acked)
	}
}
