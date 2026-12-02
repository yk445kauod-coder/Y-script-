package zte

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"names/internal/policy"
)

func TestHTTPProbeAndDHCP(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "admin" || p != "secret" {
			t.Errorf("basic auth = %q %q %v", u, p, ok)
		}
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte("<html><title>ZTE F670</title></html>"))
		case "/dhcp/on", "/dhcp/off":
			_ = r.ParseForm()
			got = append(got, r.URL.Path+"="+r.Form.Get("enable"))
			_, _ = w.Write([]byte("ok"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewHTTP(policy.ZTESettings{
		Enabled: true, BaseURL: srv.URL, Username: "admin", Password: "secret",
		DHCPOnPath: "/dhcp/on", DHCPOffPath: "/dhcp/off",
	})
	info := c.Probe(context.Background())
	if !info.Reachable || info.Status != 200 || !strings.Contains(info.Title, "ZTE F670") {
		t.Fatalf("probe = %+v", info)
	}
	if err := c.SetDHCP(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetDHCP(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	want := "/dhcp/on=1,/dhcp/off=0"
	if strings.Join(got, ",") != want {
		t.Fatalf("calls = %v, want %s", got, want)
	}
}

func TestHTTPDisabled(t *testing.T) {
	c := NewHTTP(policy.ZTESettings{})
	if err := c.SetDHCP(context.Background(), true); err == nil {
		t.Fatal("expected disabled error")
	}
	if info := c.Probe(context.Background()); info.Error == "" {
		t.Fatal("expected empty base_url error")
	}
}

func TestHTTPLoginSession(t *testing.T) {
	var logged bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			if r.Method == http.MethodGet {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc"})
				_, _ = w.Write([]byte(`<html><input type="hidden" name="csrf" value="tok123"></html>`))
				return
			}
			_ = r.ParseForm()
			if r.Form.Get("Username") != "admin" || r.Form.Get("Password") != "secret" {
				t.Errorf("login form = %v", r.Form)
			}
			if r.Form.Get("csrf") != "tok123" {
				t.Errorf("csrf = %q", r.Form.Get("csrf"))
			}
			if c, err := r.Cookie("sid"); err != nil || c.Value != "abc" {
				t.Errorf("login cookie = %v %v", c, err)
			}
			logged = true
			_, _ = w.Write([]byte("ok"))
		case "/":
			if !logged {
				t.Error("probe reached / before login")
			}
			_, _ = w.Write([]byte("<html><title>ZTE F670</title></html>"))
		case "/dhcp/on":
			if !logged {
				t.Error("dhcp before login")
			}
			if c, err := r.Cookie("sid"); err != nil || c.Value != "abc" {
				t.Errorf("dhcp cookie = %v %v", c, err)
			}
			_ = r.ParseForm()
			if r.Form.Get("enable") != "1" {
				t.Errorf("enable = %q", r.Form.Get("enable"))
			}
			_, _ = w.Write([]byte("ok"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewHTTP(policy.ZTESettings{
		Enabled: true, BaseURL: srv.URL, Username: "admin", Password: "secret",
		LoginPath: "/login", CSRFField: "csrf", DHCPOnPath: "/dhcp/on",
	})
	info := c.Probe(context.Background())
	if !info.Reachable || !strings.Contains(info.Title, "ZTE F670") {
		t.Fatalf("probe = %+v", info)
	}
	if err := c.SetDHCP(context.Background(), true); err != nil {
		t.Fatal(err)
	}
}
