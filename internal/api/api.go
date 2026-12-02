// Package api exposes the local control plane: the admin UI, the runtime REST
// endpoints and the Decision API used by enforcement points.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"names/internal/policy"
	"names/internal/store"
	"names/web"
)

type Status struct {
	Version        string `json:"version"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
	Mode           string `json:"mode"`
	FailMode       string `json:"fail_mode"`
	NetworkBlocked bool   `json:"network_blocked"`
	Devices        int    `json:"devices"`
	Blocked        int    `json:"blocked"`
	Throttled      int    `json:"throttled"`
	DatapathOK     bool   `json:"datapath_ok"`
	DatapathError  string `json:"datapath_error,omitempty"`
	Today          string `json:"today"`
	PolicyVersion  string `json:"policy_version"`
}

type DeviceView struct {
	ID       string    `json:"id"`
	MAC      string    `json:"mac"`
	IP       string    `json:"ip"`
	Name     string    `json:"name"`
	Group    string    `json:"group"`
	User     string    `json:"user,omitempty"`
	Blocked  bool      `json:"blocked"`
	Static   bool      `json:"static"`
	Unknown  bool      `json:"unknown"`
	Down     int64     `json:"down"`
	Up       int64     `json:"up"`
	QuotaPct int       `json:"quota_pct"`
	Stage    string    `json:"stage"`
	Action   string    `json:"action"`
	Reason   string    `json:"reason"`
	LastSeen time.Time `json:"last_seen"`
}

type Backend interface {
	Status(context.Context) Status
	Devices(context.Context) []DeviceView
	SetDeviceBlocked(ctx context.Context, id string, blocked bool) error
	SetNetworkBlocked(ctx context.Context, blocked bool) error
	Blocklist(ctx context.Context) (block, allow []string)
	AddDomain(ctx context.Context, kind, domain string) error
	RemoveDomain(ctx context.Context, kind, domain string) error
	Events(ctx context.Context, limit int) ([]store.Event, error)
	Decide(ctx context.Context, req policy.Request) policy.Decision
	Reload(ctx context.Context) error
	Emergency(ctx context.Context) error
}

type Server struct {
	b     Backend
	token string
	srv   *http.Server
}

func New(addr, token string, b Backend) *Server {
	s := &Server{b: b, token: token}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /api/status", s.auth(s.handleStatus))
	mux.HandleFunc("GET /api/devices", s.auth(s.handleDevices))
	mux.HandleFunc("POST /api/devices/{id}/block", s.auth(s.handleDeviceBlock))
	mux.HandleFunc("POST /api/network/block", s.auth(s.handleNetworkBlock))
	mux.HandleFunc("GET /api/blocklist", s.auth(s.handleBlocklist))
	mux.HandleFunc("POST /api/blocklist", s.auth(s.handleBlocklist))
	mux.HandleFunc("GET /api/events", s.auth(s.handleEvents))
	mux.HandleFunc("POST /api/reload", s.auth(s.handleReload))
	mux.HandleFunc("POST /api/emergency", s.auth(s.handleEmergency))
	mux.HandleFunc("POST /v1/decision", s.auth(s.handleDecision))
	mux.HandleFunc("GET /", s.handleUI)
	s.srv = &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	return s
}

func (s *Server) ListenAndServe() error {
	err := s.srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) Shutdown(ctx context.Context) error { return s.srv.Shutdown(ctx) }

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if got == "" {
				got = r.Header.Get("X-Names-Token")
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(web.Index())
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.b.Status(r.Context()))
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.b.Devices(r.Context()))
}

func (s *Server) handleDeviceBlock(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Blocked bool `json:"blocked"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	start := time.Now()
	if err := s.b.SetDeviceBlocked(r.Context(), r.PathValue("id"), body.Blocked); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "applied_ms": time.Since(start).Milliseconds()})
}

func (s *Server) handleNetworkBlock(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Blocked bool `json:"blocked"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	start := time.Now()
	if err := s.b.SetNetworkBlocked(r.Context(), body.Blocked); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "applied_ms": time.Since(start).Milliseconds()})
}

func (s *Server) handleBlocklist(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		block, allow := s.b.Blocklist(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"blocked": block, "allowed": allow})
		return
	}
	var body struct {
		Kind   string `json:"kind"` // block | allow
		Domain string `json:"domain"`
		Remove bool   `json:"remove"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "kind and domain are required"})
		return
	}
	var err error
	if body.Remove {
		err = s.b.RemoveDomain(r.Context(), body.Kind, body.Domain)
	} else {
		err = s.b.AddDomain(r.Context(), body.Kind, body.Domain)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := time.ParseDuration(v + "s"); err == nil {
			limit = int(n.Seconds())
		}
	}
	evs, err := s.b.Events(r.Context(), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, evs)
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if err := s.b.Reload(r.Context()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleEmergency(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if err := s.b.Emergency(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restored_ms": time.Since(start).Milliseconds()})
}

type decisionRequest struct {
	Device      policy.DeviceRef   `json:"device"`
	Destination policy.Destination `json:"destination"`
	Traffic     policy.Traffic     `json:"traffic"`
	At          *time.Time         `json:"at,omitempty"`
}

func (s *Server) handleDecision(w http.ResponseWriter, r *http.Request) {
	var body decisionRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	req := policy.Request{Device: body.Device, Destination: body.Destination, Traffic: body.Traffic}
	if body.At != nil {
		req.At = *body.At
	}
	writeJSON(w, http.StatusOK, s.b.Decide(r.Context(), req))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
