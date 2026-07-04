// SentinelManager (Go) — HTTP API.
// Created by: Manaf AL-Dulaimi. © 2026 Manaf AL-Dulaimi. All rights reserved.
//
// Two surfaces: the appliance-facing fleet contract (enroll/heartbeat/policy)
// and the admin-gated operator API, plus an embedded console at "/". Uses the
// stdlib net/http server (battle-tested TLS/HTTP) — the whole point of the pivot
// off the hand-rolled C++ parser for an internet-adjacent management plane.
package main

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

//go:embed console.html
var consoleHTML []byte

type Server struct {
	store      *FleetStore
	adminToken string
	log        func(level, msg string)
}

func NewServer(store *FleetStore, adminToken string, logFn func(string, string)) *Server {
	return &Server{store: store, adminToken: adminToken, log: logFn}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// appliance-facing (auth via enrollment token / appliance key)
	mux.HandleFunc("/api/v1/fleet/enroll", s.enroll)
	mux.HandleFunc("/api/v1/fleet/heartbeat", s.heartbeat)
	mux.HandleFunc("/api/v1/fleet/policy", s.policy)
	// operator-facing (admin bearer token)
	mux.HandleFunc("/api/v1/manager/appliances", s.requireAdmin(s.appliances))
	mux.HandleFunc("/api/v1/manager/appliance", s.requireAdmin(s.appliance))
	mux.HandleFunc("/api/v1/manager/policies", s.requireAdmin(s.policies))
	mux.HandleFunc("/api/v1/manager/assign", s.requireAdmin(s.assign))
	mux.HandleFunc("/api/v1/manager/health", s.requireAdmin(s.health))
	mux.HandleFunc("/", s.console)
	return mux
}

// ── helpers ──

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request) map[string]any {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20)) // 4MB cap
	m := map[string]any{}
	_ = json.Unmarshal(body, &m)
	return m
}

func str(m map[string]any, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

func obj(m map[string]any, k string) map[string]any {
	if v, ok := m[k].(map[string]any); ok {
		return v
	}
	return nil
}

func bearer(r *http.Request) string {
	a := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(a), "bearer ") {
		return strings.TrimSpace(a[len("bearer "):])
	}
	return r.Header.Get("X-Admin-Token")
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.adminToken == "" ||
			subtle.ConstantTimeCompare([]byte(bearer(r)), []byte(s.adminToken)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "admin token required"})
			return
		}
		next(w, r)
	}
}

// ── appliance-facing ──

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST only"})
		return
	}
	in := readJSON(r)
	if !s.store.ValidateEnrollToken(str(in, "token")) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid enrollment token"})
		return
	}
	id := str(in, "appliance_id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "appliance_id required"})
		return
	}
	key := s.store.Enroll(id, str(in, "hostname"), str(in, "version"))
	s.log("INFO", "enrolled appliance "+id)
	writeJSON(w, http.StatusOK, map[string]any{"appliance_id": id, "appliance_key": key})
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST only"})
		return
	}
	in := readJSON(r)
	id := str(in, "appliance_id")
	if !s.store.Authenticate(id, bearer(r)) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	s.store.RecordHeartbeat(id, obj(in, "status"))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policy_available": s.store.PolicyFor(id) != nil})
}

func (s *Server) policy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "GET only"})
		return
	}
	id := r.URL.Query().Get("appliance_id")
	if !s.store.Authenticate(id, bearer(r)) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	p := s.store.PolicyFor(id)
	if p == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// ── operator-facing ──

func (s *Server) appliances(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"appliances": s.store.Appliances()})
}

func (s *Server) appliance(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.Appliance(r.URL.Query().Get("id")))
}

func (s *Server) policies(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		in := readJSON(r)
		name := str(in, "name")
		if name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name required"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"policy_id": s.store.UpsertPolicy(name, obj(in, "body"))})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": s.store.Policies()})
}

func (s *Server) assign(w http.ResponseWriter, r *http.Request) {
	in := readJSON(r)
	ok := s.store.AssignPolicy(str(in, "appliance_id"), str(in, "policy_id"))
	code := http.StatusOK
	status := "assigned"
	if !ok {
		code, status = http.StatusBadRequest, "not_found"
	}
	writeJSON(w, code, map[string]any{"status": status})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.Health())
}

func (s *Server) console(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(consoleHTML)
}
