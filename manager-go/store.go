// SentinelManager (Go) — fleet store.
// Created by: Manaf AL-Dulaimi. © 2026 Manaf AL-Dulaimi. All rights reserved.
//
// The manager's data model: enrolled appliances (+ last status), policies, and
// assignment. Thread-safe, JSON-persisted. Appliance keys are stored only as a
// salted SHA-256 hash; all secret comparisons are constant-time.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Appliance struct {
	ID         string         `json:"id"`
	Hostname   string         `json:"hostname"`
	Version    string         `json:"version"`
	KeyHash    string         `json:"key_hash"`
	KeySalt    string         `json:"key_salt"`
	EnrolledAt time.Time      `json:"enrolled_at"`
	LastSeen   time.Time      `json:"last_seen"`
	LastStatus map[string]any `json:"last_status"`
	PolicyID   string         `json:"assigned_policy_id"`
}

type Policy struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Body      map[string]any `json:"body"`
	CreatedAt time.Time      `json:"created_at"`
}

type FleetStore struct {
	mu           sync.RWMutex
	path         string
	enrollToken  string
	onlineWindow time.Duration
	appliances   map[string]*Appliance
	policies     map[string]*Policy
}

func NewFleetStore(path, enrollToken string) *FleetStore {
	return &FleetStore{
		path:         path,
		enrollToken:  enrollToken,
		onlineWindow: 180 * time.Second,
		appliances:   map[string]*Appliance{},
		policies:     map[string]*Policy{},
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	return hex.EncodeToString(b)
}

func hashKey(salt, key string) string {
	sum := sha256.Sum256([]byte(salt + ":" + key))
	return hex.EncodeToString(sum[:])
}

func ctEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ── appliance-facing ──

func (s *FleetStore) ValidateEnrollToken(token string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.enrollToken == "" {
		return false // no token configured ⇒ refuse all enrollment
	}
	return ctEqual(token, s.enrollToken)
}

// Enroll registers (or re-keys) an appliance and returns the cleartext key ONCE.
func (s *FleetStore) Enroll(id, hostname, version string) string {
	key := randomHex(32) // 256-bit
	salt := randomHex(8)
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.appliances[id]
	if a == nil {
		a = &Appliance{ID: id, EnrolledAt: time.Now().UTC()}
		s.appliances[id] = a
	}
	a.Hostname = hostname
	a.Version = version
	a.KeySalt = salt
	a.KeyHash = hashKey(salt, key)
	a.LastSeen = time.Now().UTC()
	s.saveLocked()
	return key
}

func (s *FleetStore) Authenticate(id, bearerKey string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a := s.appliances[id]
	if a == nil || a.KeyHash == "" {
		return false
	}
	return ctEqual(a.KeyHash, hashKey(a.KeySalt, bearerKey))
}

func (s *FleetStore) RecordHeartbeat(id string, status map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.appliances[id]
	if a == nil {
		return
	}
	a.LastSeen = time.Now().UTC()
	a.LastStatus = status
	s.saveLocked()
}

// PolicyFor returns {policy_id, policy} for the appliance, or nil if none.
func (s *FleetStore) PolicyFor(id string) map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a := s.appliances[id]
	if a == nil || a.PolicyID == "" {
		return nil
	}
	p := s.policies[a.PolicyID]
	if p == nil {
		return nil
	}
	return map[string]any{"policy_id": p.ID, "policy": p.Body}
}

// ── operator-facing ──

func (s *FleetStore) online(a *Appliance) bool {
	return !a.LastSeen.IsZero() && time.Since(a.LastSeen) <= s.onlineWindow
}

func (s *FleetStore) Appliances() []map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]map[string]any, 0, len(s.appliances))
	for _, a := range s.appliances {
		var threats, uptime any
		if a.LastStatus != nil {
			threats = a.LastStatus["threats_blocked"]
			uptime = a.LastStatus["uptime_seconds"]
		}
		out = append(out, map[string]any{
			"id": a.ID, "hostname": a.Hostname, "version": a.Version,
			"online":          s.online(a),
			"last_seen":       isoOrEmpty(a.LastSeen),
			"enrolled_at":     isoOrEmpty(a.EnrolledAt),
			"policy_id":       a.PolicyID,
			"threats_blocked": threats,
			"uptime_seconds":  uptime,
		})
	}
	return out
}

func (s *FleetStore) Appliance(id string) map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a := s.appliances[id]
	if a == nil {
		return map[string]any{}
	}
	return map[string]any{
		"id": a.ID, "hostname": a.Hostname, "version": a.Version,
		"online":      s.online(a),
		"last_seen":   isoOrEmpty(a.LastSeen),
		"enrolled_at": isoOrEmpty(a.EnrolledAt),
		"policy_id":   a.PolicyID,
		"status":      a.LastStatus,
	}
}

func (s *FleetStore) UpsertPolicy(name string, body map[string]any) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := randomHex(6)
	s.policies[id] = &Policy{ID: id, Name: name, Body: body, CreatedAt: time.Now().UTC()}
	s.saveLocked()
	return id
}

func (s *FleetStore) Policies() []map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]map[string]any, 0, len(s.policies))
	for _, p := range s.policies {
		out = append(out, map[string]any{"id": p.ID, "name": p.Name, "created_at": isoOrEmpty(p.CreatedAt)})
	}
	return out
}

// AssignPolicy assigns a policy to one appliance, or all if idOrStar == "*".
func (s *FleetStore) AssignPolicy(idOrStar, policyID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.policies[policyID] == nil {
		return false
	}
	if idOrStar == "*" {
		for _, a := range s.appliances {
			a.PolicyID = policyID
		}
		s.saveLocked()
		return true
	}
	a := s.appliances[idOrStar]
	if a == nil {
		return false
	}
	a.PolicyID = policyID
	s.saveLocked()
	return true
}

func (s *FleetStore) Health() map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	online := 0
	for _, a := range s.appliances {
		if s.online(a) {
			online++
		}
	}
	return map[string]any{
		"appliances_total":  len(s.appliances),
		"appliances_online": online,
		"policies":          len(s.policies),
	}
}

// ── persistence ──

type persisted struct {
	Appliances map[string]*Appliance `json:"appliances"`
	Policies   map[string]*Policy    `json:"policies"`
}

func (s *FleetStore) saveLocked() {
	if s.path == "" {
		return
	}
	data, err := json.MarshalIndent(persisted{s.appliances, s.policies}, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.path), 0o700)
	_ = os.WriteFile(s.path, data, 0o600) // holds key hashes
}

func (s *FleetStore) Load() {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var p persisted
	if json.Unmarshal(data, &p) != nil {
		return
	}
	if p.Appliances != nil {
		s.appliances = p.Appliances
	}
	if p.Policies != nil {
		s.policies = p.Policies
	}
}

func isoOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
