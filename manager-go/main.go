// SentinelManager (Go) — central fleet manager for SentinelFirewall.
// Created by: Manaf AL-Dulaimi. © 2026 Manaf AL-Dulaimi. All rights reserved.
//
// Headless service. Appliances enroll + heartbeat in; operators drive it via the
// console at "/" or the /api/v1/manager/* API. Config via env:
//   SENTINEL_MANAGER_PORT          (default 9700)
//   SENTINEL_MANAGER_BIND          (default all interfaces)
//   SENTINEL_MANAGER_ENROLL_TOKEN  (shared one-time token new appliances present)
//   SENTINEL_MANAGER_ADMIN_TOKEN   (operator API / console bearer token)
//   SENTINEL_MANAGER_STORE         (default /var/lib/sentinel-manager/fleet.json)
//   SENTINEL_MANAGER_TLS_CERT/_KEY (enable native HTTPS when both set)
package main

import (
	"log"
	"net/http"
	"os"
	"time"
)

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	port := getenv("SENTINEL_MANAGER_PORT", "9700")
	bind := os.Getenv("SENTINEL_MANAGER_BIND")
	enrollTok := os.Getenv("SENTINEL_MANAGER_ENROLL_TOKEN")
	adminTok := os.Getenv("SENTINEL_MANAGER_ADMIN_TOKEN")
	storePath := getenv("SENTINEL_MANAGER_STORE", "/var/lib/sentinel-manager/fleet.json")
	tlsCert := os.Getenv("SENTINEL_MANAGER_TLS_CERT")
	tlsKey := os.Getenv("SENTINEL_MANAGER_TLS_KEY")

	logFn := func(level, msg string) { log.Printf("[%s] %s", level, msg) }

	store := NewFleetStore(storePath, enrollTok)
	store.Load()
	srv := NewServer(store, adminTok, logFn)

	if enrollTok == "" {
		logFn("WARN", "SENTINEL_MANAGER_ENROLL_TOKEN not set — appliance enrollment is DISABLED.")
	}
	if adminTok == "" {
		logFn("WARN", "SENTINEL_MANAGER_ADMIN_TOKEN not set — operator API/console is DISABLED.")
	}

	addr := bind + ":" + port
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second, // slowloris guard
	}

	if tlsCert != "" && tlsKey != "" {
		logFn("INFO", "SentinelManager listening (HTTPS) on "+addr)
		log.Fatal(httpServer.ListenAndServeTLS(tlsCert, tlsKey))
	} else {
		logFn("INFO", "SentinelManager listening (HTTP) on "+addr+" — terminate TLS in front for production.")
		log.Fatal(httpServer.ListenAndServe())
	}
}
