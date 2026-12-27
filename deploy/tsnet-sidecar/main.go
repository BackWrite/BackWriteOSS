// SPDX-License-Identifier: Apache-2.0
// Embedded Tailscale tsnet sidecar for Backwrite (`bw tunnel tailscale up`).
// Joins a Tailnet via TS_AUTHKEY (env only, never CLI args), exposes a loopback
// LocalAPI WhoIs proxy for bw-gateway, and relays encrypted Tailnet TCP traffic
// directly to Backwrite's loopback gateway listener.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"tailscale.com/tsnet"
)

func main() {
	hostname := flag.String("hostname", "backwrite-proxy", "Tailnet MagicDNS hostname")
	listenPort := flag.Int("listen-port", 5432, "Port exposed on the Tailnet")
	targetAddr := flag.String("target", "127.0.0.1:5432", "Backwrite loopback gateway target")
	whoisPort := flag.Int("whois-port", 41112, "Loopback HTTP port exposing /localapi/v0/whois")
	stateDir := flag.String("state-dir", "", "Persistent tsnet state directory")
	flag.Parse()

	srv := &tsnet.Server{
		Hostname: *hostname,
		Dir:      *stateDir,
		AuthKey:  os.Getenv("TS_AUTHKEY"),
	}
	defer srv.Close()

	lc, err := srv.LocalClient()
	if err != nil {
		log.Fatalf("tsnet LocalClient init failed: %v", err)
	}

	// Expose loopback-only WhoIs HTTP endpoint so bw-gateway auto-binds Tailnet identities
	mux := http.NewServeMux()
	mux.HandleFunc("/localapi/v0/whois", func(w http.ResponseWriter, r *http.Request) {
		addr := r.URL.Query().Get("addr")
		if addr == "" {
			http.Error(w, "missing addr query param", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		who, err := lc.WhoIs(ctx, addr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(who)
	})
	whoisServer := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", *whoisPort),
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		log.Printf("tsnet WhoIs LocalAPI listening on http://127.0.0.1:%d", *whoisPort)
		if err := whoisServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("WhoIs HTTP server error: %v", err)
		}
	}()

	ln, err := srv.Listen("tcp", fmt.Sprintf(":%d", *listenPort))
	if err != nil {
		log.Fatalf("tsnet listen :%d failed: %v", *listenPort, err)
	}
	defer ln.Close()
	log.Printf("Backwrite tsnet node '%s' relaying Tailnet :%d -> %s", *hostname, *listenPort, *targetAddr)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = whoisServer.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go relay(conn, *targetAddr)
	}
}

func relay(src net.Conn, target string) {
	defer src.Close()
	dst, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		return
	}
	defer dst.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(dst, src); done <- struct{}{} }()
	go func() { _, _ = io.Copy(src, dst); done <- struct{}{} }()
	<-done
}
