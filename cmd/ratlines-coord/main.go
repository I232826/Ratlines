// Command ratlines-coord is the central coordination server: it holds
// the authoritative network state and serves each node only the slice
// of it that node's roles permit.
//
// This is the "self-hosted always-on node" of ARCHITECTURE.md §3 — a
// convenience that makes discovery fast and simple, not something the
// mesh depends on to keep passing traffic. The libp2p + CRDT gossip
// backend that removes even that dependency is not implemented yet.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"ratlines/pkg/coord"
	"ratlines/pkg/webui"
)

func main() {
	var (
		addr      = flag.String("addr", ":8080", "address to listen on")
		statePath = flag.String("state", "", "path to the network state JSON file (required)")
		token     = flag.String("token", "", "bearer token nodes must present")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if *statePath == "" {
		logger.Error("fatal", "err", "-state is required")
		os.Exit(1)
	}

	network, err := loadNetwork(*statePath)
	if err != nil {
		logger.Error("fatal", "err", err)
		os.Exit(1)
	}

	srv := coord.NewServer(network, *token, *statePath)
	mux := http.NewServeMux()
	mux.Handle("/", srv.Handler())
	mux.Handle("/ui/", http.StripPrefix("/ui", webui.Handler()))
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	logger.Info("coordinator listening", "addr", *addr, "devices", len(network.Devices), "auth", *token != "")
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("fatal", "err", err)
		os.Exit(1)
	}
	logger.Info("shutting down")
}

func loadNetwork(path string) (coord.Network, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return coord.Network{}, fmt.Errorf("read state file: %w", err)
	}
	var n coord.Network
	if err := json.Unmarshal(raw, &n); err != nil {
		return coord.Network{}, fmt.Errorf("parse state file: %w", err)
	}
	if err := n.Validate(); err != nil {
		return coord.Network{}, err
	}
	return n, nil
}
