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
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // lending hours are in the owner's zone, also where the system has no zone files

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/enroll"
	"github.com/I232826/Ratlines/pkg/webui"
)

func main() {
	var (
		addr      = flag.String("addr", ":8080", "address to listen on")
		statePath = flag.String("state", "", "path to the network state JSON file (required)")
		token     = flag.String("token", "", "bearer token nodes must present")
		tlsCert   = flag.String("tls-cert", "", "path to TLS certificate file")
		tlsKey    = flag.String("tls-key", "", "path to TLS private key file")
		corsAllow = flag.String("cors-origin", "", "allowed CORS origin (empty = same-origin only)")
		enrollCfg = flag.String("enroll-config", "", "enable login-based enrollment (GitHub/Google/Microsoft) with this config file")
		watchdog  = flag.Duration("watchdog-interval", coord.DefaultWatchdogInterval, "how often to check the dead-man's switch (roles' heartbeat_grace)")
		fedCfg    = flag.String("federation", "", "federate with other networks: a JSON file {name, peers: [{name, url, token}]}")
		anchors   = flag.String("trust-anchors", "", "comma-separated owner signing keys (hex); enables per-device auth with signed requests")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if *statePath == "" {
		logger.Error("fatal", "err", "-state is required")
		os.Exit(1)
	}

	if (*tlsCert == "") != (*tlsKey == "") {
		logger.Error("fatal", "err", "-tls-cert and -tls-key must both be set")
		os.Exit(1)
	}

	network, err := loadNetwork(*statePath)
	if err != nil {
		logger.Error("fatal", "err", err)
		os.Exit(1)
	}

	srv := coord.NewServer(network, *token, *statePath)
	if *anchors != "" {
		ta, err := cert.NewTrustAnchors(strings.Split(*anchors, ","))
		if err != nil {
			logger.Error("invalid -trust-anchors", "err", err)
			os.Exit(1)
		}
		srv.SetTrustAnchors(ta)
	}
	if *fedCfg != "" {
		fc, err := coord.LoadFederation(*fedCfg)
		if err != nil {
			logger.Error("invalid -federation", "err", err)
			os.Exit(1)
		}
		srv.SetFederation(fc)
		go srv.RunFederation(context.Background(), logger)
		logger.Info("federated", "network", fc.Name, "peers", len(fc.Peers))
	}

	limiter := coord.NewRateLimiter(10, 30)

	mux := http.NewServeMux()
	mux.Handle("/", srv.Handler())
	mux.Handle("/ui/", http.StripPrefix("/ui", webui.Handler()))
	if *enrollCfg != "" {
		ecfg, err := enroll.LoadConfig(*enrollCfg)
		if err != nil {
			logger.Error("enrollment config", "err", err)
			os.Exit(1)
		}
		es, err := enroll.New(context.Background(), ecfg, srv, logger)
		if err != nil {
			logger.Error("enrollment", "err", err)
			os.Exit(1)
		}
		mux.Handle("/v1/enroll/", es.Handler())
		logger.Info("login-based enrollment on",
			"signing_key", es.SigningKey(),
			"note", "add this key to -trust-anchors (and every node's trust anchors) so enrolled devices are trusted")
	}

	var handler http.Handler = mux
	handler = coord.CORSMiddleware(*corsAllow, handler)
	handler = limiter.Wrap(handler)
	handler = coord.AuditLogger(logger, handler)

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	if *tlsCert != "" {
		httpSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	go srv.RunWatchdog(ctx, *watchdog, logger)
	defer stop()

	go func() {
		<-ctx.Done()
		srv.SaveLastSeen()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	useTLS := *tlsCert != ""
	proto := "http"
	if useTLS {
		proto = "https"
	}
	logger.Info("coordinator listening",
		"addr", *addr,
		"proto", proto,
		"devices", len(network.Devices),
		"auth", *token != "",
	)

	if useTLS {
		err = httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = httpSrv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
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
