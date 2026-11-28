// Command ratlines-enroll is the standalone login-based enrollment server,
// for networks without a coordinator (decentralized mode). It signs
// certificates for devices whose owner signs in with GitHub, Google or
// Microsoft; it doesn't register devices anywhere, since there is no
// central state — give each device its p2p.json as usual.
//
// With a coordinator, use ratlines-coord -enroll-config instead: same
// flow, plus the device is registered and gets a mesh IP.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/I232826/ratlines/pkg/enroll"
)

func main() {
	var (
		addr    = flag.String("addr", ":8443", "address to listen on")
		config  = flag.String("config", "", "enrollment config file (required)")
		tlsCert = flag.String("tls-cert", "", "TLS certificate (strongly recommended: sign-in cookies and codes travel here)")
		tlsKey  = flag.String("tls-key", "", "TLS private key")
	)
	flag.Parse()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	fail := func(msg string, err error) {
		logger.Error(msg, "err", err)
		os.Exit(1)
	}
	if *config == "" {
		fail("missing flag", errString("-config is required"))
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		fail("bad flags", errString("-tls-cert and -tls-key go together"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := enroll.LoadConfig(*config)
	if err != nil {
		fail("config", err)
	}
	es, err := enroll.New(ctx, cfg, nil, logger)
	if err != nil {
		fail("enrollment", err)
	}
	logger.Info("enrollment server ready", "addr", *addr, "signing_key", es.SigningKey(),
		"note", "add this key to every node's trust_anchors so enrolled devices are trusted")

	mux := http.NewServeMux()
	mux.Handle("/v1/enroll/", es.Handler())
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if *tlsCert != "" {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		logger.Warn("serving without TLS; put this behind HTTPS before using it beyond a test")
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if *tlsCert != "" {
		err = srv.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		fail("server", err)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
