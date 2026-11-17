// Command ratlines-cloud is Ratlines' own small file cloud: accounts and
// a web interface backed by MariaDB, with file contents encrypted and
// spread over the mesh's storage nodes (agents run with -storage-dir).
//
//	ratlines-cloud -config cloud.json                      serve
//	ratlines-cloud -config cloud.json -add-user NAME       create an account
//	ratlines-cloud -config cloud.json -set-password NAME   change a password
//
// The password is read from RATLINES_CLOUD_PASSWORD, or from stdin.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"ratlines/pkg/cloud"
	"ratlines/pkg/roles"
)

type config struct {
	Listen         string         `json:"listen"`
	MariaDBDSN     string         `json:"mariadb_dsn"`
	Nodes          []string       `json:"nodes"`
	NodeToken      string         `json:"node_token"`
	Replicas       int            `json:"replicas"`
	MasterKeyFile  string         `json:"master_key_file"`
	TLSCert        string         `json:"tls_cert"`
	TLSKey         string         `json:"tls_key"`
	RepairInterval roles.Duration `json:"repair_interval"`
}

func main() {
	var (
		cfgPath = flag.String("config", "", "config file (required)")
		addUser = flag.String("add-user", "", "create an account and exit")
		setPW   = flag.String("set-password", "", "change an account's password and exit")
	)
	flag.Parse()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(*cfgPath, *addUser, *setPW, logger); err != nil {
		logger.Error("ratlines-cloud", "err", err)
		os.Exit(1)
	}
}

func run(cfgPath, addUser, setPW string, logger *slog.Logger) error {
	if cfgPath == "" {
		return errors.New("-config is required")
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if v := os.Getenv("RATLINES_CLOUD_DSN"); v != "" {
		cfg.MariaDBDSN = v
	}
	if v := os.Getenv("RATLINES_CLOUD_NODE_TOKEN"); v != "" {
		cfg.NodeToken = v
	}
	if cfg.Listen == "" {
		cfg.Listen = ":8444"
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	meta, err := cloud.OpenMariaDB(ctx, cfg.MariaDBDSN)
	if err != nil {
		return err
	}
	defer meta.Close()

	if addUser != "" || setPW != "" {
		pw, err := readPassword()
		if err != nil {
			return err
		}
		h, err := cloud.HashPassword(pw)
		if err != nil {
			return err
		}
		if addUser != "" {
			if err := meta.CreateUser(ctx, addUser, h); err != nil {
				return fmt.Errorf("create %q: %w", addUser, err)
			}
			fmt.Println("created", addUser)
			return nil
		}
		if err := meta.SetPassword(ctx, setPW, h); err != nil {
			return fmt.Errorf("set password for %q: %w", setPW, err)
		}
		fmt.Println("password changed for", setPW)
		return nil
	}

	if cfg.NodeToken == "" || cfg.MasterKeyFile == "" {
		return errors.New("config needs node_token and master_key_file")
	}
	mk, err := loadOrCreateMasterKey(cfg.MasterKeyFile, logger)
	if err != nil {
		return err
	}
	store, err := cloud.NewStorage(meta, cfg.Nodes, cfg.NodeToken, cfg.Replicas, mk, logger)
	if err != nil {
		return err
	}
	go store.Run(ctx, time.Duration(cfg.RepairInterval))

	secure := cfg.TLSCert != ""
	srv := &http.Server{Addr: cfg.Listen, Handler: cloud.NewServer(meta, store, secure, logger).Handler(), ReadHeaderTimeout: 15 * time.Second}
	if secure {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		logger.Warn("serving without TLS: only use this over the mesh, or put HTTPS in front")
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	logger.Info("cloud ready", "listen", cfg.Listen, "nodes", len(cfg.Nodes), "replicas", cfg.Replicas)
	if secure {
		err = srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
	} else {
		err = srv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// loadOrCreateMasterKey reads the key that seals every file's key. Lose
// it and the files are unreadable: back it up somewhere safe.
func loadOrCreateMasterKey(path string, logger *slog.Logger) ([32]byte, error) {
	var k [32]byte
	raw, err := os.ReadFile(path)
	if err == nil {
		b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(b) != 32 {
			return k, fmt.Errorf("master key file %s is malformed", path)
		}
		copy(k[:], b)
		return k, nil
	}
	if !os.IsNotExist(err) {
		return k, err
	}
	rand.Read(k[:])
	if err := os.WriteFile(path, []byte(hex.EncodeToString(k[:])+"\n"), 0o600); err != nil {
		return k, err
	}
	logger.Warn("created a new master key; back it up — without it no file can be decrypted", "file", path)
	return k, nil
}

func readPassword() (string, error) {
	if pw := os.Getenv("RATLINES_CLOUD_PASSWORD"); pw != "" {
		return pw, nil
	}
	fmt.Fprint(os.Stderr, "password: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no password given")
	}
	return strings.TrimRight(line, "\r\n"), nil
}
