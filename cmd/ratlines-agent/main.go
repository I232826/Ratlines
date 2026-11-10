// Command ratlines-agent is the node daemon: it loads this device's
// identity, joins the mesh, and keeps its WireGuard configuration in
// sync with the role-scoped view of the network it receives from the
// coordination layer. See ARCHITECTURE.md.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"ratlines/pkg/cert"
	"ratlines/pkg/coord"
	"ratlines/pkg/identity"
	"ratlines/pkg/mesh"
	"ratlines/pkg/node"
	"ratlines/pkg/p2p"
)

func main() {
	var (
		name      = flag.String("name", "", "this device's name in the network (required)")
		iface     = flag.String("iface", "rat0", "WireGuard interface to manage")
		wgMode    = flag.String("wg", "auto", "WireGuard implementation: auto (kernel, else wireguard-go), kernel, or userspace")
		port      = flag.Int("port", 51820, "UDP port for WireGuard to listen on")
		stateDir  = flag.String("state-dir", "", "directory holding this device's identity (default: user config dir)")
		statePath = flag.String("state-file", "", "path to a static network state JSON file")
		server    = flag.String("coordinator", "", "base URL of a central coordinator, e.g. http://coord:8080")
		token     = flag.String("token", "", "bearer token for the coordinator")
		p2pConf   = flag.String("p2p-config", "", "path to a p2p config file, for decentralized mode")
		genKey    = flag.Bool("gen-network-key", false, "print a fresh p2p network key and exit")
		advertise = flag.String("advertise", "", "host:port other nodes should use to reach this one")
		cidr      = flag.Int("cidr", 24, "prefix length for this device's mesh address")
		interval  = flag.Duration("sync-interval", 15*time.Second, "how often to re-sync network state")
		showKey   = flag.Bool("show-key", false, "print this device's public key and exit")

		genSigningKey = flag.Bool("gen-signing-key", false, "print this device's signing public key (creating one if needed) and exit")
		signCert      = flag.Bool("sign-cert", false, "sign a device certificate (owner operation)")
		forName       = flag.String("for-name", "", "device name to certify (with -sign-cert)")
		forKey        = flag.String("for-key", "", "WireGuard public key to certify (with -sign-cert)")
		forSigningKey = flag.String("for-signing-key", "", "device's signing public key to certify (with -sign-cert)")
		forRoles      = flag.String("for-roles", "", "comma-separated roles to certify (with -sign-cert)")
		certExpiry    = flag.Duration("cert-expiry", 0, "certificate lifetime (0 = no expiry, with -sign-cert)")
		renewCert     = flag.String("renew-cert", "", "path to an existing device cert to renew (owner operation)")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if *genKey {
		key, err := p2p.GeneratePSK()
		if err != nil {
			fatal(logger, err)
		}
		fmt.Println(key)
		return
	}

	dir, err := resolveStateDir(*stateDir)
	if err != nil {
		fatal(logger, err)
	}

	if *genSigningKey {
		si, err := cert.LoadOrCreateSigningIdentity(dir)
		if err != nil {
			fatal(logger, err)
		}
		fmt.Println(si.PublicKeyHex())
		return
	}

	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		fatal(logger, fmt.Errorf("load identity: %w", err))
	}

	if *showKey {
		fmt.Println(id.PublicKey.String())
		return
	}

	if *signCert {
		runSignCert(logger, dir, *forName, *forKey, *forSigningKey, *forRoles, *certExpiry)
		return
	}
	if *renewCert != "" {
		runRenewCert(logger, dir, *renewCert, *certExpiry)
		return
	}
	if *name == "" {
		fatal(logger, fmt.Errorf("-name is required"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	src, closeSrc, err := buildSource(ctx, sourceOpts{
		statePath:   *statePath,
		coordinator: *server,
		p2pConfig:   *p2pConf,
		name:        *name,
		token:       *token,
		stateDir:    dir,
		advertise:   *advertise,
		id:          id,
	}, logger)
	if err != nil {
		fatal(logger, err)
	}
	if closeSrc != nil {
		defer closeSrc()
	}

	wg, err := mesh.NewConfigurator()
	if err != nil {
		fatal(logger, fmt.Errorf("open wireguard control socket (needs CAP_NET_ADMIN): %w", err))
	}

	switch *wgMode {
	case mesh.ModeAuto, mesh.ModeKernel, mesh.ModeUserspace:
	default:
		fatal(logger, fmt.Errorf("-wg must be auto, kernel, or userspace, got %q", *wgMode))
	}
	link := mesh.NewLink(*iface)
	link.Mode = *wgMode

	n := node.New(node.Config{
		DeviceName:        *name,
		InterfaceName:     *iface,
		ListenPort:        *port,
		MeshCIDR:          *cidr,
		SyncInterval:      *interval,
		AdvertiseEndpoint: *advertise,
	}, id, src, link, wg, logger)
	defer n.Close()

	logger.Info("starting", "device", *name, "pubkey", id.PublicKey.String(), "iface", *iface)

	if err := n.Run(ctx); err != nil && ctx.Err() == nil {
		fatal(logger, err)
	}
	logger.Info("shutting down")
}

// sourceOpts carries the flags that select a coordination backend.
type sourceOpts struct {
	statePath   string
	coordinator string
	p2pConfig   string
	name        string
	token       string
	stateDir    string
	advertise   string
	id          *identity.Identity
}

// buildSource selects the coordination backend. The returned close
// function is nil for backends that hold no resources.
func buildSource(ctx context.Context, o sourceOpts, logger *slog.Logger) (coord.Source, func() error, error) {
	chosen := 0
	for _, s := range []string{o.statePath, o.coordinator, o.p2pConfig} {
		if s != "" {
			chosen++
		}
	}
	if chosen > 1 {
		return nil, nil, fmt.Errorf("-state-file, -coordinator and -p2p-config are mutually exclusive")
	}

	switch {
	case o.statePath != "":
		return coord.NewStaticSource(o.statePath), nil, nil
	case o.coordinator != "":
		return coord.NewHTTPSource(o.coordinator, o.name, o.token), nil, nil
	case o.p2pConfig != "":
		cfg, err := loadP2PConfig(o.p2pConfig)
		if err != nil {
			return nil, nil, err
		}
		return startP2P(ctx, cfg, o.name, o.stateDir, o.advertise, o.id, logger)
	default:
		return nil, nil, fmt.Errorf("one of -state-file, -coordinator or -p2p-config is required")
	}
}

// resolveStateDir returns the identity directory, creating it if needed.
func resolveStateDir(override string) (string, error) {
	dir := override
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", fmt.Errorf("resolve user config dir: %w", err)
		}
		dir = filepath.Join(base, "ratlines")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create state dir: %w", err)
	}
	return dir, nil
}

// runSignCert signs a certificate for another device. The caller must
// be an owner with their signing key in the state dir.
func runSignCert(logger *slog.Logger, stateDir, name, wgKey, signingKey, rolesCSV string, expiry time.Duration) {
	if name == "" || wgKey == "" || signingKey == "" || rolesCSV == "" {
		fatal(logger, fmt.Errorf("-sign-cert requires -for-name, -for-key, -for-signing-key, and -for-roles"))
	}

	issuer, err := cert.LoadSigningIdentity(stateDir)
	if err != nil {
		fatal(logger, fmt.Errorf("load signing key (run -gen-signing-key first): %w", err))
	}

	var roles []string
	for _, r := range strings.Split(rolesCSV, ",") {
		r = strings.TrimSpace(r)
		if r != "" {
			roles = append(roles, r)
		}
	}

	var expiresAt time.Time
	if expiry > 0 {
		expiresAt = time.Now().Add(expiry)
	}

	c, err := cert.SignCertificate(name, wgKey, signingKey, roles, expiresAt, issuer)
	if err != nil {
		fatal(logger, err)
	}

	out, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		fatal(logger, err)
	}
	fmt.Println(string(out))
}

// runRenewCert re-signs an existing certificate with a new expiry.
func runRenewCert(logger *slog.Logger, stateDir, certPath string, expiry time.Duration) {
	issuer, err := cert.LoadSigningIdentity(stateDir)
	if err != nil {
		fatal(logger, fmt.Errorf("load signing key: %w", err))
	}

	raw, err := os.ReadFile(certPath)
	if err != nil {
		fatal(logger, fmt.Errorf("read certificate: %w", err))
	}
	var old cert.Certificate
	if err := json.Unmarshal(raw, &old); err != nil {
		fatal(logger, fmt.Errorf("parse certificate: %w", err))
	}

	var expiresAt time.Time
	if expiry > 0 {
		expiresAt = time.Now().Add(expiry)
	}

	renewed, err := cert.RenewCertificate(old, expiresAt, issuer)
	if err != nil {
		fatal(logger, err)
	}

	out, err := json.MarshalIndent(renewed, "", "  ")
	if err != nil {
		fatal(logger, err)
	}
	fmt.Println(string(out))
}

func fatal(logger *slog.Logger, err error) {
	logger.Error("fatal", "err", err)
	os.Exit(1)
}
