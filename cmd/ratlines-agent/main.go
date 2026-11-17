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
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ratlines/pkg/agentapi"
	"ratlines/pkg/blobstore"
	"ratlines/pkg/cert"
	"ratlines/pkg/coord"
	"ratlines/pkg/identity"
	"ratlines/pkg/mesh"
	"ratlines/pkg/node"
	"ratlines/pkg/p2p"
	"ratlines/pkg/relay"
)

func main() {
	var (
		name      = flag.String("name", "", "this device's name in the network (required)")
		iface     = flag.String("iface", "rat0", "WireGuard interface to manage")
		wgMode    = flag.String("wg", "auto", "WireGuard implementation: auto (kernel, else wireguard-go), kernel, or userspace")
		port      = flag.Int("port", 0, "UDP port for WireGuard to listen on (0 = this device's own random port, picked once and kept in the state dir)")
		stateDir  = flag.String("state-dir", "", "directory holding this device's identity (default: user config dir)")
		statePath = flag.String("state-file", "", "path to a static network state JSON file")
		server    = flag.String("coordinator", "", "base URL of a central coordinator, e.g. http://coord:8080")
		token     = flag.String("token", "", "bearer token for the coordinator")
		certFile  = flag.String("cert", "", "device certificate for signing coordinator requests (default: device.cert in the state dir, if present)")
		p2pConf   = flag.String("p2p-config", "", "path to a p2p config file, for decentralized mode")
		genKey    = flag.Bool("gen-network-key", false, "print a fresh p2p network key and exit")
		advertise = flag.String("advertise", "", "host:port other nodes should use to reach this one")
		cidr      = flag.Int("cidr", 24, "prefix length for this device's mesh address")
		interval  = flag.Duration("sync-interval", 15*time.Second, "how often to re-sync network state")
		showKey   = flag.Bool("show-key", false, "print this device's public key and exit")
		panicNow  = flag.Bool("panic", false, "DURESS: revoke this device network-wide and destroy its keys (irreversible; the device must be re-enrolled)")
		quarant   = flag.String("quarantine", "", "cut off the named device until restored (needs admin/revoke rights)")
		restoreD  = flag.String("restore", "", "lift the named device's quarantine (needs admin/revoke rights)")
		useRelay  = flag.Bool("relay", true, "fall back to relaying WireGuard through the coordinator (or, in decentralized mode, through libp2p) for peers that can't be reached directly")
		enrollURL = flag.String("enroll", "", "enroll this device by signing in with GitHub/Google/Microsoft at this enrollment server (with -name; optional -for-roles)")
		storeDir  = flag.String("storage-dir", "", "make this device a cloud storage node, keeping encrypted chunks in this directory")
		storeAddr = flag.String("storage-listen", "", "address the storage node listens on; use this device's mesh IP, e.g. 10.44.0.5:7070")
		ctlSocket = flag.String("control-socket", "", "where the agent serves its local control API, for the desktop app and -chat/-panic (default: agent.sock in the state dir)")
		ctlOwner  = flag.String("control-owner", "", "user (name or uid) who may use the control socket; the agent runs as root, the desktop app as you")
		backupTo  = flag.String("backup", "", "back up this device's identity (keys, certificate, chat) to this file, encrypted with a passphrase (RATLINES_BACKUP_PASSPHRASE or asked for); for an owner, this is the network's trust anchor")
		backupK   = flag.String("backup-shares", "", "with -backup: instead split it into N share files, any K of which recover it, e.g. 2/3 (no passphrase)")
		recoverID = flag.Bool("recover", false, "restore an identity into the state dir: -recover BACKUP, or -recover SHARE SHARE... (with at least K shares)")
		overwrite = flag.Bool("overwrite", false, "with -recover: replace an identity already in the state dir")
		btSpec    = flag.String("bluetooth", "auto", "gossip network state over Bluetooth when IP is down (decentralized mode): auto (if an adapter is up), off, or an adapter like hci0")
		chatCmd   = flag.Bool("chat", false, "talk to the running agent's chat: -chat rooms | read ROOM | post ROOM TEXT | delete ROOM ID | room ROOM [DESC]")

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

	if *backupTo != "" || *recoverID {
		if *recoverID {
			err = runRecover(dir, flag.Args(), *overwrite)
		} else {
			err = runBackup(dir, *backupTo, *backupK)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *chatCmd {
		if err := runChat(controlSocket(dir, *ctlSocket), flag.Args()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *enrollURL != "" {
		if err := runEnroll(*enrollURL, *name, dir, *forRoles); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *panicNow || *quarant != "" || *restoreD != "" {
		err := runSafety(sourceOpts{coordinator: *server, certFile: *certFile, stateDir: dir, iface: *iface}, controlSocket(dir, *ctlSocket), *panicNow, *quarant, *restoreD, logger)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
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
		certFile:    *certFile,
		stateDir:    dir,
		iface:       *iface,
		advertise:   *advertise,
		bluetooth:   *btSpec,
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

	listenPort := *port
	if listenPort == 0 {
		if listenPort, err = loadOrCreateListenPort(dir); err != nil {
			fatal(logger, err)
		}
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
		ListenPort:        listenPort,
		MeshCIDR:          *cidr,
		SyncInterval:      *interval,
		AdvertiseEndpoint: *advertise,
	}, id, src, link, wg, logger)
	defer n.Close()

	if *useRelay {
		if tr := relayTransport(ctx, src, logger); tr != nil {
			fwd := relay.NewForwarder(listenPort, tr, n.IsPeer, logger)
			defer fwd.Close()
			n.SetRelay(fwd)
		}
	}

	if *storeDir != "" {
		if err := startStorageNode(ctx, *storeDir, *storeAddr, logger); err != nil {
			fatal(logger, err)
		}
	}

	api := &agentapi.Server{Node: n, Mode: "static"}
	switch s := src.(type) {
	case *coord.HTTPSource:
		api.Mode, api.Chat, api.Safety, api.Admin = "coordinator", coordChat{s}, coordSafety{s}, coordAdmin{s}
	default:
		if p2pRT != nil {
			api.Mode, api.Chat, api.Safety = "p2p", p2pRT.chat, p2pSafety{p2pRT.gossip}
			if bt := p2pRT.bt; bt != nil {
				api.Bluetooth = func() *agentapi.Bluetooth {
					out := &agentapi.Bluetooth{Addr: bt.Addr(), Peers: []agentapi.BluetoothPeer{}}
					for _, p := range bt.Peers() {
						out.Peers = append(out.Peers, agentapi.BluetoothPeer{Name: p.Name, Addr: p.Addr, LastSync: p.LastSync})
					}
					return out
				}
			}
		}
	}
	api.AfterPanic = func() {
		if api.Mode == "p2p" {
			time.Sleep(panicSpreadTime) // let the self-revocation reach peers
		}
		logger.Warn("PANIC: revoked; wiping keys and shutting down")
		wipe(dir, logger)
		if err := link.Delete(); err != nil {
			logger.Warn("could not remove the WireGuard interface", "err", err)
		}
		os.Exit(0)
	}
	if err := agentapi.Serve(ctx, api.Handler(), controlSocket(dir, *ctlSocket), *ctlOwner); err != nil {
		logger.Warn("control API unavailable", "err", err)
	} else {
		logger.Info("control API", "socket", controlSocket(dir, *ctlSocket), "mode", api.Mode)
	}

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
	certFile    string
	stateDir    string
	iface       string
	advertise   string
	bluetooth   string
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
		if o.bluetooth != "auto" && o.bluetooth != "off" && o.bluetooth != "" {
			logger.Warn("-bluetooth works in decentralized mode (-p2p-config) only; ignoring it")
		}
		src := coord.NewHTTPSource(o.coordinator, o.name, o.token)
		certPath := o.certFile
		if certPath == "" {
			if p := filepath.Join(o.stateDir, "device.cert"); fileExists(p) {
				certPath = p
			}
		}
		if certPath != "" {
			raw, err := os.ReadFile(certPath)
			if err != nil {
				return nil, nil, fmt.Errorf("read device certificate: %w", err)
			}
			var c cert.Certificate
			if err := json.Unmarshal(raw, &c); err != nil {
				return nil, nil, fmt.Errorf("parse device certificate %s: %w", certPath, err)
			}
			if c.Name != o.name {
				return nil, nil, fmt.Errorf("device certificate %s is for %q, not %q", certPath, c.Name, o.name)
			}
			signer, err := cert.LoadOrCreateSigningIdentity(o.stateDir)
			if err != nil {
				return nil, nil, err
			}
			if signer.PublicKeyHex() != c.SigningKey {
				return nil, nil, fmt.Errorf("device certificate %s certifies a different signing key than this device's", certPath)
			}
			src.SetDeviceAuth(c, signer)
			logger.Info("signing coordinator requests with device certificate", "cert", certPath)
		} else if o.token == "" {
			logger.Warn("no -token and no device certificate: the coordinator must be in open dev mode")
		}
		return src, nil, nil
	case o.p2pConfig != "":
		cfg, err := loadP2PConfig(o.p2pConfig)
		if err != nil {
			return nil, nil, err
		}
		return startP2P(ctx, cfg, o.name, o.stateDir, o.iface, o.advertise, o.bluetooth, o.id, logger)
	default:
		return nil, nil, fmt.Errorf("one of -state-file, -coordinator or -p2p-config is required")
	}
}

// resolveStateDir returns the identity directory, creating it if needed.
// loadOrCreateListenPort returns this device's WireGuard port, choosing
// a random high port on first run and keeping it in the state dir.
//
// A per-device port, rather than everyone on 51820, matters behind NAT:
// two devices behind the same router can't both keep public port 51820,
// so the one that loses gets a port nobody can guess. With distinct
// ports, a port-preserving NAT keeps each device's port, and the
// endpoint the coordinator records is right for all of them.
func loadOrCreateListenPort(dir string) (int, error) {
	path := filepath.Join(dir, "listen-port")
	if raw, err := os.ReadFile(path); err == nil {
		p, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || p <= 0 || p > 65535 {
			return 0, fmt.Errorf("invalid port in %s: %q", path, strings.TrimSpace(string(raw)))
		}
		return p, nil
	} else if !os.IsNotExist(err) {
		return 0, fmt.Errorf("read %s: %w", path, err)
	}
	p := 49152 + rand.IntN(65535-49152) // IANA dynamic range
	if err := os.WriteFile(path, []byte(strconv.Itoa(p)+"\n"), 0o600); err != nil {
		return 0, fmt.Errorf("save listen port: %w", err)
	}
	return p, nil
}

// relayTransport returns how relayed packets travel for this source: the
// coordinator's relay endpoint, or (decentralized) libp2p streams.
func relayTransport(ctx context.Context, src coord.Source, logger *slog.Logger) relay.Transport {
	switch s := src.(type) {
	case *coord.HTTPSource:
		u := strings.TrimRight(s.BaseURL(), "/") + "/v1/relay?device=" + url.QueryEscape(s.DeviceName())
		return relay.NewClient(ctx, func(ctx context.Context) (io.ReadWriteCloser, error) {
			return relay.DialHTTP(ctx, u, s.Authorize)
		}, logger)
	case relayCapable:
		return s.RelayTransport()
	}
	return nil
}

// relayCapable is a source that carries relayed packets itself (p2p).
type relayCapable interface {
	RelayTransport() relay.Transport
}

// startStorageNode serves this device's cloud chunk store. The token is
// shared with ratlines-cloud (RATLINES_STORAGE_TOKEN), never a flag, so
// it doesn't show up in the process list.
func startStorageNode(ctx context.Context, dir, addr string, logger *slog.Logger) error {
	token := os.Getenv("RATLINES_STORAGE_TOKEN")
	if token == "" || addr == "" {
		return fmt.Errorf("-storage-dir needs -storage-listen and RATLINES_STORAGE_TOKEN")
	}
	st, err := blobstore.New(dir, token)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: addr, Handler: st.Handler(), ReadHeaderTimeout: 15 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	// The mesh IP only exists once the WireGuard interface is up, so
	// keep trying to bind until it does.
	go func() {
		warned := false
		for ctx.Err() == nil {
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				if !warned {
					logger.Info("storage node waiting for its address", "listen", addr, "err", err)
					warned = true
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				continue
			}
			logger.Info("cloud storage node serving", "dir", dir, "listen", addr)
			if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				logger.Error("storage node stopped", "err", err)
			}
			return
		}
	}()
	return nil
}

// controlSocket is where the agent API lives.
func controlSocket(stateDir, flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return filepath.Join(stateDir, "agent.sock")
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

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
