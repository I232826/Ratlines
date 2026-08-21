// Command ratlines-agent is the node daemon: it loads this device's
// identity, joins the mesh, and keeps its WireGuard configuration in
// sync with the role-scoped view of the network it receives from the
// coordination layer. See ARCHITECTURE.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"ratlines/pkg/coord"
	"ratlines/pkg/identity"
	"ratlines/pkg/mesh"
	"ratlines/pkg/node"
)

func main() {
	var (
		name      = flag.String("name", "", "this device's name in the network (required)")
		iface     = flag.String("iface", "rat0", "WireGuard interface to manage")
		port      = flag.Int("port", 51820, "UDP port for WireGuard to listen on")
		stateDir  = flag.String("state-dir", "", "directory holding this device's identity (default: user config dir)")
		statePath = flag.String("state-file", "", "path to a static network state JSON file")
		server    = flag.String("coordinator", "", "base URL of a central coordinator, e.g. http://coord:8080")
		token     = flag.String("token", "", "bearer token for the coordinator")
		advertise = flag.String("advertise", "", "host:port other nodes should use to reach this one")
		cidr      = flag.Int("cidr", 24, "prefix length for this device's mesh address")
		interval  = flag.Duration("sync-interval", 15*time.Second, "how often to re-sync network state")
		showKey   = flag.Bool("show-key", false, "print this device's public key and exit")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	dir, err := resolveStateDir(*stateDir)
	if err != nil {
		fatal(logger, err)
	}
	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		fatal(logger, fmt.Errorf("load identity: %w", err))
	}

	if *showKey {
		fmt.Println(id.PublicKey.String())
		return
	}
	if *name == "" {
		fatal(logger, fmt.Errorf("-name is required"))
	}

	src, err := buildSource(*statePath, *server, *name, *token)
	if err != nil {
		fatal(logger, err)
	}

	wg, err := mesh.NewConfigurator()
	if err != nil {
		fatal(logger, fmt.Errorf("open wireguard control socket (needs CAP_NET_ADMIN): %w", err))
	}

	n := node.New(node.Config{
		DeviceName:        *name,
		InterfaceName:     *iface,
		ListenPort:        *port,
		MeshCIDR:          *cidr,
		SyncInterval:      *interval,
		AdvertiseEndpoint: *advertise,
	}, id, src, mesh.NewLink(*iface), wg, logger)
	defer n.Close()

	logger.Info("starting", "device", *name, "pubkey", id.PublicKey.String(), "iface", *iface)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := n.Run(ctx); err != nil && ctx.Err() == nil {
		fatal(logger, err)
	}
	logger.Info("shutting down")
}

// buildSource selects the coordination backend from the flags given.
func buildSource(statePath, coordinator, name, token string) (coord.Source, error) {
	switch {
	case statePath != "" && coordinator != "":
		return nil, fmt.Errorf("-state-file and -coordinator are mutually exclusive")
	case statePath != "":
		return coord.NewStaticSource(statePath), nil
	case coordinator != "":
		return coord.NewHTTPSource(coordinator, name, token), nil
	default:
		return nil, fmt.Errorf("one of -state-file or -coordinator is required")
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

func fatal(logger *slog.Logger, err error) {
	logger.Error("fatal", "err", err)
	os.Exit(1)
}
