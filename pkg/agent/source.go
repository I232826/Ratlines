package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/identity"
	"github.com/I232826/Ratlines/pkg/relay"
)

// SourceOptions select and configure a coordination backend.
type SourceOptions struct {
	StatePath   string // -state-file
	Coordinator string // -coordinator
	P2PConfig   string // -p2p-config (a file)
	// P2P is a decentralized config given directly (the Android app),
	// instead of P2PConfig.
	P2P       *P2PConfig
	Name      string
	Token     string
	CertFile  string
	StateDir  string
	Iface     string
	Advertise string
	Bluetooth string
	ID        *identity.Identity
}

// BuildSource selects the coordination backend. The returned close
// function is nil for backends that hold no resources; the runtime is
// non-nil in decentralized mode.
func BuildSource(ctx context.Context, o SourceOptions, logger *slog.Logger) (coord.Source, func() error, *P2PRuntime, error) {
	chosen := 0
	for _, s := range []string{o.StatePath, o.Coordinator, o.P2PConfig} {
		if s != "" {
			chosen++
		}
	}
	if o.P2P != nil {
		chosen++
	}
	if chosen > 1 {
		return nil, nil, nil, fmt.Errorf("-state-file, -coordinator and -p2p-config are mutually exclusive")
	}

	switch {
	case o.StatePath != "":
		return coord.NewStaticSource(o.StatePath), nil, nil, nil
	case o.Coordinator != "":
		if o.Bluetooth != "auto" && o.Bluetooth != "off" && o.Bluetooth != "" {
			logger.Warn("-bluetooth works in decentralized mode (-p2p-config) only; ignoring it")
		}
		src := coord.NewHTTPSource(o.Coordinator, o.Name, o.Token)
		certPath := o.CertFile
		if certPath == "" {
			if p := filepath.Join(o.StateDir, "device.cert"); fileExists(p) {
				certPath = p
			}
		}
		if certPath != "" {
			raw, err := os.ReadFile(certPath)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("read device certificate: %w", err)
			}
			var c cert.Certificate
			if err := json.Unmarshal(raw, &c); err != nil {
				return nil, nil, nil, fmt.Errorf("parse device certificate %s: %w", certPath, err)
			}
			if c.Name != o.Name {
				return nil, nil, nil, fmt.Errorf("device certificate %s is for %q, not %q", certPath, c.Name, o.Name)
			}
			signer, err := cert.LoadOrCreateSigningIdentity(o.StateDir)
			if err != nil {
				return nil, nil, nil, err
			}
			if signer.PublicKeyHex() != c.SigningKey {
				return nil, nil, nil, fmt.Errorf("device certificate %s certifies a different signing key than this device's", certPath)
			}
			src.SetDeviceAuth(c, signer)
			logger.Info("signing coordinator requests with device certificate", "cert", certPath)
		} else if o.Token == "" {
			logger.Warn("no -token and no device certificate: the coordinator must be in open dev mode")
		}
		return src, nil, nil, nil
	case o.P2PConfig != "" || o.P2P != nil:
		cfg := o.P2P
		if cfg == nil {
			c, err := LoadP2PConfig(o.P2PConfig)
			if err != nil {
				return nil, nil, nil, err
			}
			cfg = &c
		}
		return StartP2P(ctx, *cfg, o.Name, o.StateDir, o.Iface, o.Advertise, o.Bluetooth, o.ID, logger)
	default:
		return nil, nil, nil, fmt.Errorf("one of -state-file, -coordinator or -p2p-config is required")
	}
}

// LoadOrCreateListenPort returns this device's WireGuard port, choosing
// a random high port on first run and keeping it in the state dir.
//
// A per-device port, rather than everyone on 51820, matters behind NAT:
// two devices behind the same router can't both keep public port 51820,
// so the one that loses gets a port nobody can guess. With distinct
// ports, a port-preserving NAT keeps each device's port, and the
// endpoint the coordinator records is right for all of them.
func LoadOrCreateListenPort(dir string) (int, error) {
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

// RelayTransport returns how relayed packets travel for this source: the
// coordinator's relay endpoint, or (decentralized) libp2p streams.
func RelayTransport(ctx context.Context, src coord.Source, logger *slog.Logger) relay.Transport {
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

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
