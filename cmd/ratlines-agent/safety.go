package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/I232826/ratlines/pkg/agent"
	"github.com/I232826/ratlines/pkg/agentapi"
	"github.com/I232826/ratlines/pkg/cert"
	"github.com/I232826/ratlines/pkg/coord"
	"github.com/I232826/ratlines/pkg/mesh"
)

// Safety actions: panic (a device revokes itself and destroys its keys),
// quarantine and restore. See ARCHITECTURE.md §7.

// safetyOpts is what -panic, -quarantine and -restore need to go to the
// coordinator directly when no agent is running.
type safetyOpts struct {
	coordinator, certFile, stateDir, iface string
}

// runSafety handles -panic, -quarantine and -restore from the command
// line. With -coordinator it talks to the coordinator directly, signing
// as this device; otherwise it asks the running decentralized agent.
func runSafety(o safetyOpts, socket string, panicNow bool, quarantine, restore string, logger *slog.Logger) error {
	// The running agent first (either mode): it can also wipe its keys,
	// drop the interface and stop.
	c := agentapi.Client(socket)
	path := "/panic"
	switch {
	case quarantine != "":
		path = "/devices/" + url.PathEscape(quarantine) + "/quarantine"
	case restore != "":
		path = "/devices/" + url.PathEscape(restore) + "/restore"
	}
	resp, err := c.Post("http://agent"+path, "application/json", nil)
	if err == nil {
		defer resp.Body.Close()
		if err := agentapi.ReadError(resp); err != nil {
			return err
		}
		out, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		fmt.Print(string(out))
		return nil
	}
	if o.coordinator == "" {
		return fmt.Errorf("can't reach the running agent (%s); with a coordinator, pass -coordinator to go to it directly", socket)
	}

	// No running agent: talk to the coordinator directly, as this device.
	src, signerCert, signer, err := signedClient(o)
	if err != nil {
		return err
	}
	switch {
	case panicNow:
		if err := coordPost(o.coordinator, "/v1/panic", nil, signerCert, signer); err != nil {
			return fmt.Errorf("panic: the coordinator didn't take the revocation: %w", err)
		}
		agent.Wipe(o.stateDir, logger)
		if err := mesh.NewLink(o.iface).Delete(); err != nil {
			logger.Warn("could not remove the WireGuard interface", "err", err)
		}
		fmt.Println("revoked by the coordinator; keys wiped.")
		return nil
	default:
		name, path := quarantine, "/v1/admin/quarantine"
		if restore != "" {
			name, path = restore, "/v1/admin/restore"
		}
		key, err := keyFromCoordinator(src, name)
		if err != nil {
			return err
		}
		return coordPost(o.coordinator, path, map[string]string{"public_key": key}, signerCert, signer)
	}
}

func signedClient(o safetyOpts) (*coord.HTTPSource, cert.Certificate, *cert.SigningIdentity, error) {
	certPath := o.certFile
	if certPath == "" {
		certPath = filepath.Join(o.stateDir, "device.cert")
	}
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return nil, cert.Certificate{}, nil, fmt.Errorf("this needs the device certificate (%s): %w", certPath, err)
	}
	var c cert.Certificate
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, c, nil, err
	}
	signer, err := cert.LoadSigningIdentity(o.stateDir)
	if err != nil {
		return nil, c, nil, err
	}
	src := coord.NewHTTPSource(o.coordinator, c.Name, "")
	src.SetDeviceAuth(c, signer)
	return src, c, signer, nil
}

func keyFromCoordinator(src *coord.HTTPSource, name string) (string, error) {
	n, err := src.FetchAdmin()
	if err != nil {
		return "", err
	}
	d, ok := n.Device(name)
	if !ok {
		return "", fmt.Errorf("no device named %q", name)
	}
	return d.PublicKey, nil
}

func coordPost(base, path string, body any, c cert.Certificate, signer *cert.SigningIdentity) error {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(base, "/")+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if err := coord.SignRequest(req, raw, c, signer); err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}
