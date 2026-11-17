package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ratlines/pkg/cert"
	"ratlines/pkg/chat"
	"ratlines/pkg/coord"
	"ratlines/pkg/mesh"
	"ratlines/pkg/p2p"
)

// Safety actions: panic (a device revokes itself and destroys its keys),
// quarantine and restore. See ARCHITECTURE.md §7.

// secretFiles are what a panic destroys: everything that lets this
// device act as itself, plus its chat history.
var secretFiles = []string{"private.key", "signing.key", "device.cert", "p2p_host.key", "chat.json", "known-peers.json"}

// panicSpreadTime is how long a panicking p2p node keeps running after
// publishing its self-revocation, so it reaches peers before it goes.
const panicSpreadTime = 4 * time.Second

// mountSafetyAPI adds the safety endpoints to the agent's local socket
// in decentralized mode.
func mountSafetyAPI(mux *http.ServeMux, g *p2p.Gossip, stateDir, iface string, logger *slog.Logger) {
	mux.HandleFunc("POST /panic", func(w http.ResponseWriter, r *http.Request) {
		if err := g.RevokeSelf("panic: revoked by the device itself"); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		logger.Warn("PANIC: self-revocation published; wiping keys and shutting down")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "revocation published; wiping keys in %s\n", panicSpreadTime)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		go func() {
			time.Sleep(panicSpreadTime)
			wipe(stateDir, logger)
			if err := mesh.NewLink(iface).Delete(); err != nil {
				logger.Warn("could not remove the WireGuard interface", "err", err)
			}
			os.Exit(0)
		}()
	})
	byName := func(do func(key string) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			key, ok := g.KeyFor(r.PathValue("name"))
			if !ok {
				http.Error(w, "no device by that name in this node's view", http.StatusNotFound)
				return
			}
			if err := do(key); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		}
	}
	mux.HandleFunc("POST /quarantine/{name}", byName(func(k string) error { return g.Quarantine(k, "quarantined by an admin") }))
	mux.HandleFunc("POST /restore/{name}", byName(g.Restore))
}

// wipe destroys this device's secrets: overwritten, then removed.
func wipe(stateDir string, logger *slog.Logger) {
	for _, name := range secretFiles {
		path := filepath.Join(stateDir, name)
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			_, _ = f.Write(make([]byte, info.Size()))
			_ = f.Sync()
			_ = f.Close()
		}
		if err := os.Remove(path); err != nil {
			logger.Warn("could not remove", "file", path, "err", err)
		}
	}
}

// runSafety handles -panic, -quarantine and -restore from the command
// line. With -coordinator it talks to the coordinator directly, signing
// as this device; otherwise it asks the running decentralized agent.
func runSafety(o sourceOpts, panicNow bool, quarantine, restore string, logger *slog.Logger) error {
	if o.coordinator == "" {
		c := chat.Client(chatSocketPath(o.stateDir))
		switch {
		case panicNow:
			out, err := localPost(c, "/panic")
			if err != nil {
				return err
			}
			fmt.Print(out)
			return nil
		case quarantine != "":
			_, err := localPost(c, "/quarantine/"+quarantine)
			return err
		default:
			_, err := localPost(c, "/restore/"+restore)
			return err
		}
	}

	src, signerCert, signer, err := signedClient(o)
	if err != nil {
		return err
	}
	switch {
	case panicNow:
		if err := coordPost(o.coordinator, "/v1/panic", nil, signerCert, signer); err != nil {
			return fmt.Errorf("panic: the coordinator didn't take the revocation: %w", err)
		}
		wipe(o.stateDir, logger)
		if err := mesh.NewLink(o.iface).Delete(); err != nil {
			logger.Warn("could not remove the WireGuard interface (stop the agent to drop its key from memory)", "err", err)
		}
		fmt.Println("revoked by the coordinator; keys wiped. Stop the agent if it is still running.")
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

func signedClient(o sourceOpts) (*coord.HTTPSource, cert.Certificate, *cert.SigningIdentity, error) {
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

func localPost(c *http.Client, path string) (string, error) {
	resp, err := c.Post("http://agent"+path, "application/json", nil)
	if err != nil {
		return "", errors.New("can't reach the running agent's socket (is it running with -p2p-config? with a coordinator, pass -coordinator)")
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("%s", strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
