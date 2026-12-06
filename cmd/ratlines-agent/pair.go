package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"github.com/I232826/Ratlines/pkg/vault"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/agent"
	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/identity"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/pair"
)

// runPair adds a device from the main device: show the code, wait for a
// scan, ask, approve (through the running agent).
func runPair(sock string, roles []string) error {
	do := func(method, path string, body any) (map[string]any, error) {
		return agentCall(sock, method, path, body)
	}
	v, err := do(http.MethodPost, "/pair", nil)
	if err != nil {
		return err
	}
	if sh, _ := v["short"].(string); sh != "" {
		fmt.Printf("\nOn the new device: ratlines-agent -join %s\n(or type these words and numbers in its app, or scan the QR code). Valid for 10 minutes.\n\n%s\nWhere the words can't be looked up (no network in common, no internet), the full code:\n%s\n", sh, v["qr_text"], v["code"])
	} else {
		fmt.Printf("\nScan this with the new device (or give it the code below). It's valid for 10 minutes.\n\n%s\n%s\n", v["qr_text"], v["code"])
	}
	fmt.Print("\nWaiting for a device")
	for {
		time.Sleep(2 * time.Second)
		v, err = do(http.MethodGet, "/pair", nil)
		if err != nil {
			return err
		}
		if v["active"] != true {
			return fmt.Errorf("\nthe code expired; run -pair again")
		}
		j, ok := v["joined"].(map[string]any)
		if !ok {
			fmt.Print(".")
			continue
		}
		asked := []string{}
		if rs, ok := j["roles"].([]any); ok {
			for _, r := range rs {
				asked = append(asked, fmt.Sprint(r))
			}
		}
		give := roles
		if len(give) == 0 {
			give = asked
		}
		as := strings.Join(give, ", ")
		if as == "" {
			as = "this device's roles"
		}
		kind := "a stationary machine (it gets your key)"
		if m, _ := j["mobile"].(bool); m {
			kind = "a mobile device (no key, can't configure your machines)"
		}
		ask := "[y/N]"
		if m, _ := j["mobile"].(bool); !m {
			ask = "[y/N, m: add it as a mobile device]"
		}
		fmt.Printf("\n\n%q wants to join as %s, %s. Add it? %s ", j["name"], as, kind, ask)
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		answer := strings.ToLower(strings.TrimSpace(line))
		if answer != "y" && answer != "m" {
			do(http.MethodDelete, "/pair", nil)
			return fmt.Errorf("not added")
		}
		res, err := do(http.MethodPost, "/pair/approve", map[string]any{"roles": give, "mobile": answer == "m"})
		if err != nil {
			return err
		}
		fmt.Printf("Added %s (mesh address %s).\n", res["name"], res["mesh_ip"])
		return nil
	}
}

// runJoin joins this (new) device to its owner's identity with a code from
// the main device. Its keys are made here and never leave it.
func runJoin(codeText, name, stateDir string, roles []string) error {
	if name == "" {
		h, _ := os.Hostname()
		if name = strings.ToLower(strings.SplitN(h, ".", 2)[0]); name == "" {
			return fmt.Errorf("-join needs -name (what this device should be called)")
		}
	}
	code, err := pair.Parse(codeText)
	if err != nil {
		return err
	}
	id, err := identity.LoadOrCreate(stateDir)
	if err != nil {
		return err
	}
	signer, err := cert.LoadOrCreateSigningIdentity(stateDir)
	if err != nil {
		return err
	}
	seal, err := vault.LoadOrCreateSealKey(stateDir)
	if err != nil {
		return err
	}
	fmt.Printf("Asking to join as %q. Confirm on your other device", name)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if code.Own {
		return joinOwnP2P(ctx, code, name, stateDir, id.PublicKey.String(), signer.PublicKeyHex(), seal)
	}
	res, err := pair.JoinAs(ctx, code, coord.PairJoin{Name: name, WireGuardKey: id.PublicKey.String(), SigningKey: signer.PublicKeyHex(), Roles: roles, SealKey: seal.Public(), Mobile: agent.MobileChassis()})
	if err != nil {
		return fmt.Errorf("\n%w", err)
	}
	if len(res.Identity) > 0 {
		b, err := seal.Open(res.Identity)
		if err != nil {
			return fmt.Errorf("\nyour identity didn't arrive intact: %w", err)
		}
		if err := b.Install(stateDir); err != nil {
			return fmt.Errorf("\n%w", err)
		}
	}
	raw, _ := json.MarshalIndent(res.Cert, "", "  ")
	if err := os.WriteFile(filepath.Join(stateDir, "device.cert"), raw, 0o600); err != nil {
		return err
	}
	fmt.Printf("\n\nJoined as %q (%s), mesh address %s. Start the agent with:\n\n    ratlines-agent -name %s -coordinator %s\n\n",
		name, cert.Owner{ID: res.Cert.Owner, Name: res.Cert.OwnerName}, res.MeshIP, name, code.Coordinator)
	return nil
}

// agentCall sends one request to the running agent's control socket.
func agentCall(sock, method, path string, body any) (map[string]any, error) {
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = strings.NewReader(string(raw))
	}
	req, _ := http.NewRequest(method, "http://agent"+path, rd)
	resp, err := agentapi.Client(sock).Do(req)
	if err != nil {
		return nil, fmt.Errorf("can't reach the running agent: %w", err)
	}
	defer resp.Body.Close()
	if err := agentapi.ReadError(resp); err != nil {
		return nil, err
	}
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return out, nil
}

// joinOwnP2P: one of your own devices, without a coordinator.
func joinOwnP2P(ctx context.Context, code pair.Code, name, stateDir, wgKey, signingKey string, seal *vault.SealKey) error {
	node, err := p2p.NewNode(ctx, p2p.Config{StateDir: stateDir, NetworkKey: code.P2P.NetworkKey, Bootstrap: code.P2P.Bootstrap}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return err
	}
	mobile := agent.MobileChassis()
	res, err := pair.JoinOwnP2P(ctx, node, code, name, wgKey, signingKey, seal.Public(), mobile)
	node.Close()
	if err != nil {
		return fmt.Errorf("\n%w", err)
	}
	c, err := pair.FinishOwn(stateDir, seal, res, name, wgKey, signingKey, nil, mobile)
	if err != nil {
		return fmt.Errorf("\n%w", err)
	}
	raw, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(filepath.Join(stateDir, "device.cert"), raw, 0o600); err != nil {
		return err
	}
	meshIP := res.MeshIP
	if meshIP == "" {
		r := make([]byte, 1)
		rand.Read(r)
		meshIP = fmt.Sprintf("10.44.0.%d", 100+int(r[0])%150)
	}
	cfg := map[string]any{"network_key": code.P2P.NetworkKey, "bootstrap": code.P2P.Bootstrap,
		"mesh_ip": meshIP, "roles": c.Roles, "policy": code.P2P.Policy, "trust_anchors": code.P2P.Anchors}
	if code.P2P.Private != "" {
		cfg["private"] = code.P2P.Private
	}
	out, _ := json.MarshalIndent(cfg, "", "  ")
	p := filepath.Join(stateDir, "p2p.json")
	if err := os.WriteFile(p, out, 0o600); err != nil {
		return err
	}
	fmt.Printf("\n\nJoined as %q (%s), mesh address %s. Start the agent with:\n\n    ratlines-agent -name %s -p2p-config %s\n\n",
		name, cert.Owner{ID: c.Owner, Name: c.OwnerName}, meshIP, name, p)
	return nil
}

// signThisDevice certifies this machine with its owner's key, as mobile
// when it is one (a laptop that starts a network, or a person's first
// device from an invite): its owner's stationary machines then never
// take configuration from it, and it lets the key go once one of them
// holds it.
func signThisDevice(name, wgKey, signingKey string, roles []string, oc cert.OwnerCert, key *cert.SigningIdentity) (cert.Certificate, error) {
	if agent.MobileChassis() {
		return cert.SignMobileCert(name, wgKey, signingKey, roles, time.Time{}, oc, key)
	}
	return cert.SignDeviceCert(name, wgKey, signingKey, roles, time.Time{}, oc, key)
}
