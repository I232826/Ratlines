package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/agent"
	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/identity"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/pair"
	"github.com/I232826/Ratlines/pkg/vault"
)

// identityAPI is the identity this device carries, for the app.
type identityAPI struct {
	dir     string
	network json.RawMessage // how to reach the network again
	keys    **agent.CloudKeys
	owner   **agent.OwnerKeys
	// boot: where the owner's devices are now (without a coordinator),
	// so a device restored from the backup finds them.
	boot func(owner string) []string
}

func (a identityAPI) NewOwnerKeyTo(ctx context.Context, seed, gone string) error {
	if a.owner == nil || *a.owner == nil {
		return errors.New("a new owner key needs your other devices in reach (and a network)")
	}
	nk, err := cert.SigningIdentityFromSeedHex(seed)
	if err != nil {
		return err
	}
	if (*a.owner).Anchors.Private() == "" {
		gone = "" // another machine may have that name in this network
	}
	(*a.owner).CutOff(gone) // while its certificate still counts
	return (*a.owner).SucceedTo(ctx, gone, nk)
}

func (a identityAPI) NewOwnerKey(ctx context.Context) error {
	if a.owner == nil || *a.owner == nil {
		return errors.New("a new owner key needs your other devices in reach (and a network)")
	}
	if err := (*a.owner).Succeed(ctx, ""); err != nil {
		return err
	}
	if a.keys != nil && *a.keys != nil {
		return (*a.keys).Rotate(ctx)
	}
	return nil
}

func (a identityAPI) NewCloudKey(ctx context.Context) error {
	if a.keys == nil || *a.keys == nil {
		return errors.New("a new cloud key needs your other devices in reach (and a network)")
	}
	return (*a.keys).Rotate(ctx)
}

func (a identityAPI) View() any {
	oi, err := cert.LoadOwnerIdentityUnlocked(a.dir) // who you are, locked or not
	if err != nil {
		return map[string]any{"carries": false}
	}
	v := map[string]any{"carries": true, "owner": oi.Cert.Owner, "owner_name": oi.Cert.OwnerName, "roles": oi.Cert.Roles, "key": oi.Cert.Key}
	if cert.Retired(oi.Cert.Key) {
		v["key_replaced"] = true // the new one is on its way from another device
	}
	if oi.Cert.Succeeds != nil {
		v["key_since"] = oi.Cert.IssuedAt // backups from before don't count anymore
	}
	return v
}

func (a identityAPI) Backup(passphrase string) ([]byte, error) {
	b, err := vault.Load(a.dir)
	if err != nil {
		return nil, errors.New("this device doesn't carry your identity: make the backup on one that does")
	}
	b.Network = a.network
	if a.boot != nil && len(a.network) > 0 {
		var nw map[string]map[string]any
		if json.Unmarshal(a.network, &nw) == nil && nw["p2p"] != nil {
			have, _ := nw["p2p"]["bootstrap"].([]any)
			for _, ad := range a.boot(b.OwnerCert.Owner) {
				if !strings.HasPrefix(ad, "/ip4/127.") && !strings.HasPrefix(ad, "/ip6/::1/") && !slices.Contains(have, any(ad)) {
					have = append(have, ad)
				}
			}
			nw["p2p"]["bootstrap"] = have
			b.Network, _ = json.Marshal(nw)
		}
	}
	return b.Backup(passphrase)
}

// networkInfo is what a backup needs to find the network again.
func networkInfo(coordinator, p2pConfig string) json.RawMessage {
	switch {
	case coordinator != "":
		raw, _ := json.Marshal(map[string]string{"coordinator": coordinator})
		return raw
	case p2pConfig != "":
		if cfg, err := os.ReadFile(p2pConfig); err == nil && json.Valid(cfg) {
			raw, _ := json.Marshal(map[string]json.RawMessage{"p2p": cfg})
			return raw
		}
	}
	return nil
}

// passphrase reads one from RATLINES_PASSPHRASE or stdin.
func passphrase(prompt string) string {
	if p, ok := os.LookupEnv("RATLINES_PASSPHRASE"); ok {
		return p
	}
	fmt.Fprint(os.Stderr, prompt)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}

// runBackup saves this device's identity to path (through the running
// agent, which knows the network).
func runBackup(sock, path string) error {
	pass := passphrase("Passphrase to lock the backup with (empty: none): ")
	body, _ := json.Marshal(map[string]string{"passphrase": pass})
	resp, err := agentapi.Client(sock).Post("http://agent/identity/backup", "application/json", strings.NewReader(string(body)))
	if err != nil {
		return fmt.Errorf("can't reach the running agent: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return errors.New(strings.TrimSpace(string(raw)))
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return err
	}
	fmt.Printf("Your identity is saved in %s%s.\n", path, map[bool]string{true: ", locked with your passphrase", false: ""}[pass != ""])
	return nil
}

// runRestore brings an identity from a backup onto this device and gives
// the device its own certificate, signed with the owner key it now
// carries; with a coordinator, the device registers itself there.
func runRestore(path, name, stateDir string) error {
	if name == "" {
		return errors.New("-restore-backup needs -name (what this device should be called)")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	pass := ""
	if vault.Locked(raw) {
		pass = passphrase("Passphrase of the backup: ")
	}
	b, err := vault.ReadBackup(raw, pass)
	if err != nil {
		return err
	}
	if err := b.Install(stateDir); err != nil {
		return err
	}
	oi, err := cert.LoadOwnerIdentity(stateDir)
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
	c, err := signThisDevice(name, id.PublicKey.String(), signer.PublicKeyHex(), oi.Cert.Roles, oi.Cert, oi.Key)
	if err != nil {
		return err
	}
	cr, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(filepath.Join(stateDir, "device.cert"), cr, 0o600); err != nil {
		return err
	}
	var nw struct {
		Coordinator string          `json:"coordinator"`
		P2P         json.RawMessage `json:"p2p"`
	}
	json.Unmarshal(b.Network, &nw)
	who := cert.Owner{ID: oi.Cert.Owner, Name: oi.Cert.OwnerName}
	switch {
	case nw.Coordinator != "":
		src := coord.NewHTTPSource(nw.Coordinator, name, "")
		src.SetDeviceAuth(c, signer)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		resp, err := src.Request(ctx, http.MethodPost, "/v1/register", nil)
		if err != nil {
			return fmt.Errorf("your identity is on this device, but the coordinator didn't answer: %w", err)
		}
		defer resp.Body.Close()
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("your identity is on this device, but the coordinator refused it: %s", strings.TrimSpace(string(msg)))
		}
		var out struct {
			MeshIP string `json:"mesh_ip"`
		}
		json.Unmarshal(msg, &out)
		fmt.Printf("Restored %s's identity as %q, mesh address %s. Start the agent with:\n\n    ratlines-agent -name %s -coordinator %s\n\n", who, name, out.MeshIP, name, nw.Coordinator)
	case len(nw.P2P) > 0:
		var cfg map[string]any
		if err := json.Unmarshal(nw.P2P, &cfg); err != nil {
			return err
		}
		// A mesh address of its own: random in the backed-up device's /24
		// (nobody hands them out without a coordinator).
		r := make([]byte, 1)
		rand.Read(r)
		prefix := "10.44.0."
		if old, ok := cfg["mesh_ip"].(string); ok {
			if i := strings.LastIndex(old, "."); i > 0 {
				prefix = old[:i+1]
			}
		}
		cfg["mesh_ip"] = fmt.Sprintf("%s%d", prefix, 100+int(r[0])%150)
		cfg["roles"] = c.Roles
		delete(cfg, "cert_file")
		out, _ := json.MarshalIndent(cfg, "", "  ")
		p := filepath.Join(stateDir, "p2p.json")
		if err := os.WriteFile(p, out, 0o600); err != nil {
			return err
		}
		fmt.Printf("Restored %s's identity as %q, mesh address %s. Start the agent with:\n\n    ratlines-agent -name %s -p2p-config %s\n\n", who, name, cfg["mesh_ip"], name, p)
	default:
		fmt.Printf("Restored %s's identity as %q. The backup doesn't say which network: start the agent with -coordinator or -p2p-config.\n", who, name)
	}
	return nil
}

// runAcceptInvite brings this device in with a friend's invite: it makes
// its owner's own identity here (the keys never leave it), waits for the
// inviting device to certify the owner key, signs its own certificate and
// registers.
func runAcceptInvite(codeText, name, stateDir, identityFrom string) error {
	if name == "" {
		return errors.New("-accept-invite needs -name (what this device should be called)")
	}
	code, err := pair.Parse(codeText)
	if err != nil {
		return err
	}
	if !code.Invite {
		return errors.New("that's a code for adding one of your own devices: use -join")
	}
	if _, err := cert.LoadOwnerKey(stateDir); err == nil {
		return errors.New("this device already carries an identity")
	}
	if identityFrom != "" {
		// Another network of yours: the same person (owner key) and the
		// same private cloud (cloud key) here.
		k, err := cert.LoadOwnerKey(identityFrom)
		if err != nil {
			return fmt.Errorf("no identity in %s", identityFrom)
		}
		if err := cert.SaveOwnerKey(stateDir, k); err != nil {
			return err
		}
		if ck, err := vault.CloudKey(identityFrom); err == nil {
			if err := vault.SetCloudKey(stateDir, ck, max(vault.CloudVersion(identityFrom), 1)); err != nil {
				return err
			}
		}
	}
	ownerKey, err := cert.NewOwnerKey(stateDir)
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
	fmt.Println("Waiting for your friend's device to let you in…")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	var oc cert.OwnerCert
	meshIP := ""
	if code.P2P != nil {
		node, err := p2p.NewNode(ctx, p2p.Config{StateDir: stateDir, NetworkKey: code.P2P.NetworkKey, Bootstrap: code.P2P.Bootstrap}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			return err
		}
		oc, meshIP, err = pair.JoinInviteP2P(ctx, node, code, name, id.PublicKey.String(), signer.PublicKeyHex(), ownerKey.PublicKeyHex())
		node.Close()
		if err != nil {
			return err
		}
	} else if oc, err = pair.JoinInvite(ctx, code, name, id.PublicKey.String(), signer.PublicKeyHex(), ownerKey.PublicKeyHex()); err != nil {
		return err
	}
	if err := cert.SaveOwnerCert(stateDir, oc); err != nil {
		return err
	}
	if _, err := vault.CloudKey(stateDir); err != nil {
		return err
	}
	c, err := signThisDevice(name, id.PublicKey.String(), signer.PublicKeyHex(), oc.Roles, oc, ownerKey)
	if err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(filepath.Join(stateDir, "device.cert"), raw, 0o600); err != nil {
		return err
	}
	if code.P2P != nil {
		if meshIP == "" {
			r := make([]byte, 1)
			rand.Read(r)
			meshIP = fmt.Sprintf("10.44.0.%d", 100+int(r[0])%150)
		}
		cfg := map[string]any{"network_key": code.P2P.NetworkKey, "bootstrap": code.P2P.Bootstrap,
			"mesh_ip": meshIP, "roles": c.Roles,
			"policy": code.P2P.Policy, "trust_anchors": code.P2P.Anchors}
		out, _ := json.MarshalIndent(cfg, "", "  ")
		p := filepath.Join(stateDir, "p2p.json")
		if err := os.WriteFile(p, out, 0o600); err != nil {
			return err
		}
		fmt.Printf("You're in as %s (%s), this device %q at %s. Start the agent with:\n\n    ratlines-agent -name %s -p2p-config %s\n\n",
			oc.OwnerName, cert.OwnerNumber(oc.Owner), name, cfg["mesh_ip"], name, p)
		return nil
	}
	src := coord.NewHTTPSource(code.Coordinator, name, "")
	src.SetDeviceAuth(c, signer)
	resp, err := src.Request(ctx, http.MethodPost, "/v1/register", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the coordinator refused this device: %s", strings.TrimSpace(string(msg)))
	}
	var out struct {
		MeshIP string `json:"mesh_ip"`
	}
	json.Unmarshal(msg, &out)
	os.WriteFile(filepath.Join(stateDir, "coordinator"), []byte(code.Coordinator+"\n"), 0o600) // for installers
	fmt.Printf("You're in as %s (%s), this device %q at %s. Start the agent with:\n\n    ratlines-agent -name %s -coordinator %s\n\n",
		oc.OwnerName, cert.OwnerNumber(oc.Owner), name, out.MeshIP, name, code.Coordinator)
	return nil
}

// playSetupAPI is the gaming setup for the app.
type playSetupAPI struct {
	s    *agent.PlaySetup
	user string // the guest account the agent runs sessions as ("": none yet)
}

func (a playSetupAPI) State() any   { return a.s.State(a.user != "", a.user) }
func (a playSetupAPI) Start() error { return a.s.Start() }
