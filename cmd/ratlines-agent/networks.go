package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/agent"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/pair"
	"github.com/I232826/Ratlines/pkg/secretfile"
	"github.com/I232826/Ratlines/pkg/vault"
)

// Several networks on one machine: the first lives in the state dir as
// ever; each further one in networks/<letter> (b, c, …), with a local
// range of its own (10.101.0.0/16 for b, 10.102.0.0/16 for c, …), its own
// tunnel, libp2p port and control socket (/run/ratlines/<letter>.sock),
// and its own service. Same person in all: the identity comes along.

const networkLetters = "bcdefghijklmnop"

// runAlsoJoin joins another network with an invite (as root, on a machine
// whose agent runs as the system service).
func runAlsoJoin(code, name, base, owner string) error {
	if os.Geteuid() != 0 {
		return errors.New("joining another network sets up a service: run it as root (the app asks for your password)")
	}
	if _, err := os.Stat(filepath.Join(base, "owner.key")); err != nil {
		return fmt.Errorf("%s carries no identity to join with", base)
	}
	if name == "" {
		h, _ := os.Hostname()
		name = strings.ToLower(strings.SplitN(h, ".", 2)[0])
	}
	staged := filepath.Join(base, "networks", ".joining")
	os.RemoveAll(staged)
	defer os.RemoveAll(staged)
	if err := os.MkdirAll(staged, 0o700); err != nil {
		return err
	}
	if err := runAcceptInvite(code, name, staged, base); err != nil {
		return err
	}
	return runAddNetwork(staged, name, base, owner)
}

// runAlsoStart starts another network, to share with people, as the same
// person (-also-start, root).
func runAlsoStart(name, base, owner string) error {
	if os.Geteuid() != 0 {
		return errors.New("starting another network sets up a service: run it as root (the app asks for your password)")
	}
	if name == "" {
		h, _ := os.Hostname()
		name = strings.ToLower(strings.SplitN(h, ".", 2)[0])
	}
	staged := filepath.Join(base, "networks", ".starting")
	os.RemoveAll(staged)
	defer os.RemoveAll(staged)
	if err := takeIdentity(base, staged); err != nil {
		return err
	}
	oc, err := cert.LoadOwnerCert(base)
	if err != nil {
		return err
	}
	if err := startNetwork(name, cert.Owner{ID: oc.Owner, Name: oc.OwnerName}, staged); err != nil {
		return err
	}
	return runAddNetwork(staged, name, base, owner)
}

// takeIdentity brings the identity of base (owner key and cloud key) into
// a further network's dir.
func takeIdentity(base, dir string) error {
	k, err := cert.LoadOwnerKey(base)
	if err != nil {
		return errors.New("this machine doesn't carry your key: do it on one of your stationary machines")
	}
	if err := cert.SaveOwnerKey(dir, k); err != nil {
		return err
	}
	ck, err := vault.CloudKey(base)
	if err != nil {
		return err
	}
	return vault.SetCloudKey(dir, ck, max(vault.CloudVersion(base), 1))
}

// unseal leaves dir's key files as they are without a seal: they were
// sealed with the first network's key (its TPM), and the network's own
// agent seals them with its own when it opens them.
func unseal(dir string) error {
	ds, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	open := map[string][]byte{}
	for _, d := range ds {
		p := filepath.Join(dir, d.Name())
		if raw, err := os.ReadFile(p); err != nil || !secretfile.IsSealed(raw) {
			continue
		}
		if open[p], err = secretfile.Read(p); err != nil {
			return err
		}
	}
	secretfile.SetKey(nil)
	for p, plain := range open {
		if err := secretfile.Write(p, plain, 0o600); err != nil {
			return err
		}
	}
	return os.RemoveAll(filepath.Join(dir, "tpm.key"))
}

// runAddNetwork makes the network prepared in staged (in base/networks)
// one of this machine's: its letter, its own service, started.
func runAddNetwork(staged, name, base, owner string) error {
	if os.Geteuid() != 0 {
		return errors.New("another network is a service of its own: run it as root")
	}
	if filepath.Dir(staged) != filepath.Join(base, "networks") {
		return errors.New("a network is prepared in " + filepath.Join(base, "networks"))
	}
	letter := ""
	for _, l := range networkLetters {
		if _, err := os.Stat(filepath.Join(base, "networks", string(l))); os.IsNotExist(err) {
			letter = string(l)
			break
		}
	}
	if letter == "" {
		return errors.New("this machine is in as many networks as it can be")
	}
	idx := strings.Index(networkLetters, letter) + 1 // b → 1
	dir := filepath.Join(base, "networks", letter)
	if err := unseal(staged); err != nil {
		return err
	}
	if err := os.Rename(staged, dir); err != nil {
		return err
	}
	// Its own libp2p port.
	p := filepath.Join(dir, "p2p.json")
	if raw, err := os.ReadFile(p); err == nil {
		var cfg map[string]any
		if json.Unmarshal(raw, &cfg) == nil {
			cfg["listen"] = []string{fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", 4001+idx), fmt.Sprintf("/ip6/::/tcp/%d", 4001+idx)}
			out, _ := json.MarshalIndent(cfg, "", "  ")
			os.WriteFile(p, out, 0o600)
		}
	}
	if owner == "" {
		owner = os.Getenv("SUDO_USER")
		if owner == "" {
			if u := os.Getenv("PKEXEC_UID"); u != "" {
				if uu, err := user.LookupId(u); err == nil {
					owner = uu.Username
				}
			}
		}
	}
	exe, _ := os.Executable()
	args := fmt.Sprintf("-name %s -state-dir %s -p2p-config %s -iface rat%s -local-range 10.%d.0.0/16 -control-socket /run/ratlines/%s.sock",
		name, dir, p, letter, 100+idx, letter)
	if owner != "" {
		args += " -control-owner " + owner
	}
	unit := fmt.Sprintf(`[Unit]
Description=Ratlines agent (network %s)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=%s %s
RuntimeDirectory=ratlines
RuntimeDirectoryPreserve=yes
Restart=always
RestartSec=5
RestartPreventExitStatus=78

[Install]
WantedBy=multi-user.target
`, strings.ToUpper(letter), exe, args)
	svc := "ratlines-agent-" + letter + ".service"
	if err := os.WriteFile(filepath.Join("/etc/systemd/system", svc), []byte(unit), 0o644); err != nil {
		return err
	}
	// The first network's service shares /run/ratlines: it mustn't take
	// the others' sockets with it when it stops.
	main := "/etc/systemd/system/ratlines-agent.service"
	if b, err := os.ReadFile(main); err == nil && !strings.Contains(string(b), "RuntimeDirectoryPreserve") {
		os.WriteFile(main, []byte(strings.Replace(string(b), "RuntimeDirectory=ratlines\n", "RuntimeDirectory=ratlines\nRuntimeDirectoryPreserve=yes\n", 1)), 0o644)
	}
	exec.Command("systemctl", "daemon-reload").Run()
	if out, err := exec.Command("systemctl", "enable", "--now", svc).CombinedOutput(); err != nil {
		return fmt.Errorf("start %s: %s", svc, strings.TrimSpace(string(out)))
	}
	fmt.Printf("Network %s runs too (its addresses here: 10.%d.x.y).\n", strings.ToUpper(letter), 100+idx)
	return nil
}

// withMeetingPoint adds an address typed in by hand to an invite (its own
// may be out of date); the code as it was if that can't be done.
func withMeetingPoint(code, hostport string) string {
	code = longCode(code)
	if hostport == "" {
		return code
	}
	c, err := pair.Parse(code)
	if err != nil || c.AddMeetingPoint(hostport) != nil {
		return code
	}
	return c.String()
}

// runLeaveNetwork leaves one of the further networks (letter: b, c, …):
// the device revokes itself there, its service stops and goes, and what
// it kept for that network is deleted. Your identity stays (the first
// network's folder holds it); your cloud rebuilds what it kept there
// elsewhere where it can.
func runLeaveNetwork(letter, base string) error {
	if os.Geteuid() != 0 {
		return errors.New("leaving a network removes its service: run it as root (the app asks for your password)")
	}
	letter = strings.ToLower(strings.TrimSpace(letter))
	if len(letter) != 1 || !strings.Contains(networkLetters, letter) {
		return errors.New("which network? b, c, … (the first one is this machine's own: reset it instead)")
	}
	dir := filepath.Join(base, "networks", letter)
	if _, err := os.Stat(dir); err != nil {
		return fmt.Errorf("this machine isn't in a network %s", strings.ToUpper(letter))
	}
	sock := filepath.Join("/run/ratlines", letter+".sock")
	c := http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
	req, _ := http.NewRequest(http.MethodPost, "http://agent/leave", nil)
	if os.Getenv("RATLINES_DECIDED") != "" {
		// Run by the co-ownership itself: the co-owners decided it.
		req.Header.Set(agent.DecidedHeader, "1")
	}
	if resp, err := c.Do(req); err != nil {
		fmt.Fprintf(os.Stderr, "Its agent didn't answer (%v): the others there see this machine go quiet instead.\n", err)
	} else {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden {
			return errors.New(strings.TrimSpace(string(msg)))
		}
	}
	svc := "ratlines-agent-" + letter + ".service"
	exec.Command("systemctl", "disable", "--now", svc).Run()
	os.Remove(filepath.Join("/etc/systemd/system", svc))
	exec.Command("systemctl", "daemon-reload").Run()
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	fmt.Printf("Left network %s.\n", strings.ToUpper(letter))
	return nil
}

// longCode is the long code for a short one (five words, three numbers):
// looked for nearby and on the public DHT. A long code stays as it is.
func longCode(text string) string {
	if !pair.LooksShort(text) {
		return text
	}
	s, err := pair.ParseShort(text)
	if err != nil {
		fmt.Fprintln(os.Stderr, strings.TrimPrefix(err.Error(), "pair: "))
		os.Exit(1)
	}
	fmt.Println("Looking for the device that shows this code, nearby and on the internet…")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	blob, err := p2p.FindShort(ctx, s.ID(), nil)
	if err == nil {
		var long string
		if long, err = s.Open(blob); err == nil {
			fmt.Println("Found it.")
			return long
		}
	}
	fmt.Fprintln(os.Stderr, strings.TrimPrefix(err.Error(), "pair: "))
	os.Exit(1)
	return ""
}
