package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"

	"ratlines/pkg/pair"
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
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := runAcceptInvite(code, name, dir, base); err != nil {
		os.RemoveAll(dir)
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

[Service]
ExecStart=%s %s
RuntimeDirectory=ratlines
RuntimeDirectoryPreserve=yes
Restart=on-failure
RestartSec=5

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
	if hostport == "" {
		return code
	}
	c, err := pair.Parse(code)
	if err != nil || c.AddMeetingPoint(hostport) != nil {
		return code
	}
	return c.String()
}
