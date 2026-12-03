package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/I232826/Ratlines/pkg/agent"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/pair"
	"github.com/I232826/Ratlines/pkg/vault"
)

// The packaged agent: one system service (/usr/lib/systemd/system/
// ratlines-agent.service, ExecStart=ratlines-agent -service) whose
// settings are a file in the state dir, written by -setup. The desktop
// app runs -setup through pkexec, so nobody needs a terminal.

const serviceDir = "/var/lib/ratlines"

// serviceSettings is /var/lib/ratlines/service.json.
type serviceSettings struct {
	Name         string `json:"name"`
	ControlOwner string `json:"control_owner,omitempty"` // who uses the app
	Coordinator  string `json:"coordinator,omitempty"`   // else p2p.json
	Public       string `json:"public,omitempty"`        // a meeting point's address
}

func serviceFile() string { return filepath.Join(serviceDir, "service.json") }

// applyService fills the flags from service.json (-service).
func applyService(name, stateDir, server, p2pConf, ctlSocket, ctlOwner, advertise *string, port *int) error {
	raw, err := os.ReadFile(serviceFile())
	if err != nil {
		return errors.New("this machine isn't set up yet: open the Ratlines app, or run ratlines-agent -setup")
	}
	var s serviceSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		return err
	}
	*name, *stateDir = s.Name, serviceDir
	*ctlSocket, *ctlOwner = "/run/ratlines/agent.sock", s.ControlOwner
	if s.Coordinator != "" {
		*server = s.Coordinator
	} else {
		*p2pConf = filepath.Join(serviceDir, "p2p.json")
	}
	if s.Public != "" {
		*port, *advertise = 4001, net.JoinHostPort(s.Public, "4001")
	}
	return nil
}

// runSetup sets the machine up as a system service (root): how it gets
// into a network (start one, an invite, a code from another of your
// devices), then the service, on.
func runSetup(how, arg, name, ownerName, public, forUser, meeting string) error {
	if os.Geteuid() != 0 {
		return errors.New("setting this machine up installs a service: run it as root (the app asks for your password)")
	}
	if _, err := os.Stat(serviceFile()); err == nil {
		return errors.New("this machine is set up already")
	}
	if name == "" {
		h, _ := os.Hostname()
		name = strings.ToLower(strings.SplitN(h, ".", 2)[0])
	}
	if forUser == "" {
		forUser = os.Getenv("SUDO_USER")
		if u := os.Getenv("PKEXEC_UID"); forUser == "" && u != "" {
			if uu, err := user.LookupId(u); err == nil {
				forUser = uu.Username
			}
		}
	}
	if err := os.MkdirAll(serviceDir, 0o700); err != nil {
		return err
	}
	s := serviceSettings{Name: name, ControlOwner: forUser, Public: public}
	var err error
	joined := "" // the network an invite is for, next to the private one
	switch how {
	case "start":
		if ownerName == "" {
			ownerName = forUser
		}
		err = runStartPrivate(name, ownerName, serviceDir)
	case "invite":
		joined, err = setupInvite(withMeetingPoint(arg, meeting), name)
		if joined != "" {
			defer os.RemoveAll(joined)
		}
	case "join":
		err = runJoin(withMeetingPoint(arg, meeting), name, serviceDir, nil)
	default:
		return fmt.Errorf("-setup start, invite or join")
	}
	if err != nil {
		return err
	}
	if b, err := os.ReadFile(filepath.Join(serviceDir, "coordinator")); err == nil {
		s.Coordinator = strings.TrimSpace(string(b))
	}
	if public != "" {
		if err := makeMeetingPoint(filepath.Join(serviceDir, "p2p.json"), public); err != nil {
			return err
		}
	}
	out, _ := json.MarshalIndent(s, "", "  ")
	if err := os.WriteFile(serviceFile(), out, 0o600); err != nil {
		return err
	}
	if out, err := exec.Command("systemctl", "enable", "--now", "ratlines-agent").CombinedOutput(); err != nil {
		fmt.Printf("Set up as %s, but the service didn't start (%s). Start it with: ratlines-agent -service\n", name, strings.TrimSpace(string(out)))
		return nil
	}
	if joined != "" {
		if err := runAddNetwork(joined, name, serviceDir, forUser); err != nil {
			return fmt.Errorf("Ratlines runs as %s, but the network you were invited to didn't start: %w", name, err)
		}
	}
	fmt.Printf("Ratlines runs as %s.\n", name)
	return nil
}

// setupInvite is a person's first device coming in with an invite: their
// identity with its private network, and the network of the invite,
// prepared in the folder it returns ("": with a coordinator, where that
// network is the first).
func setupInvite(text, name string) (string, error) {
	code, err := pair.Parse(text)
	if err != nil {
		return "", err
	}
	if code.P2P == nil {
		return "", runAcceptInvite(text, name, serviceDir, "")
	}
	if _, err := cert.LoadOwnerKey(serviceDir); err == nil {
		return "", errors.New("this device carries an identity already")
	}
	if _, err := cert.NewOwnerKey(serviceDir); err != nil {
		return "", err
	}
	staged := filepath.Join(serviceDir, "networks", ".joining")
	os.RemoveAll(staged)
	fail := func(err error) (string, error) {
		os.RemoveAll(staged)
		cert.DropOwnerKey(serviceDir) // made here just now, for this
		return "", err
	}
	if _, err := vault.CloudKey(serviceDir); err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(staged, 0o700); err != nil {
		return fail(err)
	}
	if err := runAcceptInvite(text, name, staged, serviceDir); err != nil {
		return fail(err)
	}
	oc, err := cert.LoadOwnerCert(staged)
	if err != nil {
		return fail(err)
	}
	if err := agent.NewPrivate(serviceDir, name, cert.Owner{ID: oc.Owner, Name: oc.OwnerName}, agent.MobileChassis(), defaultPolicy()); err != nil {
		return fail(err)
	}
	return staged, nil
}

// makeMeetingPoint: others reach this machine at public (its router
// forwards port 4001, TCP and UDP, to it).
func makeMeetingPoint(path, public string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil // with a coordinator: nothing to do
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		return err
	}
	proto := "ip4"
	if ip := net.ParseIP(public); ip == nil {
		proto = "dns"
	} else if ip.To4() == nil {
		proto = "ip6"
	}
	c["announce"] = []string{fmt.Sprintf("/%s/%s/tcp/4001", proto, public)}
	c["meeting_point"], c["public_port"] = true, 4001
	out, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(path, out, 0o600)
}

// packaged: Ratlines is installed here as a package, with its service.
func packaged() bool {
	_, err := os.Stat("/usr/lib/systemd/system/ratlines-agent.service")
	return err == nil
}

// asRoot runs args again with sudo, in this terminal; its exit code.
func asRoot(args []string) int {
	fmt.Println("Setting this machine up as a service needs your password:")
	cmd := exec.Command("sudo", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
