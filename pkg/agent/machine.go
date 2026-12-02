package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/roles"
)

// Machine is this machine's own housekeeping: its autopanic rules, its
// name and roles (a new certificate), restarting, updating the agent,
// and the other networks it's in. The owner does it on the machine or
// from one of their stationary machines (siblings.go: manageable);
// mobile devices never do it for another machine.
type Machine struct {
	Dir      string // the state dir
	CertPath string // the device certificate
	P2PPath  string // p2p.json ("" with a coordinator)
	Base     string // the first network's state dir (networks/<letter> live under it)
	Owner    string // who uses the app here (-control-owner)
	RunDir   string // the control sockets'
	// Networks and AddOffered, if set, are the phone app's: the networks
	// it's in (letter to ID), and adding one prepared in a folder.
	Networks   func() map[string]string
	AddOffered func(ctx context.Context, dir string) error
	N          *node.Node
	Peer       interface{ DeviceCert() *cert.Certificate }
	Siblings   *Siblings
	Anchors    cert.TrustAnchors
	Guard      *Guard
	Logger     *slog.Logger
	// Exit ends the agent so its service starts it again.
	Exit func()
	// Updates is the updater (nil: none here).
	Updates *Updates
	// OnPhone: the phone app's engine. It takes autopanic rules, a name
	// and roles; restarting, updating and networks are the app's own.
	OnPhone bool
	// CertInstalled, if set, takes a checked new certificate instead of
	// the file, config and restart here (the phone app).
	CertInstalled func(c cert.Certificate) error
}

var errOnPhone = errors.New("a phone does that in its own app")

// Version is the agent's build: commit and its time (from the Go build
// info), for telling which of two machines runs the newer one.
type Version struct {
	Commit string    `json:"commit,omitempty"`
	Time   time.Time `json:"time,omitzero"`
	Arch   string    `json:"arch"`
}

// AgentVersion is this binary's version.
func AgentVersion() Version {
	v := Version{Arch: runtime.GOOS + "/" + runtime.GOARCH}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				v.Commit = s.Value
			case "vcs.time":
				v.Time, _ = time.Parse(time.RFC3339, s.Value)
			}
		}
	}
	return v
}

// MachineView is GET /machine.
type MachineView struct {
	Name      string            `json:"name"`
	Roles     []string          `json:"roles"`
	Mobile    bool              `json:"mobile"`
	Version   Version           `json:"version"`
	Release   string            `json:"release,omitempty"` // "0.1.3"
	Networks  []string          `json:"networks"`          // further networks' letters (b, c, …)
	Autopanic *roles.Autopanic  `json:"autopanic"`         // this machine's own rules (nil: the roles')
	Cert      *cert.Certificate `json:"cert,omitempty"`
	Phone     bool              `json:"phone,omitempty"`
	Private   string            `json:"private,omitempty"` // the private network's letter ("a": the first one)
	// NetworkIDs are its networks' IDs by letter: which of its owner's
	// networks it's in.
	NetworkIDs map[string]string `json:"network_ids"`
}

// View is what the machine is.
func (m *Machine) View() any {
	v := MachineView{Version: AgentVersion(), Networks: []string{}, Roles: []string{}, Phone: m.OnPhone}
	if c := m.Peer.DeviceCert(); c != nil {
		v.Name, v.Roles, v.Mobile, v.Cert = c.Name, c.Roles, c.Mobile, c
	} else {
		v.Name = m.N.Status().Name
	}
	if m.Updates != nil {
		v.Release = m.Updates.Release
	}
	if m.Base != "" {
		ds, _ := os.ReadDir(filepath.Join(m.Base, "networks"))
		for _, d := range ds {
			if d.IsDir() && len(d.Name()) == 1 && strings.Contains(networkLetters, d.Name()) {
				v.Networks = append(v.Networks, d.Name())
			}
		}
	}
	v.NetworkIDs = m.networkIDs()
	if m.Base != "" {
		switch d, _ := PrivateHere(m.Base); d {
		case "":
		case m.Base:
			v.Private = "a"
		default:
			v.Private = filepath.Base(d)
		}
	}
	if m.Guard != nil {
		v.Autopanic = m.Guard.Own()
	}
	return v
}

// SetAutopanic sets this machine's own autopanic rules (nil: back to
// what its roles say).
func (m *Machine) SetAutopanic(a *roles.Autopanic) error {
	if m.Guard == nil {
		return errors.New("autopanic doesn't run here")
	}
	return m.Guard.SetOwn(a)
}

// InstallCert takes a new certificate for this machine (another name,
// other roles, mobile or stationary), made with the owner key, and
// restarts with it. It must be for this machine's own keys and owner.
func (m *Machine) InstallCert(c cert.Certificate) error {
	cur := m.Peer.DeviceCert()
	nw := m.N.Network()
	switch {
	case cur == nil:
		return errors.New("this machine has no certificate to replace")
	case c.PublicKey != cur.PublicKey || c.SigningKey != cur.SigningKey:
		return errors.New("that certificate is for another machine")
	case c.Owner == "" || c.Owner != cur.Owner:
		return errors.New("that certificate is for another owner")
	case !deviceNameRE.MatchString(c.Name):
		return errors.New("a name is letters, digits, dots, dashes (up to 63)")
	case c.Verify(m.Anchors) != nil:
		return errors.New("that certificate doesn't check out")
	}
	if d, ok := nw.Device(c.Name); ok && d.PublicKey != cur.PublicKey {
		return fmt.Errorf("%s is taken in this network", c.Name)
	}
	if m.CertInstalled != nil {
		m.Logger.Info("new certificate", "name", c.Name, "roles", strings.Join(c.Roles, ","))
		return m.CertInstalled(c)
	}
	if m.P2PPath != "" {
		if err := setP2PRoles(m.P2PPath, c.Roles); err != nil {
			return err
		}
	}
	raw, _ := json.MarshalIndent(c, "", "  ")
	if err := writeFileAtomic(m.CertPath, raw, 0o600); err != nil {
		return err
	}
	if c.Name != cur.Name {
		renameInService(filepath.Join(m.Dir, "service.json"), c.Name)
	}
	m.Logger.Info("new certificate", "name", c.Name, "roles", strings.Join(c.Roles, ","))
	m.restartSoon()
	return nil
}

// setP2PRoles writes the roles a new certificate gives into p2p.json.
func setP2PRoles(path string, rs []string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	cfg["roles"] = rs
	out, _ := json.MarshalIndent(cfg, "", "  ")
	return writeFileAtomic(path, out, 0o600)
}

// renameInService keeps the packaged service's settings in step.
func renameInService(path, name string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var s map[string]any
	if json.Unmarshal(raw, &s) != nil {
		return
	}
	s["name"] = name
	out, _ := json.MarshalIndent(s, "", "  ")
	writeFileAtomic(path, out, 0o600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Restart ends the agent; its service starts it again.
func (m *Machine) Restart() error {
	if m.OnPhone {
		return errOnPhone
	}
	m.Logger.Info("restarting")
	m.restartSoon()
	return nil
}

func (m *Machine) restartSoon() {
	if m.Exit == nil {
		return
	}
	go func() {
		time.Sleep(time.Second) // the answer goes out first
		m.Exit()
	}()
}

// UpdateFrom replaces this machine's agent with the one the owner's
// stationary machine `from` runs, when that one is newer (or force), and
// restarts. Same system and processor only.
func (m *Machine) UpdateFrom(ctx context.Context, from string, force bool) (any, error) {
	if m.OnPhone {
		return nil, errOnPhone
	}
	nw := m.N.Network()
	me := m.Peer.DeviceCert()
	d, ok := nw.Device(from)
	switch {
	case me == nil || m.Siblings == nil || m.Siblings.Peer == nil:
		return nil, errors.New("this machine can't ask its siblings")
	case !ok:
		return nil, notThere(from, me.Owner, from+" isn't one of your machines")
	case d.Owner != me.Owner:
		return nil, fmt.Errorf("%s isn't one of your machines", from)
	case d.Mobile:
		return nil, errors.New("updates come from your stationary machines")
	case d.MeshIP == "" || nw.IsCutOff(d.PublicKey):
		return nil, fmt.Errorf("%s can't be reached", from)
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	// It goes on if whoever asked for it doesn't wait.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
	defer cancel()
	resp, err := m.Siblings.Peer.PeerRequest(ctx, http.MethodGet, "http://"+net.JoinHostPort(d.MeshIP, strconv.Itoa(SiblingPort))+"/v1/sibling/agent", nil)
	if err != nil {
		return nil, reachErr(from, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("%s: %s", from, strings.TrimSpace(string(msg)))
	}
	mine := AgentVersion()
	var theirs Version
	json.Unmarshal([]byte(resp.Header.Get("X-Ratlines-Version")), &theirs)
	switch {
	case theirs.Arch != mine.Arch:
		return nil, fmt.Errorf("%s runs %s, this machine %s", from, theirs.Arch, mine.Arch)
	case theirs.Commit != "" && theirs.Commit == mine.Commit:
		return map[string]any{"updated": false, "version": mine}, nil
	case !force && !theirs.Time.After(mine.Time):
		return nil, fmt.Errorf("%s doesn't run a newer agent", from)
	}
	tmp := exe + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return nil, err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, 512<<20))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && resp.ContentLength > 0 && n != resp.ContentLength {
		err = errors.New("the agent didn't arrive whole")
	}
	if err == nil {
		err = m.install(ctx, tmp, exe, "")
	}
	if err != nil {
		os.Remove(tmp)
		return nil, err
	}
	m.Logger.Info("agent updated", "from", from, "commit", theirs.Commit)
	m.restartSoon()
	return map[string]any{"updated": true, "version": theirs}, nil
}

// ServeAgent hands this agent's binary to the owner's other machines
// (they update from it).
func ServeAgent(w http.ResponseWriter, _ *http.Request) {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		http.Error(w, "no agent here", http.StatusNotFound)
		return
	}
	f, err := os.Open(exe)
	if err != nil {
		http.Error(w, "no agent here", http.StatusNotFound)
		return
	}
	defer f.Close()
	v, _ := json.Marshal(AgentVersion())
	w.Header().Set("X-Ratlines-Version", string(v))
	w.Header().Set("Content-Type", "application/octet-stream")
	if st, err := f.Stat(); err == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	}
	io.Copy(w, f)
}

// JoinNetwork joins another network with an invite, as the same person
// (ratlines-agent -also-join, run by this agent: it runs as root).
func (m *Machine) JoinNetwork(ctx context.Context, invite, meeting string) (any, error) {
	if m.OnPhone {
		return nil, errOnPhone
	}
	if m.Base == "" || m.Dir != m.Base {
		return nil, errors.New("join further networks through the machine's first network")
	}
	if _, err := cert.LoadOwnerIdentity(m.Base); err != nil {
		return nil, errors.New("this machine doesn't carry your key (mobile devices don't): join on one of your stationary machines")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	args := []string{"-also-join", strings.TrimSpace(invite), "-state-dir", m.Base}
	if c := m.Peer.DeviceCert(); c != nil {
		args = append(args, "-name", c.Name)
	}
	if m.Owner != "" {
		args = append(args, "-control-owner", m.Owner)
	}
	if meeting != "" {
		args = append(args, "-meeting-point", meeting)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, args...).CombinedOutput()
	msg := strings.TrimSpace(string(out))
	if err != nil {
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(lastLine(msg))
	}
	m.Logger.Info("joined another network", "result", lastLine(msg))
	return map[string]string{"result": lastLine(msg)}, nil
}

// LeaveNetwork leaves one of the further networks (b, c, …): it revokes
// itself there, its service goes, what it kept there is deleted.
func (m *Machine) LeaveNetwork(ctx context.Context, letter string) error {
	if m.OnPhone {
		return errOnPhone
	}
	letter = strings.ToLower(strings.TrimSpace(letter))
	if len(letter) != 1 || !strings.Contains(networkLetters, letter) {
		return errors.New("which network? b, c, … (the first one: reset the machine itself)")
	}
	if m.Base == "" || m.Dir != m.Base {
		return errors.New("leave further networks through the machine's first network")
	}
	if d, _ := PrivateHere(m.Base); d != "" && filepath.Base(d) == letter {
		return errors.New("that's your private network: all of your devices are in it")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, "-leave-network", letter, "-state-dir", m.Base).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(lastLine(msg))
	}
	m.Logger.Info("left a network", "network", strings.ToUpper(letter))
	return nil
}

// networkLetters: the further networks (cmd/ratlines-agent/networks.go).
const networkLetters = "bcdefghijklmnop"

func lastLine(s string) string {
	lines := slices.DeleteFunc(strings.Split(s, "\n"), func(l string) bool { return strings.TrimSpace(l) == "" })
	if len(lines) == 0 {
		return ""
	}
	return strings.TrimSpace(lines[len(lines)-1])
}

// Recertify gives one of the owner's machines (or this one: device "")
// another name or other roles: this machine, stationary and holding the
// owner key, makes the certificate and hands it over. Empty name or
// roles keep what the machine has.
func (m *Machine) Recertify(ctx context.Context, device, name string, rs []string, mobile *bool) (any, error) {
	me := m.Peer.DeviceCert()
	if me == nil {
		return nil, errors.New("this machine has no certificate")
	}
	o, err := cert.LoadOwnerIdentity(m.Dir)
	if err != nil {
		return nil, errors.New("this machine doesn't carry your key: do it from one of your stationary machines")
	}
	if me.Mobile {
		return nil, errors.New("mobile devices don't certify machines")
	}
	self := device == "" || device == me.Name
	var cur cert.Certificate
	if self {
		cur = *me
	} else {
		if m.Siblings == nil {
			return nil, errors.New("this machine can't reach your others")
		}
		resp, err := m.Siblings.ManageRemote(ctx, device, http.MethodGet, "/machine", nil)
		if err != nil {
			return nil, err
		}
		var v MachineView
		err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v)
		resp.Body.Close()
		if err != nil || v.Cert == nil {
			return nil, fmt.Errorf("%s didn't say what it is", device)
		}
		cur = *v.Cert
	}
	if cur.Owner != o.Cert.Owner {
		return nil, errors.New("that isn't one of your machines")
	}
	if name = strings.TrimSpace(name); name == "" {
		name = cur.Name
	}
	if len(rs) == 0 {
		rs = cur.Roles
	}
	if !deviceNameRE.MatchString(name) {
		return nil, errors.New("a name is letters, digits, dots, dashes (up to 63)")
	}
	if d, ok := m.N.Network().Device(name); ok && d.PublicKey != cur.PublicKey {
		return nil, fmt.Errorf("%s is taken in this network", name)
	}
	// Mobile or stationary: as it is, or as the owner decides now (a
	// laptop that became a home server; a desktop that became a laptop's
	// job). A stationary machine then takes the owner key from its
	// siblings; a mobile one lets it go (ownerkeys.go).
	isMobile := cur.Mobile
	if mobile != nil {
		isMobile = *mobile
	}
	sign := cert.SignDeviceCert
	if isMobile {
		sign = cert.SignMobileCert
	}
	nc, err := sign(name, cur.PublicKey, cur.SigningKey, rs, time.Time{}, o.Cert, o.Key)
	if err != nil {
		return nil, err
	}
	if self {
		return nil, m.InstallCert(nc)
	}
	body, _ := json.Marshal(nc)
	resp, err := m.Siblings.ManageRemote(ctx, device, http.MethodPut, "/machine/cert", body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("%s: %s", device, strings.TrimSpace(string(msg)))
	}
	return map[string]any{"name": name, "roles": rs, "mobile": isMobile}, nil
}
