package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/I232826/Ratlines/pkg/playsession"
)

// PlaySetup makes this machine ready to be shared for gaming, at the
// press of a button (here or on another of the owner's computers): Podman,
// a guest account for the sessions with access to the GPU, the play image
// built from this very binary, then the agent starts again using it. The
// people who share a PC aren't the ones who'd do this on a command line.
type PlaySetup struct {
	Dir    string
	Logger *slog.Logger

	mu sync.Mutex
	st PlaySetupState
}

// PlaySetupState is GET /play/setup.
type PlaySetupState struct {
	Running bool     `json:"running"`
	Step    int      `json:"step"` // 1..Steps
	Steps   int      `json:"steps"`
	What    string   `json:"what,omitempty"`
	Detail  string   `json:"detail,omitempty"` // the latest output line
	Done    bool     `json:"done,omitempty"`
	Error   string   `json:"error,omitempty"`
	Ready   bool     `json:"ready"` // this machine runs play sessions
	User    string   `json:"user,omitempty"`
	Log     []string `json:"log,omitempty"`
}

// GuestUser is the account play sessions and others' jobs run as.
const GuestUser = "ratlines-guest"

const playImage = "localhost/ratlines-play:0"

// SandboxUserFile keeps the guest account once set up (the agent reads it
// when -sandbox-user isn't given).
func SandboxUserFile(dir string) string { return filepath.Join(dir, "sandbox-user") }

// SavedSandboxUser is the guest account set up here, if any.
func SavedSandboxUser(dir string) string {
	b, err := os.ReadFile(SandboxUserFile(dir))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// State is where the setup is.
func (p *PlaySetup) State(ready bool, user string) PlaySetupState {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.st
	s.Ready, s.User = ready, user
	s.Log = append([]string(nil), p.st.Log...)
	return s
}

func (p *PlaySetup) set(f func(*PlaySetupState)) {
	p.mu.Lock()
	f(&p.st)
	p.mu.Unlock()
}

func (p *PlaySetup) logf(format string, a ...any) {
	line := fmt.Sprintf(format, a...)
	p.set(func(s *PlaySetupState) {
		s.Detail = line
		s.Log = append(s.Log, line)
		if len(s.Log) > 200 {
			s.Log = s.Log[len(s.Log)-200:]
		}
	})
}

// Start sets the machine up in the background.
func (p *PlaySetup) Start() error {
	if os.Geteuid() != 0 {
		return errors.New("the agent here doesn't run as a system service, so it can't set the machine up itself")
	}
	p.mu.Lock()
	if p.st.Running {
		p.mu.Unlock()
		return errors.New("it's being set up already")
	}
	p.st = PlaySetupState{Running: true, Steps: 5}
	p.mu.Unlock()
	go func() {
		err := p.run(context.Background())
		p.set(func(s *PlaySetupState) {
			s.Running = false
			if err != nil {
				s.Error = err.Error()
			} else {
				s.Done = true
				s.What = "Ready: starting again with it"
			}
		})
		if err != nil {
			p.Logger.Warn("gaming setup", "err", err)
			return
		}
		p.Logger.Info("set up for gaming; the agent starts again")
		time.Sleep(3 * time.Second) // let the app see it's done
		exe, _ := os.Executable()
		syscall.Exec(exe, os.Args, os.Environ())
	}()
	return nil
}

func (p *PlaySetup) step(n int, what string) {
	p.set(func(s *PlaySetupState) { s.Step, s.What, s.Detail = n, what, "" })
	p.logf("== %s", what)
}

func (p *PlaySetup) run(ctx context.Context) error {
	p.step(1, "Installing Podman")
	if err := p.podman(ctx); err != nil {
		return err
	}
	p.step(2, "Making the guest account")
	u, err := p.account(ctx)
	if err != nil {
		return err
	}
	p.step(3, "Giving it the graphics card")
	p.devices(ctx)
	p.step(4, "Building the play image (a few GB; this takes a while)")
	if err := p.image(ctx, u); err != nil {
		return err
	}
	p.step(5, "Finishing")
	return os.WriteFile(SandboxUserFile(p.Dir), []byte(GuestUser+"\n"), 0o600)
}

func (p *PlaySetup) cmd(ctx context.Context, env []string, name string, args ...string) error {
	c := exec.CommandContext(ctx, name, args...)
	c.Env = append(os.Environ(), env...)
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	c.Stderr = c.Stdout
	if err := c.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			p.logf("%s", l)
		}
	}
	io.Copy(io.Discard, out)
	if err := c.Wait(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func (p *PlaySetup) podman(ctx context.Context) error {
	if _, err := exec.LookPath("podman"); err == nil {
		p.logf("Podman is there")
		return nil
	}
	for _, pm := range [][]string{
		{"dnf", "install", "-y", "podman", "shadow-utils"},
		{"apt-get", "install", "-y", "podman", "uidmap"},
		{"zypper", "--non-interactive", "install", "podman"},
		{"pacman", "-S", "--noconfirm", "--needed", "podman"},
	} {
		if _, err := exec.LookPath(pm[0]); err != nil {
			continue
		}
		if pm[0] == "apt-get" {
			p.cmd(ctx, []string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get", "update")
		}
		return p.cmd(ctx, []string{"DEBIAN_FRONTEND=noninteractive"}, pm[0], pm[1:]...)
	}
	return errors.New("no package manager found to install Podman with")
}

func (p *PlaySetup) account(ctx context.Context) (*user.User, error) {
	if _, err := user.Lookup(GuestUser); err != nil {
		shell := "/usr/sbin/nologin"
		if _, err := os.Stat(shell); err != nil {
			shell = "/sbin/nologin"
		}
		if err := p.cmd(ctx, nil, "useradd", "--system", "--create-home", "--shell", shell, GuestUser); err != nil {
			return nil, err
		}
	} else {
		p.logf("%s is there", GuestUser)
	}
	u, err := user.Lookup(GuestUser)
	if err != nil {
		return nil, err
	}
	// Its own range of IDs for the containers' users.
	for _, f := range []string{"/etc/subuid", "/etc/subgid"} {
		start, has := freeSubRange(f, GuestUser)
		if has {
			continue
		}
		flag := "--add-subuids"
		if strings.HasSuffix(f, "subgid") {
			flag = "--add-subgids"
		}
		if err := p.cmd(ctx, nil, "usermod", flag, fmt.Sprintf("%d-%d", start, start+65535), GuestUser); err != nil {
			return nil, err
		}
	}
	// Its runtime directory stays while nobody is logged in as it.
	p.cmd(ctx, nil, "loginctl", "enable-linger", GuestUser)
	return u, nil
}

// freeSubRange is a free 65536 IDs in an /etc/subuid-style file, and
// whether name has a range already.
func freeSubRange(path, name string) (int, bool) {
	b, _ := os.ReadFile(path)
	end := 100000
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(strings.TrimSpace(l), ":")
		if len(f) != 3 {
			continue
		}
		if f[0] == name {
			return 0, true
		}
		s, e1 := strconv.Atoi(f[1])
		n, e2 := strconv.Atoi(f[2])
		if e1 == nil && e2 == nil && s+n > end {
			end = s + n
		}
	}
	return end, false
}

func (p *PlaySetup) devices(ctx context.Context) {
	for _, g := range []string{"video", "render", "input"} {
		if _, err := user.LookupGroup(g); err == nil {
			p.cmd(ctx, nil, "usermod", "-aG", g, GuestUser)
		}
	}
}

func (p *PlaySetup) image(ctx context.Context, u *user.User) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "ratlines-play-build")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "Containerfile"), playsession.Containerfile, 0o644); err != nil {
		return err
	}
	bin, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ratlines-play"), bin, 0o755); err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	os.Chmod(dir, 0o755)
	filepath.Walk(dir, func(path string, _ os.FileInfo, _ error) error { return os.Chown(path, uid, gid) })
	return p.cmd(ctx, []string{"XDG_RUNTIME_DIR=/run/user/" + u.Uid, "HOME=" + u.HomeDir},
		"runuser", "-u", GuestUser, "--", "podman", "build", "--pull=newer", "-t", playImage, dir)
}
