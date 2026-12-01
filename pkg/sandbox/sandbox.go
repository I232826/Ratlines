// Package sandbox runs other people's work on this machine: one rootless
// Podman container per job or play session, run by a dedicated
// unprivileged account, with no network of its own (COMPUTE.md). The
// agent then gives it exactly one way out (mesh.JobNet).
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Spec is one sandbox.
type Spec struct {
	// ID names it (letters, digits, dashes).
	ID    string
	Image string
	Cmd   []string
	Env   map[string]string
	// Limits; zero values get the defaults below.
	CPUs     float64
	MemoryMB int
	PIDs     int
	// GPU passes the render nodes (/dev/dri) and NVIDIA's devices.
	GPU bool
	// Devices are further device nodes (a play session's own input
	// devices), passed as they are.
	Devices []string
	// DataDir is the guest's persistent volume on the host, at /data.
	DataDir string
	// Labels end up on the container (for finding it again).
	Labels map[string]string
	// NetNS is the network namespace to join (Runner.NetNS), already given
	// its way out; empty: no network at all (unless HostLine).
	NetNS string
	// HostLine: the machine's own internet (Podman's user-mode network),
	// for its owner playing on it: their line anyway. Never for anyone
	// else, whose traffic leaves through their own line (NetNS).
	HostLine bool
	// DNS is the sandbox's only nameserver (the guest's own; never the
	// host's).
	DNS string
	// SessionDir is a host directory shared at /session (a play session's
	// socket).
	SessionDir string
	// User runs the process as this "uid:gid" inside (default: the
	// container's root, which is nobody outside).
	User string
	// ShmMB sizes /dev/shm (default Podman's 64 MB; Chromium-based apps
	// like Steam's UI need far more).
	ShmMB int
	// Persistent: a container someone keeps (a small server of theirs):
	// it isn't removed when it stops, and its own filesystem is writable
	// and kept, so they can install what they need.
	Persistent bool
	Hostname   string
}

// Defaults for limits.
const (
	DefaultCPUs     = 2
	DefaultMemoryMB = 2048
	DefaultPIDs     = 512
)

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// Validate checks a spec before anything runs.
func (s Spec) Validate() error {
	if !idRE.MatchString(s.ID) {
		return fmt.Errorf("sandbox: id %q: lowercase letters, digits, dashes", s.ID)
	}
	if s.Image == "" || strings.ContainsAny(s.Image, " \t\n") || strings.HasPrefix(s.Image, "-") {
		return fmt.Errorf("sandbox: image %q", s.Image)
	}
	if s.CPUs < 0 || s.MemoryMB < 0 || s.PIDs < 0 {
		return errors.New("sandbox: negative limit")
	}
	for k := range s.Env {
		if k == "" || strings.ContainsAny(k, "= \n") {
			return fmt.Errorf("sandbox: env name %q", k)
		}
	}
	for _, d := range s.Devices {
		if !strings.HasPrefix(d, "/dev/") || strings.Contains(d, "..") || strings.Contains(d, ":") {
			return fmt.Errorf("sandbox: device %q", d)
		}
	}
	if s.DNS != "" && net.ParseIP(s.DNS) == nil {
		return fmt.Errorf("sandbox: dns %q", s.DNS)
	}
	if s.NetNS != "" && (!strings.HasPrefix(s.NetNS, "/proc/") || strings.ContainsAny(s.NetNS, ": ")) {
		return fmt.Errorf("sandbox: netns %q", s.NetNS)
	}
	if s.User != "" && !regexp.MustCompile(`^\d{1,7}:\d{1,7}$`).MatchString(s.User) {
		return fmt.Errorf("sandbox: user %q (uid:gid)", s.User)
	}
	if s.SessionDir != "" && (!filepath.IsAbs(s.SessionDir) || strings.Contains(s.SessionDir, ":")) {
		return fmt.Errorf("sandbox: session dir %q", s.SessionDir)
	}
	if s.Hostname != "" && !idRE.MatchString(s.Hostname) {
		return fmt.Errorf("sandbox: hostname %q", s.Hostname)
	}
	if s.DataDir != "" && (!filepath.IsAbs(s.DataDir) || strings.Contains(s.DataDir, ":")) {
		return fmt.Errorf("sandbox: data dir %q", s.DataDir)
	}
	return nil
}

func (s Spec) network() string {
	switch {
	case s.NetNS != "":
		return "--network=ns:" + s.NetNS
	case s.HostLine:
		// Not the host itself (its own address stays out of reach).
		return "--network=pasta:--no-map-gw"
	}
	return "--network=none"
}

// Name is the container's name.
func (s Spec) Name() string { return "rl-" + s.ID }

// gpuDevices are the device nodes a GPU sandbox gets, if present.
func gpuDevices() []string {
	var out []string
	if ms, _ := filepath.Glob("/dev/dri/renderD*"); len(ms) > 0 {
		out = append(out, ms...)
	}
	if ms, _ := filepath.Glob("/dev/dri/card*"); len(ms) > 0 {
		out = append(out, ms...)
	}
	for _, n := range []string{"/dev/nvidia0", "/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia-modeset"} {
		if _, err := os.Stat(n); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// RunArgs are the arguments to `podman` that start s, detached. Every
// sandbox is locked down the same way; a spec can only ask for limits,
// devices and its data volume.
func RunArgs(s Spec, gpu []string) []string {
	cpus, mem, pids := s.CPUs, s.MemoryMB, s.PIDs
	if cpus == 0 {
		cpus = DefaultCPUs
	}
	if mem == 0 {
		mem = DefaultMemoryMB
	}
	if pids == 0 {
		pids = DefaultPIDs
	}
	a := []string{"run", "--detach", "--name", s.Name(),
		"--userns=auto",  // its own ID range: root inside is nobody outside
		s.network(),      // none, the namespace holding the job's only way out, or the owner's own line
		"--cap-drop=all", // no capabilities, even as root inside
		"--security-opt=no-new-privileges",
		"--cpus=" + strconv.FormatFloat(cpus, 'f', -1, 64),
		"--memory=" + strconv.Itoa(mem) + "m", "--memory-swap=" + strconv.Itoa(mem) + "m",
		"--pids-limit=" + strconv.Itoa(pids),
		"--label=ratlines.sandbox=" + s.ID,
		// Output in a file Podman can read back for the guest (the
		// journald default isn't readable by a system account).
		"--log-driver=k8s-file", "--log-opt=max-size=10mb",
		"--pull=missing",
	}
	if !s.Persistent {
		// A job: gone when it ends, its image read-only (/tmp, /run tmpfs).
		a = append(a, "--rm", "--read-only", "--read-only-tmpfs")
	}
	if s.Hostname != "" {
		a = append(a, "--hostname="+s.Hostname)
	}
	for k, v := range s.Labels {
		a = append(a, "--label=ratlines."+k+"="+v)
	}
	if s.DataDir != "" {
		// U: owned by the container's root; Z: SELinux label for this
		// container only (ignored without SELinux).
		a = append(a, "--volume="+s.DataDir+":/data:U,Z", "--workdir=/data")
	}
	if s.User != "" {
		a = append(a, "--user="+s.User)
	}
	if s.ShmMB > 0 {
		a = append(a, "--shm-size="+strconv.Itoa(s.ShmMB)+"m")
	}
	if s.SessionDir != "" {
		a = append(a, "--volume="+s.SessionDir+":/session:U,Z")
	}
	switch {
	case s.DNS != "":
		a = append(a, "--dns="+s.DNS, "--dns-search=.")
	case s.NetNS != "":
		a = append(a, "--dns=none") // no resolver rather than the host's
	}
	devs := append([]string(nil), s.Devices...)
	if s.GPU {
		devs = append(devs, gpu...)
	}
	for _, d := range devs {
		a = append(a, "--device="+d)
	}
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a = append(a, "--env="+k+"="+s.Env[k])
	}
	a = append(a, "--", s.Image)
	return append(a, s.Cmd...)
}

// Runner starts sandboxes as User (the dedicated account), with Podman.
type Runner struct {
	// User runs Podman (rootless). Empty: the agent's own user, which
	// must then not be root (tests, single-user setups).
	User   string
	Podman string // default "podman"
}

func (r Runner) cmd(ctx context.Context, args ...string) (*exec.Cmd, error) {
	podman := r.Podman
	if podman == "" {
		podman = "podman"
	}
	if r.User == "" {
		if os.Geteuid() == 0 {
			return nil, errors.New("sandbox: refusing to run guests' containers as root; set a sandbox user")
		}
		c := exec.CommandContext(ctx, podman, args...)
		if conf, err := podmanConf(); err == nil {
			c.Env = append(os.Environ(), "CONTAINERS_CONF_OVERRIDE="+conf)
		}
		return c, nil
	}
	u, err := user.Lookup(r.User)
	if err != nil {
		return nil, fmt.Errorf("sandbox: account %q: %w (create it: useradd --system --create-home %s, and give it subuids)", r.User, err, r.User)
	}
	if u.Uid == "0" {
		return nil, errors.New("sandbox: the sandbox account must not be root")
	}
	c := exec.CommandContext(ctx, "runuser", append([]string{"-u", r.User, "--", podman}, args...)...)
	c.Env = append(os.Environ(), "XDG_RUNTIME_DIR=/run/user/"+u.Uid, "HOME="+u.HomeDir)
	if conf, err := podmanConf(); err == nil {
		c.Env = append(c.Env, "CONTAINERS_CONF_OVERRIDE="+conf)
	}
	if fi, err := os.Stat(u.HomeDir); err == nil && fi.IsDir() {
		c.Dir = u.HomeDir
	} else {
		c.Dir = "/"
	}
	return c, nil
}

// podmanConf is Podman's configuration for sandboxes: no default
// sysctls, which Podman would otherwise write into the prepared network
// namespace, where the container's nested user namespace may not
// (OCI permission denied, seen on Fedora).
func podmanConf() (string, error) {
	p := filepath.Join(os.TempDir(), "ratlines-podman.conf")
	want := "[containers]\ndefault_sysctls = []\n"
	if b, err := os.ReadFile(p); err == nil && string(b) == want {
		return p, nil
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(want), 0o644); err != nil {
		return "", err
	}
	return p, os.Rename(tmp, p)
}

func (r Runner) run(ctx context.Context, args ...string) (string, error) {
	c, err := r.cmd(ctx, args...)
	if err != nil {
		return "", err
	}
	out, err := c.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("podman %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// Start runs s and returns the PID of its first process, whose network
// namespace (/proc/PID/ns/net) is the sandbox's.
func (r Runner) Start(ctx context.Context, s Spec) (int, error) {
	if err := s.Validate(); err != nil {
		return 0, err
	}
	if _, err := r.run(ctx, RunArgs(s, gpuDevices())...); err != nil {
		return 0, err
	}
	out, err := r.run(ctx, "inspect", "--format", "{{.State.Pid}}", s.Name())
	if err != nil {
		r.Stop(context.Background(), s.ID)
		return 0, err
	}
	pid, err := strconv.Atoi(out)
	if err != nil || pid <= 0 {
		r.Stop(context.Background(), s.ID)
		return 0, fmt.Errorf("sandbox: no PID for %s (%q)", s.Name(), out)
	}
	return pid, nil
}

// Stop ends a sandbox (a job removes itself: --rm).
func (r Runner) Stop(ctx context.Context, id string) error {
	_, err := r.run(ctx, "stop", "--time", "10", "rl-"+id)
	return err
}

// Shell is a login shell in a running persistent sandbox, to run on a
// terminal (rshell.Serve).
func (r Runner) Shell(ctx context.Context, id string) (*exec.Cmd, error) {
	return r.cmd(ctx, "exec", "-it", "rl-"+id, "sh", "-c", "command -v bash >/dev/null 2>&1 && exec bash -l || exec sh -l")
}

// Running reports whether the sandbox id runs.
func (r Runner) IsRunning(ctx context.Context, id string) bool {
	out, err := r.run(ctx, "inspect", "--format", "{{.State.Running}}", "rl-"+id)
	return err == nil && out == "true"
}

// Halt stops a persistent sandbox, keeping it.
func (r Runner) Halt(ctx context.Context, id string) error {
	_, err := r.run(ctx, "stop", "--time", "10", "rl-"+id)
	return err
}

// Revive starts a persistent sandbox again as s (its network namespace
// made anew): its own filesystem is kept by turning it into an image
// first, as the old namespace is gone after a reboot.
func (r Runner) Revive(ctx context.Context, s Spec) (int, error) {
	snap := "localhost/rl-keep-" + s.ID
	if _, err := r.run(ctx, "commit", "--quiet", s.Name(), snap); err != nil {
		return 0, fmt.Errorf("sandbox: keeping %s: %w", s.Name(), err)
	}
	r.run(ctx, "rm", "--force", s.Name())
	s.Image = snap
	return r.Start(ctx, s)
}

// Remove ends a persistent sandbox for good, with what it kept.
func (r Runner) Remove(ctx context.Context, id string) error {
	_, err := r.run(ctx, "rm", "--force", "rl-"+id)
	r.run(ctx, "rmi", "--force", "localhost/rl-keep-"+id)
	return err
}

// Logs returns a sandbox's output so far (the last lines).
func (r Runner) Logs(ctx context.Context, id string, tail int) (string, error) {
	return r.run(ctx, "logs", "--tail", strconv.Itoa(tail), "rl-"+id)
}

// Running lists the sandboxes' IDs.
func (r Runner) Running(ctx context.Context) ([]string, error) {
	out, err := r.run(ctx, "ps", "--filter", "label=ratlines.sandbox", "--format", `{{index .Labels "ratlines.sandbox"}}`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			ids = append(ids, l)
		}
	}
	return ids, nil
}

// NetNS makes an empty network namespace for a sandbox, before it starts,
// so the agent can give it its way out first: the job never runs a moment
// without it. The namespace belongs to the sandbox account's rootless user
// namespace, so Podman can join it, while the container's own (nested)
// user namespace can't reconfigure it. release ends it.
func (r Runner) NetNS(ctx context.Context) (path string, release func(), err error) {
	c, err := r.cmd(context.Background(), "unshare", "unshare", "--net", "sh", "-c", `echo $$; exec sleep 2147483647`)
	if err != nil {
		return "", nil, err
	}
	out, err := c.StdoutPipe()
	if err != nil {
		return "", nil, err
	}
	if err := c.Start(); err != nil {
		return "", nil, fmt.Errorf("sandbox: network namespace: %w", err)
	}
	stop := func() {
		c.Process.Kill()
		c.Wait()
	}
	line := make(chan string, 1)
	go func() {
		var b [32]byte
		n, _ := out.Read(b[:])
		line <- strings.TrimSpace(string(b[:n]))
	}()
	select {
	case l := <-line:
		pid, err := strconv.Atoi(l)
		if err != nil || pid <= 0 {
			stop()
			return "", nil, fmt.Errorf("sandbox: network namespace: got %q", l)
		}
		return fmt.Sprintf("/proc/%d/ns/net", pid), func() {
			// The holder is a grandchild: end it by PID, then the chain.
			if p, err := os.FindProcess(pid); err == nil {
				p.Kill()
			}
			stop()
		}, nil
	case <-ctx.Done():
		stop()
		return "", nil, ctx.Err()
	case <-time.After(20 * time.Second):
		stop()
		return "", nil, errors.New("sandbox: network namespace: no answer")
	}
}

// DataDir makes (if needed) the directory for one guest's /data, owned by
// the sandbox account, under its home (guests/), and returns it.
func (r Runner) DataDir(guest string) (string, error) {
	if r.User == "" {
		d := filepath.Join(os.TempDir(), "ratlines-guests", guest)
		return d, os.MkdirAll(d, 0o700)
	}
	u, err := user.Lookup(r.User)
	if err != nil {
		return "", err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	root := filepath.Join(u.HomeDir, "guests")
	d := filepath.Join(root, guest)
	for _, p := range []string{root, d} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			return "", err
		}
		if err := os.Chown(p, uid, gid); err != nil {
			return "", err
		}
	}
	return d, nil
}
