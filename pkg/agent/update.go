package agent

import (
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/update"
)

// The updater: this machine replaces its agent with the newest release on
// GitHub (pkg/update: signed by its author, or not at all). The owner asks
// for it here, or from another of their stationary machines (manageable);
// nothing updates by itself, and GitHub is asked only then.

// Updates is this machine's updater.
type Updates struct {
	Source  update.Source
	Release string // the running release ("0.1.3"; a development build: something else)

	mu    sync.Mutex
	found *update.Release
	err   error
	at    time.Time

	// Guarded by state.
	state   sync.Mutex
	running bool
	failed  string
}

// UpdateView is GET /update.
type UpdateView struct {
	Current   string          `json:"current"`
	Version   Version         `json:"version"`
	Available *update.Release `json:"available,omitempty"` // newer than this one
	Running   bool            `json:"running,omitempty"`   // it's updating now
	Failed    string          `json:"failed,omitempty"`    // why the last try didn't
}

// latest asks GitHub, at most every few minutes.
func (u *Updates) latest(ctx context.Context) (*update.Release, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if wait := 5 * time.Minute; u.err != nil && time.Since(u.at) < 20*time.Second || u.found != nil && time.Since(u.at) < wait {
		return u.found, u.err
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	u.found, u.err = u.Source.Latest(ctx)
	u.at = time.Now()
	return u.found, u.err
}

// newer: r is newer than what runs here. A development build has no
// release number: then the dates decide.
func (u *Updates) newer(r *update.Release) bool {
	if _, ok := update.Parse(u.Release); ok {
		return update.Newer(r.Version, u.Release)
	}
	return r.Published.After(AgentVersion().Time)
}

// CheckUpdate is GET /update: whether there's a newer release, and how an
// update is going.
func (m *Machine) CheckUpdate(ctx context.Context) (any, error) {
	if m.OnPhone || m.Updates == nil {
		return nil, errOnPhone
	}
	v := UpdateView{Current: m.Updates.Release, Version: AgentVersion()}
	m.Updates.state.Lock()
	v.Running, v.Failed = m.Updates.running, m.Updates.failed
	m.Updates.state.Unlock()
	if v.Running {
		return v, nil
	}
	r, err := m.Updates.latest(ctx)
	switch {
	case errors.Is(err, update.ErrNone):
		return v, nil
	case err != nil && v.Failed != "":
		return v, nil
	case err != nil:
		return nil, err
	}
	if m.Updates.newer(r) {
		v.Available = r
	}
	return v, nil
}

// Update is POST /update: starts installing the newest release (then it
// restarts). It goes on when whoever asked is gone: GET /update says how
// it goes.
func (m *Machine) Update(context.Context) (any, error) {
	if m.OnPhone || m.Updates == nil {
		return nil, errOnPhone
	}
	u := m.Updates
	u.state.Lock()
	defer u.state.Unlock()
	if !u.running {
		u.running, u.failed = true, ""
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			defer cancel()
			_, err := m.update(ctx)
			u.state.Lock()
			defer u.state.Unlock()
			u.running = false
			if err != nil {
				u.failed = err.Error()
				m.Logger.Warn("update", "err", err)
			}
		}()
	}
	return map[string]bool{"running": true}, nil
}

// update installs the newest release, if it's newer, and restarts.
func (m *Machine) update(ctx context.Context) (any, error) {
	r, err := m.Updates.latest(ctx)
	if err != nil {
		return nil, err
	}
	if !m.Updates.newer(r) {
		return map[string]any{"updated": false, "current": m.Updates.Release}, nil
	}
	exe, err := agentPath()
	if err != nil {
		return nil, err
	}
	archive := filepath.Join(m.Dir, "update.tar.gz")
	if err := m.Updates.Source.Fetch(ctx, r, archive); err != nil {
		return nil, err
	}
	tmp := exe + ".new"
	if err := update.Agent(archive, tmp); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	// Signed, and still: the right program, and not an older one.
	mine := AgentVersion()
	theirs, err := versionOf(tmp)
	switch {
	case err != nil:
	case theirs.Arch != mine.Arch:
		err = fmt.Errorf("the release is for %s, this machine %s", theirs.Arch, mine.Arch)
	case !theirs.Time.After(mine.Time):
		err = errors.New("the release is older than what runs here")
	}
	if err == nil {
		err = m.install(ctx, tmp, exe, "ratlines "+r.Version)
	}
	if err != nil {
		os.Remove(tmp)
		return nil, err
	}
	os.WriteFile(archive+".version", []byte(r.Version), 0o600)
	m.Logger.Info("agent updated", "from", "GitHub", "version", r.Version, "commit", theirs.Commit)
	m.restartSoon()
	return map[string]any{"updated": true, "version": theirs, "release": r.Version}, nil
}

// UpdateArchive is GET /update/archive: the release the agent last
// installed, for the desktop app to take its part from.
func (m *Machine) UpdateArchive(w http.ResponseWriter) error {
	archive := filepath.Join(m.Dir, "update.tar.gz")
	v, err := os.ReadFile(archive + ".version")
	if err != nil {
		return errors.New("no release was installed here")
	}
	f, err := os.Open(archive)
	if err != nil {
		return errors.New("no release was installed here")
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("X-Ratlines-Release", string(v))
	_, err = io.Copy(w, f)
	return err
}

// agentPath is the agent's own file, if it's the agent's to replace.
var agentPath = func() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", err
	}
	if strings.HasPrefix(exe, "/usr/bin/") {
		return "", errors.New("Ratlines came with a package here: update it with the system's package manager")
	}
	return exe, nil
}

// versionOf reads another agent binary's version, without running it.
func versionOf(file string) (Version, error) {
	bi, err := buildinfo.ReadFile(file)
	if err != nil {
		return Version{}, fmt.Errorf("that isn't an agent: %w", err)
	}
	if !strings.HasSuffix(bi.Path, "/cmd/ratlines-agent") {
		return Version{}, errors.New("that isn't the agent")
	}
	var v Version
	var goos, goarch string
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			v.Commit = s.Value
		case "vcs.time":
			v.Time, _ = time.Parse(time.RFC3339, s.Value)
		case "GOOS":
			goos = s.Value
		case "GOARCH":
			goarch = s.Value
		}
	}
	v.Arch = goos + "/" + goarch
	return v, nil
}

// install puts tmp (a checked agent) in exe's place, keeping what was
// there as exe.previous: if the new one doesn't stay up, it goes back
// (TryUpdate). says: what its -version must print ("": anything).
func (m *Machine) install(ctx context.Context, tmp, exe, says string) error {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	out, err := exec.CommandContext(cctx, tmp, "-version").Output()
	cancel()
	if err != nil {
		return fmt.Errorf("the new agent doesn't run here: %w", err)
	}
	if got := strings.TrimSpace(string(out)); says != "" && got != says {
		return fmt.Errorf("the new agent says it's %q, not %q", got, says)
	}
	exec.Command("chcon", "--reference", exe, tmp).Run() // SELinux: keep the label
	prev := exe + ".previous"
	os.Remove(prev)
	if err := os.Link(exe, prev); err != nil {
		return fmt.Errorf("keeping the agent as it is: %w", err)
	}
	b, _ := json.Marshal(updateTrial{Exe: exe, At: time.Now().UTC()})
	if err := writeFileAtomic(trialPath(m.Dir), b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, exe); err != nil {
		os.Remove(trialPath(m.Dir))
		return err
	}
	// The machine's further networks run the same file, as services of
	// their own.
	if os.Geteuid() == 0 {
		units, _ := filepath.Glob("/etc/systemd/system/ratlines-agent-?.service")
		for _, u := range units {
			exec.Command("systemctl", "try-restart", "--no-block", filepath.Base(u)).Run()
		}
	}
	return nil
}

// updateTrial is an update that hasn't proven itself yet.
type updateTrial struct {
	Exe   string    `json:"exe"`
	At    time.Time `json:"at"`
	Tries int       `json:"tries"`
}

// updateTries is how many starts a new agent gets; up for updateProof, it
// stays.
const updateTries = 5

var updateProof = 2 * time.Minute

func trialPath(dir string) string { return filepath.Join(dir, "update-trial.json") }

// TryUpdate counts the starts of a freshly installed agent: one that
// doesn't stay up is put back to the one before. It reports whether it
// did (then this process ends, and the service starts the old one). A
// machine far away mustn't be lost to a bad update.
func TryUpdate(dir string, logger *slog.Logger) bool {
	raw, err := os.ReadFile(trialPath(dir))
	if err != nil {
		return false
	}
	var t updateTrial
	if json.Unmarshal(raw, &t) != nil || t.Exe == "" {
		os.Remove(trialPath(dir))
		return false
	}
	if t.Tries++; t.Tries <= updateTries {
		b, _ := json.Marshal(t)
		writeFileAtomic(trialPath(dir), b, 0o600)
		return false
	}
	os.Remove(trialPath(dir))
	if err := os.Rename(t.Exe+".previous", t.Exe); err != nil {
		logger.Error("the new agent doesn't stay up, and the one before can't be put back", "err", err)
		return false
	}
	logger.Error("the new agent doesn't stay up: back to the one before")
	return true
}

// ProveUpdate ends the trial once the agent has been up for a while with
// its loop coming round.
func ProveUpdate(ctx context.Context, dir string, alive func() time.Time, logger *slog.Logger) {
	if _, err := os.Stat(trialPath(dir)); err != nil {
		return
	}
	sleepCtx(ctx, updateProof)
	if ctx.Err() != nil || time.Since(alive()) > updateProof {
		return
	}
	os.Remove(trialPath(dir))
	logger.Info("the new agent stays")
}
