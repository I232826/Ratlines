package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/coown"
	"github.com/I232826/Ratlines/pkg/tpmseal"
)

// The seal of a co-owned machine (pkg/coown/seal.go has its rules,
// pkg/tpmseal the fuse and the proof). The machine watches what would touch
// Ratlines on it: what it booted, its agent and how it's started, its keys,
// another program in its process. What touches it outside planned work blows
// the fuse and is told to the other co-owners; nothing is locked. Other use
// of the machine, root's too, is nobody's business here.

// sealMeasure is the state a machine is sealed in.
type sealMeasure struct {
	TPM   *tpmseal.Baseline `json:"tpm,omitempty"` // nil: it has none, it's only watched
	Agent string            `json:"agent"`         // its program
	Files map[string]string `json:"files"`         // how it's started, and that it's co-owned
}

// sealKeys are the files nobody but the agent opens.
var sealKeys = []string{"owner.key", "signing.key", "private.key", "p2p_host.key", "tpm.key"}

func fileHash(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// sealFiles are how the agent is started.
func (c *CoOwn) sealFiles() map[string]string {
	out := map[string]string{}
	for _, pat := range []string{"/etc/systemd/system/ratlines-agent*.service", "/etc/systemd/system/ratlines-agent*.service.d/*",
		"/usr/lib/systemd/system/ratlines-agent*.service", filepath.Join(c.Base, "service.json"), lockFile(c.Base)} {
		l, _ := filepath.Glob(pat)
		for _, p := range l {
			out[p] = fileHash(p)
		}
	}
	return out
}

func agentFile() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	// A replaced program's path, not what still runs.
	return strings.TrimSuffix(exe, " (deleted)")
}

// measure is the machine's state now.
func (c *CoOwn) measure() (sealMeasure, error) {
	m := sealMeasure{Agent: fileHash(agentFile()), Files: c.sealFiles()}
	t, err := tpmseal.Open()
	if err != nil {
		return m, nil // none here
	}
	defer t.Close()
	b, err := tpmseal.Measure(t)
	if err != nil {
		return m, err
	}
	m.TPM = &b
	return m, nil
}

// diff is how the machine differs from m. hard: what no work plans (the
// fuse, the TPM itself).
func (c *CoOwn) diff(m sealMeasure) (hard, soft []string) {
	if h := fileHash(agentFile()); h != m.Agent {
		soft = append(soft, "Ratlines' program was changed")
	}
	now := c.sealFiles()
	for p, h := range m.Files {
		switch n, ok := now[p]; {
		case !ok:
			soft = append(soft, p+" is gone")
		case n != h:
			soft = append(soft, p+" was changed")
		}
	}
	for p := range now {
		if _, ok := m.Files[p]; !ok {
			soft = append(soft, p+" was added")
		}
	}
	slices.Sort(soft)
	if m.TPM == nil {
		return hard, soft
	}
	t, err := tpmseal.Open()
	if err == nil {
		defer t.Close()
		var d string
		if d, err = tpmseal.Check(t, *m.TPM); err == nil {
			c.tpmGone = 0
			switch {
			case strings.HasPrefix(d, "it booted"):
				soft = append(soft, d)
			case d != "":
				hard = append(hard, d)
			}
		}
	}
	if err != nil {
		// It may be busy; gone for a while is gone.
		if c.tpmGone++; c.tpmGone >= 6 {
			hard = append(hard, "its TPM doesn't answer")
		}
	}
	return hard, soft
}

// traced: another program is attached to this process.
func traced() bool {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(l, "TracerPid:"); ok {
			return strings.TrimSpace(v) != "0"
		}
	}
	return false
}

// own adds a step of the machine itself.
func (c *CoOwn) own(kind string, body any) error {
	me := c.Peer.DeviceCert()
	op, err := coown.NewOp(c.machine(), kind, body, time.Now(), *me, c.Signer)
	if err != nil {
		return err
	}
	return c.take(op)
}

// breakSeal blows the fuse and says so in the list.
func (c *CoOwn) breakSeal(what, cause string) {
	c.mu.Lock()
	s := c.state.Seal
	var m sealMeasure
	if s == nil || c.state.Ended != "" || json.Unmarshal(s.Measure, &m) != nil {
		c.mu.Unlock()
		return
	}
	known := slices.ContainsFunc(s.Broken, func(b coown.Break) bool { return b.What == what && b.Cause == cause })
	c.mu.Unlock()
	if known {
		return
	}
	if m.TPM != nil {
		if t, err := tpmseal.Open(); err == nil {
			if err := tpmseal.Blow(t, *m.TPM); err != nil {
				c.Logger.Warn("seal", "err", err)
			}
			t.Close()
		}
	}
	if err := c.own(coown.Broken, coown.BrokenEntry{What: what, Cause: cause}); err != nil {
		c.Logger.Warn("seal", "what", what, "err", err)
		return
	}
	c.Logger.Warn("the seal is broken", "what", what)
}

// keepSeal seals the machine when that was decided, and watches it.
func (c *CoOwn) keepSeal() {
	c.mu.Lock()
	o, s := c.state.ToSeal(), c.state.Seal
	planned := c.state.Planned(time.Now())
	ended := !c.state.Active || c.state.Ended != ""
	var m sealMeasure
	if s != nil {
		json.Unmarshal(s.Measure, &m)
	}
	broken := s != nil && len(s.Broken) > 0
	c.mu.Unlock()
	if ended {
		return
	}
	if o != nil {
		now, err := c.measure()
		if err != nil {
			c.Logger.Warn("seal", "err", err)
			c.note(o.ID, err.Error())
			return
		}
		raw, _ := json.Marshal(now)
		if err := c.own(coown.Sealed, coown.SealedEntry{Proposal: o.ID, Measure: raw}); err != nil {
			c.Logger.Warn("seal", "err", err)
			return
		}
		c.note(o.ID, "")
		c.Logger.Info("this machine is sealed", "tpm", now.TPM != nil)
		return
	}
	if s == nil {
		return
	}
	hard, soft := c.diff(m)
	if traced() {
		hard = append(hard, "another program is attached to Ratlines")
	}
	for _, w := range hard {
		if w == "the fuse is blown" && broken {
			continue // by what's in the list
		}
		c.breakSeal(w, "")
	}
	for _, k := range c.keyOpens() {
		c.breakSeal(k.what, c.accountOwner(k.uid))
	}
	if len(soft) == 0 {
		return
	}
	if planned == "" {
		for _, w := range soft {
			c.breakSeal(w, "")
		}
		return
	}
	now, err := c.measure()
	if err != nil {
		c.Logger.Warn("seal", "err", err)
		return
	}
	if now.TPM != nil && m.TPM != nil {
		now.TPM.Key, now.TPM.Fuse, now.TPM.Name = m.TPM.Key, m.TPM.Fuse, m.TPM.Name // only what it booted
	} else {
		now.TPM = m.TPM
	}
	raw, _ := json.Marshal(now)
	if err := c.own(coown.Changed, coown.ChangedEntry{What: strings.Join(soft, "; "), Measure: raw}); err != nil {
		c.Logger.Warn("seal", "err", err)
	}
}

// accountOwner is the co-owner an account on this machine belongs to.
func (c *CoOwn) accountOwner(uid string) string {
	if uid == "" {
		return ""
	}
	name := accountName(uid)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.Seal == nil || name == "" {
		return ""
	}
	return c.state.Seal.Accounts[name]
}

// Stopped is the agent being ended from outside: by the machine shutting
// down, or by hand. (An update or a decided restart ends it from inside.)
func (c *CoOwn) Stopped() {
	if !c.active() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "systemctl", "is-system-running").Output()
	switch strings.TrimSpace(string(out)) {
	case "running", "degraded":
	default:
		return // shutting down, or not known
	}
	c.mu.Lock()
	planned := c.state.Planned(time.Now())
	c.mu.Unlock()
	if planned == "" {
		c.breakSeal("Ratlines was stopped by hand", "")
	}
}

// --- proof

func (c *CoOwn) prove(from *cert.Certificate, arg string) (any, int) {
	nonce, err := hex.DecodeString(arg)
	c.mu.Lock()
	ok := involved(c.state, from.Owner)
	c.mu.Unlock()
	if err != nil || len(nonce) != 32 || !ok {
		return coownAnswer{Error: "not a co-owner"}, http.StatusForbidden
	}
	t, err := tpmseal.Open()
	if err != nil {
		return coownAnswer{Error: "no TPM here"}, http.StatusNotFound
	}
	defer t.Close()
	p, err := tpmseal.Prove(t, nonce)
	if err != nil {
		return coownAnswer{Error: err.Error()}, http.StatusConflict
	}
	return coownAnswer{Proof: &p}, http.StatusOK
}

// checkProof asks a sealed machine to prove its state.
func (c *CoOwn) checkProof(ctx context.Context, d coord.Device) {
	c.mu.Lock()
	k := c.known[d.PublicKey]
	var m sealMeasure
	ok := k != nil && k.state.Seal != nil && k.state.Ended == "" && json.Unmarshal(k.state.Seal.Measure, &m) == nil && m.TPM != nil &&
		time.Since(k.Asked) > 5*time.Minute
	if ok {
		k.Asked = time.Now()
	}
	c.mu.Unlock()
	if !ok {
		return
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	a, status, err := c.ask(ctx, d, "prove/"+hex.EncodeToString(nonce))
	if err != nil {
		return // off: silence is another alert
	}
	bad := ""
	switch {
	case a.Proof == nil || status != http.StatusOK:
		bad = "it can't prove its state (" + a.Error + ")"
	default:
		var verr error
		if bad, verr = tpmseal.Verify(*a.Proof, nonce, *m.TPM); verr != nil {
			bad = "its proof doesn't check out: " + verr.Error()
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if k := c.known[d.PublicKey]; k != nil {
		k.Bad, k.Proved = bad, time.Now().UTC()
		c.write("coown-known.json", c.known)
	}
}

// SealAlert is something the co-owners are told.
type SealAlert struct {
	ID   string `json:"id"`
	What string `json:"what"`
	At   int64  `json:"at,omitempty"`
}

// sealAlerts are a machine's alerts for me: not what I caused myself.
func sealAlerts(device string, s *coown.State, me, bad string, proved, seen time.Time, now time.Time) []SealAlert {
	if s == nil || s.Seal == nil || s.Ended != "" || !s.Is(me) {
		return nil
	}
	var out []SealAlert
	add := func(what string, at int64) {
		h := sha256.Sum256([]byte(fmt.Sprint(device, "\x00", what, "\x00", s.Seal.At)))
		out = append(out, SealAlert{ID: hex.EncodeToString(h[:6]), What: what, At: at})
	}

	for _, b := range s.Seal.Broken {
		if b.Cause == me {

			continue
		}
		add(b.What, b.At)
	}
	if bad != "" && !(bad == "the fuse is blown" && len(s.Seal.Broken) > 0) {
		add(bad, proved.UnixMilli())
	}
	if !seen.IsZero() && s.Seal.Silent > 0 && now.Sub(seen) > time.Duration(s.Seal.Silent)*time.Hour {
		add("it hasn't been heard from since "+seen.Local().Format("2 Jan 15:04"), seen.UnixMilli())
	}
	return out
}
