package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"ratlines/pkg/agentapi"
	"ratlines/pkg/beacon"
	"ratlines/pkg/cert"
	"ratlines/pkg/coord"
	"ratlines/pkg/node"
	"ratlines/pkg/secretfile"
)

// Lost mode on the device itself (SHARING.md 9b): once it's reported lost,
// or wipes itself (autopanic), it registers a beacon key, destroys every
// network key, and from then on only reports where it is, sealed to its
// owner's key. Its existence is the deterrent.

const lostFile = "lost.json"

// BeaconInterval is how often a lost device reports.
var BeaconInterval = 5 * time.Minute

type lostState struct {
	Device      string    `json:"device"`
	Coordinator string    `json:"coordinator"`
	OwnerKey    string    `json:"owner_key"` // Ed25519, hex: reports are sealed to it
	BeaconSeed  string    `json:"beacon_seed"`
	Since       time.Time `json:"since"`
}

// IsLost reports whether this device is in lost mode.
func IsLost(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, lostFile))
	return err == nil
}

// ownerPublicKey is the owner key a device knows: its own owner.cert (the
// main device), or the delegation in its certificate.
func ownerPublicKey(dir string, c *cert.Certificate) string {
	if raw, err := os.ReadFile(filepath.Join(dir, "owner.cert")); err == nil {
		var oc cert.OwnerCert
		if json.Unmarshal(raw, &oc) == nil && oc.Key != "" {
			return oc.Key
		}
	}
	if c != nil && c.Delegation != nil {
		return c.Delegation.Key
	}
	return ""
}

// LostMode watches for this device being reported lost.
type LostMode struct {
	N      *node.Node
	Src    *coord.HTTPSource
	Dir    string
	Logger *slog.Logger
	// Teardown removes the WireGuard interface before the wipe.
	Teardown func()
}

// PublishOwnerCert lets the owner's other devices know the owner key (the
// main device does this; their reports, if ever lost, are sealed to it).
func (l *LostMode) PublishOwnerCert(ctx context.Context) {
	raw, err := os.ReadFile(filepath.Join(l.Dir, "owner.cert"))
	if err != nil {
		return
	}
	for ctx.Err() == nil {
		rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		resp, err := l.Src.Request(rctx, http.MethodPost, "/v1/lost/owner-cert", raw)
		cancel()
		if err == nil {
			resp.Body.Close()
			// 403: the coordinator doesn't know this device's owner
			// yet (before its first announce); try again.
			if resp.StatusCode < 300 || resp.StatusCode == http.StatusBadRequest {
				return
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(15 * time.Second):
		}
	}
}

// Watch enters lost mode as soon as this device is listed as lost.
func (l *LostMode) Watch(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		me := l.N.Status()
		for _, x := range l.N.Network().Lost {
			if x.Name == me.Name && x.PublicKey == me.PublicKey {
				l.Enter(ctx, "reported lost by "+x.ReportedBy)
			}
		}
	}
}

// Enter registers the beacon, wipes every key and restarts as a beacon.
// It doesn't return (unless the wipe can't be done).
func (l *LostMode) Enter(ctx context.Context, why string) {
	l.Logger.Warn("LOST MODE: " + why + "; wiping keys, then reporting where this device is to its owner")
	st := lostState{Device: l.N.Status().Name, Coordinator: l.Src.BaseURL(), Since: time.Now().UTC(),
		OwnerKey: ownerPublicKey(l.Dir, l.Src.DeviceCert())}
	if st.OwnerKey == "" {
		// The owner's certificate as the main device published it.
		if c := l.Src.DeviceCert(); c != nil {
			for _, oc := range l.N.Network().OwnerCerts {
				if oc.Owner == c.Owner {
					st.OwnerKey = oc.Key
				}
			}
		}
	}
	if st.OwnerKey != "" {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err == nil {
			st.BeaconSeed = hex.EncodeToString(priv.Seed())
			body, _ := json.Marshal(map[string]string{"beacon_key": hex.EncodeToString(priv.Public().(ed25519.PublicKey))})
			rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			resp, err := l.Src.Request(rctx, http.MethodPost, "/v1/lost/beacon", body)
			cancel()
			if err != nil || resp.StatusCode >= 300 {
				l.Logger.Warn("lost mode: couldn't register the beacon; reports will be refused", "err", err)
			}
			if resp != nil {
				resp.Body.Close()
			}
		}
	} else {
		l.Logger.Warn("lost mode: this device doesn't know its owner's key, so it can't report")
	}
	raw, _ := json.Marshal(st)
	if err := secretfile.Write(filepath.Join(l.Dir, lostFile), raw, 0o600); err != nil {
		l.Logger.Error("lost mode: can't write its state; wiping anyway", "err", err)
	}
	if l.Teardown != nil {
		l.Teardown()
	}
	Wipe(l.Dir, l.Logger)
	// Start over as nothing but a beacon.
	exe, err := os.Executable()
	if err == nil {
		err = syscall.Exec(exe, os.Args, os.Environ())
	}
	l.Logger.Error("lost mode: couldn't restart as a beacon", "err", err)
	os.Exit(1)
}

// RunBeacon is all a lost device does: report, sealed to the owner key,
// every BeaconInterval, until ctx ends.
func RunBeacon(ctx context.Context, dir string, logger *slog.Logger) error {
	raw, err := secretfile.Read(filepath.Join(dir, lostFile))
	if err != nil {
		return err
	}
	var st lostState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	if st.BeaconSeed == "" || st.OwnerKey == "" {
		logger.Warn("lost mode: no beacon (the owner's key wasn't known); nothing to do")
		<-ctx.Done()
		return nil
	}
	seed, _ := hex.DecodeString(st.BeaconSeed)
	priv := ed25519.NewKeyFromSeed(seed)
	owner, err := cert.ParsePublicKey(st.OwnerKey)
	if err != nil {
		return err
	}
	url := strings.TrimRight(st.Coordinator, "/") + "/v1/beacon/" + hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	logger.Warn("LOST MODE: this device was reported lost; it reports where it is to its owner", "since", st.Since)
	client := &http.Client{Timeout: 30 * time.Second}
	for {
		rep := beacon.Collect(ctx, st.Device)
		if sealed, err := beacon.Seal(rep, owner); err == nil {
			at := time.Now().Unix()
			body, _ := json.Marshal(map[string]any{"at": at, "sealed": sealed, "sig": ed25519.Sign(priv, beacon.SignedMessage(at, sealed))})
			if resp, err := client.Post(url, "application/json", bytes.NewReader(body)); err == nil {
				resp.Body.Close()
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(BeaconInterval):
		}
	}
}

// --- the owner's side

// LostControl reports devices lost, settles who's lost with the owner key,
// and reads a lost device's reports (on the device with the owner key).
type LostControl struct {
	Src      *coord.HTTPSource
	StateDir string
}

func (l *LostControl) do(ctx context.Context, method, path string, body any, out any) error {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	resp, err := l.Src.Request(ctx, method, path, raw)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("%s", strings.TrimSpace(string(msg)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// List is the owner's lost devices.
func (l *LostControl) List(ctx context.Context) (any, error) {
	var out []coord.Lost
	err := l.do(ctx, http.MethodGet, "/v1/lost", nil, &out)
	return out, err
}

// Report reports one of the owner's other devices lost.
func (l *LostControl) Report(ctx context.Context, device, reason string) (any, error) {
	var out map[string]any
	err := l.do(ctx, http.MethodPost, "/v1/lost", map[string]string{"device": device, "reason": reason}, &out)
	return out, err
}

// Resolve settles who's lost with the owner key (on the device holding it).
func (l *LostControl) Resolve(ctx context.Context, keep, lost []string) (any, error) {
	o, err := cert.LoadOwnerIdentity(l.StateDir)
	if errors.Is(err, cert.ErrNotOwner) {
		return nil, errors.New("only the device holding your identity can decide this")
	}
	if err != nil {
		return nil, err
	}
	st := coord.LostStatement{Owner: o.Cert.Owner, Keep: keep, Lost: lost, At: time.Now().Unix()}
	var out map[string]any
	err = l.do(ctx, http.MethodPost, "/v1/lost/resolve", map[string]any{"statement": st, "owner_cert": o.Cert, "sig": coord.SignLostStatement(st, o.Key)}, &out)
	return out, err
}

// LostReport is a beacon report as the owner sees it.
type LostReport struct {
	At     time.Time      `json:"at"`
	From   string         `json:"from"`
	Report *beacon.Report `json:"report,omitempty"` // nil: only the device with the owner key can open it
}

// Reports are a lost device's reports, opened with the owner key if this
// device holds it; newest first.
func (l *LostControl) Reports(ctx context.Context, device string) (any, error) {
	var raw []coord.BeaconReport
	if err := l.do(ctx, http.MethodGet, "/v1/lost/"+device+"/reports", nil, &raw); err != nil {
		return nil, err
	}
	o, _ := cert.LoadOwnerIdentity(l.StateDir)
	out := []LostReport{}
	for _, br := range raw {
		lr := LostReport{At: br.At, From: br.From}
		if o != nil {
			if rep, err := beacon.Open(br.Sealed, o.Key.Private); err == nil {
				lr.Report = &rep
			}
		}
		out = append(out, lr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out, nil
}

// API adapts it to the agent API.
func (l *LostControl) API() agentapi.LostControl { return l }
