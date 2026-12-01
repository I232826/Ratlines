package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/I232826/Ratlines/pkg/roles"
	"github.com/I232826/Ratlines/pkg/sandbox"
	"github.com/I232826/Ratlines/pkg/vpad"
)

// Play sessions (COMPUTE.md): a resource with a play spec runs its
// holder's session in a container on the host; the holder's player gets
// the picture and sends input through the host's job service, which only
// lets the current holder in.

// PlayRequest opens (or rejoins) a play session.
type PlayRequest struct {
	Codecs []string `json:"codecs"`
	// Exit is the session's way out (Steam needs internet), through the
	// player's own device; ignored when the session already runs.
	Exit *JobExit `json:"exit,omitempty"`
}

type playSession struct {
	launcher string    // "steam" or "lutris"
	pad      *vpad.Pad // the session's controller (nil: couldn't make one)
	padUser  bool      // handed to the game user yet
	owner    string
	network  bool // has a way out (the player's exit)
	id       string
	dir      string // the shared /session directory
	release  func()
}

// playSessions are a host's running sessions, by resource.
type playSessions struct {
	mu sync.Mutex
	m  map[string]*playSession
}

func safeID(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		if r >= 'A' && r <= 'Z' {
			return r + 32
		}
		return '-'
	}, s)
	if len(s) > 30 {
		s = s[:30]
	}
	return s
}

// play handles POST /v1/play/{resource}: start or rejoin the caller's
// session, then turn the connection into the session's stream.
func (h *JobHost) play(w http.ResponseWriter, r *http.Request, m roles.Member, owner, dev, resource string) {
	nw := h.N.Network()
	res, ok := nw.Policy.Resource(resource)
	if !ok || res.Play == nil || res.Device != h.N.Status().Name {
		http.Error(w, "no play resource here by that name", http.StatusNotFound)
		return
	}
	if hold, held := nw.Policy.HoldOf(resource); !held || hold.Owner != owner {
		http.Error(w, "you don't hold it right now (book it first)", http.StatusForbidden)
		return
	}
	var req PlayRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s, err := h.ensureSession(r.Context(), res, owner, dev, req.Exit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sock := filepath.Join(s.dir, "play.sock")
	var sc net.Conn
	for i := 0; i < 180; i++ { // the game's compositor takes a moment
		h.givePad(s, sock)
		if sc, err = (&net.Dialer{}).DialContext(r.Context(), "unix", sock); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if sc == nil {
		http.Error(w, "the session didn't come up: "+fmt.Sprint(err), http.StatusGatewayTimeout)
		return
	}
	defer sc.Close()
	hello, _ := json.Marshal(map[string]any{"codecs": req.Codecs})
	if _, err := sc.Write(append(hello, '\n')); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	// The session's first line (its picture) before the player gets the
	// stream: a session that dies first is told, with why.
	br := bufio.NewReader(sc)
	sc.SetReadDeadline(time.Now().Add(2 * time.Minute))
	first, err := br.ReadBytes('\n')
	sc.SetReadDeadline(time.Time{})
	if err != nil {
		msg := "the session ended at once"
		if tail := logTail(filepath.Join(s.dir, "play.log"), 8); tail != "" {
			msg += ":\n" + tail
		}
		h.Logger.Warn("play session ended at once", "resource", resource)
		http.Error(w, msg, http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no streaming here", http.StatusInternalServerError)
		return
	}
	c, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ratlines-play\r\n\r\n")
	c.Write(first)
	if n := br.Buffered(); n > 0 {
		rest, _ := br.Peek(n)
		c.Write(rest)
	}
	h.Logger.Info("player connected", "resource", resource, "for", dev)
	pipeBoth(c, buf.Reader, sc)
}

// pipeBoth copies both ways until either side ends.
func pipeBoth(a net.Conn, ar io.Reader, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(b, ar); done <- struct{}{} }()
	go func() { io.Copy(a, b); done <- struct{}{} }()
	<-done
}

// ensureSession runs owner's session on res, replacing another owner's.
func (h *JobHost) ensureSession(ctx context.Context, res roles.Resource, owner, dev string, exit *JobExit) (*playSession, error) {
	h.plays.mu.Lock()
	defer h.plays.mu.Unlock()
	if h.plays.m == nil {
		h.plays.m = map[string]*playSession{}
	}
	if s := h.plays.m[res.Name]; s != nil {
		// Rejoin it, unless the player now brings the internet it lacked.
		if s.owner == owner && h.sessionAlive(ctx, s) && (s.network || exit == nil) && s.launcher == h.launcherOf(owner) {
			return s, nil
		}
		h.stopSession(res.Name, s)
	}
	guest := guestOf(owner)
	data, err := h.Runner.DataDir(guest)
	if err != nil {
		return nil, err
	}
	if h.Spaces != nil && h.Offers != nil {
		// Their space: a fixed size of its own (playspace.go).
		var gb, total int
		if off := h.Offers.Play(); off != nil {
			gb, total = off.SpaceGB, off.SpaceTotalGB
		}
		if err := h.Spaces.Ensure(guest, data, gb, total); err != nil {
			return nil, fmt.Errorf("your space here: %w", err)
		}
	}
	// Steam, or Lutris: the player's choice, kept in their space.
	launcher := "steam"
	if b, err := os.ReadFile(filepath.Join(data, ".ratlines", "launcher")); err == nil && strings.TrimSpace(string(b)) == "lutris" {
		launcher = "lutris"
	}
	id := "play-" + safeID(res.Name)
	sdir, err := h.Runner.DataDir(guest + "-session-" + safeID(res.Name))
	if err != nil {
		return nil, err
	}
	os.Remove(filepath.Join(sdir, "play.sock"))
	p := res.Play
	args := []string{}
	for _, kv := range [][2]int{{p.Width, 0}, {p.Height, 1}, {p.FPS, 2}, {p.Bitrate, 3}} {
		if kv[0] > 0 {
			args = append(args, "-"+[]string{"width", "height", "fps", "bitrate"}[kv[1]], strconv.Itoa(kv[0]))
		}
	}
	if len(p.Command) > 0 {
		args = append(append(args, "--"), p.Command...)
	} else if launcher == "lutris" {
		args = append(args, "--", "lutris")
	}
	spec := sandbox.Spec{ID: id, Image: p.Image, Cmd: args, GPU: true, DataDir: data, SessionDir: sdir,
		CPUs: 0, MemoryMB: 0, Labels: map[string]string{"owner": guest, "play": safeID(res.Name)}}
	// A game wants more than a batch job's defaults.
	spec.CPUs, spec.MemoryMB, spec.PIDs = 8, 12288, 4096
	// Not even the container's root: Steam refuses it, and a game needs none.
	spec.User = "1000:1000"
	spec.ShmMB = 2048 // Steam's UI is Chromium
	var release func()
	// The machine's owner plays on their own line; anyone else's internet
	// leaves through their own device, never this machine's.
	me, _ := h.N.Network().Device(h.N.Status().Name)
	ownLine := me.Owner != "" && owner == me.Owner
	if ownLine {
		spec.HostLine, exit = true, nil
	}
	if exit != nil {
		jn, err := JobNetFrom(*exit)
		if err != nil {
			return nil, err
		}
		ns, rel, err := h.Runner.NetNS(ctx)
		if err != nil {
			return nil, err
		}
		jn.Name = "rlp-" + guest[:8]
		if err := jn.Attach(ns); err != nil {
			rel()
			return nil, fmt.Errorf("the session's way out: %w", err)
		}
		spec.NetNS, spec.DNS, release = ns, exit.DNS, rel
	}
	// A controller for the player, plugged in before the game starts.
	pad, perr := vpad.New("Ratlines pad")
	if perr == nil {
		spec.Devices = append(spec.Devices, pad.Event)
		spec.Env = map[string]string{"RATLINES_PAD": pad.Event, "SDL_JOYSTICK_DISABLE_UDEV": "1"}
	} else {
		h.Logger.Warn("no controller for the session", "err", perr)
	}
	h.Runner.Stop(ctx, id) // a session left over from before an agent restart
	if _, err := h.Runner.Start(ctx, spec); err != nil {
		if release != nil {
			release()
		}
		if pad != nil {
			pad.Close()
		}
		return nil, fmt.Errorf("the session didn't start: %w", err)
	}
	s := &playSession{owner: owner, launcher: launcher, id: id, dir: sdir, release: release, network: exit != nil || ownLine, pad: pad}
	if p.Performance {
		gpuPerformance(true)
	}
	h.plays.m[res.Name] = s
	h.Logger.Info("play session started", "resource", res.Name, "for", dev, "network", exit != nil || ownLine, "own_line", ownLine)
	return s, nil
}

func (h *JobHost) sessionAlive(ctx context.Context, s *playSession) bool {
	ids, err := h.Runner.Running(ctx)
	if err != nil {
		return false
	}
	for _, id := range ids {
		if id == s.id {
			return true
		}
	}
	return false
}

// stopSession ends a session. Callers hold h.plays.mu.
func (h *JobHost) stopSession(resource string, s *playSession) {
	h.Runner.Stop(context.Background(), s.id)
	if s.release != nil {
		s.release()
	}
	if s.pad != nil {
		s.pad.Close()
	}
	delete(h.plays.m, resource)
	if len(h.plays.m) == 0 {
		gpuPerformance(false) // the last session ended: clocks as they were
	}
	h.Logger.Info("play session ended", "resource", resource)
}

// watchPlays ends sessions whose holder no longer holds the resource.
func (h *JobHost) watchPlays(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		nw := h.N.Network()
		h.plays.mu.Lock()
		for res, s := range h.plays.m {
			hold, held := nw.Policy.HoldOf(res)
			if !held || hold.Owner != s.owner {
				h.stopSession(res, s)
			}
		}
		h.plays.mu.Unlock()
	}
}

// --- the player's side

// Play opens a session stream on host for resource: signed as this
// device, with this device as the session's way out when egress is set.
// The returned connection carries the session protocol (cmd/ratlines-play)
// after its header line.
func (c *JobClient) Play(ctx context.Context, host, resource string, codecs []string, egress bool) (net.Conn, error) {
	base, err := c.hostURL(host)
	if err != nil {
		return nil, err
	}
	req := PlayRequest{Codecs: codecs}
	key := host + "/play/" + resource
	// On one's own machine the session uses its own line (ensureSession):
	// no way out needed.
	if d, ok := c.N.Network().Device(host); ok && c.Src != nil {
		if me := c.Src.DeviceCert(); me != nil && me.Owner != "" && d.Owner == me.Owner {
			egress = false
		}
	}
	if egress {
		// The session may have been (re)started without a way out, so the
		// exit always goes along; it is made once per held resource.
		c.mu.Lock()
		je, have := c.playExits[key]
		c.mu.Unlock()
		if !have {
			if c.Offers == nil {
				return nil, errors.New("this device can't be the session's way out (it doesn't forward)")
			}
			name := "play-" + safeID(resource)
			if len(name) > 20 {
				name = name[:20]
			}
			c.Offers.RemoveJobExit(name) // a stale one from before
			var err error
			if je, err = c.Offers.AddJobExit(name); err != nil {
				return nil, err
			}
			time.Sleep(2 * time.Second)
			c.mu.Lock()
			if c.mine == nil {
				c.mine = map[string]string{}
			}
			if c.playExits == nil {
				c.playExits = map[string]JobExit{}
			}
			c.mine[key], c.playExits[key] = name, je
			c.mu.Unlock()
		}
		req.Exit = &je
	}
	body, _ := json.Marshal(req)
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/jobs/play/"+resource, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/json")
	if err := c.Src.SignPeer(hr, body); err != nil {
		return nil, err
	}
	// A peer behind NAT is reached through the relay; right after this
	// device (re)connects that path takes a few seconds to come up.
	var conn net.Conn
	for attempt := 0; ; attempt++ {
		conn, err = (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", hr.URL.Host)
		if err == nil || attempt == 8 || ctx.Err() != nil {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		return nil, fmt.Errorf("%s isn't reachable over the mesh: %w", host, err)
	}
	if err := hr.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	// Starting a session takes a while (the container, the game's window),
	// but not forever.
	conn.SetReadDeadline(time.Now().Add(150 * time.Second))
	resp, err := http.ReadResponse(br, hr)
	conn.SetReadDeadline(time.Time{})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		conn.Close()
		return nil, fmt.Errorf("%s: %s", host, strings.TrimSpace(string(msg)))
	}
	return &bufConn{Conn: conn, r: br}, nil
}

// bufConn is a connection whose first bytes were already buffered.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// closePlayExits closes the exits of sessions this owner no longer holds.
func (c *JobClient) closePlayExits() {
	nw := c.N.Network()
	me, ok := nw.Device(c.N.Status().Name)
	if !ok {
		return
	}
	owner := roles.MemberKey(me.Member())
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, exit := range c.mine {
		_, res, ok := strings.Cut(k, "/play/")
		if !ok {
			continue
		}
		if h, held := nw.Policy.HoldOf(res); !held || h.Owner != owner {
			c.Offers.RemoveJobExit(exit)
			delete(c.mine, k)
			delete(c.playExits, k)
		}
	}
}

// givePad hands the session's controller to its game user: the session
// socket is created by that user first thing, so its owner is the host uid
// the container's game user maps to.
func (h *JobHost) givePad(s *playSession, sock string) {
	if s.pad == nil || s.padUser {
		return
	}
	var st syscall.Stat_t
	if syscall.Stat(sock, &st) != nil {
		return
	}
	if err := s.pad.GiveTo(int(st.Uid), int(st.Gid)); err != nil {
		h.Logger.Warn("controller", "err", err)
		return
	}
	s.padUser = true
}

// gpuLevels are AMD GPUs' power level files, and what they were before a
// play session raised them.
var gpuLevels struct {
	sync.Mutex
	saved map[string]string
}

// gpuPerformance holds AMD GPUs at their high clocks (on), or puts them
// back as they were (off).
func gpuPerformance(on bool) {
	gpuLevels.Lock()
	defer gpuLevels.Unlock()
	files, _ := filepath.Glob("/sys/class/drm/card*/device/power_dpm_force_performance_level")
	if on {
		if gpuLevels.saved == nil {
			gpuLevels.saved = map[string]string{}
		}
		for _, f := range files {
			cur, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			if _, ok := gpuLevels.saved[f]; !ok {
				gpuLevels.saved[f] = strings.TrimSpace(string(cur))
			}
			os.WriteFile(f, []byte("high"), 0o644)
		}
		return
	}
	for f, level := range gpuLevels.saved {
		os.WriteFile(f, []byte(level), 0o644)
	}
	gpuLevels.saved = nil
}

// launcherOf is what owner chose to start sessions with (their space's
// .ratlines/launcher: "lutris", or Steam).
func (h *JobHost) launcherOf(owner string) string {
	data, err := h.Runner.DataDir(guestOf(owner))
	if err != nil {
		return "steam"
	}
	if b, err := os.ReadFile(filepath.Join(data, ".ratlines", "launcher")); err == nil && strings.TrimSpace(string(b)) == "lutris" {
		return "lutris"
	}
	return "steam"
}

// logTail is the last n lines of a log file ("" when there's none).
func logTail(path string, n int) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	// Without the terminal colours some programs print.
	text := ansiRE.ReplaceAllString(string(raw), "")
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

var ansiRE = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")
